"""Unit tests for the LLM classifier (Method C: DeepSeek and Claude Haiku)."""
import json

import requests

from ioculus.classifier import (
    PROMPT_VERSION,
    call_deepseek,
    classify_candidate,
    classify_report,
    parse_llm_response,
)
from ioculus.context import build_context
from ioculus.parser import extract

SAMPLE_REPORT = {
    "target": {"file": {"sha256": "a" * 64, "name": "qakbot.exe"}},
    "network": {
        "hosts": [{"ip": "93.184.216.34", "country_name": "United States"}],
        "dns": [
            {
                "request": "evil-c2.com",
                "type": "A",
                "answers": [{"type": "A", "data": "93.184.216.34"}],
            },
            {
                "request": "x1.c.lencr.org",
                "type": "A",
                "answers": [],
            },
            {
                "request": "www.ip-adress.com",
                "type": "A",
                "answers": [],
            },
        ],
        "http": [
            {
                "method": "POST",
                "host": "evil-c2.com",
                "uri": "http://evil-c2.com/gate.php",
            }
        ],
    },
    "signatures": [
        {
            "name": "network_http",
            "description": "Performs HTTP requests to evil-c2.com",
            "severity": 2,
        }
    ],
}


def test_parse_llm_response_handles_raw_and_fenced_json():
    fenced = """```json
    {
      "label": "malicious",
      "rationale": "C2 gate check-in",
      "evidence": [{"path": "network.http[0].uri", "snippet": "http://evil-c2.com/gate.php"}]
    }
    ```"""
    parsed = parse_llm_response(fenced)
    assert parsed.label == "malicious"
    assert parsed.rationale == "C2 gate check-in"
    assert len(parsed.evidence) == 1
    assert parsed.evidence[0].path == "network.http[0].uri"


def test_classify_candidate_with_valid_custom_caller():
    res = extract(SAMPLE_REPORT, "sample.json")
    cand_map = {(c.type, c.value): c for c in res.candidates}
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")

    def fake_haiku(sys_p, usr_p, model, temp):
        return json.dumps({
            "label": "malicious",
            "rationale": "Contacted via HTTP POST to /gate.php",
            "evidence": [
                {"path": "network.http[0].uri", "snippet": "http://evil-c2.com/gate.php"},
                {"path": "network.dns[0].request", "snippet": "evil-c2.com"},
            ],
        })

    pred = classify_candidate(
        ctx,
        report=SAMPLE_REPORT,
        candidate_map=cand_map,
        model="claude-3-5-haiku-latest",
        caller=fake_haiku,
    )
    assert pred.label == "malicious"
    assert pred.verified is True
    assert pred.model == "claude-3-5-haiku-latest"
    assert pred.prompt_version == PROMPT_VERSION
    assert pred.verification_notes == []


def test_classify_candidate_downgrades_when_llm_hallucinates_path():
    res = extract(SAMPLE_REPORT, "sample.json")
    cand_map = {(c.type, c.value): c for c in res.candidates}
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")

    def hallucinating_haiku(sys_p, usr_p, model, temp):
        return json.dumps({
            "label": "malicious",
            "rationale": "Fake path cited by LLM",
            "evidence": [
                {"path": "network.http[999].uri", "snippet": "http://evil-c2.com/gate.php"},
            ],
        })

    pred = classify_candidate(
        ctx,
        report=SAMPLE_REPORT,
        candidate_map=cand_map,
        caller=hallucinating_haiku,
    )
    assert pred.label == "uncertain"
    assert pred.verified is False
    assert any("path does not resolve" in n for n in pred.verification_notes)


def test_classify_candidate_fails_safely_on_broken_json():
    res = extract(SAMPLE_REPORT, "sample.json")
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")

    def broken_caller(sys_p, usr_p, model, temp):
        return "Sorry, I cannot output JSON right now."

    pred = classify_candidate(ctx, report=SAMPLE_REPORT, caller=broken_caller)
    assert pred.label == "uncertain"
    assert pred.verified is False
    assert any("classifier error" in n for n in pred.verification_notes)


def test_classify_report_mock_mode_and_run_logging(tmp_path):
    log_file = tmp_path / "run_log.jsonl"
    preds = classify_report(
        SAMPLE_REPORT,
        report_file="sample.json",
        mock=True,
        log_run=True,
        log_path=log_file,
    )
    by_val = {p.value: p for p in preds}

    # Check all candidates were classified and their cited paths verified
    assert len(preds) == 6
    assert all(p.verified is True for p in preds)
    assert by_val["evil-c2.com"].label == "malicious"
    assert by_val["x1.c.lencr.org"].label == "benign"
    assert by_val["www.ip-adress.com"].label == "uncertain"

    # Check run metadata log was written with model, prompt_version, and timing
    assert log_file.is_file()
    record = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert record["report_file"] == "sample.json"
    assert record["prompt_version"] == PROMPT_VERSION
    assert record["num_candidates"] == 6
    assert record["verified_true"] == 6
    assert "elapsed_seconds" in record


def test_call_deepseek_sends_json_mode_payload(monkeypatch):
    captured = {}

    class DummyResp:
        status_code = 200
        text = "ok"

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": '{"label":"malicious","rationale":"C2","evidence":[]}'
                        }
                    }
                ]
            }

    def fake_post(url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["payload"] = json
        return DummyResp()

    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-deepseek-key")
    monkeypatch.setattr(requests, "post", fake_post)

    reply = call_deepseek("SYS", "USER", model="deepseek-chat", temperature=0.0)
    assert '"label":"malicious"' in reply
    assert captured["headers"]["Authorization"] == "Bearer sk-test-deepseek-key"
    assert captured["payload"]["model"] == "deepseek-chat"
    assert captured["payload"]["response_format"] == {"type": "json_object"}

