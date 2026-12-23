"""Unit tests for the LLM classifier (Method C: DeepSeek and Claude Haiku)."""
import json
import threading
import time

import requests

from ioculus.classifier import (
    PROMPT_VERSION,
    _set_last_usage,
    call_deepseek,
    call_llm,
    check_provider_key,
    classify_candidate,
    classify_report,
    detect_provider,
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

    def fake_post(self, url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["payload"] = json
        return DummyResp()

    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-deepseek-key")
    monkeypatch.setattr(requests.Session, "post", fake_post)

    reply = call_deepseek("SYS", "USER", model="deepseek-chat", temperature=0.0)
    assert '"label":"malicious"' in reply
    assert captured["headers"]["Authorization"] == "Bearer sk-test-deepseek-key"
    assert captured["payload"]["model"] == "deepseek-chat"
    assert captured["payload"]["response_format"] == {"type": "json_object"}


def test_detect_provider_and_check_provider_key(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-test")

    assert detect_provider("deepseek-chat") == "deepseek"
    assert detect_provider("gpt-4o-mini") == "openai"
    assert detect_provider("claude-3-5-haiku-latest") == "anthropic"
    assert detect_provider("gemini-2.5-flash") == "gemini"
    assert detect_provider("openrouter:meta-llama/llama-3.3-70b-instruct") == "openrouter"
    assert detect_provider("groq/llama-3.3-70b-versatile") == "groq"

    assert check_provider_key("gpt-4o-mini") == ("openai", "OPENAI_API_KEY", True)
    assert check_provider_key("gemini-2.5-flash") == ("gemini", "GEMINI_API_KEY", False)


def test_call_llm_routes_openai_and_gemini(monkeypatch):
    calls = []

    class DummyResp:
        status_code = 200
        text = "ok"

        def __init__(self, body):
            self._body = body

        def json(self):
            return self._body

    def fake_post(self, url, headers=None, json=None, timeout=None):
        calls.append({"url": url, "headers": headers, "payload": json})
        if "generativelanguage.googleapis.com" in url:
            return DummyResp({
                "candidates": [
                    {"content": {"parts": [{"text": '{"label":"benign","rationale":"CDN","evidence":[]}'}]}}
                ]
            })
        return DummyResp({
            "choices": [
                {"message": {"content": '{"label":"malicious","rationale":"C2","evidence":[]}'}}
            ]
        })

    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("GEMINI_API_KEY", "gm-key")
    monkeypatch.setattr(requests.Session, "post", fake_post)

    openai_reply = call_llm("SYS", "USER", model="gpt-4o-mini", temperature=0.0)
    gemini_reply = call_llm("SYS", "USER", model="gemini-2.5-flash", temperature=0.0)

    assert '"label":"malicious"' in openai_reply
    assert '"label":"benign"' in gemini_reply
    assert calls[0]["url"].endswith("/v1/chat/completions")
    assert calls[0]["headers"]["Authorization"] == "Bearer sk-openai"
    assert "gemini-2.5-flash:generateContent" in calls[1]["url"]
    assert calls[1]["headers"]["x-goog-api-key"] == "gm-key"
    assert calls[1]["payload"]["generationConfig"]["responseMimeType"] == "application/json"


def test_call_llm_openrouter_prefix_and_reasoning_model(monkeypatch):
    calls = []

    class DummyResp:
        status_code = 200
        text = "ok"

        def json(self):
            return {
                "choices": [
                    {"message": {"content": '{"label":"malicious","rationale":"C2","evidence":[]}'}}
                ]
            }

    def fake_post(self, url, headers=None, json=None, timeout=None):
        calls.append({"url": url, "headers": headers, "payload": json})
        return DummyResp()

    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("OPENAI_API_URL", "")
    monkeypatch.setattr(requests.Session, "post", fake_post)

    call_llm("SYS", "USER", model="openrouter:meta-llama/llama-3.3-70b-instruct", temperature=0.0)
    call_llm("SYS", "USER", model="o3-mini", temperature=0.0)

    assert calls[0]["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert calls[0]["payload"]["model"] == "meta-llama/llama-3.3-70b-instruct"
    assert calls[1]["url"] == "https://api.openai.com/v1/chat/completions"
    assert "max_completion_tokens" in calls[1]["payload"]
    assert "temperature" not in calls[1]["payload"]


def test_call_llm_colab_qwen_routing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("COLAB_API_URL", raising=False)
    monkeypatch.delenv("COLAB_API_KEY", raising=False)

    assert detect_provider("qwen4-35b-a3b") == "colab"
    assert detect_provider("colab:qwen4-35b-a3b") == "colab"
    assert detect_provider("qwen/qwen3-32b") == "openrouter"
    assert check_provider_key("qwen4-35b-a3b") == ("colab", "COLAB_API_URL", False)

    try:
        call_llm("SYS", "USER", model="qwen4-35b-a3b")
        raise AssertionError("Expected RuntimeError when COLAB_API_URL is unset")
    except RuntimeError as err:
        assert "COLAB_API_URL" in str(err)

    captured = {}

    class DummyResp:
        status_code = 200
        text = "ok"

        def json(self):
            return {
                "choices": [
                    {"message": {"content": '{"label":"benign","rationale":"DNS","evidence":[]}'}}
                ]
            }

    def fake_post(self, url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["payload"] = json
        captured["timeout"] = timeout
        return DummyResp()

    monkeypatch.setenv("COLAB_API_URL", "https://demo.trycloudflare.com/v1/chat/completions")
    monkeypatch.setattr(requests.Session, "post", fake_post)

    assert check_provider_key("qwen4-35b-a3b") == ("colab", "COLAB_API_URL", True)
    reply = call_llm("SYS", "USER", model="colab:qwen4-35b-a3b", temperature=0.0)
    assert '"label":"benign"' in reply
    assert captured["url"] == "https://demo.trycloudflare.com/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer colab-local"
    assert captured["payload"]["model"] == "qwen4-35b-a3b"
    assert captured["timeout"] == 180

    monkeypatch.setenv("COLAB_API_KEY", "custom-token")
    call_llm("SYS", "USER", model="qwen4-35b-a3b", temperature=0.0)
    assert captured["headers"]["Authorization"] == "Bearer custom-token"


def test_classify_candidate_captures_usage_and_handles_gpt5_temperature_fallback(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    calls = []

    class DummyResp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    def fake_post(self, url, headers=None, json=None, timeout=None):
        calls.append(dict(json))
        if len(calls) == 1:
            return DummyResp(
                400,
                {"error": {"message": "Unsupported value: 'temperature' does not support 0.0"}},
            )
        return DummyResp(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": (
                                '{"label":"malicious","rationale":"HTTP C2 gate",'
                                '"evidence":[{"path":"network.http[0].uri","snippet":"http://evil-c2.com/gate.php"}]}'
                            )
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 420,
                    "completion_tokens": 55,
                    "prompt_tokens_details": {"cached_tokens": 120},
                },
            },
        )

    monkeypatch.setattr(requests.Session, "post", fake_post)

    res = extract(SAMPLE_REPORT, "sample.json")
    cand_map = {(c.type, c.value): c for c in res.candidates}
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")

    pred = classify_candidate(ctx, report=SAMPLE_REPORT, candidate_map=cand_map, model="gpt-5.4-nano")
    assert pred.label == "malicious"
    assert pred.verified is True
    assert pred.input_tokens == 420
    assert pred.output_tokens == 55
    assert pred.cached_input_tokens == 120
    assert pred.latency_seconds is not None
    assert "max_completion_tokens" in calls[0]
    assert "temperature" in calls[0]
    assert "temperature" not in calls[1]


def test_classify_report_runs_concurrently_preserves_order_and_isolates_usage():
    res = extract(SAMPLE_REPORT, "sample.json")
    expected_order = [(c.type, c.value) for c in res.candidates]
    lock = threading.Lock()
    barrier = threading.Barrier(2, timeout=2.0)
    entered = 0
    active = 0
    peak_active = 0

    def slow_caller(sys_p, usr_p, model, temp):
        nonlocal entered, active, peak_active
        with lock:
            entered += 1
            call_id = entered
            active += 1
            peak_active = max(peak_active, active)
        try:
            if call_id <= 2:
                barrier.wait()
            _set_last_usage(input_tokens=call_id, output_tokens=10, latency_seconds=0.01)
            return json.dumps({
                "label": "uncertain",
                "rationale": f"id={call_id}",
                "evidence": [{"path": "target.file.name", "snippet": "qakbot.exe"}],
            })
        finally:
            with lock:
                active -= 1

    preds = classify_report(
        SAMPLE_REPORT,
        extraction=res,
        report_file="sample.json",
        model="deepseek-flash",
        caller=slow_caller,
        log_run=False,
        max_workers=4,
    )
    assert [(p.type, p.value) for p in preds] == expected_order
    assert peak_active >= 2
    assert len({p.input_tokens for p in preds}) == len(preds)
    assert all(p.verified is True for p in preds)
    assert all(p.reason == f"id={p.input_tokens}" for p in preds)


def test_classify_report_sequential_defaults_and_empty_candidates():
    res = extract(SAMPLE_REPORT, "sample.json")
    empty = res.model_copy(update={"candidates": []})
    assert classify_report(SAMPLE_REPORT, extraction=empty, log_run=False) == []

    lock = threading.Lock()
    active = 0
    peak_active = 0

    def tracking_caller(sys_p, usr_p, model, temp):
        nonlocal active, peak_active
        with lock:
            active += 1
            peak_active = max(peak_active, active)
        try:
            time.sleep(0.01)
            return json.dumps({
                "label": "uncertain",
                "rationale": "seq",
                "evidence": [{"path": "target.file.name", "snippet": "qakbot.exe"}],
            })
        finally:
            with lock:
                active -= 1

    for model, mw in (("qwen4-35b-a3b", None), ("deepseek-flash", 0)):
        peak_active = 0
        preds = classify_report(
            SAMPLE_REPORT,
            extraction=res,
            model=model,
            caller=tracking_caller,
            log_run=False,
            max_workers=mw,
        )
        assert len(preds) == len(res.candidates)
        assert peak_active == 1


def test_classify_report_reuses_and_closes_worker_sessions(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-pool")
    seen_sessions: set[int] = set()
    closed_sessions: list[int] = []
    lock = threading.Lock()
    real_close = requests.Session.close

    class DummyResp:
        status_code = 200
        text = "ok"

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": (
                                '{"label":"uncertain","rationale":"check",'
                                '"evidence":[{"path":"target.file.name","snippet":"qakbot.exe"}]}'
                            )
                        }
                    }
                ]
            }

    def fake_post(self, url, headers=None, json=None, timeout=None):
        with lock:
            seen_sessions.add(id(self))
        time.sleep(0.02)
        return DummyResp()

    def tracking_close(self):
        with lock:
            closed_sessions.append(id(self))
        real_close(self)

    monkeypatch.setattr(requests.Session, "post", fake_post)
    monkeypatch.setattr(requests.Session, "close", tracking_close)

    preds = classify_report(
        SAMPLE_REPORT,
        report_file="sample.json",
        model="deepseek-flash",
        log_run=False,
        max_workers=2,
    )
    assert len(preds) == 6
    assert 1 <= len(seen_sessions) <= 2
    assert set(seen_sessions).issubset(closed_sessions)
    assert all(p.verified is True for p in preds)


