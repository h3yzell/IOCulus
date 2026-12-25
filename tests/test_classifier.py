"""Unit tests for the LLM classifier (Method C: DeepSeek and Claude Haiku)."""
import json
import re
import threading
import time
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest
import requests
from pydantic import ValidationError

import ioculus.classifier as clf
from ioculus.classifier import (
    BATCH_PROMPT_VERSION,
    PROMPT_VERSION,
    _resolve_workers,
    _set_last_usage,
    call_deepseek,
    call_llm,
    check_provider_key,
    classify_candidate,
    classify_report,
    clear_llm_cache,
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


@pytest.fixture(autouse=True)
def _isolate_llm_cache():
    clear_llm_cache()
    yield
    clear_llm_cache()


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


class _StubResp:
    def __init__(self, status_code, body=None, headers=None, text=None):
        self.status_code = status_code
        self._body = body if body is not None else {}
        self.headers = headers or {}
        self.text = text if text is not None else json.dumps(self._body)
        self.closed = False

    def json(self):
        return self._body

    def close(self):
        self.closed = True


def _batch_ok_resp(items, usage=None):
    return _StubResp(200, {
        "choices": [{"message": {"content": json.dumps({"results": items})}}],
        **({"usage": usage} if usage is not None else {}),
    })


def _ok_openai_resp(content=None, usage=None):
    payload = content or (
        '{"label":"malicious","rationale":"C2 gate",'
        '"evidence":[{"path":"network.http[0].uri","snippet":"http://evil-c2.com/gate.php"}]}'
    )
    body = {"choices": [{"message": {"content": payload}}]}
    if usage is not None:
        body["usage"] = usage
    return _StubResp(200, body)


def test_retry_429_respects_retry_after_header_and_recovers(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-retry")
    sleeps = []
    monkeypatch.setattr(clf.time, "sleep", lambda s: sleeps.append(s))

    future_http_date = format_datetime(datetime.now(UTC) + timedelta(seconds=3), usegmt=True)
    responses = [
        _StubResp(429, {"error": "rl"}, headers={"Retry-After": "1.25"}),
        _StubResp(429, {"error": "rl"}, headers={"retry-after": "0"}),
        _StubResp(429, {"error": "rl"}, headers={"Retry-After": "999"}),
        _ok_openai_resp(),
    ]
    call_idx = {"n": 0}

    def fake_post(self, url, headers=None, json=None, timeout=None):
        r = responses[call_idx["n"]]
        call_idx["n"] += 1
        return r

    monkeypatch.setattr(requests.Session, "post", fake_post)
    reply = call_deepseek("SYS", "USER", model="deepseek-chat")
    assert '"label":"malicious"' in reply
    assert sleeps == [1.25, 0.0, clf.DEFAULT_RETRY_MAX_SECONDS]
    assert all(r.closed for r in responses[:3])

    # Verify RFC 7231 HTTP-date Retry-After is also parsed and respected.
    sleeps.clear()
    date_resps = [
        _StubResp(429, {"error": "rl"}, headers={"Retry-After": future_http_date}),
        _ok_openai_resp(),
    ]
    call_idx["n"] = 0

    def fake_post_date(self, url, headers=None, json=None, timeout=None):
        r = date_resps[call_idx["n"]]
        call_idx["n"] += 1
        return r

    monkeypatch.setattr(requests.Session, "post", fake_post_date)
    reply = call_deepseek("SYS", "USER", model="deepseek-chat")
    assert '"label":"malicious"' in reply
    assert len(sleeps) == 1
    assert 0.5 <= sleeps[0] <= 4.0


def test_retry_5xx_recovers_across_all_providers(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("GEMINI_API_KEY", "gm-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ant-key")
    sleeps = []
    monkeypatch.setattr(clf.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(clf.random, "random", lambda: 0.5)

    for model, err_status, ok_resp in (
        ("gpt-4o-mini", 502, _ok_openai_resp()),
        (
            "gemini-2.5-flash",
            503,
            _StubResp(
                200,
                {"candidates": [{"content": {"parts": [{"text": '{"label":"benign","rationale":"ok","evidence":[]}'}]}}]},
            ),
        ),
        (
            "claude-haiku-5-5",
            529,
            _StubResp(
                200,
                {"content": [{"type": "text", "text": '{"label":"uncertain","rationale":"ok","evidence":[]}'}]},
            ),
        ),
    ):
        sleeps.clear()
        seq = [_StubResp(err_status, {"error": "transient"}), ok_resp]
        idx = {"n": 0}

        def fake_post(self, url, headers=None, json=None, timeout=None, _seq=seq, _idx=idx):
            r = _seq[_idx["n"]]
            _idx["n"] += 1
            return r

        monkeypatch.setattr(requests.Session, "post", fake_post)
        out = call_llm("SYS", "USER", model=model)
        assert '"label"' in out
        assert len(sleeps) == 1
        assert sleeps[0] == pytest.approx(clf.DEFAULT_RETRY_BASE_SECONDS * 0.75)


def test_retry_transient_network_errors_but_not_ssl_or_4xx(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    sleeps = []
    monkeypatch.setattr(clf.time, "sleep", lambda s: sleeps.append(s))

    # Timeout and ConnectionError recover.
    events = [
        requests.Timeout("read timed out"),
        requests.ConnectionError("reset"),
        _ok_openai_resp(),
    ]
    idx = {"n": 0}

    def fake_post_net(self, url, headers=None, json=None, timeout=None):
        ev = events[idx["n"]]
        idx["n"] += 1
        if isinstance(ev, Exception):
            raise ev
        return ev

    monkeypatch.setattr(requests.Session, "post", fake_post_net)
    assert '"label":"malicious"' in call_deepseek("SYS", "USER", model="deepseek-chat")
    assert len(sleeps) == 2

    # SSLError fails fast with zero sleeps.
    sleeps.clear()

    def fake_post_ssl(self, url, headers=None, json=None, timeout=None):
        raise requests.exceptions.SSLError("bad cert")

    monkeypatch.setattr(requests.Session, "post", fake_post_ssl)
    with pytest.raises(requests.exceptions.SSLError):
        call_deepseek("SYS", "USER", model="deepseek-chat")
    assert sleeps == []

    # HTTP 401 and non-temperature HTTP 400 fail fast with zero sleeps.
    for status, body in (
        (401, {"error": "bad key"}),
        (400, {"error": "invalid model parameter"}),
    ):
        sleeps.clear()

        def fake_post_4xx(self, url, headers=None, json=None, timeout=None, _s=status, _b=body):
            return _StubResp(_s, _b)

        monkeypatch.setattr(requests.Session, "post", fake_post_4xx)
        with pytest.raises(RuntimeError, match=f"HTTP {status}"):
            call_deepseek("SYS", "USER", model="deepseek-chat")
        assert sleeps == []


def test_retry_exhaustion_defaults_to_uncertain_with_error_note(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    monkeypatch.setenv("IOCULUS_LLM_MAX_RETRIES", "2")
    sleeps = []
    monkeypatch.setattr(clf.time, "sleep", lambda s: sleeps.append(s))

    res = extract(SAMPLE_REPORT, "sample.json")
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")

    for mode, expected_substr in (
        ("429", "HTTP 429"),
        ("503", "HTTP 503"),
        ("timeout", "request timeout"),
    ):
        sleeps.clear()

        def fake_post(self, url, headers=None, json=None, timeout=None, _mode=mode):
            if _mode == "timeout":
                raise requests.Timeout("boom")
            return _StubResp(int(_mode), {"error": "down"})

        monkeypatch.setattr(requests.Session, "post", fake_post)
        pred = classify_candidate(ctx, report=SAMPLE_REPORT, model="deepseek-chat")
        assert pred.label == "uncertain"
        assert pred.verified is False
        assert any(n.startswith("classifier error:") and expected_substr in n for n in pred.verification_notes)
        assert len(sleeps) == 2


def test_temp_fallback_combines_cleanly_with_transient_429_retry(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    sleeps = []
    monkeypatch.setattr(clf.time, "sleep", lambda s: sleeps.append(s))

    captured = []
    seq = [
        _StubResp(429, {"error": "rate limit"}, headers={"Retry-After": "0.2"}),
        _StubResp(400, {"error": {"message": "Unsupported value: 'temperature' does not support 0.0"}}),
        _ok_openai_resp(),
    ]

    def fake_post(self, url, headers=None, json=None, timeout=None):
        captured.append(dict(json))
        return seq[len(captured) - 1]

    monkeypatch.setattr(requests.Session, "post", fake_post)
    reply = call_llm("SYS", "USER", model="gpt-5.4-nano", temperature=0.0)
    assert '"label":"malicious"' in reply
    assert len(captured) == 3
    assert "temperature" in captured[0]
    assert "temperature" in captured[1]
    assert "temperature" not in captured[2]
    assert sleeps == [0.2]


def test_classify_candidate_retries_malformed_json_once_and_accumulates_usage():
    res = extract(SAMPLE_REPORT, "sample.json")
    cand_map = {(c.type, c.value): c for c in res.candidates}
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")

    attempts = {"n": 0}

    def flaky_json_caller(sys_p, usr_p, model, temp):
        attempts["n"] += 1
        if attempts["n"] == 1:
            _set_last_usage(input_tokens=100, output_tokens=20, cached_input_tokens=10, latency_seconds=0.1)
            return '{"label": "malicious", "rationale": "trun'
        _set_last_usage(input_tokens=100, output_tokens=35, cached_input_tokens=50, latency_seconds=0.2)
        return json.dumps({
            "label": "malicious",
            "rationale": "HTTP C2 gate",
            "evidence": [{"path": "network.http[0].uri", "snippet": "http://evil-c2.com/gate.php"}],
        })

    pred = classify_candidate(ctx, report=SAMPLE_REPORT, candidate_map=cand_map, caller=flaky_json_caller)
    assert attempts["n"] == 2
    assert pred.label == "malicious"
    assert pred.verified is True
    assert pred.input_tokens == 200
    assert pred.output_tokens == 55
    assert pred.cached_input_tokens == 60
    assert pred.latency_seconds == pytest.approx(0.3)


def test_resolve_workers_per_provider_defaults_and_env_override(monkeypatch):
    monkeypatch.delenv("IOCULUS_LLM_MAX_WORKERS", raising=False)
    assert _resolve_workers("deepseek-flash", False, 10, None) == 6
    assert _resolve_workers("gpt-5.4-mini", False, 10, None) == 6
    assert _resolve_workers("claude-haiku-5-5", False, 10, None) == 6
    assert _resolve_workers("openrouter:meta-llama/llama-3.3-70b-instruct", False, 10, None) == 4
    assert _resolve_workers("gemini-2.5-flash", False, 10, None) == 3
    assert _resolve_workers("groq/llama-3.3-70b-versatile", False, 10, None) == 3
    assert _resolve_workers("qwen4-35b-a3b", False, 10, None) == 1
    assert _resolve_workers("deepseek-flash", True, 10, None) == 1

    monkeypatch.setenv("IOCULUS_LLM_MAX_WORKERS", "2")
    assert _resolve_workers("deepseek-flash", False, 10, None) == 2
    assert _resolve_workers("deepseek-flash", False, 10, 5) == 5


def test_classify_report_batches_candidates_and_splits_usage(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-batch")
    monkeypatch.delenv("IOCULUS_LLM_BATCH_SIZE", raising=False)

    res = extract(SAMPLE_REPORT, "sample.json")
    assert len(res.candidates) == 6
    posts = []

    def fake_post(self, url, headers=None, json=None, timeout=None):
        posts.append(dict(json))
        results = [
            {
                "id": i,
                "label": "uncertain",
                "rationale": f"batch item {i}",
                "evidence": [{"path": "target.file.name", "snippet": "qakbot.exe"}],
            }
            for i in range(6)
        ]
        return _batch_ok_resp(
            results,
            usage={"prompt_tokens": 605, "completion_tokens": 122, "prompt_cache_hit_tokens": 50},
        )

    monkeypatch.setattr(requests.Session, "post", fake_post)
    log_file = tmp_path / "run_log.jsonl"
    preds = classify_report(
        SAMPLE_REPORT,
        extraction=res,
        report_file="sample.json",
        model="deepseek-flash",
        log_run=True,
        log_path=log_file,
    )
    assert len(posts) == 1
    assert posts[0]["max_tokens"] == max(clf.DEFAULT_REASONING_MAX_TOKENS, 512 * 6)
    assert len(preds) == 6
    assert all(p.verified is True for p in preds)
    assert all(p.prompt_version == BATCH_PROMPT_VERSION for p in preds)
    assert sum(p.input_tokens or 0 for p in preds) == 605
    assert sum(p.output_tokens or 0 for p in preds) == 122
    assert sum(p.cached_input_tokens or 0 for p in preds) == 50

    rec = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert rec["prompt_version"] == BATCH_PROMPT_VERSION
    assert rec["batch_size"] == clf.DEFAULT_BATCH_SIZE
    assert rec["cache_hits"] == 0


def test_classify_report_batch_partial_and_malformed_fallback(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-fallback")
    res = extract(SAMPLE_REPORT, "sample.json")

    # 1. Partial batch response omitting IDs 4 and 5 triggers single-candidate fallback for only those 2.
    calls = []

    def fake_post_partial(self, url, headers=None, json=None, timeout=None):
        calls.append(json["messages"][1]["content"])
        if len(calls) == 1:
            items = [
                {
                    "id": i,
                    "label": "uncertain",
                    "rationale": f"from batch {i}",
                    "evidence": [{"path": "target.file.name", "snippet": "qakbot.exe"}],
                }
                for i in range(4)
            ]
            return _batch_ok_resp(items)
        return _ok_openai_resp(
            content='{"label":"uncertain","rationale":"fallback","evidence":[{"path":"target.file.name","snippet":"qakbot.exe"}]}'
        )

    monkeypatch.setattr(requests.Session, "post", fake_post_partial)
    preds = classify_report(
        SAMPLE_REPORT,
        extraction=res,
        report_file="sample.json",
        model="deepseek-flash",
        log_run=False,
        use_cache=False,
    )
    assert len(calls) == 3  # 1 batch + 2 single fallbacks
    assert len(preds) == 6
    assert all(p.verified is True for p in preds)
    assert sum(1 for p in preds if p.reason == "fallback") == 2

    # 2. Malformed batch JSON falls back to single-candidate calls for every candidate in the batch.
    calls.clear()

    def fake_post_malformed(self, url, headers=None, json=None, timeout=None):
        calls.append(json["messages"][1]["content"])
        if len(calls) == 1:
            return _ok_openai_resp(content="not valid json")
        return _ok_openai_resp(
            content='{"label":"uncertain","rationale":"recovered","evidence":[{"path":"target.file.name","snippet":"qakbot.exe"}]}'
        )

    monkeypatch.setattr(requests.Session, "post", fake_post_malformed)
    preds2 = classify_report(
        SAMPLE_REPORT,
        extraction=res,
        report_file="sample.json",
        model="deepseek-flash",
        log_run=False,
        use_cache=False,
    )
    assert len(calls) == 7  # 1 malformed batch + 6 single fallbacks
    assert all(p.verified is True and p.reason == "recovered" for p in preds2)


def test_response_cache_hits_on_repeat_runs_never_caches_errors_and_still_verifies(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-cache")
    monkeypatch.setenv("IOCULUS_LLM_CACHE", "1")
    monkeypatch.setenv("IOCULUS_LLM_MAX_RETRIES", "0")

    res = extract(SAMPLE_REPORT, "sample.json")
    post_count = {"n": 0}

    def fake_post_ok(self, url, headers=None, json=None, timeout=None):
        post_count["n"] += 1
        results = [
            {
                "id": i,
                "label": "malicious",
                "rationale": f"cached {i}",
                "evidence": [{"path": "target.file.name", "snippet": "qakbot.exe"}],
            }
            for i in range(6)
        ]
        return _batch_ok_resp(
            results,
            usage={"prompt_tokens": 300, "completion_tokens": 60},
        )

    monkeypatch.setattr(requests.Session, "post", fake_post_ok)
    log_file = tmp_path / "run_log.jsonl"
    first = classify_report(SAMPLE_REPORT, extraction=res, model="deepseek-flash", log_path=log_file)
    assert post_count["n"] == 1
    assert all(p.verified is True for p in first)

    # Repeat run hits cache: 0 HTTP calls, tokens=0, still verified.
    second = classify_report(SAMPLE_REPORT, extraction=res, model="deepseek-flash", log_path=log_file)
    assert post_count["n"] == 1
    assert all(p.verified is True and p.input_tokens == 0 and p.latency_seconds == 0.0 for p in second)
    log_lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert log_lines[1]["cache_hits"] == 6

    # Verification still runs on cached output (tampered report causes downgrade with 0 HTTP calls).
    tampered_report = json.loads(json.dumps(SAMPLE_REPORT))
    tampered_report["target"]["file"]["name"] = "different.exe"
    orig_ctx = build_context(SAMPLE_REPORT, res.candidates[0], "sample.json")
    # Seed v1 single-candidate cache entry to confirm strict prompt-version isolation and verifier execution.
    single_call_count = {"n": 0}

    def fake_single_post(self, url, headers=None, json=None, timeout=None):
        single_call_count["n"] += 1
        return _ok_openai_resp(
            content='{"label":"malicious","rationale":"single cached","evidence":[{"path":"target.file.name","snippet":"qakbot.exe"}]}',
            usage={"prompt_tokens": 50, "completion_tokens": 10},
        )

    monkeypatch.setattr(requests.Session, "post", fake_single_post)
    seeded = classify_candidate(orig_ctx, report=SAMPLE_REPORT, model="deepseek-flash")
    assert single_call_count["n"] == 1
    assert seeded.verified is True and seeded.prompt_version == PROMPT_VERSION

    tampered_pred = classify_candidate(
        orig_ctx,
        report=tampered_report,
        candidate_map={(c.type, c.value): c for c in res.candidates},
        model="deepseek-flash",
    )
    assert single_call_count["n"] == 1
    assert tampered_pred.verified is False and tampered_pred.label == "uncertain"
    assert tampered_pred.input_tokens == 0 and tampered_pred.latency_seconds == 0.0

    # Restore batch stub for bypass assertions below.
    monkeypatch.setattr(requests.Session, "post", fake_post_ok)

    # Bypass via use_cache=False and IOCULUS_LLM_CACHE=0.
    classify_report(SAMPLE_REPORT, extraction=res, model="deepseek-flash", log_run=False, use_cache=False)
    assert post_count["n"] == 2
    monkeypatch.setenv("IOCULUS_LLM_CACHE", "0")
    classify_report(SAMPLE_REPORT, extraction=res, model="deepseek-flash", log_run=False)
    assert post_count["n"] == 3

    # Errors are never cached: failed candidates are re-queried on retry.
    clear_llm_cache()
    monkeypatch.setenv("IOCULUS_LLM_CACHE", "1")
    err_calls = {"n": 0}

    def fake_post_err_then_ok(self, url, headers=None, json=None, timeout=None):
        err_calls["n"] += 1
        if err_calls["n"] == 1:
            return _StubResp(503, {"error": "down"})
        return fake_post_ok(self, url, headers=headers, json=json, timeout=timeout)

    monkeypatch.setattr(requests.Session, "post", fake_post_err_then_ok)
    failed = classify_report(SAMPLE_REPORT, extraction=res, model="deepseek-flash", log_run=False)
    assert all(p.verified is False and p.label == "uncertain" for p in failed)
    recovered = classify_report(SAMPLE_REPORT, extraction=res, model="deepseek-flash", log_run=False)
    assert err_calls["n"] == 2
    assert all(p.verified is True and p.label == "malicious" for p in recovered)


def test_review_fixes_strict_batch_ids_and_no_cache_for_unverified(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-review")
    monkeypatch.setenv("IOCULUS_LLM_CACHE", "1")

    # StrictInt rejects bool IDs; duplicate IDs are excluded so callers fall back.
    raw_dups = json.dumps({
        "results": [
            {"id": 0, "label": "malicious", "rationale": "a", "evidence": []},
            {"id": 0, "label": "benign", "rationale": "b", "evidence": []},
            {"id": 1, "label": "uncertain", "rationale": "ok", "evidence": []},
        ]
    })
    assert set(clf.parse_llm_batch_response(raw_dups).keys()) == {1}

    raw_bool = json.dumps({
        "results": [
            {"id": True, "label": "malicious", "rationale": "bad", "evidence": []},
        ]
    })
    with pytest.raises(ValidationError):
        clf.parse_llm_batch_response(raw_bool)

    # Verifier-downgraded (hallucinated) predictions are not pinned in cache.
    res = extract(SAMPLE_REPORT, "sample.json")
    ctx = build_context(SAMPLE_REPORT, res.candidates[0], "sample.json")
    calls = {"n": 0}

    def fake_post_hallucinated(self, url, headers=None, json=None, timeout=None):
        calls["n"] += 1
        return _ok_openai_resp(
            content='{"label":"malicious","rationale":"hallucinated","evidence":[{"path":"nope.path","snippet":"x"}]}'
        )

    monkeypatch.setattr(requests.Session, "post", fake_post_hallucinated)
    p1 = classify_candidate(ctx, report=SAMPLE_REPORT, model="deepseek-flash")
    p2 = classify_candidate(ctx, report=SAMPLE_REPORT, model="deepseek-flash")
    assert p1.verified is False and p2.verified is False
    assert calls["n"] == 2


def test_batch_cross_candidate_citation_bleed_is_rejected_and_not_cached(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-bleed")
    monkeypatch.setenv("IOCULUS_LLM_CACHE", "1")
    monkeypatch.setenv("IOCULUS_LLM_MAX_RETRIES", "0")

    res = extract(SAMPLE_REPORT, "sample.json")

    batch_calls = []

    def fake_post(self, url, headers=None, json=None, timeout=None):
        prompt = json["messages"][1]["content"]
        batch_calls.append(prompt)
        chunks = re.split(r"(?=^Candidate ID:\s*\d+\s*$)", prompt, flags=re.M)
        if len(chunks) <= 1:
            return _ok_openai_resp(
                content=(
                    '{"label":"benign","rationale":"single retry citing http uri",'
                    '"evidence":[{"path":"network.http[0].uri","snippet":"http://evil-c2.com/gate.php"}]}'
                ),
                usage={"prompt_tokens": 50, "completion_tokens": 15},
            )
        items = []
        for chunk in chunks:
            id_m = re.match(r"^Candidate ID:\s*(\d+)\s*$", chunk, re.M)
            val_m = re.search(r"^Candidate Value:\s*(.+)$", chunk, re.M)
            if not id_m or not val_m:
                continue
            cid = int(id_m.group(1))
            val = val_m.group(1).strip()
            if val in ("evil-c2.com", "x1.c.lencr.org"):
                items.append({
                    "id": cid,
                    "label": "malicious" if val == "evil-c2.com" else "benign",
                    "rationale": f"citing http uri for {val}",
                    "evidence": [
                        {"path": "network.http[0].uri", "snippet": "http://evil-c2.com/gate.php"},
                    ],
                })
            else:
                items.append({
                    "id": cid,
                    "label": "uncertain",
                    "rationale": "sample context",
                    "evidence": [{"path": "target.file.name", "snippet": "qakbot.exe"}],
                })
        return _batch_ok_resp(items, usage={"prompt_tokens": 200, "completion_tokens": 60})

    monkeypatch.setattr(requests.Session, "post", fake_post)

    first = classify_report(
        SAMPLE_REPORT,
        extraction=res,
        report_file="sample.json",
        model="deepseek-flash",
        log_run=False,
    )
    by_val = {p.value: p for p in first}
    assert by_val["evil-c2.com"].verified is True
    assert by_val["evil-c2.com"].label == "malicious"
    assert by_val["x1.c.lencr.org"].verified is False
    assert by_val["x1.c.lencr.org"].label == "uncertain"
    assert any(
        "path not in candidate context: network.http[0].uri" in n
        for n in by_val["x1.c.lencr.org"].verification_notes
    )

    # Repeat run: only unverified x1.c.lencr.org is re-queried (evil-c2.com was cached).
    second = classify_report(
        SAMPLE_REPORT,
        extraction=res,
        report_file="sample.json",
        model="deepseek-flash",
        log_run=False,
    )
    assert len(batch_calls) == 2
    assert "Candidate Value: x1.c.lencr.org" in batch_calls[1]
    assert "Candidate Value: evil-c2.com" not in batch_calls[1]
    second_by_val = {p.value: p for p in second}
    assert second_by_val["evil-c2.com"].input_tokens == 0
    assert second_by_val["x1.c.lencr.org"].verified is False


def test_v1_classify_candidate_rejects_out_of_context_valid_report_path():
    res = extract(SAMPLE_REPORT, "sample.json")
    cand_map = {(c.type, c.value): c for c in res.candidates}
    lencr = next(c for c in res.candidates if c.value == "x1.c.lencr.org")
    ctx = build_context(SAMPLE_REPORT, lencr, "sample.json")

    def out_of_ctx_caller(sys_p, usr_p, model, temp):
        return json.dumps({
            "label": "benign",
            "rationale": "Borrowed HTTP URI from another candidate",
            "evidence": [
                {"path": "network.http[0].uri", "snippet": "http://evil-c2.com/gate.php"},
            ],
        })

    pred = classify_candidate(
        ctx,
        report=SAMPLE_REPORT,
        candidate_map=cand_map,
        caller=out_of_ctx_caller,
    )
    assert pred.verified is False
    assert pred.label == "uncertain"
    assert any(
        "path not in candidate context: network.http[0].uri" in n
        for n in pred.verification_notes
    )


def test_context_prompt_paths_excludes_truncated_evidence(monkeypatch):
    from ioculus.context import context_prompt_paths, format_context_for_prompt

    res = extract(SAMPLE_REPORT, "sample.json")
    cand = next(c for c in res.candidates if c.value == "evil-c2.com")
    ctx = build_context(SAMPLE_REPORT, cand, "sample.json")
    all_paths = {ev.path for ev in ctx.all_evidence()}
    assert len(all_paths) >= 2

    # Force a tight max_chars cap so later evidence lines are truncated out.
    monkeypatch.setattr(clf, "context_prompt_paths", lambda c: context_prompt_paths(c, max_chars=260))
    rendered = format_context_for_prompt(ctx, max_chars=260)
    visible = context_prompt_paths(ctx, max_chars=260)
    truncated = sorted(all_paths - visible)
    assert truncated, "expected at least one evidence path to be truncated"
    assert f"- [{truncated[0]}]" not in rendered

    truncated_ev = next(ev for ev in ctx.all_evidence() if ev.path == truncated[0])

    def cites_truncated(sys_p, usr_p, model, temp):
        return json.dumps({
            "label": "malicious",
            "rationale": "Cited truncated evidence line",
            "evidence": [{"path": truncated_ev.path, "snippet": truncated_ev.snippet}],
        })

    pred = classify_candidate(
        ctx,
        report=SAMPLE_REPORT,
        candidate_map={(c.type, c.value): c for c in res.candidates},
        caller=cites_truncated,
    )
    assert pred.verified is False and pred.label == "uncertain"
    assert any(
        f"path not in candidate context: {truncated_ev.path}" in n
        for n in pred.verification_notes
    )


