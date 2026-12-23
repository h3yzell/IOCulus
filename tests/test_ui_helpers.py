"""Tests for the non-UI helpers behind the Streamlit app (`ioculus/ui_helpers.py`)."""
import json
import os
from pathlib import Path
from typing import get_args

import pytest
from streamlit.testing.v1 import AppTest

import ioculus.parser as parsermod
import ioculus.ratelimit as rl
import ioculus.warninglists as wlmod
from ioculus import ui_helpers as ui
from ioculus.cli import DEFAULT_OUT_DIR
from ioculus.models import Candidate, Evidence, ExtractionResult, IocType, Label, Prediction
from ioculus.stix_export import build_bundle
from ioculus.verifier import verify_prediction
from ioculus.warninglists import WarninglistsMissing

SAMPLE_SHA = "a" * 64
SAMPLE_REPORT = {
    "target": {"file": {"sha256": SAMPLE_SHA, "name": "qakbot_sample.exe"}},
    "network": {
        "hosts": [{"ip": "93.184.216.34", "country_name": "United States"}],
        "dns": [
            {"request": "evil-c2.com", "type": "A", "answers": [{"type": "A", "data": "93.184.216.34"}]},
            {"request": "x1.c.lencr.org", "type": "A", "answers": []},
            {"request": "www.ip-adress.com", "type": "A", "answers": []},
        ],
        "http": [{"method": "POST", "host": "evil-c2.com", "uri": "http://evil-c2.com/gate.php"}],
    },
    "signatures": [{"name": "network_http", "description": "Performs HTTP requests to evil-c2.com"}],
}


def _pred(value="1.2.3.4", label="malicious", verified=None, typ="ip", reason="r", notes=(), evidence=()):
    return Prediction(type=typ, value=value, label=label, verified=verified, reason=reason,
                      verification_notes=list(notes), evidence=list(evidence))


@pytest.fixture
def mixed_preds():
    return [
        _pred("1.2.3.4", "malicious", True, evidence=[Evidence(path="network.hosts[0].ip", snippet="1.2.3.4")]),
        _pred("x1.c.lencr.org", "benign", True, typ="domain"),
        _pred("www.ip-adress.com", "uncertain", False, typ="domain",
              notes=["path does not resolve: network.nope", "downgraded from malicious to uncertain"]),
        _pred("http://evil/gate.php", "malicious", None, typ="url"),
    ]


@pytest.fixture
def sample_report_file(tmp_path):
    path = tmp_path / "qakbot_demo.json"
    path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    return path


@pytest.fixture
def test_warninglists(tmp_path, monkeypatch):
    """A one-list MISP snapshot (as in test_cli) so Baseline B is deterministic."""
    lists_dir = tmp_path / "warninglists"
    (lists_dir / "whats-my-ip").mkdir(parents=True)
    (lists_dir / "whats-my-ip" / "list.json").write_text(json.dumps({
        "name": "List of known IP lookup services", "version": 1, "type": "hostname",
        "matching_attributes": ["hostname", "domain", "url"], "list": ["ip-adress.com"],
    }), encoding="utf-8")
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", lists_dir)


# ---------------------------------------------------------------- statuses and rows
def test_verification_state_and_badges_pair_colour_with_text(mixed_preds):
    assert [ui.verification_state(p) for p in mixed_preds] == ["verified", "verified", "failed", "n/a"]
    for badge in (*ui.LABEL_BADGES.values(), *ui.VERIFICATION_BADGES.values()):
        assert badge.glyph and badge.text and badge.color      # never colour alone
        assert ui.DISPLAY_COLORS[badge.display] == badge.color
    assert ui.label_badge("malicious").display == "▲ Malicious"
    assert ui.verification_badge(mixed_preds[2]).display == "✕ Failed"


def test_prediction_rows_one_per_candidate_with_short_rationale(mixed_preds):
    mixed_preds[0] = mixed_preds[0].model_copy(update={"reason": "word " * 60})
    rows = ui.prediction_rows(mixed_preds)
    assert len(rows) == 4
    assert set(rows[0]) == {"#", "Type", "Value", "Label", "Verified", "Citations", "Rationale"}
    assert rows[0]["#"] == 1 and rows[0]["Citations"] == 1
    assert len(rows[0]["Rationale"]) <= ui.RATIONALE_PREVIEW_CHARS and rows[0]["Rationale"].endswith("…")
    assert rows[3]["Verified"] == "– N/A"
    # Only the requested indices, keeping candidate numbers stable
    assert [r["#"] for r in ui.prediction_rows(mixed_preds, [2, 0])] == [3, 1]


def test_shorten_collapses_whitespace():
    assert ui.shorten("a\n\n  b\tc") == "a b c"
    assert ui.shorten("") == ""


def test_filter_indices_by_type_label_and_verification(mixed_preds):
    assert ui.filter_indices(mixed_preds) == [0, 1, 2, 3]
    assert ui.filter_indices(mixed_preds, types=["domain"]) == [1, 2]
    assert ui.filter_indices(mixed_preds, labels=["malicious"]) == [0, 3]
    assert ui.filter_indices(mixed_preds, states=["failed"]) == [2]
    assert ui.filter_indices(mixed_preds, types=["domain"], labels=["benign", "uncertain"],
                             states=["verified"]) == [1]
    assert ui.filter_indices(mixed_preds, labels=[]) == []        # empty selection matches nothing
    assert ui.present_types(mixed_preds) == ["ip", "domain", "url"]
    assert ui.present_states(mixed_preds) == ["verified", "failed", "n/a"]


def test_summarize_counts_labels_verification_and_stix(mixed_preds):
    s = ui.summarize(mixed_preds, stix_indicators=2)
    assert s.total == 4
    assert s.by_label == {"malicious": 2, "benign": 1, "uncertain": 1}
    assert (s.verified, s.failed, s.not_applicable) == (2, 1, 1)
    assert s.downgraded == 1 and s.classifier_errors == 0 and s.stix_indicators == 2


def test_downgrade_reason_comes_from_the_real_verifier():
    report = {"network": {"hosts": [{"ip": "93.184.216.34"}]}}
    cand = Candidate(type="ip", value="93.184.216.34", sources=["network.hosts[0].ip"])
    pred = Prediction(type="ip", value="93.184.216.34", label="malicious", reason="C2",
                      evidence=[Evidence(path="network.hosts[9].ip", snippet="93.184.216.34")])
    checked = verify_prediction(pred, report, {("ip", "93.184.216.34"): cand})
    assert checked.label == "uncertain" and checked.verified is False
    assert ui.downgraded_from(checked) == "malicious"
    reasons = ui.failure_reasons(checked)
    assert reasons == ["path does not resolve: network.hosts[9].ip"]
    assert ui.downgraded_from(_pred(verified=True)) is None


def test_classifier_errors_are_told_apart_from_verification_failures():
    api_fail = _pred(label="uncertain", verified=False, notes=["classifier error: DeepSeek API HTTP 401: bad key"])
    assert ui.is_classifier_error(api_fail)
    assert ui.classifier_errors([api_fail, _pred()]) == ["classifier error: DeepSeek API HTTP 401: bad key"]
    assert not ui.is_classifier_error(_pred(verified=False, notes=["no evidence cited"]))


@pytest.mark.parametrize("note, expected", [
    ("classifier error: DeepSeek API HTTP 429: Too Many Requests", "rate_limit"),
    ("classifier error: Anthropic API HTTP 529: overloaded", "server_or_network"),
    ("classifier error: request timeout: Read timed out", "server_or_network"),
    ("classifier error: network error (SSLError): cert verify failed", "server_or_network"),
    ("classifier error: OpenAI API HTTP 401: invalid_api_key", "auth_or_config"),
    ("classifier error: GEMINI_API_KEY is not set.", "auth_or_config"),
    ("classifier error: invalid LLM JSON response: no JSON object", "parse"),
    ("classifier error: invalid LLM JSON response: HTTP 429 quota exceeded api key", "parse"),
    ("classifier error: OpenAI API HTTP 401: quota message in body", "auth_or_config"),
    ("classifier error: something unexpected happened", "other"),
])
def test_classify_error_kind_buckets_notes(note, expected):
    assert ui.classify_error_kind(note) == expected


def test_classifier_error_breakdown_and_banner_stay_fixed_text():
    errors = [
        "classifier error: DeepSeek API HTTP 429: <script>alert(1)</script> sk-secret1234567890",
        "classifier error: DeepSeek API HTTP 429: slow down",
        "classifier error: request timeout: timed out",
        "classifier error: invalid LLM JSON response: broken",
    ]
    assert ui.classifier_error_breakdown(errors) == {
        "rate_limit": 2,
        "server_or_network": 1,
        "parse": 1,
    }
    banner = ui.format_classifier_error_banner(4, 10, errors)
    assert "4 of 10 candidates" in banner
    assert "2 rate limit" in banner
    assert "1 server/network" in banner
    assert "1 invalid JSON" in banner
    assert "rate limit" in banner.lower()
    assert "<script>" not in banner
    assert "sk-secret" not in banner


def test_count_stix_indicators_matches_exported_bundle():
    extraction = ExtractionResult(report_file="r.json", sample_sha256=SAMPLE_SHA, candidates=[
        Candidate(type="ip", value="93.184.216.34", sources=["network.hosts[0].ip"]),
        Candidate(type="domain", value="x1.c.lencr.org", sources=["network.dns[1].request"]),
    ])
    preds = [_pred("93.184.216.34", "malicious", True), _pred("x1.c.lencr.org", "benign", True, typ="domain")]
    bundle_text = build_bundle(preds, extraction).serialize()
    assert ui.count_stix_indicators(bundle_text) == 1
    assert ui.candidate_sources(extraction, preds[1]) == ["network.dns[1].request"]
    assert ui.candidate_sources(extraction, _pred("9.9.9.9")) == []


def test_format_elapsed():
    assert ui.format_elapsed(0.4219) == "0.42 s"
    assert ui.format_elapsed(63.4) == "1 min 03 s"


# ---------------------------------------------------------------- overall risk level
@pytest.mark.parametrize("preds, level", [
    ([], "none"),
    ([_pred(verified=True), _pred(label="uncertain", verified=False), _pred(label="benign", verified=True)], "high"),
    ([_pred(label="uncertain", verified=True), _pred(label="benign", verified=True)], "medium"),
    ([_pred(verified=False), _pred(label="benign", verified=True)], "medium"),   # never high unverified
    ([_pred(verified=None), _pred(label="benign", verified=True)], "medium"),
    ([_pred(label="benign", verified=True)], "low"),
])
def test_risk_level_rules_for_method_c(preds, level):
    risk = ui.assess_risk(preds, "C")
    assert risk.level == level
    assert sum(risk.counts.values()) == len(preds)
    badge = ui.RISK_BADGES[level]
    assert badge.glyph and badge.text and badge.color      # never colour alone


def test_risk_reason_states_the_counts():
    preds = [*[_pred(verified=True)] * 3, *[_pred(label="uncertain")] * 2, *[_pred(label="benign")] * 8]
    assert ui.assess_risk(preds, "C").reason == "3 verified malicious indicators, 2 uncertain, 8 benign"
    # An unverified malicious prediction is counted separately, not hidden
    assert ui.assess_risk([_pred(verified=True), _pred(verified=False)], "C").reason == (
        "1 verified malicious indicator, 1 unverified malicious, 0 uncertain, 0 benign")


@pytest.mark.parametrize("method", ["A", "B"])
def test_baselines_get_no_risk_level(method):
    for preds in ([], [_pred()], [_pred(label="benign")]):
        risk = ui.assess_risk(preds, method)
        assert risk.level is None
        assert risk.reason == "Risk level is available with Method C, which checks its evidence."


# ---------------------------------------------------------------- suggested next step
def test_every_type_and_label_has_a_next_step():
    combos = {(t, lab) for t in get_args(IocType) for lab in get_args(Label)}
    assert set(ui.NEXT_STEPS) == combos and all(ui.NEXT_STEPS.values())
    for typ, lab in combos:
        assert ui.next_step(typ, lab, True, "C") == ui.NEXT_STEPS[typ, lab]


@pytest.mark.parametrize("label", ["malicious", "uncertain", "benign"])
@pytest.mark.parametrize("method", ["A", "C"])
def test_unknown_type_falls_back_to_the_uncertain_step(label, method):
    assert ui.next_step("mutex", label, True, method) == ui.NEXT_STEPS["ip", "uncertain"]


def test_unverified_malicious_next_step_depends_on_the_method():
    for verified in (False, None):
        assert ui.next_step("ip", "malicious", verified, "C") == ui.NEXT_STEPS["ip", "uncertain"]
    for method in ("A", "B"):
        assert ui.next_step("ip", "malicious", None, method) == (
            f"{ui.NEXT_STEPS['ip', 'malicious']} {ui.UNVERIFIED_METHOD_NOTE}")
        assert ui.next_step("ip", "benign", None, method) == ui.NEXT_STEPS["ip", "benign"]


@pytest.fixture(autouse=True)
def login_off(monkeypatch):
    """These tests cover the workspace behind the login; tests/test_login_view.py covers the login."""
    monkeypatch.setenv("IOCULUS_AUTH_DISABLED", "1")


# ---------------------------------------------------------------- the page itself (no browser)
@pytest.fixture
def run_app(sample_report_file, tmp_path, test_warninglists, monkeypatch):
    """Render app.py with a finished run on the sample report already in the session."""
    monkeypatch.setattr(ui, "list_dev_reports", lambda *a, **k: [])

    def _run(method):
        at = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=60)
        at.session_state["outcome"] = ui.run_method(sample_report_file, method, mock=True,
                                                    out_dir=tmp_path / "ui_runs")
        at.run()
        assert not at.exception
        return at
    return _run


def test_filtering_the_table_does_not_change_the_risk_level(run_app):
    at = run_app("C")

    def banner():
        return [s.value for s in at.subheader if "Overall risk level" in s.value]
    assert banner() == ["Overall risk level: :red[▲ HIGH]"]
    assert any("Simulated result" in w.value for w in at.warning)

    label_filter = next(p for p in at.button_group if p.key == "f_label_0")
    label_filter.set_value(["benign"]).run()
    assert not at.exception
    assert any(c.value.startswith("1 of 6 candidates shown") for c in at.caption)   # filter did apply
    assert banner() == ["Overall risk level: :red[▲ HIGH]"]
    assert ui.NEXT_STEPS["domain", "benign"] in [t.value for t in at.text]


def test_page_shows_no_risk_level_for_baseline_b(run_app):
    at = run_app("B")
    assert not any("Overall risk level" in s.value for s in at.subheader)
    assert any(i.value.startswith("Risk level is available with Method C") for i in at.info)
    assert any(t.value.endswith(ui.UNVERIFIED_METHOD_NOTE) for t in at.text)


# ---------------------------------------------------------------- inputs and the held-out split
def test_list_dev_reports_lists_only_json_directly_in_dev(tmp_path):
    dev, eval_dir = tmp_path / "raw" / "dev", tmp_path / "raw" / "eval"
    (dev / "sub").mkdir(parents=True)
    eval_dir.mkdir(parents=True)
    (dev / "b.json").write_text("{}")
    (dev / "a.json").write_text("{}")
    (dev / "notes.txt").write_text("x")
    (dev / "sub" / "c.json").write_text("{}")
    (eval_dir / "held_out.json").write_text("{}")

    assert [p.name for p in ui.list_dev_reports(dev, eval_dir)] == ["a.json", "b.json"]
    assert ui.resolve_dev_report("a.json", dev, eval_dir) == dev / "a.json"
    for bad in ("held_out.json", "../eval/held_out.json", "sub/c.json", "notes.txt"):
        with pytest.raises(ValueError):
            ui.resolve_dev_report(bad, dev, eval_dir)
    assert ui.list_dev_reports(tmp_path / "missing", eval_dir) == []


def test_eval_index_from_manifest_and_held_out_reason(tmp_path):
    manifest = tmp_path / "manifest.csv"
    manifest.write_text(
        "sha256,family,split,file\n"
        f"{'B' * 64},qakbot,eval,data\\raw\\eval\\qakbot_bbbbbbbbbbbb.json\n"
        f"{'c' * 64},emotet,dev,data/raw/dev/emotet_cccccccccccc.json\n",
        encoding="utf-8",
    )
    index = ui.load_eval_index(manifest)
    assert index.names == {"qakbot_bbbbbbbbbbbb.json"}
    assert index.hashes == {"b" * 64}
    assert ui.held_out_reason("QAKBOT_bbbbbbbbbbbb.json", None, index)
    assert ui.held_out_reason("renamed.json", "B" * 64, index)       # caught by hash after a rename
    assert ui.held_out_reason("emotet_cccccccccccc.json", "c" * 64, index) is None
    assert ui.load_eval_index(tmp_path / "missing.csv") == ui.EvalIndex()


def test_safe_report_name_strips_folders_and_odd_characters():
    assert ui.safe_report_name("qakbot_25d96bf3eb88.json") == "qakbot_25d96bf3eb88.json"
    assert ui.safe_report_name("..\\..\\data\\raw\\eval\\x.json") == "x.json"
    assert ui.safe_report_name("../../etc/passwd") == "passwd.json"
    assert ui.safe_report_name("my report <script>.JSON") == "my_report_script.json"
    assert ui.safe_report_name("") == "uploaded_report.json"
    assert ui.safe_report_name("....json") == "uploaded_report.json"
    assert len(ui.safe_report_name("a" * 500 + ".json")) <= 85


def test_staged_upload_uses_a_temp_folder_and_cleans_up():
    with ui.staged_upload(b'{"a": 1}', "../evil.json") as path:
        assert path.name == "evil.json"
        assert path.read_bytes() == b'{"a": 1}'
        assert not ui.is_inside(path, DEFAULT_OUT_DIR.parent)          # never inside data/
        folder = path.parent
    assert not folder.exists()


# ---------------------------------------------------------------- running the pipeline
def test_run_method_mock_c_writes_only_to_the_ui_folder(sample_report_file, tmp_path, monkeypatch):
    monkeypatch.delenv("IOCULUS_MODEL", raising=False)
    out_dir = tmp_path / "ui_runs"
    outcome = ui.run_method(sample_report_file, "c", model="deepseek-chat", mock=True, out_dir=out_dir)

    assert outcome.method == "C" and outcome.mock and outcome.model == "mock-deepseek"
    assert outcome.audit_path == out_dir / "predictions" / "C" / "qakbot_demo.json"
    assert outcome.stix_path == out_dir / "stix" / "C" / "qakbot_demo.stix.json"
    assert json.loads(outcome.audit_bytes) == json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    labels = {p.value: p.label for p in outcome.predictions}
    assert labels["evil-c2.com"] == "malicious" and labels["x1.c.lencr.org"] == "benign"
    assert labels["www.ip-adress.com"] == "uncertain"
    s = outcome.summary
    assert s.total == 6 and s.stix_indicators == 4 and s.verified + s.failed == 6
    assert outcome.sample_sha256 == SAMPLE_SHA and outcome.elapsed_seconds > 0


def test_run_method_a_ignores_model_and_mock(sample_report_file, tmp_path):
    outcome = ui.run_method(sample_report_file, "A", model="deepseek-chat", mock=True, out_dir=tmp_path / "o")
    assert outcome.method == "A" and not outcome.mock and outcome.model is None
    assert outcome.summary.not_applicable == 6 and outcome.stix_indicators == 6


def test_run_method_refuses_held_out_report_before_running(sample_report_file, tmp_path):
    out_dir = tmp_path / "ui_runs"
    index = ui.EvalIndex(hashes=frozenset({SAMPLE_SHA}))
    with pytest.raises(ui.HeldOutReport):
        ui.run_method(sample_report_file, "A", out_dir=out_dir, eval_index=index)
    assert not out_dir.exists()
    assert "held-out" in ui.describe_error(ui.HeldOutReport("x"))[0]


def test_held_out_file_name_is_refused_before_the_file_is_opened(tmp_path):
    held_out = tmp_path / "qakbot_bbbbbbbbbbbb.json"
    held_out.write_bytes(b"{not even json")          # would raise JSONDecodeError if opened
    index = ui.EvalIndex(names=frozenset({"qakbot_bbbbbbbbbbbb.json"}))
    with pytest.raises(ui.HeldOutReport):
        ui.run_method(held_out, "A", out_dir=tmp_path / "o", eval_index=index)


def test_ui_out_dir_can_never_be_the_evaluation_output_root(sample_report_file):
    with pytest.raises(ValueError, match="overwrite evaluation outputs"):
        ui.run_method(sample_report_file, "A", out_dir=DEFAULT_OUT_DIR)
    assert ui.ensure_ui_out_dir(ui.UI_OUT_DIR) == ui.UI_OUT_DIR
    assert ui.is_inside(ui.UI_OUT_DIR, DEFAULT_OUT_DIR)


@pytest.mark.parametrize("content, expected", [
    (b"{not json", "not valid JSON"),
    (b"[1, 2, 3]", "not a CAPEv2 report"),
    (b"\xff\xfe\x00\x00garbage", "not UTF-8"),
])
def test_bad_inputs_get_clear_messages(tmp_path, content, expected):
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    with pytest.raises(Exception) as info:
        ui.run_method(bad, "A", out_dir=tmp_path / "o")
    headline, detail = ui.describe_error(info.value)
    assert expected in headline
    assert detail.startswith(type(info.value).__name__)


def test_oversize_report_message_uses_the_pipeline_guard(sample_report_file, tmp_path, monkeypatch):
    monkeypatch.setattr(parsermod, "MAX_REPORT_MB", 0.0001)
    with pytest.raises(ValueError) as info:
        ui.run_method(sample_report_file, "A", out_dir=tmp_path / "o")
    assert "200 MB" in ui.describe_error(info.value)[0]


def test_other_errors_get_a_headline_and_redacted_detail(monkeypatch):
    assert "MISP warning lists" in ui.describe_error(WarninglistsMissing("none"))[0]
    assert "could not be read" in ui.describe_error(FileNotFoundError("x"))[0]
    assert "Unexpected" in ui.describe_error(KeyError("x"))[0]
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-live-1234567890abcdef")
    _, detail = ui.describe_error(RuntimeError("HTTP 401 for key sk-live-1234567890abcdef"))
    assert "1234567890abcdef" not in detail and "[redacted]" in detail


def test_redact_secrets_removes_env_keys_and_key_shaped_strings():
    env = {"OPENAI_API_KEY": "abcdefgh12345678", "PATH": "abcdefgh12345678x", "SHORT_API_KEY": "abc"}
    assert ui.redact_secrets("k=abcdefgh12345678 abc", env) == "k=[redacted] abc"
    assert ui.redact_secrets("Authorization: Bearer abcdefghijklmnop", {}) == "Authorization: [redacted]"
    assert ui.redact_secrets("sk-proj-ABCDEFGHIJKLMNOP", {}) == "[redacted]"


# ---------------------------------------------------------------- comparing A, B and C
def test_comparison_rows_flag_disagreements():
    results = {
        "A": [_pred("172.217.23.227"), _pred("x1.c.lencr.org", typ="domain")],
        "B": [_pred("172.217.23.227"), _pred("x1.c.lencr.org", "benign", typ="domain")],
        "C": [_pred("172.217.23.227", "uncertain", True), _pred("x1.c.lencr.org", "benign", True, typ="domain")],
    }
    rows = ui.comparison_rows(results)
    assert [r["value"] for r in rows] == ["172.217.23.227", "x1.c.lencr.org"]
    assert rows[0]["labels"] == {"A": "malicious", "B": "malicious", "C": "uncertain"}
    assert [r["agree"] for r in rows] == [False, False]
    assert ui.disagreement_count(rows) == 2
    assert ui.disagreement_count(rows, "A", "B") == 1
    assert ui.disagreement_count(rows, "B", "C") == 1


def test_compare_all_three_methods_on_one_report(sample_report_file, tmp_path, test_warninglists):
    out_dir = tmp_path / "ui_runs"
    results = {m: ui.run_method(sample_report_file, m, mock=True, out_dir=out_dir).predictions
               for m in ui.METHODS}
    rows = {r["value"]: r for r in ui.comparison_rows(results)}
    assert len(rows) == 6
    assert rows["evil-c2.com"]["agree"]
    assert rows["www.ip-adress.com"]["labels"] == {"A": "malicious", "B": "benign", "C": "uncertain"}
    for m in ui.METHODS:
        assert (out_dir / "predictions" / m / "qakbot_demo.json").is_file()


# ---------------------------------------------------------------- public deploy guards
def test_upload_size_limit_rejects_oversize_before_writing(monkeypatch):
    monkeypatch.delenv("IOCULUS_MAX_UPLOAD_MB", raising=False)
    assert ui.get_max_upload_mb() == ui.UI_MAX_UPLOAD_MB == 25

    monkeypatch.setenv("IOCULUS_MAX_UPLOAD_MB", "10")
    assert ui.get_max_upload_mb() == 10
    monkeypatch.setenv("IOCULUS_MAX_UPLOAD_MB", "999")
    assert ui.get_max_upload_mb() == parsermod.MAX_REPORT_MB
    monkeypatch.setenv("IOCULUS_MAX_UPLOAD_MB", "not-a-number")
    assert ui.get_max_upload_mb() == 25

    big = b"x" * 1_100_000  # 1.1 MB
    with pytest.raises(ui.UploadTooLargeError) as info:
        with ui.staged_upload(big, "big.json", max_mb=1):
            pytest.fail("staged_upload must not yield for oversized data")
    headline, _ = ui.describe_error(info.value)
    assert "1 MB" in headline


def test_role_model_allowlist_defaults_to_all_choices_and_env_overrides(monkeypatch):
    monkeypatch.delenv("IOCULUS_STANDARD_MODELS", raising=False)
    assert ui.standard_model_allowlist() == ui.MODEL_CHOICES
    assert ui.allowed_models_for_role("standard") == ui.MODEL_CHOICES
    assert ui.allowed_models_for_role("admin") == ui.MODEL_CHOICES

    # Standard user cannot pass an arbitrary custom model on live Method C.
    with pytest.raises(ui.ModelNotAllowedError):
        ui.validate_model_for_role("claude-opus-99", "standard", method="C", mock=False)
    # Allowed on mock mode or Baselines A/B.
    ui.validate_model_for_role("claude-opus-99", "standard", method="C", mock=True)
    ui.validate_model_for_role("claude-opus-99", "standard", method="A", mock=False)
    # Admin can use any model.
    ui.validate_model_for_role("claude-opus-99", "admin", method="C", mock=False)

    # Env override narrows standard allowlist without affecting admin.
    monkeypatch.setenv("IOCULUS_STANDARD_MODELS", "deepseek-flash, gpt-5.4-mini")
    assert ui.standard_model_allowlist() == ("deepseek-flash", "gpt-5.4-mini")
    assert ui.allowed_models_for_role("admin") == ui.MODEL_CHOICES
    ui.validate_model_for_role("gpt-5.4-mini", "standard", method="C", mock=False)
    with pytest.raises(ui.ModelNotAllowedError):
        ui.validate_model_for_role("claude-haiku-5-5", "standard", method="C", mock=False)


def test_run_method_enforces_role_model_allowlist(sample_report_file, tmp_path):
    out_dir = tmp_path / "ui_runs"
    with pytest.raises(ui.ModelNotAllowedError):
        ui.run_method(
            sample_report_file, "C", model="expensive-custom-model", mock=False,
            out_dir=out_dir, role="standard",
        )
    assert not out_dir.exists()


def test_validate_report_input_rejects_bad_size_held_out_and_json(sample_report_file, tmp_path):
    # Oversized against explicit max_mb
    with pytest.raises(ui.UploadTooLargeError):
        ui.validate_report_input(sample_report_file, max_mb=0)

    # Held-out hash
    index = ui.EvalIndex(hashes=frozenset({SAMPLE_SHA}))
    with pytest.raises(ui.HeldOutReport):
        ui.validate_report_input(sample_report_file, eval_index=index)

    # Invalid JSON
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"{broken")
    with pytest.raises(json.JSONDecodeError):
        ui.validate_report_input(bad)

    # Valid report passes
    ui.validate_report_input(sample_report_file, max_mb=25)


def test_session_out_dirs_are_isolated_cleaned_and_pruned(tmp_path):
    root = tmp_path / "sessions"
    s1 = ui.create_session_out_dir(root=root)
    s2 = ui.create_session_out_dir(root=root)
    assert s1 != s2 and s1.is_dir() and s2.is_dir()
    assert ui.is_inside(s1, root) and ui.is_inside(s2, root)

    # Mark s1 stale and confirm pruning deletes only s1 when creating s3.
    old_time = s1.stat().st_mtime - 7200
    os.utime(s1, (old_time, old_time))
    s3 = ui.create_session_out_dir(root=root, max_age_seconds=3600)
    assert not s1.exists()
    assert s2.exists() and s3.exists()

    # Refuses to delete paths outside root (including root itself).
    outside = tmp_path / "keep_me"
    outside.mkdir()
    ui.cleanup_session_out_dir(outside, root=root)
    ui.cleanup_session_out_dir(root, root=root)
    assert outside.exists() and root.exists()

    ui.cleanup_session_out_dir(s2, root=root)
    assert not s2.exists() and s3.exists()


def test_describe_error_handles_rate_limit_and_allowlist_errors():
    assert "Server busy" in ui.describe_error(rl.ServerBusyError("Server busy, try again shortly."))[0]
    assert "quota" in ui.describe_error(rl.QuotaExceededError("limit hit"))[0].lower()
    assert "role" in ui.describe_error(ui.ModelNotAllowedError("blocked"))[0].lower()
    _, detail = ui.describe_error(OSError(r"Permission denied: 'C:\Temp\ioculus_sessions\sess_abc\x.json'"))
    assert "ioculus_sessions" not in detail and "[temp-path]" in detail


def test_app_sidebar_role_quota_and_hidden_host_paths(sample_report_file, tmp_path, test_warninglists, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(ui, "list_dev_reports", lambda *a, **k: [])
    monkeypatch.setenv("IOCULUS_STANDARD_MODELS", "deepseek-flash,gpt-5.4-mini")
    prev_limiter = rl.get_limiter()
    rl.reset_limiter_for_tests(rl.RateLimiter(llm_hourly_limit=5, llm_daily_limit=12, llm_global_daily_limit=30))
    try:
        outcome = ui.run_method(sample_report_file, "C", mock=True, out_dir=tmp_path / "ui_runs")

        # Standard user sees restricted model options, quota caption, and no raw host paths.
        at_std = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=60)
        at_std.session_state["auth_user"] = SimpleNamespace(username="evaluator1", role="standard")
        at_std.session_state["outcome"] = outcome
        at_std.run()
        assert not at_std.exception
        assert any("Live LLM quota:" in c.value and "5/5" in c.value and "12/12" in c.value for c in at_std.sidebar.caption)
        model_box = next(s for s in at_std.sidebar.selectbox if s.label == "Model")
        assert list(model_box.options) == ["deepseek-flash", "gpt-5.4-mini"]
        assert not any(str(outcome.audit_path) in c.value for c in at_std.code)
        assert not any(str(outcome.stix_path) in c.value for c in at_std.code)

        # Incomplete auth_user object without `role` fails least-privilege to `standard`.
        at_inc = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=60)
        at_inc.session_state["auth_user"] = SimpleNamespace(username="incomplete")
        at_inc.run()
        assert not at_inc.exception
        assert any("Live LLM quota:" in c.value for c in at_inc.sidebar.caption)

        # Admin user sees full model list and no quota cap caption.
        at_adm = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=60)
        at_adm.session_state["auth_user"] = SimpleNamespace(username="owner", role="admin")
        at_adm.session_state["outcome"] = outcome
        at_adm.run()
        assert not at_adm.exception
        assert not any("Live LLM quota:" in c.value for c in at_adm.sidebar.caption)
        adm_model_box = next(s for s in at_adm.sidebar.selectbox if s.label == "Model")
        assert list(adm_model_box.options) == list(ui.MODEL_CHOICES)
    finally:
        rl.reset_limiter_for_tests(prev_limiter)


def test_app_pre_llm_rejections_and_mock_do_not_deduct_quota(sample_report_file, tmp_path, test_warninglists, monkeypatch):
    from types import SimpleNamespace

    dev_dir = tmp_path / "dev"
    dev_dir.mkdir()
    good_report = dev_dir / "good.json"
    good_report.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    bad_report = dev_dir / "bad.json"
    bad_report.write_text("{not valid json", encoding="utf-8")

    monkeypatch.setattr(ui, "list_dev_reports", lambda *a, **k: [good_report, bad_report])
    monkeypatch.setattr(ui, "resolve_dev_report", lambda name, *a, **k: dev_dir / name)
    monkeypatch.setattr(ui, "load_eval_index", lambda *a, **k: ui.EvalIndex())
    monkeypatch.setattr(ui, "SESSION_RUNS_ROOT", tmp_path / "sessions")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-1234567890abcdef")

    prev_limiter = rl.get_limiter()
    limiter = rl.reset_limiter_for_tests(
        rl.RateLimiter(llm_hourly_limit=2, llm_daily_limit=2, llm_global_daily_limit=10, max_concurrent_runs=1)
    )
    try:
        # 1. Mock run deducts 0 credits.
        at = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=60)
        at.session_state["auth_user"] = SimpleNamespace(username="eval1", role="standard")
        at.run()
        next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 0

        # 2. Live run on invalid JSON deducts 0 credits.
        mock_toggle = next(t for t in at.sidebar.toggle if "Mock LLM" in t.label)
        mock_toggle.set_value(False).run()
        report_select = next(s for s in at.selectbox if "Development report" in s.label)
        report_select.set_value("bad.json").run()
        next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert any("not valid JSON" in e.value for e in at.error)
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 0

        # 3. Live run when concurrency slot is full fails fast and deducts 0 credits.
        report_select = next(s for s in at.selectbox if "Development report" in s.label)
        report_select.set_value("good.json").run()
        with limiter.concurrency_slot():
            next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert any("Server busy" in e.value for e in at.error)
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 0

        # 4. Held-out report rejection deducts 0 credits.
        monkeypatch.setattr(ui, "load_eval_index", lambda *a, **k: ui.EvalIndex(hashes=frozenset({SAMPLE_SHA})))
        next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert any("held-out" in e.value.lower() for e in at.error)
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 0

        # 5. Live Compare failing in Baseline B before Method C deducts 0 credits.
        monkeypatch.setattr(ui, "load_eval_index", lambda *a, **k: ui.EvalIndex())
        stub_outcome = ui.run_method(good_report, "C", mock=True, out_dir=tmp_path / "stub_out")

        def fail_on_b(path, method, *a, **k):
            if method == "B":
                raise WarninglistsMissing("missing")
            return stub_outcome

        monkeypatch.setattr(ui, "run_method", fail_on_b)
        next(b for b in at.button if b.label == "Run A, B and C").click().run()
        assert not at.exception
        assert any("MISP warning lists" in e.value for e in at.error)
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 0

        # 6. Live Method C and live Compare A/B/C each deduct exactly 1 credit and update sidebar caption.
        monkeypatch.setattr(ui, "run_method", lambda *a, **k: stub_outcome)
        next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 1
        assert any("1/2" in c.value for c in at.sidebar.caption)

        next(b for b in at.button if b.label == "Run A, B and C").click().run()
        assert not at.exception
        assert limiter.get_quota_status("eval1", "standard").hourly_used == 2
        assert any("0/2" in c.value for c in at.sidebar.caption)

        # 7. After quota exhaustion, live run is blocked while Mock LLM and Baseline A still work.
        next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert any("quota" in e.value.lower() for e in at.error)

        mock_toggle = next(t for t in at.sidebar.toggle if "Mock LLM" in t.label)
        mock_toggle.set_value(True).run()
        next(b for b in at.button if b.label == "Run analysis").click().run()
        assert not at.exception
        assert not any("quota" in e.value.lower() for e in at.error)
    finally:
        rl.reset_limiter_for_tests(prev_limiter)
