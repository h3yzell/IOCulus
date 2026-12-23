"""Tests for the non-UI helpers behind the Streamlit app (`ioculus/ui_helpers.py`)."""
import json
from pathlib import Path
from typing import get_args

import pytest
from streamlit.testing.v1 import AppTest

import ioculus.parser as parsermod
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
