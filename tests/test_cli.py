"""End-to-end integration tests for `python -m ioculus run`."""
import json

import stix2

import ioculus.warninglists as wlmod
from ioculus.cli import main

SAMPLE_REPORT = {
    "target": {"file": {"sha256": "a" * 64, "name": "qakbot_sample.exe"}},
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


def test_cli_run_method_c_end_to_end(tmp_path):
    report_file = tmp_path / "qakbot_demo.json"
    report_file.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    out_dir = tmp_path / "processed"

    rc = main([
        "run",
        str(report_file),
        "--method",
        "C",
        "--mock",
        "--out-dir",
        str(out_dir),
        "--quiet",
    ])
    assert rc == 0

    cand_path = out_dir / "candidates" / "qakbot_demo.candidates.json"
    audit_path = out_dir / "predictions" / "C" / "qakbot_demo.json"
    stix_path = out_dir / "stix" / "C" / "qakbot_demo.stix.json"
    log_path = out_dir / "runs" / "run_log.jsonl"

    assert cand_path.is_file()
    assert audit_path.is_file()
    assert stix_path.is_file()
    assert log_path.is_file()

    # Audit JSON keeps all 6 candidates (malicious + benign + uncertain)
    audit_preds = json.loads(audit_path.read_text(encoding="utf-8"))
    assert len(audit_preds) == 6
    labels_by_val = {p["value"]: p["label"] for p in audit_preds}
    assert labels_by_val["evil-c2.com"] == "malicious"
    assert labels_by_val["x1.c.lencr.org"] == "benign"
    assert labels_by_val["www.ip-adress.com"] == "uncertain"

    # STIX 2.1 bundle only exports verified malicious indicators (4 of the 6)
    bundle = stix2.parse(stix_path.read_text(encoding="utf-8"), allow_custom=False)
    ind_names = {o.name for o in bundle.objects if o.type == "indicator"}
    assert "domain: evil-c2.com" in ind_names
    assert "ip: 93.184.216.34" in ind_names
    assert "domain: x1.c.lencr.org" not in ind_names
    assert "domain: www.ip-adress.com" not in ind_names


def test_cli_run_method_a_exports_all_candidates(tmp_path):
    report_file = tmp_path / "qakbot_demo.json"
    report_file.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    out_dir = tmp_path / "processed"

    rc = main([
        "run",
        str(report_file),
        "--method",
        "A",
        "--out-dir",
        str(out_dir),
        "--quiet",
    ])
    assert rc == 0

    stix_path = out_dir / "stix" / "A" / "qakbot_demo.stix.json"
    bundle = stix2.parse(stix_path.read_text(encoding="utf-8"), allow_custom=False)
    ind_names = {o.name for o in bundle.objects if o.type == "indicator"}
    # Baseline A blindly exports all 6 candidates (including benign Let's Encrypt)
    assert len(ind_names) == 6
    assert "domain: x1.c.lencr.org" in ind_names


def test_cli_run_method_b_filters_with_rules_and_warning_lists(tmp_path, monkeypatch):
    lists_dir = tmp_path / "warninglists"
    (lists_dir / "whats-my-ip").mkdir(parents=True)
    (lists_dir / "whats-my-ip" / "list.json").write_text(json.dumps({
        "name": "List of known IP lookup services",
        "version": 1,
        "type": "hostname",
        "matching_attributes": ["hostname", "domain", "url"],
        "list": ["ip-adress.com"],
    }), encoding="utf-8")
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", lists_dir)

    report_file = tmp_path / "qakbot_demo.json"
    report_file.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    out_dir = tmp_path / "processed"

    rc = main(["run", str(report_file), "--method", "B", "--out-dir", str(out_dir), "--quiet"])
    assert rc == 0

    audit = json.loads((out_dir / "predictions" / "B" / "qakbot_demo.json").read_text(encoding="utf-8"))
    labels_by_val = {p["value"]: p["label"] for p in audit}
    assert len(audit) == 6
    assert labels_by_val["x1.c.lencr.org"] == "benign"        # fixed rule (B3)
    assert labels_by_val["www.ip-adress.com"] == "benign"     # MISP warning list (B2)
    assert labels_by_val["evil-c2.com"] == "malicious"
    assert {p["method"] for p in audit} == {"B"}

    stix_path = out_dir / "stix" / "B" / "qakbot_demo.stix.json"
    bundle = stix2.parse(stix_path.read_text(encoding="utf-8"), allow_custom=False)
    ind_names = {o.name for o in bundle.objects if o.type == "indicator"}
    assert len(ind_names) == 4
    assert "domain: evil-c2.com" in ind_names
    assert "domain: x1.c.lencr.org" not in ind_names


def test_cli_run_method_b_without_lists_fails_with_hint(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", tmp_path / "missing")
    report_file = tmp_path / "qakbot_demo.json"
    report_file.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")

    rc = main(["run", str(report_file), "--method", "B", "--out-dir", str(tmp_path / "out"),
               "--quiet"])
    assert rc == 1
    assert "update_warninglists.py" in capsys.readouterr().out


def test_run_report_forwards_batch_size_and_use_cache(tmp_path, monkeypatch):
    import ioculus.cli as cli_mod

    report_file = tmp_path / "qakbot_demo.json"
    report_file.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    captured = {}

    def fake_classify_report(*args, **kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(cli_mod, "classify_report", fake_classify_report)
    cli_mod.run_report(
        report_file,
        method="C",
        out_dir=tmp_path / "out",
        mock=True,
        quiet=True,
        batch_size=1,
        use_cache=False,
    )
    assert captured["batch_size"] == 1
    assert captured["use_cache"] is False


def test_cli_main_batch_size_and_cache_flags(tmp_path, monkeypatch):
    import pytest

    import ioculus.cli as cli_mod

    report_file = tmp_path / "qakbot_demo.json"
    report_file.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    calls = []

    def fake_run_report(path, **kwargs):
        calls.append(dict(kwargs))
        return None, [], tmp_path / "a.json", tmp_path / "a.stix.json"

    monkeypatch.setattr(cli_mod, "run_report", fake_run_report)

    assert cli_mod.main(["run", str(report_file), "--mock", "--quiet"]) == 0
    assert calls[-1]["batch_size"] is None
    assert calls[-1]["use_cache"] is None

    assert cli_mod.main([
        "run", str(report_file), "--mock", "--quiet", "--batch-size", "1", "--no-cache"
    ]) == 0
    assert calls[-1]["batch_size"] == 1
    assert calls[-1]["use_cache"] is False

    assert cli_mod.main([
        "run", str(report_file), "--mock", "--quiet", "--batch-size", "4", "--cache"
    ]) == 0
    assert calls[-1]["batch_size"] == 4
    assert calls[-1]["use_cache"] is True

    assert cli_mod.main([
        "run", str(report_file), "--method", "A", "--quiet", "--batch-size", "1", "--no-cache"
    ]) == 0
    assert calls[-1]["method"] == "A"
    assert calls[-1]["batch_size"] == 1
    assert calls[-1]["use_cache"] is False

    for bad in ("0", "-1", "abc", "1.5"):
        with pytest.raises(SystemExit) as exc:
            cli_mod.main(["run", str(report_file), "--mock", "--batch-size", bad])
        assert exc.value.code == 2
