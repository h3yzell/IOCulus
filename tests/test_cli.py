"""End-to-end integration tests for `python -m ioculus run`."""
import json

import stix2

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
