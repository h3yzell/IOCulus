"""Parser tests.  Run from the project folder:  python -m pytest -v"""
import json
from pathlib import Path

import pytest

from ioculus.jsonpath import resolve
from ioculus.parser import extract, load_report, normalise

SHA = "A" * 64

SAMPLE = {
    "target": {"file": {"sha256": SHA}},
    "network": {
        "hosts": [{"ip": "8.8.4.4"}, {"ip": "172.21.1.3"}, "not-an-ip"],
        "dead_hosts": [["93.184.216.34", 443], ["172.21.1.3", 80]],
        "domains": [{"domain": "Evil-C2.com.", "ip": "93.184.216.34"}],
        "dns": [
            {"request": "evil-c2.com", "type": "A",
             "answers": [{"type": "A", "data": "8.8.4.4"},
                         {"type": "CNAME", "data": "cdn.evil-c2.com"}]},
            {"request": "4.4.8.8.in-addr.arpa", "type": "PTR", "answers": []},
        ],
        "http": [
            {"uri": "http://WWW.Evil-C2.com/gate.php?id=1#frag", "host": "www.evil-c2.com:8080"},
            {"uri": "ftp://files.example.org/x", "host": ""},
        ],
    },
    "dropped": [{"sha256": "b" * 64}, {"sha256": "nothex"}],
}


def _values(res, typ):
    return {c.value for c in res.candidates if c.type == typ}


def test_extracts_expected_candidates():
    res = extract(SAMPLE, "sample.json")
    assert _values(res, "ip") == {"8.8.4.4", "93.184.216.34"}
    assert _values(res, "domain") == {"evil-c2.com", "cdn.evil-c2.com", "www.evil-c2.com"}
    assert _values(res, "url") == {"http://www.evil-c2.com/gate.php?id=1"}
    assert _values(res, "sha256") == {"a" * 64, "b" * 64}
    assert res.sample_sha256 == "a" * 64


def test_dedup_keeps_every_source():
    res = extract(SAMPLE)
    ip = next(c for c in res.candidates if c.value == "93.184.216.34")
    assert set(ip.sources) == {"network.dead_hosts[0][0]", "network.domains[0].ip"}


def test_rejected_values_are_recorded_with_reason():
    reasons = {(s.value, s.reason) for s in extract(SAMPLE).skipped}
    assert ("172.21.1.3", "non-routable ip (sandbox/local network)") in reasons
    assert ("not-an-ip", "invalid ip") in reasons
    assert ("4.4.8.8.in-addr.arpa", "reverse-lookup name") in reasons
    assert ("ftp://files.example.org/x", "invalid url") in reasons
    assert ("nothex", "invalid sha256") in reasons


def test_every_source_path_resolves_to_the_value():
    for c in extract(SAMPLE).candidates:
        for path in c.sources:
            raw = str(resolve(SAMPLE, path)).lower()
            assert c.value.lower().rstrip("/") in raw.rstrip("."), (c.value, path)


@pytest.mark.parametrize("report", [{}, {"network": None}, {"network": {"hosts": "x"}},
                                    {"dropped": [None, 5]}, {"target": []}])
def test_missing_or_malformed_sections_do_not_crash(report):
    assert extract(report).candidates == []


@pytest.mark.parametrize("typ,raw,expected", [
    ("domain", "Example.COM.", "example.com"),
    ("host", "1.1.1.1", "1.1.1.1"),
    ("url", "HTTPS://Example.com", "https://example.com/"),
])
def test_normalise(typ, raw, expected):
    assert normalise(typ, raw)[1] == expected


def test_load_report_rejects_non_object(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("[1, 2, 3]")
    with pytest.raises(ValueError):
        load_report(p)


REAL = sorted(Path("data/raw/dev").glob("*.json"))


@pytest.mark.skipif(not REAL, reason="no dev reports present")
@pytest.mark.parametrize("path", REAL, ids=lambda p: p.name)
def test_real_reports_paths_resolve(path):
    report = load_report(path)
    res = extract(report, path.name)
    assert res.sample_sha256 and res.candidates
    for c in res.candidates:
        for src in c.sources:
            resolve(report, src)
