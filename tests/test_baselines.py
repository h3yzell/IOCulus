import json

import pytest

import ioculus.baselines as baselines
import ioculus.warninglists as wlmod
from ioculus.baselines import FIXED_BENIGN_HOSTNAMES, baseline_a, baseline_b
from ioculus.models import Candidate, ExtractionResult
from ioculus.parser import DOMAIN_RE
from ioculus.warninglists import WarninglistsMissing, parse_warninglist

RESULT = ExtractionResult(report_file="x.json", candidates=[
    Candidate(type="ip", value="8.8.4.4", sources=["network.hosts[0].ip"]),
    Candidate(type="domain", value="evil.com", sources=["network.dns[0].request"]),
])


def test_baseline_a_labels_everything_malicious():
    preds = baseline_a(RESULT)
    assert len(preds) == len(RESULT.candidates)
    assert all(p.label == "malicious" and p.method == "A" for p in preds)
    assert [(p.type, p.value) for p in preds] == [(c.type, c.value) for c in RESULT.candidates]


def test_baseline_a_empty_report():
    assert baseline_a(ExtractionResult(report_file="empty.json")) == []


# ---------------------------------------------------------------- Baseline B
SAMPLE = "a" * 64
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

MISP_LISTS = {
    "empty-hashes": {"name": "Hashes of empty files", "version": 1, "type": "string",
                     "matching_attributes": ["md5", "sha1", "sha256"],
                     "list": [EMPTY_SHA256, SAMPLE]},   # SAMPLE listed to prove B1 wins
    "public-dns-v4": {"name": "Public DNS resolvers", "version": 2, "type": "cidr",
                      "matching_attributes": ["ip-src", "ip-dst", "domain|ip"],
                      "list": ["8.8.8.8", "1.1.1.1"]},
    "whats-my-ip": {"name": "IP lookup services", "version": 3, "type": "hostname",
                    "matching_attributes": ["hostname", "domain", "url", "domain|ip"],
                    "list": ["ip-adress.com"]},
}
LISTS = tuple(parse_warninglist(slug, data) for slug, data in sorted(MISP_LISTS.items()))


def C(typ, value, *sources):
    return Candidate(type=typ, value=value, sources=list(sources))


RESULT_B = ExtractionResult(report_file="r.json", sample_sha256=SAMPLE, candidates=[
    C("sha256", SAMPLE, "target.file.sha256", "dropped[1].sha256"),
    C("sha256", EMPTY_SHA256, "dropped[0].sha256"),
    C("ip", "8.8.8.8", "network.hosts[0].ip"),
    C("ip", "93.184.216.34", "network.hosts[1].ip", "network.dns[0].answers[0].data"),
    C("domain", "evil-c2.com", "network.dns[0].request", "network.http[1].host"),
    # resolved via a CNAME that is only filtered in a later B4 pass
    C("ip", "6.6.6.6", "network.dns[3].answers[0].data"),
    C("domain", "x1.c.lencr.org", "network.dns[1].request", "network.domains[0].domain"),
    C("domain", "e8652.dscx.akamaiedge.net", "network.dns[1].answers[0].data",
      "network.dns[3].request"),
    C("ip", "104.64.126.73", "network.hosts[2].ip", "network.dns[1].answers[1].data",
      "network.domains[0].ip"),
    # answer for both a filtered and an unfiltered domain
    C("ip", "23.1.1.1", "network.dns[1].answers[2].data", "network.dns[0].answers[1].data"),
    # answer whose queried name the parser rejected (no candidate for network.dns[9])
    C("ip", "5.5.5.5", "network.dns[9].answers[0].data"),
    C("domain", "www.ip-adress.com", "network.dns[2].request"),
    C("url", "http://www.ip-adress.com/", "network.http[0].uri"),
    C("url", "http://8.8.8.8/dns-query", "network.http[2].uri"),
    C("url", "http://x1.c.lencr.org/", "network.http[3].uri"),
    C("url", "http://evil-c2.com/gate.php", "network.http[1].uri"),
])


@pytest.fixture
def preds():
    return {p.value: p for p in baseline_b(RESULT_B, lists=LISTS)}


def rule_of(p):
    return p.reason.split("]")[0].removeprefix("Baseline B [") if p.label == "benign" else None


def test_baseline_b_keeps_every_candidate_in_order():
    out = baseline_b(RESULT_B, lists=LISTS)
    assert [(p.type, p.value) for p in out] == [(c.type, c.value) for c in RESULT_B.candidates]
    assert all(p.method == "B" and p.verified is None and p.reason for p in out)
    assert {p.label for p in out} == {"malicious", "benign"}     # never "uncertain"
    assert baseline_b(ExtractionResult(report_file="empty.json"), lists=LISTS) == []


def test_baseline_b_sample_hash_is_never_filtered(preds):
    assert preds[SAMPLE].label == "malicious"
    assert "[B1]" in preds[SAMPLE].reason


def test_baseline_b_misp_lists_and_fixed_hostnames(preds):
    assert rule_of(preds[EMPTY_SHA256]) == "B2"
    assert "empty-hashes" in preds[EMPTY_SHA256].reason
    assert rule_of(preds["8.8.8.8"]) == "B2"
    assert "public-dns-v4" in preds["8.8.8.8"].reason
    assert rule_of(preds["www.ip-adress.com"]) == "B2"
    assert rule_of(preds["x1.c.lencr.org"]) == "B3"
    assert "lencr.org" in preds["x1.c.lencr.org"].reason
    assert preds["evil-c2.com"].label == "malicious"


def test_baseline_b_follows_dns_resolutions_of_filtered_domains(preds):
    assert rule_of(preds["e8652.dscx.akamaiedge.net"]) == "B4"       # CNAME
    assert rule_of(preds["104.64.126.73"]) == "B4"                   # A record + network.domains
    assert rule_of(preds["6.6.6.6"]) == "B4"                         # second pass via the CNAME
    assert "x1.c.lencr.org" in preds["104.64.126.73"].reason
    assert preds["93.184.216.34"].label == "malicious"   # resolved from an unfiltered domain
    assert preds["23.1.1.1"].label == "malicious"        # one of its domains is unfiltered
    assert preds["5.5.5.5"].label == "malicious"         # queried name unknown


def test_baseline_b_urls_follow_their_host(preds):
    assert rule_of(preds["http://www.ip-adress.com/"]) == "B2"   # list applies to URLs itself
    assert rule_of(preds["http://8.8.8.8/dns-query"]) == "B5"    # cidr list, so via the host
    assert rule_of(preds["http://x1.c.lencr.org/"]) == "B5"
    assert "B3" in preds["http://x1.c.lencr.org/"].reason
    assert preds["http://evil-c2.com/gate.php"].label == "malicious"


def test_baseline_b_fixed_rules_work_without_misp_lists():
    out = {p.value: p for p in baseline_b(RESULT_B, lists=())}
    assert out["x1.c.lencr.org"].label == "benign"
    assert out["104.64.126.73"].label == "benign"
    assert out["8.8.8.8"].label == "malicious"
    assert out[EMPTY_SHA256].label == "malicious"


def test_fixed_benign_hostnames_are_plain_domain_names():
    for host, why in FIXED_BENIGN_HOSTNAMES.items():
        assert DOMAIN_RE.match(host), host
        assert why


def test_baseline_b_needs_installed_lists(tmp_path, monkeypatch):
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", tmp_path)
    with pytest.raises(WarninglistsMissing):
        baseline_b(RESULT_B)


def test_baselines_cli_runs_b_over_candidate_files(tmp_path, monkeypatch, capsys):
    cand_dir = tmp_path / "candidates"
    cand_dir.mkdir()
    (cand_dir / "r.candidates.json").write_text(RESULT_B.model_dump_json(), encoding="utf-8")
    monkeypatch.setattr(baselines, "OUT_ROOT", tmp_path / "predictions")

    empty = tmp_path / "no_lists"
    empty.mkdir()
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", empty)
    assert baselines.main(["b", str(cand_dir)]) == 1
    assert "update_warninglists.py" in capsys.readouterr().out
    assert not (tmp_path / "predictions").exists()

    lists_dir = tmp_path / "lists"
    for slug, data in MISP_LISTS.items():
        (lists_dir / slug).mkdir(parents=True)
        (lists_dir / slug / "list.json").write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", lists_dir)
    assert baselines.main(["b", str(cand_dir)]) == 0
    saved = json.loads((tmp_path / "predictions" / "B" / "r.json").read_text(encoding="utf-8"))
    assert {p["value"]: p["label"] for p in saved}["8.8.8.8"] == "benign"
