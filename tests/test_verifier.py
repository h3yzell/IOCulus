"""Unit tests for the deterministic evidence verifier."""
from ioculus.models import Evidence, ExtractionResult, Prediction
from ioculus.parser import extract
from ioculus.stix_export import build_bundle
from ioculus.verifier import verify_prediction, verify_predictions

REPORT = {
    "target": {"file": {"sha256": "a" * 64, "name": "sample.exe"}},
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

EXTRACTION: ExtractionResult = extract(REPORT, "sample.json")
CAND_MAP = {(c.type, c.value): c for c in EXTRACTION.candidates}


def test_valid_citations_pass_verification():
    pred = Prediction(
        type="domain",
        value="evil-c2.com",
        label="malicious",
        method="C",
        reason="Contacted via HTTP POST to /gate.php",
        evidence=[
            Evidence(path="network.dns[0].request", snippet="evil-c2.com"),
            Evidence(path="network.http[0].uri", snippet="http://evil-c2.com/gate.php"),
            Evidence(path="signatures[0].description", snippet="Performs HTTP requests"),
        ],
    )
    out = verify_prediction(pred, REPORT, CAND_MAP)
    assert out.verified is True
    assert out.label == "malicious"
    assert out.verification_notes == []


def test_nonexistent_path_is_caught_and_downgraded():
    pred = Prediction(
        type="domain",
        value="evil-c2.com",
        label="malicious",
        method="C",
        reason="Fake HTTP index",
        evidence=[
            Evidence(path="network.http[99].uri", snippet="http://evil-c2.com/gate.php"),
        ],
    )
    out = verify_prediction(pred, REPORT, CAND_MAP)
    assert out.verified is False
    assert out.label == "uncertain"
    assert any("path does not resolve: network.http[99].uri" in n for n in out.verification_notes)
    assert any("downgraded from malicious to uncertain" in n for n in out.verification_notes)


def test_fabricated_snippet_at_valid_path_is_caught():
    pred = Prediction(
        type="domain",
        value="evil-c2.com",
        label="malicious",
        method="C",
        reason="Hallucinated signature text",
        evidence=[
            Evidence(path="signatures[0].description", snippet="Confirmed Emotet banking trojan C2"),
        ],
    )
    out = verify_prediction(pred, REPORT, CAND_MAP)
    assert out.verified is False
    assert out.label == "uncertain"
    assert any("snippet mismatch at signatures[0].description" in n for n in out.verification_notes)


def test_one_bad_citation_among_valid_ones_still_fails():
    pred = Prediction(
        type="domain",
        value="evil-c2.com",
        label="malicious",
        method="C",
        reason="Mixed real and hallucinated citations",
        evidence=[
            Evidence(path="network.http[0].uri", snippet="http://evil-c2.com/gate.php"),
            Evidence(path="signatures[5].name", snippet="injection_createremotethread"),
        ],
    )
    out = verify_prediction(pred, REPORT, CAND_MAP)
    assert out.verified is False
    assert out.label == "uncertain"


def test_empty_evidence_fails_verification():
    pred = Prediction(
        type="ip",
        value="93.184.216.34",
        label="benign",
        method="C",
        reason="No evidence given",
        evidence=[],
    )
    out = verify_prediction(pred, REPORT, CAND_MAP)
    assert out.verified is False
    assert out.label == "uncertain"
    assert "no evidence cited" in out.verification_notes


def test_invented_candidate_is_flagged_or_dropped():
    invented = Prediction(
        type="domain",
        value="hallucinated-domain.org",
        label="malicious",
        method="C",
        reason="LLM invented a domain",
        evidence=[Evidence(path="network.dns[0].request", snippet="evil-c2.com")],
    )
    audited = verify_predictions([invented], REPORT, EXTRACTION, drop_invented=False)
    assert len(audited) == 1
    assert audited[0].verified is False
    assert audited[0].label == "uncertain"
    assert any("invented candidate" in n for n in audited[0].verification_notes)

    dropped = verify_predictions([invented], REPORT, EXTRACTION, drop_invented=True)
    assert dropped == []


def test_failed_verification_blocks_stix_export():
    good = Prediction(
        type="ip",
        value="93.184.216.34",
        label="malicious",
        method="C",
        reason="Direct C2 connection",
        evidence=[Evidence(path="network.hosts[0].ip", snippet="93.184.216.34")],
    )
    bad = Prediction(
        type="domain",
        value="evil-c2.com",
        label="malicious",
        method="C",
        reason="Hallucinated evidence path",
        evidence=[Evidence(path="network.http[42].uri", snippet="http://evil-c2.com/gate.php")],
    )
    verified = verify_predictions([good, bad], REPORT, EXTRACTION)
    bundle = build_bundle(verified, EXTRACTION)
    indicators = [o for o in bundle.objects if o.type == "indicator"]
    assert [i.name for i in indicators] == ["ip: 93.184.216.34"]


def test_allowed_paths_rejects_out_of_context_citation_and_preserves_missing_path_note():
    pred_other_ctx = Prediction(
        type="domain",
        value="x1.c.lencr.org",
        label="benign",
        method="C",
        reason="Cites another candidate's HTTP evidence",
        evidence=[Evidence(path="network.http[0].uri", snippet="http://evil-c2.com/gate.php")],
    )
    # Without allowed_paths, whole-report verification accepts the valid path/snippet.
    unscoped = verify_prediction(pred_other_ctx, REPORT, CAND_MAP)
    assert unscoped.verified is True
    assert unscoped.label == "benign"

    # With allowed_paths, the valid report path outside this candidate's context fails.
    scoped = verify_prediction(
        pred_other_ctx,
        REPORT,
        CAND_MAP,
        allowed_paths={"network.dns[1].request"},
    )
    assert scoped.verified is False
    assert scoped.label == "uncertain"
    assert any("path not in candidate context: network.http[0].uri" in n for n in scoped.verification_notes)

    # Nonexistent paths still report "path does not resolve" even when allowed_paths is set.
    missing = Prediction(
        type="domain",
        value="x1.c.lencr.org",
        label="benign",
        method="C",
        reason="Cites nonexistent path",
        evidence=[Evidence(path="network.http[99].uri", snippet="http://evil-c2.com/gate.php")],
    )
    missing_out = verify_prediction(
        missing,
        REPORT,
        CAND_MAP,
        allowed_paths={"network.dns[1].request"},
    )
    assert missing_out.verified is False
    assert any("path does not resolve: network.http[99].uri" in n for n in missing_out.verification_notes)
    assert not any("path not in candidate context" in n for n in missing_out.verification_notes)


def test_verify_predictions_scopes_each_candidate_independently():
    good = Prediction(
        type="domain",
        value="evil-c2.com",
        label="malicious",
        method="C",
        reason="Own HTTP evidence",
        evidence=[Evidence(path="network.http[0].uri", snippet="http://evil-c2.com/gate.php")],
    )
    bleed = Prediction(
        type="domain",
        value="x1.c.lencr.org",
        label="benign",
        method="C",
        reason="Borrowed evil-c2 HTTP evidence",
        evidence=[Evidence(path="network.http[0].uri", snippet="http://evil-c2.com/gate.php")],
    )
    allowed_map = {
        ("domain", "evil-c2.com"): {"network.http[0].uri", "network.dns[0].request"},
        ("domain", "x1.c.lencr.org"): {"network.dns[1].request"},
    }
    out = verify_predictions(
        [good, bleed],
        REPORT,
        EXTRACTION,
        allowed_paths_by_candidate=allowed_map,
    )
    assert out[0].verified is True and out[0].label == "malicious"
    assert out[1].verified is False and out[1].label == "uncertain"
    assert any("path not in candidate context: network.http[0].uri" in n for n in out[1].verification_notes)

    # Partial allowed_paths_by_candidate fails closed instead of allowing whole-report citations.
    partial_out = verify_predictions(
        [good, bleed],
        REPORT,
        EXTRACTION,
        allowed_paths_by_candidate={("domain", "evil-c2.com"): {"network.http[0].uri"}},
    )
    assert partial_out[0].verified is True
    assert partial_out[1].verified is False and partial_out[1].label == "uncertain"
    assert any(
        "path not in candidate context: network.http[0].uri" in n
        for n in partial_out[1].verification_notes
    )

    # Empty allowed_paths set rejects all citations.
    empty_allowed = verify_prediction(good, REPORT, CAND_MAP, allowed_paths=set())
    assert empty_allowed.verified is False and empty_allowed.label == "uncertain"
