from ioculus.baselines import baseline_a
from ioculus.models import Candidate, ExtractionResult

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