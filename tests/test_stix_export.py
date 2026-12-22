import json

import pytest
import stix2
from stix2patterns.validator import validate

from ioculus.models import Candidate, ExtractionResult, Prediction
from ioculus.stix_export import build_bundle, stix_pattern

RESULT = ExtractionResult(
    report_file="qakbot_test.json",
    sample_sha256="a" * 64,
    candidates=[
        Candidate(type="ip", value="93.184.216.34", sources=["network.hosts[0].ip"]),
        Candidate(type="domain", value="evil.com", sources=["network.dns[0].request"]),
        Candidate(type="url", value="http://evil.com/it's", sources=["network.http[0].uri"]),
        Candidate(type="sha256", value="b" * 64, sources=["dropped[0].sha256"]),
        Candidate(type="domain", value="microsoft.com", sources=["network.dns[1].request"]),
    ],
)


def pred(typ, value, label="malicious", verified=None):
    return Prediction(type=typ, value=value, label=label, method="T", verified=verified)


@pytest.mark.parametrize("typ,value,expected", [
    ("ip", "93.184.216.34", "[ipv4-addr:value = '93.184.216.34']"),
    ("ip", "2001:db8::1", "[ipv6-addr:value = '2001:db8::1']"),
    ("domain", "evil.com", "[domain-name:value = 'evil.com']"),
    ("url", "http://evil.com/it's", "[url:value = 'http://evil.com/it\\'s']"),
    ("sha256", "b" * 64, f"[file:hashes.'SHA-256' = '{'b' * 64}']"),
])
def test_patterns_are_correct_and_valid(typ, value, expected):
    pattern = stix_pattern(typ, value)
    assert pattern == expected
    assert validate(pattern, ret_errs=True, stix_version="2.1")[0]


def test_only_malicious_and_not_failed_verification_are_exported():
    preds = [
        pred("ip", "93.184.216.34"),
        pred("domain", "evil.com", verified=True),
        pred("url", "http://evil.com/it's", verified=False),        # failed check
        pred("domain", "microsoft.com", label="benign"),
        pred("sha256", "b" * 64, label="uncertain"),
    ]
    bundle = build_bundle(preds, RESULT)
    names = {o.name for o in bundle.objects if o.type == "indicator"}
    assert names == {"ip: 93.184.216.34", "domain: evil.com"}


def test_every_indicator_has_provenance_note():
    bundle = build_bundle([pred("ip", "93.184.216.34")], RESULT)
    ind = next(o for o in bundle.objects if o.type == "indicator")
    note = next(o for o in bundle.objects if o.type == "note")
    assert note.object_refs == [ind.id]
    prov = json.loads(note.content)
    assert prov["source_paths"] == ["network.hosts[0].ip"]
    assert prov["sample_sha256"] == "a" * 64


def test_bundle_round_trips_through_stix2_parser():
    bundle = build_bundle([pred(c.type, c.value) for c in RESULT.candidates], RESULT)
    parsed = stix2.parse(bundle.serialize(), allow_custom=False)
    assert len([o for o in parsed.objects if o.type == "indicator"]) == 5
    assert all(o.spec_version == "2.1" for o in parsed.objects)


def test_empty_predictions_give_identity_only():
    bundle = build_bundle([], RESULT)
    assert [o.type for o in bundle.objects] == ["identity"]
