"""Unit tests for the MISP warning-list loader and matcher."""
import json

import pytest

import ioculus.warninglists as wlmod
from ioculus.warninglists import (
    WarninglistsMissing,
    first_match,
    load_warninglists,
    parse_warninglist,
)

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ALL_ATTRS = ("ip-src", "ip-dst", "domain", "hostname", "url", "sha256")


def make(slug, wtype, entries, attrs=ALL_ATTRS):
    return parse_warninglist(slug, {
        "name": f"{slug} test list",
        "version": 1,
        "type": wtype,
        "matching_attributes": list(attrs),
        "list": entries,
    })


def test_cidr_matches_networks_and_bare_ips_for_v4_and_v6():
    wl = make("dns", "cidr", ["8.8.8.8", "1.1.1.0/24", "1.0.0.0/8", "2606:4700::/32", "not-an-ip"])
    assert wl.match("ip", "8.8.8.8") == "8.8.8.8/32"
    assert wl.match("ip", "1.1.1.1") == "1.1.1.0/24"          # most specific entry wins
    assert wl.match("ip", "1.2.3.4") == "1.0.0.0/8"
    assert wl.match("ip", "2606:4700:4700::1111") == "2606:4700::/32"
    assert wl.match("ip", "8.8.4.4") is None
    assert wl.match("domain", "dns.google") is None
    assert (wl.size, wl.skipped) == (4, 1)


def test_hostname_matches_the_domain_and_its_subdomains_only():
    wl = make("crl", "hostname", ["lencr.org", "*.digicert.com", "Example.NET."])
    assert wl.match("domain", "lencr.org") == "lencr.org"
    assert wl.match("domain", "x1.c.lencr.org") == "lencr.org"
    assert wl.match("domain", "crl3.digicert.com") == "digicert.com"
    assert wl.match("domain", "example.net") == "example.net"
    assert wl.match("domain", "notlencr.org") is None
    assert wl.match("domain", "lencr.org.evil.com") is None
    assert wl.match("url", "http://x1.c.lencr.org/") == "lencr.org"   # URL host is checked


def test_hostname_list_matches_ip_values_exactly_only():
    wl = make("h", "hostname", ["1.1", "9.9.9.9"])
    assert wl.match("ip", "1.1.1.1") is None
    assert wl.match("ip", "9.9.9.9") == "9.9.9.9"


def test_string_substring_and_regex_types():
    assert make("s", "string", [EMPTY_SHA256.upper()]).match("sha256", EMPTY_SHA256) == EMPTY_SHA256
    assert make("s", "string", ["http://a.com"]).match("url", "http://a.com/") == "http://a.com"
    assert make("s", "string", ["a.com"]).match("domain", "www.a.com") is None
    sub = make("sub", "substring", ["Gate.php"])
    assert sub.match("url", "http://x.com/gate.php?id=1") == "gate.php"
    rx = make("rx", "regex", [r"/^.*\.example\.com$/i", "(unclosed"])
    assert rx.match("domain", "WWW.EXAMPLE.COM") is not None
    assert rx.match("domain", "example.org") is None
    assert rx.skipped == 1


def test_matching_attributes_decide_which_ioc_types_a_list_applies_to():
    ip_only = make("ip", "cidr", ["8.8.8.8"], attrs=("ip-dst",))
    assert ip_only.applies_to("ip") and not ip_only.applies_to("url")
    hashes = make("empty-hashes", "string", [EMPTY_SHA256], attrs=("md5", "sha256"))
    assert first_match([ip_only, hashes], "sha256", EMPTY_SHA256) == (hashes, EMPTY_SHA256)
    assert first_match([hashes], "domain", EMPTY_SHA256) is None
    every = make("all", "string", ["x"], attrs=())
    assert all(every.applies_to(t) for t in ("ip", "domain", "url", "md5", "sha1", "sha256"))


def test_malformed_or_unsupported_lists_are_rejected():
    with pytest.raises(ValueError, match="unsupported"):
        parse_warninglist("x", {"type": "fuzzy", "list": []})
    with pytest.raises(ValueError, match="not a MISP warning list"):
        parse_warninglist("x", {"type": "string"})


def test_load_reads_the_misp_layout_in_name_order(tmp_path):
    for slug in ("b-list", "a-list"):
        (tmp_path / slug).mkdir()
        (tmp_path / slug / "list.json").write_text(json.dumps({
            "name": slug, "version": 7, "type": "hostname",
            "matching_attributes": ["domain"], "list": [f"{slug}.com"],
        }), encoding="utf-8")
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")   # ignored

    lists = load_warninglists(tmp_path)
    assert [wl.slug for wl in lists] == ["a-list", "b-list"]
    assert lists[0].version == "7"


def test_missing_lists_raise_with_install_hint(tmp_path, monkeypatch):
    monkeypatch.setattr(wlmod, "DEFAULT_DIR", tmp_path)
    with pytest.raises(WarninglistsMissing, match="update_warninglists.py"):
        load_warninglists()
