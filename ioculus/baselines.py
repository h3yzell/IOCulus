"""Deterministic baselines.

Baseline A: every valid candidate is predicted malicious (no filtering).

Baseline B: Baseline A minus the candidates removed by fixed rules and MISP
warning lists. A removed candidate is labelled benign and every other one
malicious; B never outputs "uncertain". The first rule that matches decides:

    B1  the analysed sample's own SHA-256 is always malicious
    B2  the value is on an installed MISP warning list (see warninglists.py)
    B3  the domain is, or is a subdomain of, a fixed benign hostname
        (FIXED_BENIGN_HOSTNAMES: Windows endpoints, certificate revocation)
    B4  an IP or CNAME that the report only shows as the DNS answer (or
        network.domains IP) of filtered domains is filtered too
    B5  a URL whose host is filtered is filtered too

Usage:
    python -m ioculus.baselines a data\\processed\\candidates
    python -m ioculus.baselines b data\\processed\\candidates
"""
import argparse
import ipaddress
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

from .models import Candidate, ExtractionResult, Label, Prediction
from .warninglists import Warninglist, WarninglistsMissing, first_match, load_warninglists

OUT_ROOT = Path("data") / "processed" / "predictions"


def baseline_a(result: ExtractionResult) -> list[Prediction]:
    return [
        Prediction(type=c.type, value=c.value, label="malicious", method="A",
                   reason="Baseline A: every valid candidate is treated as malicious")
        for c in result.candidates
    ]


# ---------------------------------------------------------------- Baseline B
# B3: hostnames that a clean Windows VM contacts by itself. An entry also covers
# its subdomains. Written once from general knowledge of Windows traffic, not
# tuned to individual reports.
FIXED_BENIGN_HOSTNAMES: dict[str, str] = {
    "msftncsi.com": "Windows network connectivity check",
    "msftconnecttest.com": "Windows network connectivity check",
    "time.windows.com": "Windows time synchronisation",
    "windowsupdate.com": "Windows Update",
    "update.microsoft.com": "Windows Update",
    "crl.microsoft.com": "Microsoft certificate revocation",
    "msocsp.com": "Microsoft certificate revocation",
    "lencr.org": "Let's Encrypt certificate revocation",
    "letsencrypt.org": "Let's Encrypt certificate authority",
    "digicert.com": "DigiCert certificate revocation",
    "symcb.com": "Symantec (DigiCert) certificate revocation",
    "symcd.com": "Symantec (DigiCert) certificate revocation",
    "verisign.com": "VeriSign (DigiCert) certificate revocation",
    "globalsign.com": "GlobalSign certificate revocation",
    "globalsign.net": "GlobalSign certificate revocation",
    "sectigo.com": "Sectigo certificate revocation",
    "usertrust.com": "Sectigo (USERTrust) certificate revocation",
    "comodoca.com": "Sectigo (Comodo) certificate revocation",
    "certum.pl": "Certum certificate revocation",
    "entrust.net": "Entrust certificate revocation",
    "identrust.com": "IdenTrust certificate revocation",
    "pki.goog": "Google Trust Services certificate revocation",
}

# Source paths that tie a DNS answer or a network.domains IP to the queried domain.
_DNS_REQUEST = re.compile(r"network\.dns\[(\d+)\]\.request")
_DNS_ANSWER = re.compile(r"network\.dns\[(\d+)\]\.answers\[\d+\]\.data")
_DOMAINS_DOMAIN = re.compile(r"network\.domains\[(\d+)\]\.domain")
_DOMAINS_IP = re.compile(r"network\.domains\[(\d+)\]\.ip")

Rule = tuple[str, str]            # (rule id, explanation)
Key = tuple[str, str]             # (ioc type, value)


def _fixed_hostname(domain: str) -> Rule | None:
    labels = domain.lower().rstrip(".").split(".")
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        if suffix in FIXED_BENIGN_HOSTNAMES:
            return "B3", f"fixed rule '{suffix}' ({FIXED_BENIGN_HOSTNAMES[suffix]})"
    return None


def _value_rule(ioc_type: str, value: str, lists: Sequence[Warninglist]) -> Rule | None:
    """B2 and B3: the rules that look at a value on its own."""
    hit = first_match(lists, ioc_type, value)
    if hit:
        wl, entry = hit
        return "B2", f"MISP warning list '{wl.slug}' ({wl.name}, version {wl.version}) matched {entry}"
    return _fixed_hostname(value) if ioc_type == "domain" else None


def _resolution_tables(candidates: list[Candidate]) -> tuple[dict[int, str], dict[int, str]]:
    """Map network.dns[i] and network.domains[i] indices to the domain they hold."""
    requested: dict[int, str] = {}
    listed: dict[int, str] = {}
    for c in candidates:
        if c.type != "domain":
            continue
        for src in c.sources:
            for pattern, table in ((_DNS_REQUEST, requested), (_DOMAINS_DOMAIN, listed)):
                m = pattern.fullmatch(src)
                if m:
                    table[int(m.group(1))] = c.value
    return requested, listed


def _resolution_parents(
    cand: Candidate, requested: dict[int, str], listed: dict[int, str]
) -> list[str] | None:
    """Domains the candidate was resolved from; None if one of them is unknown
    (e.g. the parser rejected the queried name)."""
    parents = []
    for src in cand.sources:
        for pattern, table in ((_DNS_ANSWER, requested), (_DOMAINS_IP, listed)):
            m = pattern.fullmatch(src)
            if m:
                parent = table.get(int(m.group(1)))
                if parent is None:
                    return None
                parents.append(parent)
    return parents


def _url_host_rule(url: str, filtered: dict[Key, Rule], lists: Sequence[Warninglist]) -> Rule | None:
    """B5: a URL is filtered when its host is."""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    try:
        key: Key = ("ip", str(ipaddress.ip_address(host)))
    except ValueError:
        key = ("domain", host.rstrip("."))
    rule = filtered.get(key) or _value_rule(*key, lists)
    return ("B5", f"URL host {key[1]} is filtered by {rule[0]}: {rule[1]}") if rule else None


def baseline_b(
    result: ExtractionResult, lists: Sequence[Warninglist] | None = None
) -> list[Prediction]:
    """Label every candidate with Baseline B (rules B1-B5 in the module docstring).

    `lists` defaults to the MISP warning lists installed in
    ioculus/misp_warninglists/; pass a sequence (even an empty one) to use others.
    """
    if lists is None:
        lists = load_warninglists()
    sample = (result.sample_sha256 or "").lower()

    def is_sample(c: Candidate) -> bool:
        return c.type == "sha256" and c.value == sample

    # B2, B3: each value on its own
    filtered: dict[Key, Rule] = {}
    for c in result.candidates:
        if c.type != "url" and not is_sample(c):
            rule = _value_rule(c.type, c.value, lists)
            if rule:
                filtered[(c.type, c.value)] = rule

    # B4: follow DNS resolutions of filtered domains until nothing changes
    requested, listed = _resolution_tables(result.candidates)
    changed = True
    while changed:
        changed = False
        for c in result.candidates:
            key = (c.type, c.value)
            if c.type not in ("ip", "domain") or key in filtered:
                continue
            parents = _resolution_parents(c, requested, listed)
            if parents and all(("domain", p) in filtered for p in parents):
                names = ", ".join(sorted(set(parents)))
                filtered[key] = ("B4", f"DNS answer for filtered domain(s) {names}")
                changed = True

    # B2 on the URL itself, then B5 on its host
    for c in result.candidates:
        if c.type == "url":
            rule = _value_rule("url", c.value, lists) or _url_host_rule(c.value, filtered, lists)
            if rule:
                filtered[(c.type, c.value)] = rule

    preds = []
    for c in result.candidates:
        rule = filtered.get((c.type, c.value))
        label: Label
        if is_sample(c):
            label, reason = "malicious", "Baseline B [B1]: the analysed sample itself, never filtered"
        elif rule:
            label, reason = "benign", f"Baseline B [{rule[0]}]: {rule[1]}"
        else:
            label, reason = "malicious", "Baseline B: no fixed rule or MISP warning list matched"
        preds.append(Prediction(type=c.type, value=c.value, label=label, method="B", reason=reason))
    return preds


METHODS = {"a": baseline_a, "b": baseline_b}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run a baseline over saved candidate files")
    ap.add_argument("method", choices=METHODS)
    ap.add_argument("path", type=Path, help="a *.candidates.json file or a folder of them")
    args = ap.parse_args(argv)

    files = (sorted(args.path.glob("*.candidates.json")) if args.path.is_dir()
             else [args.path])
    if not files:
        print(f"No *.candidates.json files at {args.path}")
        return 1
    if args.method == "b":
        try:
            load_warninglists()
        except WarninglistsMissing as err:
            print(f"ERROR: {err}")
            return 1

    out_dir = OUT_ROOT / args.method.upper()
    out_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    for f in files:
        result = ExtractionResult.model_validate_json(f.read_text(encoding="utf-8"))
        preds = METHODS[args.method](result)
        stem = f.name.removesuffix(".candidates.json")
        out = out_dir / f"{stem}.json"
        out.write_text("[\n" + ",\n".join(p.model_dump_json() for p in preds) + "\n]",
                       encoding="utf-8")
        total += len(preds)
        print(f"{stem}: {len(preds)} predictions -> {out}")
    print(f"Done: {len(files)} reports, {total} predictions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
