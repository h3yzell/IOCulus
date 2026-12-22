"""Deterministic IoC candidate extraction from CAPEv2 JSON reports.

Usage (from the project folder):
    python -m ioculus.parser data\\raw\\dev\\qakbot_29f25586761f.json
    python -m ioculus.parser data\\raw\\dev --save      # every report in a folder
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit, urlunsplit

from .models import Candidate, ExtractionResult, IocType, Skipped

MAX_REPORT_MB = 200          # input-size guard: reports are untrusted data
HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64}
HASH_FIELDS = ("sha256",)    # decision: one hash per file keeps evaluation counts simple
HEX_RE = re.compile(r"^[0-9a-f]+$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$"
)
OUT_DIR = Path("data") / "processed" / "candidates"


# ---------------------------------------------------------------- normalise
def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def normalise(typ: str, raw: str) -> tuple[str, str, str | None]:
    """Return (type, normalised value, rejection reason or None).

    typ may be 'host', meaning "IP or domain, decide from the value".
    """
    v = raw.strip()
    if typ == "host":
        if v.count(":") == 1:            # 'evil.com:8080' -> 'evil.com'
            v = v.split(":")[0]
        typ = "ip" if _is_ip(v) else "domain"

    if typ == "ip":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            return typ, v, "invalid ip"
        if not ip.is_global:
            return typ, str(ip), "non-routable ip (sandbox/local network)"
        return typ, str(ip), None

    if typ == "domain":
        v = v.lower().rstrip(".")
        if _is_ip(v):
            return normalise("ip", v)
        if v.endswith(".arpa"):
            return typ, v, "reverse-lookup name"
        if not DOMAIN_RE.match(v):
            return typ, v, "invalid domain"
        return typ, v, None

    if typ == "url":
        try:
            p = urlsplit(v)
            _ = p.port                    # raises ValueError on a bad port
        except ValueError:
            return typ, v, "invalid url"
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return typ, v, "invalid url"
        return typ, urlunsplit((p.scheme.lower(), p.netloc.lower(),
                                p.path or "/", p.query, "")), None

    if typ in HASH_LEN:
        v = v.lower()
        if len(v) != HASH_LEN[typ] or not HEX_RE.match(v):
            return typ, v, f"invalid {typ}"
        return typ, v, None

    return typ, v, "unknown type"


# ---------------------------------------------------------------- collect
class _Collector:
    def __init__(self) -> None:
        self.found: dict[tuple[str, str], Candidate] = {}
        self.skipped: list[Skipped] = []

    def add(self, typ: str, raw, path: str) -> None:
        if raw is None or raw == "":
            return
        t, v, reason = normalise(typ, str(raw))
        if reason:
            self.skipped.append(Skipped(type=t, value=v, source=path, reason=reason))
            return
        cand = self.found.setdefault((t, v), Candidate(type=cast(IocType, t), value=v))
        if path not in cand.sources:
            cand.sources.append(path)


def _list(x) -> list:
    return x if isinstance(x, list) else []


def _dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def extract(report: dict, report_file: str = "") -> ExtractionResult:
    c = _Collector()

    target = _dict(_dict(report.get("target")).get("file"))
    for h in HASH_FIELDS:
        c.add(h, target.get(h), f"target.file.{h}")

    net = _dict(report.get("network"))
    for i, host in enumerate(_list(net.get("hosts"))):
        if isinstance(host, dict):
            c.add("ip", host.get("ip"), f"network.hosts[{i}].ip")
        else:
            c.add("ip", host, f"network.hosts[{i}]")

    for i, dead in enumerate(_list(net.get("dead_hosts"))):   # [ip, port] pairs
        if isinstance(dead, list) and dead:
            c.add("ip", dead[0], f"network.dead_hosts[{i}][0]")

    for i, d in enumerate(_list(net.get("domains"))):
        d = _dict(d)
        c.add("domain", d.get("domain"), f"network.domains[{i}].domain")
        c.add("ip", d.get("ip"), f"network.domains[{i}].ip")

    for i, q in enumerate(_list(net.get("dns"))):
        q = _dict(q)
        c.add("domain", q.get("request"), f"network.dns[{i}].request")
        for j, a in enumerate(_list(q.get("answers"))):
            a = _dict(a)
            atype = str(a.get("type", "")).upper()
            if atype in ("A", "AAAA"):
                c.add("ip", a.get("data"), f"network.dns[{i}].answers[{j}].data")
            elif atype == "CNAME":
                c.add("domain", a.get("data"), f"network.dns[{i}].answers[{j}].data")

    for i, r in enumerate(_list(net.get("http"))):
        r = _dict(r)
        c.add("url", r.get("uri"), f"network.http[{i}].uri")
        c.add("host", r.get("host"), f"network.http[{i}].host")

    for i, f in enumerate(_list(report.get("dropped"))):
        f = _dict(f)
        for h in HASH_FIELDS:
            c.add(h, f.get(h), f"dropped[{i}].{h}")

    sample = target.get("sha256")
    return ExtractionResult(
        report_file=report_file,
        sample_sha256=str(sample).lower() if sample else None,
        candidates=sorted(c.found.values(), key=lambda x: (x.type, x.value)),
        skipped=c.skipped,
    )


# ---------------------------------------------------------------- I/O + CLI
def load_report(path: Path) -> dict:
    size_mb = path.stat().st_size / 1_000_000
    if size_mb > MAX_REPORT_MB:
        raise ValueError(f"{path.name} is {size_mb:.0f} MB (limit {MAX_REPORT_MB} MB)")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return data


def _print_table(res: ExtractionResult) -> None:
    from rich.console import Console
    from rich.table import Table

    t = Table(title=f"{res.report_file}  ({len(res.candidates)} candidates)")
    for col in ("type", "value", "seen", "first source"):
        t.add_column(col)
    for cand in res.candidates:
        t.add_row(cand.type, cand.value[:70], str(len(cand.sources)), cand.sources[0])
    Console().print(t)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Extract IoC candidates from CAPEv2 reports")
    ap.add_argument("path", type=Path, help="a report .json or a folder of them")
    ap.add_argument("--save", action="store_true", help=f"write results to {OUT_DIR}")
    ap.add_argument("--quiet", action="store_true", help="summary lines only")
    args = ap.parse_args(argv)

    files = sorted(args.path.glob("*.json")) if args.path.is_dir() else [args.path]
    if not files:
        print(f"No .json files at {args.path}")
        return 1

    for f in files:
        try:
            res = extract(load_report(f), f.name)
        except (ValueError, OSError) as e:
            print(f"SKIP {f.name}: {e}")
            continue
        if not args.quiet and len(files) == 1:
            _print_table(res)
        print(f"{f.name}: {res.counts()}  skipped={len(res.skipped)}")
        if args.save:
            OUT_DIR.mkdir(parents=True, exist_ok=True)
            out = OUT_DIR / f"{f.stem}.candidates.json"
            out.write_text(res.model_dump_json(indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
