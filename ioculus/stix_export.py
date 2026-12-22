"""Export malicious predictions as a STIX 2.1 bundle.

Only predictions labelled "malicious" are exported, and never ones that failed
evidence verification (verified is False). Benign and uncertain results stay in
the audit output, not in STIX. Each Indicator gets a Note recording where it
came from (report, sample hash, method, JSON source paths).

Usage:
    python -m ioculus.stix_export A          # uses data\\processed\\predictions\\A
"""
import argparse
import json
import sys
from pathlib import Path

import stix2
from stix2patterns.validator import validate

from .models import ExtractionResult, Prediction

PROCESSED = Path("data") / "processed"
STIX_HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}

IOCULUS = stix2.Identity(
    id="identity--5f0c9c39-6a4e-4a8a-9d55-2b1f6f2d1c01",   # fixed so every bundle shares it
    name="IOCulus prototype",
    identity_class="system",
    created="2026-11-18T00:00:00.000Z",
    modified="2026-11-18T00:00:00.000Z",
)


def _quote(v: str) -> str:
    """Escape a value for use inside a STIX pattern string literal."""
    return v.replace("\\", "\\\\").replace("'", "\\'")


def stix_pattern(ioc_type: str, value: str) -> str:
    v = _quote(value)
    if ioc_type == "ip":
        kind = "ipv6-addr" if ":" in value else "ipv4-addr"
        return f"[{kind}:value = '{v}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{v}']"
    if ioc_type == "url":
        return f"[url:value = '{v}']"
    if ioc_type in STIX_HASH_NAMES:
        return f"[file:hashes.'{STIX_HASH_NAMES[ioc_type]}' = '{v}']"
    raise ValueError(f"unsupported type {ioc_type!r}")


def exportable(p: Prediction) -> bool:
    return p.label == "malicious" and p.verified is not False


def build_bundle(preds: list[Prediction], result: ExtractionResult) -> stix2.Bundle:
    sources = {(c.type, c.value): c.sources for c in result.candidates}
    objects: list = [IOCULUS]
    for p in preds:
        if not exportable(p):
            continue
        pattern = stix_pattern(p.type, p.value)
        errors = validate(pattern, ret_errs=True, stix_version="2.1")[1]
        if errors:
            raise ValueError(f"invalid STIX pattern {pattern!r}: {errors}")
        ind = stix2.Indicator(
            name=f"{p.type}: {p.value}",
            pattern=pattern,
            pattern_type="stix",
            indicator_types=["malicious-activity"],
            created_by_ref=IOCULUS.id,
            description=p.reason or None,
        )
        provenance = {
            "report_file": result.report_file,
            "sample_sha256": result.sample_sha256,
            "method": p.method,
            "verified": p.verified,
            "source_paths": sources.get((p.type, p.value), []),
        }
        note = stix2.Note(
            abstract="IOCulus provenance",
            content=json.dumps(provenance, indent=2),
            object_refs=[ind.id],
            created_by_ref=IOCULUS.id,
        )
        objects += [ind, note]
    return stix2.Bundle(objects=objects)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Export predictions to STIX 2.1")
    ap.add_argument("method", help="prediction folder name, e.g. A, B or C")
    args = ap.parse_args(argv)

    pred_dir = PROCESSED / "predictions" / args.method
    out_dir = PROCESSED / "stix" / args.method
    files = sorted(pred_dir.glob("*.json"))
    if not files:
        print(f"No predictions in {pred_dir}")
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)

    for f in files:
        cand_file = PROCESSED / "candidates" / f"{f.stem}.candidates.json"
        result = ExtractionResult.model_validate_json(cand_file.read_text(encoding="utf-8"))
        preds = [Prediction.model_validate(x) for x in json.loads(f.read_text(encoding="utf-8"))]
        bundle = build_bundle(preds, result)
        n = sum(1 for o in bundle.objects if o.type == "indicator")
        out = out_dir / f"{f.stem}.stix.json"
        out.write_text(bundle.serialize(pretty=True), encoding="utf-8")
        print(f"{f.stem}: {n} indicators -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
