"""Deterministic baselines.

Baseline A: every valid candidate is predicted malicious (no filtering).

Usage:
    python -m ioculus.baselines a data\\processed\\candidates
"""
import argparse
import sys
from pathlib import Path

from .models import ExtractionResult, Prediction

OUT_ROOT = Path("data") / "processed" / "predictions"


def baseline_a(result: ExtractionResult) -> list[Prediction]:
    return [
        Prediction(type=c.type, value=c.value, label="malicious", method="A",
                   reason="Baseline A: every valid candidate is treated as malicious")
        for c in result.candidates
    ]


METHODS = {"a": baseline_a}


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