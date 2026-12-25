"""Unified command-line interface joining all IOCulus pipeline stages.

Pipeline:
    CAPEv2 JSON report
      -> 1. Deterministic Parser (`ioculus.parser.extract`)
      -> 2. Classification: Baseline A (`--method A`), Baseline B (`--method B`)
            or the LLM classifier (`--method C`)
      -> 3. Evidence Verifier (`ioculus.verifier.verify_predictions`, for Method C)
      -> 4. Audit JSON output + STIX 2.1 bundle export (`ioculus.stix_export.build_bundle`)

Usage:
    python -m ioculus run data\\raw\\dev\\qakbot_29f25586761f.json --mock
    python -m ioculus run data\\raw\\dev\\qakbot_29f25586761f.json
    python -m ioculus run data\\raw\\dev --method C
    python -m ioculus run data\\raw\\dev --method B
"""
import argparse
import sys
from pathlib import Path

from .baselines import baseline_a, baseline_b
from .classifier import DEFAULT_MODEL, DEFAULT_TEMPERATURE, LlmCaller, classify_report
from .models import ExtractionResult, Prediction
from .parser import extract, load_report
from .stix_export import build_bundle

DEFAULT_OUT_DIR = Path("data") / "processed"


def _positive_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as err:
        raise argparse.ArgumentTypeError(f"invalid int value: {raw!r}") from err
    if val < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return val


def _print_predictions_table(
    report_file: str,
    method: str,
    preds: list[Prediction],
) -> None:
    from rich.console import Console
    from rich.table import Table

    t = Table(title=f"{report_file} — Method {method} ({len(preds)} candidates)")
    for col in ("type", "value", "label", "verified", "citations", "rationale"):
        t.add_column(col)
    for p in preds:
        ver_str = "-" if p.verified is None else ("yes" if p.verified else "NO (downgraded)")
        t.add_row(
            p.type,
            p.value[:48],
            p.label,
            ver_str,
            str(len(p.evidence)),
            (p.reason or "")[:60],
        )
    Console().print(t)


def run_report(
    report_path: Path,
    method: str = "C",
    out_dir: Path = DEFAULT_OUT_DIR,
    model: str | None = None,
    temperature: float = DEFAULT_TEMPERATURE,
    mock: bool = False,
    caller: LlmCaller | None = None,
    quiet: bool = False,
    batch_size: int | None = None,
    use_cache: bool | None = None,
) -> tuple[ExtractionResult, list[Prediction], Path, Path]:
    """Run the full IOCulus pipeline on one report and save audit + STIX outputs.

    Returns (extraction_result, predictions, audit_json_path, stix_bundle_path).
    """
    method_up = method.upper()
    report = load_report(report_path)
    stem = report_path.stem

    # 1. Deterministic candidate extraction
    extraction = extract(report, report_path.name)
    cand_dir = out_dir / "candidates"
    cand_dir.mkdir(parents=True, exist_ok=True)
    cand_file = cand_dir / f"{stem}.candidates.json"
    cand_file.write_text(extraction.model_dump_json(indent=2), encoding="utf-8")

    # 2 & 3. Classification + Evidence Verification
    if method_up == "A":
        preds = baseline_a(extraction)
    elif method_up == "B":
        preds = baseline_b(extraction)
    elif method_up == "C":
        run_log = out_dir / "runs" / "run_log.jsonl"
        preds = classify_report(
            report,
            extraction=extraction,
            report_file=report_path.name,
            model=model,
            temperature=temperature,
            caller=caller,
            mock=mock,
            log_run=True,
            log_path=run_log,
            batch_size=batch_size,
            use_cache=use_cache,
        )
    else:
        raise ValueError(f"Unsupported method {method!r} (expected 'A', 'B' or 'C')")

    pred_dir = out_dir / "predictions" / method_up
    pred_dir.mkdir(parents=True, exist_ok=True)
    audit_file = pred_dir / f"{stem}.json"
    audit_file.write_text(
        "[\n" + ",\n".join(p.model_dump_json() for p in preds) + "\n]",
        encoding="utf-8",
    )

    # 4. STIX 2.1 export (only verified malicious predictions are exported)
    bundle = build_bundle(preds, extraction)
    stix_dir = out_dir / "stix" / method_up
    stix_dir.mkdir(parents=True, exist_ok=True)
    stix_file = stix_dir / f"{stem}.stix.json"
    stix_file.write_text(bundle.serialize(pretty=True), encoding="utf-8")

    if not quiet:
        _print_predictions_table(report_path.name, method_up, preds)

    n_ind = sum(1 for o in bundle.objects if o.type == "indicator")
    print(
        f"{report_path.name} [{method_up}]: {len(extraction.candidates)} candidates -> "
        f"{n_ind} STIX indicators | audit: {audit_file} | stix: {stix_file}"
    )
    return extraction, preds, audit_file, stix_file


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="ioculus",
        description="IOCulus: AI-Powered IoC Extraction from CAPEv2 Malware Sandbox Reports",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="run the end-to-end pipeline on a report or folder")
    run_p.add_argument("path", type=Path, help="a CAPEv2 report .json or a folder of reports")
    run_p.add_argument(
        "--method",
        choices=("A", "B", "C", "a", "b", "c"),
        default="C",
        help="classification method: C (LLM + verifier, default), A (Baseline A) "
             "or B (Baseline B: fixed rules + MISP warning lists)",
    )
    run_p.add_argument("--model", default=None, help=f"LLM model name (default: {DEFAULT_MODEL})")
    run_p.add_argument("--temperature", type=float, default=DEFAULT_TEMPERATURE)
    run_p.add_argument(
        "--batch-size",
        type=_positive_int,
        default=None,
        help="candidates per LLM request (defaults to IOCULUS_LLM_BATCH_SIZE / provider batch size; pass 1 for v1 single-candidate mode)",
    )
    run_p.add_argument(
        "--cache",
        dest="use_cache",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="enable or disable the in-process LLM response cache (defaults to IOCULUS_LLM_CACHE / enabled)",
    )
    run_p.add_argument("--mock", action="store_true", help="run offline deterministic mock LLM")
    run_p.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"output root folder (default: {DEFAULT_OUT_DIR})",
    )
    run_p.add_argument("--quiet", action="store_true", help="suppress rich per-report table")

    args = ap.parse_args(argv)

    files = sorted(args.path.glob("*.json")) if args.path.is_dir() else [args.path]
    if not files or not all(f.is_file() for f in files):
        print(f"No valid .json report files found at {args.path}")
        return 1

    quiet_table = args.quiet or len(files) > 1
    processed = 0
    for f in files:
        try:
            run_report(
                f,
                method=args.method,
                out_dir=args.out_dir,
                model=args.model,
                temperature=args.temperature,
                mock=args.mock,
                quiet=quiet_table,
                batch_size=args.batch_size,
                use_cache=args.use_cache,
            )
            processed += 1
        except (ValueError, OSError, RuntimeError) as err:
            print(f"ERROR {f.name}: {err}")
            return 1

    print(f"Done: {processed} report(s) processed end-to-end.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
