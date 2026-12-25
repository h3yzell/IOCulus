"""Stage and run multi-model comparison benchmarks for Method C.

Runs the identical candidate set across multiple LLM models, isolates each
model's audit JSON and STIX 2.1 outputs under `data/processed/comparisons/`,
and writes aggregate + per-candidate comparison tables (`summary.json`,
`summary.csv`, `comparison.csv`).

Usage:
    # Check which provider API keys are currently configured in .env
    python scripts/compare_models.py --check-keys

    # Dry-run the full comparison pipeline offline with deterministic mock responses
    python scripts/compare_models.py data/sample_qakbot.json --mock

    # Live comparison across multiple models on dev reports
    python scripts/compare_models.py data/raw/dev --models deepseek-chat,gpt-4o-mini,claude-3-5-haiku-latest,gemini-2.5-flash
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked as `python scripts/compare_models.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from rich.console import Console
from rich.table import Table

from ioculus.classifier import (
    DEFAULT_TEMPERATURE,
    LlmCaller,
    _cache_enabled,
    _resolve_batch_size,
    check_provider_key,
    detect_provider,
)
from ioculus.cli import run_report
from ioculus.models import Prediction
from ioculus.stix_export import exportable

DEFAULT_MODELS = [
    "deepseek-flash",
    "claude-haiku-5-5",
    "gpt-5.4-mini",
    "qwen4-35b-a3b",
]
DEFAULT_COMPARE_DIR = Path("data") / "processed" / "comparisons"
DEFAULT_REPORT_PATH = Path("data") / "sample_qakbot.json"

# Standard on-demand rates in USD per 1M tokens (or gpu_hourly_usd for self-hosted Colab).
# DeepSeek rates reflect off-peak standard pricing (peak is 2x); Anthropic/OpenAI are standard on-demand.
MODEL_PRICING_USD_PER_1M: dict[str, dict[str, float]] = {
    "deepseek-flash": {"input": 0.15, "cached_input": 0.003, "output": 0.60},
    "deepseek-v4-pro": {"input": 0.66, "cached_input": 0.022, "output": 1.98},
    "deepseek-chat": {"input": 0.15, "cached_input": 0.003, "output": 0.60},
    "gpt-4o-mini": {"input": 0.15, "cached_input": 0.075, "output": 0.60},
    "gpt-4.1-mini": {"input": 0.40, "cached_input": 0.10, "output": 1.60},
    "gpt-5.4-nano": {"input": 0.20, "cached_input": 0.02, "output": 1.25},
    "gpt-5.4-mini": {"input": 0.75, "cached_input": 0.075, "output": 4.50},
    "gpt-5.4": {"input": 2.50, "cached_input": 0.25, "output": 15.00},
    "claude-haiku-5-5": {"input": 0.10, "cached_input": 0.01, "output": 0.50},
    "claude-haiku-4-5-20251001": {"input": 1.00, "cached_input": 0.10, "output": 5.00},
    "claude-3-5-haiku-latest": {"input": 0.80, "cached_input": 0.08, "output": 4.00},
    "claude-sonnet-5-5": {"input": 2.00, "cached_input": 0.10, "output": 10.00},
    "claude-opus-5-5": {"input": 4.00, "cached_input": 0.20, "output": 20.00},
    "gemini-2.5-flash": {"input": 0.30, "cached_input": 0.03, "output": 2.50},
    "qwen4-35b-a3b": {"input": 0.0, "cached_input": 0.0, "output": 0.0, "gpu_hourly_usd": 0.11},
}


def estimate_model_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cached_input_tokens: int = 0,
    elapsed_seconds: float = 0.0,
) -> float:
    """Estimate USD cost for a model run using token pricing or Colab GPU hourly rate."""
    key = model.strip()
    pricing = MODEL_PRICING_USD_PER_1M.get(key) or next(
        (v for k, v in MODEL_PRICING_USD_PER_1M.items() if k in key.lower()),
        None,
    )
    if not pricing:
        return 0.0
    if pricing.get("gpu_hourly_usd"):
        return round((elapsed_seconds / 3600.0) * pricing["gpu_hourly_usd"], 6)
    uncached_in = max(0, input_tokens - cached_input_tokens)
    cost = (
        (uncached_in / 1_000_000.0) * pricing["input"]
        + (cached_input_tokens / 1_000_000.0) * pricing["cached_input"]
        + (output_tokens / 1_000_000.0) * pricing["output"]
    )
    return round(cost, 6)


def _positive_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as err:
        raise argparse.ArgumentTypeError(f"invalid int value: {raw!r}") from err
    if val < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return val


def _parse_models_arg(raw_models: list[str] | None) -> list[str]:
    """Flatten comma-separated and space-separated model arguments, preserving order."""
    if not raw_models:
        return list(DEFAULT_MODELS)
    seen: set[str] = set()
    parsed: list[str] = []
    for item in raw_models:
        for part in item.split(","):
            name = part.strip()
            if name and name not in seen:
                seen.add(name)
                parsed.append(name)
    return parsed or list(DEFAULT_MODELS)


def _model_slug(model: str) -> str:
    """Convert a model ID into a safe filesystem directory name."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model.strip()).strip("_") or "model"


def _unique_model_slugs(models: list[str]) -> dict[str, str]:
    """Map each model name to a collision-free filesystem slug."""
    used: dict[str, int] = {}
    slugs: dict[str, str] = {}
    for m in models:
        base = _model_slug(m)
        count = used.get(base, 0) + 1
        used[base] = count
        slugs[m] = base if count == 1 else f"{base}_{count}"
    return slugs


def _collect_report_files(path: Path) -> list[Path]:
    """Resolve a single `.json` report or a directory of `.json` reports."""
    if path.is_dir():
        return sorted(p for p in path.glob("*.json") if p.is_file())
    if path.is_file():
        return [path]
    return []


def print_key_status(models: list[str], console: Console | None = None) -> bool:
    """Print API key readiness for each model and return True if all are configured."""
    out = console or Console()
    table = Table(title="Model Provider API Key Readiness")
    table.add_column("Model")
    table.add_column("Provider")
    table.add_column("Env Variable")
    table.add_column("Status")

    all_ready = True
    for model in models:
        provider, env_var, ok = check_provider_key(model)
        if not ok:
            all_ready = False
        status = "[green]READY[/green]" if ok else "[red]MISSING[/red]"
        table.add_row(model, provider, env_var, status)

    out.print(table)
    return all_ready


def _ground_truth_metrics(
    preds_by_key: dict[tuple[str, str, str], Prediction],
    ground_truth: dict[tuple[str, str, str], str],
) -> dict[str, float]:
    """Compute overall accuracy and malicious-class precision/recall/F1."""
    evaluated = [k for k in preds_by_key if k in ground_truth]
    correct = sum(1 for k in evaluated if preds_by_key[k].label == ground_truth[k])
    tp = sum(1 for k in evaluated if preds_by_key[k].label == "malicious" and ground_truth[k] == "malicious")
    fp = sum(1 for k in evaluated if preds_by_key[k].label == "malicious" and ground_truth[k] != "malicious")
    fn = sum(1 for k in evaluated if preds_by_key[k].label != "malicious" and ground_truth[k] == "malicious")
    mal_prec = round((tp / (tp + fp)) * 100, 1) if (tp + fp) else 0.0
    mal_rec = round((tp / (tp + fn)) * 100, 1) if (tp + fn) else 0.0
    mal_f1 = round((2 * mal_prec * mal_rec) / (mal_prec + mal_rec), 1) if (mal_prec + mal_rec) else 0.0
    return {
        "accuracy_pct": round((correct / len(evaluated)) * 100, 1) if evaluated else 0.0,
        "malicious_precision_pct": mal_prec,
        "malicious_recall_pct": mal_rec,
        "malicious_f1_pct": mal_f1,
    }


def _summarise_model(
    model: str,
    preds_by_key: dict[tuple[str, str, str], Prediction],
    baseline_preds: dict[tuple[str, str, str], Prediction],
    num_reports: int,
    elapsed_seconds: float,
    ground_truth: dict[tuple[str, str, str], str] | None = None,
    batch_size: int | None = None,
) -> dict[str, Any]:
    """Compute aggregate performance, verification, and cost metrics for one model."""
    preds = list(preds_by_key.values())
    total = len(preds)
    counts = {"malicious": 0, "benign": 0, "uncertain": 0}
    verified_true = 0
    verified_false = 0
    errors = 0
    stix_exported = 0
    input_tokens = 0
    output_tokens = 0
    cached_input_tokens = 0

    for p in preds:
        counts[p.label] = counts.get(p.label, 0) + 1
        if p.verified is True:
            verified_true += 1
        elif p.verified is False:
            verified_false += 1
        if any(n.startswith("classifier error:") for n in p.verification_notes):
            errors += 1
        if exportable(p):
            stix_exported += 1
        input_tokens += p.input_tokens or 0
        output_tokens += p.output_tokens or 0
        cached_input_tokens += p.cached_input_tokens or 0

    agreed = sum(
        1
        for k, p in preds_by_key.items()
        if k in baseline_preds and baseline_preds[k].label == p.label
    )
    agreement_pct = round((agreed / total) * 100, 1) if total else 0.0
    verify_rate = round((verified_true / total) * 100, 1) if total else 0.0
    sec_per_cand = round(elapsed_seconds / total, 3) if total else 0.0
    est_cost = estimate_model_cost(
        model=model,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_input_tokens=cached_input_tokens,
        elapsed_seconds=elapsed_seconds,
    )
    cost_per_report = est_cost / num_reports if num_reports else 0.0

    prompt_version = ",".join(sorted({p.prompt_version for p in preds if p.prompt_version}))
    summary: dict[str, Any] = {
        "model": model,
        "provider": detect_provider(model),
        "prompt_version": prompt_version,
        "batch_size": batch_size,
        "reports": num_reports,
        "candidates": total,
        "malicious": counts["malicious"],
        "benign": counts["benign"],
        "uncertain": counts["uncertain"],
        "verified_true": verified_true,
        "verified_false": verified_false,
        "verify_rate_pct": verify_rate,
        "errors": errors,
        "stix_exported": stix_exported,
        "agreement_vs_first_pct": agreement_pct,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "sec_per_candidate": sec_per_cand,
        "input_tokens": input_tokens,
        "cached_input_tokens": cached_input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        "est_cost_usd": est_cost,
        "cost_per_1k_reports_usd": round(cost_per_report * 1000.0, 2),
        "cost_per_10k_reports_usd": round(cost_per_report * 10000.0, 2),
    }
    if ground_truth:
        summary.update(_ground_truth_metrics(preds_by_key, ground_truth))
    return summary


def _write_comparison_csv(
    csv_path: Path,
    models: list[str],
    slugs: dict[str, str],
    all_keys: list[tuple[str, str, str]],
    preds_by_model: dict[str, dict[tuple[str, str, str], Prediction]],
) -> None:
    """Write a per-candidate side-by-side comparison matrix to CSV."""
    fieldnames = ["report_file", "type", "value", "agree_all"]
    for m in models:
        s = slugs[m]
        fieldnames.extend([f"{s}__label", f"{s}__verified", f"{s}__evidence_count"])

    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for key in all_keys:
            report_file, ioc_type, value = key
            labels = {
                preds_by_model[m][key].label
                for m in models
                if key in preds_by_model[m]
            }
            row: dict[str, Any] = {
                "report_file": report_file,
                "type": ioc_type,
                "value": value,
                "agree_all": len(labels) == 1,
            }
            for m in models:
                s = slugs[m]
                pred = preds_by_model[m].get(key)
                row[f"{s}__label"] = pred.label if pred else ""
                row[f"{s}__verified"] = pred.verified if pred else ""
                row[f"{s}__evidence_count"] = len(pred.evidence) if pred else 0
            writer.writerow(row)


def _write_summary_csv(csv_path: Path, summaries: list[dict[str, Any]]) -> None:
    """Write aggregate per-model metrics to CSV."""
    if not summaries:
        return
    fieldnames = list(summaries[0].keys())
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(summaries)


def run_comparison(
    report_files: list[Path],
    models: list[str],
    out_dir: Path = DEFAULT_COMPARE_DIR,
    run_name: str | None = None,
    temperature: float = DEFAULT_TEMPERATURE,
    mock: bool = False,
    caller: LlmCaller | None = None,
    ground_truth: dict[tuple[str, str, str], str] | None = None,
    batch_size: int | None = None,
    use_cache: bool = False,
) -> tuple[Path, list[dict[str, Any]]]:
    """Run Method C across `models` on `report_files` and save comparison artifacts."""
    if batch_size is not None and batch_size < 1:
        raise ValueError(f"batch_size must be >= 1, got {batch_size}")
    stamp = run_name or datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    run_dir = out_dir / stamp
    run_dir.mkdir(parents=True, exist_ok=True)

    slugs = _unique_model_slugs(models)
    preds_by_model: dict[str, dict[tuple[str, str, str], Prediction]] = {}
    elapsed_by_model: dict[str, float] = {}
    ordered_keys: list[tuple[str, str, str]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for model in models:
        model_out = run_dir / slugs[model]
        model_preds: dict[tuple[str, str, str], Prediction] = {}
        t0 = time.perf_counter()
        for rf in report_files:
            _, preds, _, _ = run_report(
                rf,
                method="C",
                out_dir=model_out,
                model=model,
                temperature=temperature,
                mock=mock,
                caller=caller,
                quiet=True,
                batch_size=batch_size,
                use_cache=use_cache,
            )
            for p in preds:
                key = (rf.name, p.type, p.value)
                model_preds[key] = p
                if key not in seen_keys:
                    seen_keys.add(key)
                    ordered_keys.append(key)
        elapsed_by_model[model] = time.perf_counter() - t0
        preds_by_model[model] = model_preds

    baseline_preds = preds_by_model[models[0]] if models else {}
    summaries = [
        _summarise_model(
            model=m,
            preds_by_key=preds_by_model[m],
            baseline_preds=baseline_preds,
            num_reports=len(report_files),
            elapsed_seconds=elapsed_by_model[m],
            ground_truth=ground_truth,
            batch_size=_resolve_batch_size(m, mock, caller, batch_size),
        )
        for m in models
    ]

    effective_use_cache = _cache_enabled(mock, caller, use_cache)
    prompt_versions = sorted(
        {pv for s in summaries for pv in s["prompt_version"].split(",") if pv}
    )
    summary_payload = {
        "timestamp": datetime.now(UTC).isoformat(),
        "run_dir": str(run_dir),
        "mock": mock,
        "temperature": temperature,
        "batch_size": batch_size,
        "use_cache": effective_use_cache,
        "prompt_versions": prompt_versions,
        "reports": [str(f) for f in report_files],
        "models": summaries,
    }
    (run_dir / "summary.json").write_text(
        json.dumps(summary_payload, indent=2),
        encoding="utf-8",
    )
    _write_summary_csv(run_dir / "summary.csv", summaries)
    _write_comparison_csv(run_dir / "comparison.csv", models, slugs, ordered_keys, preds_by_model)

    return run_dir, summaries


def print_summary_table(summaries: list[dict[str, Any]], console: Console | None = None) -> None:
    """Display the model comparison summary table."""
    out = console or Console()
    table = Table(title="IOCulus Multi-Model Comparison Summary")
    for col in (
        "Model",
        "Provider",
        "Cands",
        "Mal",
        "Ben",
        "Unc",
        "Verified",
        "Errors",
        "STIX",
        "Agree",
        "Time (s)",
        "Tokens",
        "Cost ($)",
        "$/1k Rpts",
    ):
        table.add_column(col)

    for s in summaries:
        table.add_row(
            s["model"],
            s["provider"],
            str(s["candidates"]),
            str(s["malicious"]),
            str(s["benign"]),
            str(s["uncertain"]),
            f"{s['verified_true']}/{s['candidates']} ({s['verify_rate_pct']}%)",
            str(s["errors"]),
            str(s["stix_exported"]),
            f"{s['agreement_vs_first_pct']}%",
            str(s["elapsed_seconds"]),
            str(s.get("total_tokens", 0)),
            f"${s.get('est_cost_usd', 0.0):.5f}",
            f"${s.get('cost_per_1k_reports_usd', 0.0):.2f}",
        )
    out.print(table)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Stage and run multi-model comparisons for IOCulus")
    ap.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help=f"report .json file or folder of reports (default: {DEFAULT_REPORT_PATH})",
    )
    ap.add_argument(
        "--models",
        action="append",
        help="comma-separated or repeated model names (default: deepseek-flash,claude-haiku-5-5,gpt-5.4-mini,qwen4-35b-a3b)",
    )
    ap.add_argument("--temperature", type=float, default=DEFAULT_TEMPERATURE)
    ap.add_argument(
        "--batch-size",
        type=_positive_int,
        default=None,
        help="candidates per LLM request; defaults to provider batch size, pass 1 for historical v1 mode",
    )
    ap.add_argument(
        "--use-cache",
        action="store_true",
        default=False,
        help="enable in-process LRU response cache during comparison (disabled by default)",
    )
    ap.add_argument("--mock", action="store_true", help="run offline deterministic mock caller")
    ap.add_argument(
        "--check-keys",
        action="store_true",
        help="check which provider API keys are configured in .env and exit",
    )
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_COMPARE_DIR)
    ap.add_argument("--run-name", default=None, help="optional subfolder name under --out-dir")
    args = ap.parse_args(argv)

    models = _parse_models_arg(args.models)
    console = Console()

    if args.check_keys:
        ready = print_key_status(models, console=console)
        return 0 if ready else 1

    report_files = _collect_report_files(args.path)
    if not report_files:
        console.print(f"[red]No .json report files found at {args.path}[/red]")
        return 1

    if not args.mock:
        ready = print_key_status(models, console=console)
        if not ready:
            console.print(
                "[red]Missing API key(s) for live comparison. Add them to .env or run with --mock.[/red]"
            )
            return 1

    try:
        run_dir, summaries = run_comparison(
            report_files=report_files,
            models=models,
            out_dir=args.out_dir,
            run_name=args.run_name,
            temperature=args.temperature,
            mock=args.mock,
            batch_size=args.batch_size,
            use_cache=args.use_cache,
        )
    except (ValueError, OSError, RuntimeError) as err:
        console.print(f"[red]ERROR: {err}[/red]")
        return 1
    print_summary_table(summaries, console=console)
    console.print(f"Saved comparison outputs to {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
