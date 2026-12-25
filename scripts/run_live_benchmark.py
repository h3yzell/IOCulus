"""Run the full multi-provider IOCulus benchmark (Baselines A/B + 12 LLMs) with ground truth & cost."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from rich.console import Console

from ioculus.cli import run_report
from scripts.compare_models import (
    _positive_int,
    _summarise_model,
    print_summary_table,
    run_comparison,
)

BENCHMARK_REPORTS = [
    Path("data") / "sample_qakbot.json",
    Path("data") / "sample_emotet_stress.json",
]

CLOUD_MODELS = [
    "deepseek-flash",
    "deepseek-v4-pro",
    "gpt-4o-mini",
    "gpt-4.1-mini",
    "gpt-5.4-nano",
    "gpt-5.4-mini",
    "gpt-5.4",
    "claude-haiku-5-5",
    "claude-haiku-4-5-20251001",
    "claude-sonnet-5-5",
    "claude-opus-5-5",
]

COLAB_MODELS = ["qwen4-35b-a3b"]

GROUND_TRUTH: dict[tuple[str, str, str], str] = {
    # sample_qakbot.json (13)
    ("sample_qakbot.json", "domain", "c2-update-node.biz"): "malicious",
    ("sample_qakbot.json", "domain", "www.ip-adress.com"): "uncertain",
    ("sample_qakbot.json", "domain", "x1.c.lencr.org"): "benign",
    ("sample_qakbot.json", "ip", "1.1.1.1"): "benign",
    ("sample_qakbot.json", "ip", "104.26.10.233"): "uncertain",
    ("sample_qakbot.json", "ip", "185.220.101.5"): "malicious",
    ("sample_qakbot.json", "ip", "23.215.104.88"): "benign",
    ("sample_qakbot.json", "ip", "93.184.216.34"): "malicious",
    ("sample_qakbot.json", "sha256", "29f25586761fac6f8fb3c2f7aea77cf5b0a8326c804ad621573d619904f7e8b5"): "malicious",
    ("sample_qakbot.json", "sha256", "b1c2d3e4f5a60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"): "malicious",
    ("sample_qakbot.json", "url", "http://c2-update-node.biz/t5/gate.php?id=991"): "malicious",
    ("sample_qakbot.json", "url", "http://www.ip-adress.com/"): "uncertain",
    ("sample_qakbot.json", "url", "http://x1.c.lencr.org/"): "benign",
    # sample_emotet_stress.json (13)
    ("sample_emotet_stress.json", "domain", "crl.microsoft.com"): "benign",
    ("sample_emotet_stress.json", "domain", "icanhazip.com"): "uncertain",
    ("sample_emotet_stress.json", "ip", "104.16.185.241"): "uncertain",
    ("sample_emotet_stress.json", "ip", "185.141.63.120"): "malicious",
    ("sample_emotet_stress.json", "ip", "195.123.221.44"): "malicious",
    ("sample_emotet_stress.json", "ip", "23.45.67.89"): "benign",
    ("sample_emotet_stress.json", "ip", "45.142.214.99"): "malicious",
    ("sample_emotet_stress.json", "ip", "8.8.8.8"): "benign",
    ("sample_emotet_stress.json", "sha256", "5d57ea583cd17d0be4371a87e133200cc1959140fec88ec00fdc70efa40eeabc"): "malicious",
    ("sample_emotet_stress.json", "sha256", "c9d8e7f6a5b40312213456789abcdef0123456789abcdef0123456789abcdef1"): "malicious",
    ("sample_emotet_stress.json", "url", "http://185.141.63.120:8080/wp-admin/includes/update.php"): "malicious",
    ("sample_emotet_stress.json", "url", "http://crl.microsoft.com/pki/mscorp/crl/mswww(6).crl"): "benign",
    ("sample_emotet_stress.json", "url", "http://icanhazip.com/"): "uncertain",
}


def run_baselines(out_dir: Path) -> list[dict[str, Any]]:
    """Run deterministic Baselines A and B on the benchmark corpus."""
    summaries = []
    for method in ("A", "B"):
        method_out = out_dir / f"baseline_{method.lower()}"
        preds_by_key = {}
        t0 = time.perf_counter()
        for rf in BENCHMARK_REPORTS:
            _, preds, _, _ = run_report(rf, method=method, out_dir=method_out, quiet=True)
            for p in preds:
                preds_by_key[(rf.name, p.type, p.value)] = p
        elapsed = time.perf_counter() - t0
        summary = _summarise_model(
            model=f"baseline-{method.lower()}",
            preds_by_key=preds_by_key,
            baseline_preds=preds_by_key,
            num_reports=len(BENCHMARK_REPORTS),
            elapsed_seconds=elapsed,
            ground_truth=GROUND_TRUTH,
        )
        summary["provider"] = "deterministic"
        summaries.append(summary)
    return summaries


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", choices=("baselines", "cloud", "colab", "all"), default="all")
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
        help="enable in-process LRU response cache during benchmark (disabled by default)",
    )
    ap.add_argument("--out-dir", type=Path, default=Path("data") / "processed" / "comparisons")
    ap.add_argument("--run-name", default="live_benchmark_2026_12")
    args = ap.parse_args()

    run_root = args.out_dir / args.run_name
    run_root.mkdir(parents=True, exist_ok=True)
    console = Console()

    if args.phase in ("baselines", "all"):
        b_summaries = run_baselines(run_root)
        (run_root / "baselines_summary.json").write_text(
            json.dumps(b_summaries, indent=2), encoding="utf-8"
        )
        print_summary_table(b_summaries, console=console)

    if args.phase in ("cloud", "all"):
        _, c_summaries = run_comparison(
            report_files=BENCHMARK_REPORTS,
            models=CLOUD_MODELS,
            out_dir=run_root,
            run_name="cloud",
            ground_truth=GROUND_TRUTH,
            batch_size=args.batch_size,
            use_cache=args.use_cache,
        )
        print_summary_table(c_summaries, console=console)

    if args.phase in ("colab", "all"):
        _, q_summaries = run_comparison(
            report_files=BENCHMARK_REPORTS,
            models=COLAB_MODELS,
            out_dir=run_root,
            run_name="colab",
            ground_truth=GROUND_TRUTH,
            batch_size=args.batch_size,
            use_cache=args.use_cache,
        )
        print_summary_table(q_summaries, console=console)

    return 0


if __name__ == "__main__":
    sys.exit(main())
