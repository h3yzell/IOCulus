"""Unit tests for the multi-model comparison staging script."""
import csv
import json

from scripts.compare_models import (
    _parse_models_arg,
    estimate_model_cost,
    run_comparison,
)
from scripts.compare_models import main as compare_main
from tests.test_classifier import SAMPLE_REPORT


def test_parse_models_arg_flattens_and_deduplicates():
    assert _parse_models_arg(["deepseek-chat,gpt-4o-mini", "gpt-4o-mini,gemini-2.5-flash"]) == [
        "deepseek-chat",
        "gpt-4o-mini",
        "gemini-2.5-flash",
    ]


def test_run_comparison_mock_writes_isolated_outputs_and_matrices(tmp_path):
    report_path = tmp_path / "sample.json"
    report_path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")

    out_dir = tmp_path / "comparisons"
    models = ["deepseek-chat", "gpt-4o-mini", "gemini-2.5-flash"]

    run_dir, summaries = run_comparison(
        report_files=[report_path],
        models=models,
        out_dir=out_dir,
        run_name="test_run",
        mock=True,
    )

    assert run_dir == out_dir / "test_run"
    assert len(summaries) == 3
    for s in summaries:
        assert s["candidates"] == 6
        assert s["verified_true"] == 6
        assert s["agreement_vs_first_pct"] == 100.0

    # Per-model isolated directories exist
    for slug in ("deepseek-chat", "gpt-4o-mini", "gemini-2.5-flash"):
        assert (run_dir / slug / "predictions" / "C" / "sample.json").is_file()
        assert (run_dir / slug / "stix" / "C" / "sample.stix.json").is_file()

    # Summary JSON & CSV + per-candidate matrix CSV
    summary_json = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    assert len(summary_json["models"]) == 3

    with (run_dir / "comparison.csv").open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 6
    assert all(row["agree_all"] == "True" for row in rows)


def test_compare_cli_check_keys_and_mock(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-ds")

    assert compare_main(["--check-keys", "--models", "deepseek-chat"]) == 0
    assert compare_main(["--check-keys", "--models", "deepseek-chat,gpt-4o-mini"]) == 1

    report_path = tmp_path / "sample.json"
    report_path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    rc = compare_main([
        str(report_path),
        "--models",
        "deepseek-chat,gpt-4o-mini",
        "--mock",
        "--out-dir",
        str(tmp_path / "out"),
        "--run-name",
        "dry",
    ])
    assert rc == 0
    assert (tmp_path / "out" / "dry" / "summary.json").is_file()


def test_estimate_model_cost_and_ground_truth_scoring(tmp_path):
    # Token-based cost: 1M uncached input ($0.15) + 0 output
    assert estimate_model_cost("deepseek-flash", input_tokens=1_000_000, output_tokens=0) == 0.15
    # Cached input discount: 500k uncached ($0.075) + 500k cached ($0.0015) + 100k output ($0.06)
    assert estimate_model_cost(
        "deepseek-flash",
        input_tokens=1_000_000,
        output_tokens=100_000,
        cached_input_tokens=500_000,
    ) == 0.1365
    # Colab GPU time-based cost: 360s at $0.11/hr = $0.011
    assert estimate_model_cost("qwen4-35b-a3b", input_tokens=500, output_tokens=50, elapsed_seconds=360.0) == 0.011

    report_path = tmp_path / "sample.json"
    report_path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    gt = {
        ("sample.json", "domain", "evil-c2.com"): "malicious",
        ("sample.json", "ip", "93.184.216.34"): "malicious",
        ("sample.json", "url", "http://evil-c2.com/gate.php"): "malicious",
        ("sample.json", "sha256", "a" * 64): "malicious",
        ("sample.json", "domain", "x1.c.lencr.org"): "benign",
        ("sample.json", "domain", "www.ip-adress.com"): "uncertain",
    }
    _, summaries = run_comparison(
        report_files=[report_path],
        models=["deepseek-flash"],
        out_dir=tmp_path / "cmp",
        run_name="gt",
        mock=True,
        ground_truth=gt,
    )
    assert summaries[0]["accuracy_pct"] == 100.0
    assert summaries[0]["malicious_f1_pct"] == 100.0


def test_run_comparison_forwards_batch_and_cache_and_records_metadata(monkeypatch, tmp_path):
    from scripts import compare_models as cm

    report_path = tmp_path / "sample.json"
    report_path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")

    seen_kwargs: list[dict] = []
    real_run_report = cm.run_report

    def spy_run_report(*args, **kwargs):
        seen_kwargs.append(dict(kwargs))
        return real_run_report(*args, **kwargs)

    monkeypatch.setattr(cm, "run_report", spy_run_report)

    # Default run_comparison: batch_size=None, use_cache=False
    run_dir, summaries = run_comparison(
        report_files=[report_path],
        models=["deepseek-flash"],
        out_dir=tmp_path / "cmp",
        run_name="meta_default",
        mock=True,
    )
    assert seen_kwargs[0]["batch_size"] is None
    assert seen_kwargs[0]["use_cache"] is False
    summary_json = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary_json["batch_size"] is None
    assert summary_json["use_cache"] is False
    assert summary_json["prompt_versions"] == ["v1"]
    assert summaries[0]["prompt_version"] == "v1"
    assert summaries[0]["batch_size"] == 1

    with (run_dir / "summary.csv").open("r", encoding="utf-8") as fh:
        csv_rows = list(csv.DictReader(fh))
    assert csv_rows[0]["prompt_version"] == "v1"
    assert csv_rows[0]["batch_size"] == "1"

    # CLI flags --batch-size 1 and --use-cache are forwarded cleanly.
    seen_kwargs.clear()
    rc = compare_main([
        str(report_path),
        "--models",
        "deepseek-flash",
        "--mock",
        "--batch-size",
        "1",
        "--use-cache",
        "--out-dir",
        str(tmp_path / "cmp"),
        "--run-name",
        "meta_cli",
    ])
    assert rc == 0
    assert seen_kwargs[0]["batch_size"] == 1
    assert seen_kwargs[0]["use_cache"] is True
    cli_summary = json.loads((tmp_path / "cmp" / "meta_cli" / "summary.json").read_text(encoding="utf-8"))
    assert cli_summary["batch_size"] == 1
    # In --mock mode, _cache_enabled() forces cache off so summary.json records effective state.
    assert cli_summary["use_cache"] is False

    # Invalid batch sizes are rejected by both run_comparison() and CLI argparse.
    import pytest

    with pytest.raises(ValueError, match="batch_size must be >= 1"):
        run_comparison(
            report_files=[report_path],
            models=["deepseek-flash"],
            out_dir=tmp_path / "cmp",
            run_name="bad_bs",
            mock=True,
            batch_size=0,
        )
    for bad in ("0", "-2"):
        with pytest.raises(SystemExit):
            compare_main([str(report_path), "--models", "deepseek-flash", "--mock", "--batch-size", bad])


def test_export_workbook_derives_dynamic_v2_and_legacy_v1_metadata(tmp_path):
    from openpyxl import load_workbook

    from scripts.export_benchmark_sheets import export_workbook

    def _base_record(model: str, provider: str, **extra):
        rec = {
            "model": model,
            "provider": provider,
            "reports": 2,
            "candidates": 26,
            "malicious": 12,
            "benign": 8,
            "uncertain": 6,
            "verified_true": 26,
            "verified_false": 0,
            "verify_rate_pct": 100.0,
            "errors": 0,
            "stix_exported": 12,
            "agreement_vs_first_pct": 100.0,
            "elapsed_seconds": 10.0,
            "sec_per_candidate": 0.4,
            "input_tokens": 1000,
            "cached_input_tokens": 0,
            "output_tokens": 200,
            "total_tokens": 1200,
            "est_cost_usd": 0.01,
            "cost_per_1k_reports_usd": 5.0,
            "cost_per_10k_reports_usd": 50.0,
            "accuracy_pct": 96.2,
            "malicious_precision_pct": 100.0,
            "malicious_recall_pct": 100.0,
            "malicious_f1_pct": 100.0,
        }
        rec.update(extra)
        return rec

    def _sheet_kv(xlsx_path):
        wb = load_workbook(xlsx_path)
        ws = wb["Pricing & Methodology"]
        return {row[0]: row[1] for row in ws.iter_rows(values_only=True) if row and row[0]}

    # Case A: modern v2-batch run with distinct cloud (8) and colab (4) batch sizes.
    v2_root = tmp_path / "v2_run"
    (v2_root / "cloud").mkdir(parents=True)
    (v2_root / "colab").mkdir(parents=True)
    (v2_root / "baselines_summary.json").write_text(
        json.dumps([_base_record("baseline-a", "deterministic")]),
        encoding="utf-8",
    )
    (v2_root / "cloud" / "summary.json").write_text(
        json.dumps({
            "timestamp": "2026-12-25T10:00:00+00:00",
            "temperature": 0.0,
            "batch_size": None,
            "use_cache": False,
            "prompt_versions": ["v2-batch"],
            "models": [_base_record("deepseek-flash", "deepseek", prompt_version="v2-batch", batch_size=8)],
        }),
        encoding="utf-8",
    )
    (v2_root / "colab" / "summary.json").write_text(
        json.dumps({
            "timestamp": "2026-12-25T11:00:00+00:00",
            "temperature": 0.0,
            "batch_size": None,
            "use_cache": False,
            "prompt_versions": ["v2-batch"],
            "models": [_base_record("qwen4-35b-a3b", "colab", prompt_version="v2-batch", batch_size=4)],
        }),
        encoding="utf-8",
    )
    v2_xlsx = export_workbook(v2_root, tmp_path / "v2.xlsx")
    v2_meta = _sheet_kv(v2_xlsx)
    assert "prompt_version=v2-batch" in v2_meta["Classifier Settings"]
    assert "batch_size=8 (cloud), 4 (colab)" in v2_meta["Classifier Settings"]
    assert "use_cache=False" in v2_meta["Classifier Settings"]
    assert v2_meta["Evaluation Date"] == "2026-12-25"

    # Case B: legacy v1 summary.json missing batch_size, use_cache, and prompt_version.
    v1_root = tmp_path / "v1_run"
    (v1_root / "cloud").mkdir(parents=True)
    (v1_root / "baselines_summary.json").write_text(
        json.dumps([_base_record("baseline-a", "deterministic")]),
        encoding="utf-8",
    )
    (v1_root / "cloud" / "summary.json").write_text(
        json.dumps({
            "timestamp": "2026-12-18T08:00:00+00:00",
            "temperature": 0.0,
            "models": [_base_record("deepseek-flash", "deepseek")],
        }),
        encoding="utf-8",
    )
    v1_xlsx = export_workbook(v1_root, tmp_path / "v1.xlsx")
    v1_meta = _sheet_kv(v1_xlsx)
    assert "prompt_version=v1" in v1_meta["Classifier Settings"]
    assert "batch_size=1 (legacy v1)" in v1_meta["Classifier Settings"]
    assert "use_cache=False (legacy)" in v1_meta["Classifier Settings"]
    assert v1_meta["Evaluation Date"] == "2026-12-18"

    # Case C: mixed-generation cloud (legacy v1, no timestamp) + colab (v2-batch, batch_size=4, use_cache=True).
    mix_root = tmp_path / "mix_run"
    (mix_root / "cloud").mkdir(parents=True)
    (mix_root / "colab").mkdir(parents=True)
    (mix_root / "baselines_summary.json").write_text(
        json.dumps([_base_record("baseline-a", "deterministic")]),
        encoding="utf-8",
    )
    (mix_root / "cloud" / "summary.json").write_text(
        json.dumps({
            "temperature": 0.0,
            "models": [_base_record("deepseek-flash", "deepseek")],
        }),
        encoding="utf-8",
    )
    (mix_root / "colab" / "summary.json").write_text(
        json.dumps({
            "timestamp": "2026-12-25T12:00:00+00:00",
            "temperature": 0.2,
            "use_cache": True,
            "prompt_versions": ["v2-batch"],
            "models": [_base_record("qwen4-35b-a3b", "colab", prompt_version="v2-batch", batch_size=4)],
        }),
        encoding="utf-8",
    )
    mix_xlsx = export_workbook(mix_root, tmp_path / "mix.xlsx")
    mix_meta = _sheet_kv(mix_xlsx)
    assert "temperature=0.0 (cloud), 0.2 (colab)" in mix_meta["Classifier Settings"]
    assert "prompt_version=v1, v2-batch" in mix_meta["Classifier Settings"]
    assert "batch_size=1 (legacy v1) (cloud), 4 (colab)" in mix_meta["Classifier Settings"]
    assert "use_cache=False (legacy) (cloud), True (colab)" in mix_meta["Classifier Settings"]
    assert mix_meta["Evaluation Date"] == "2026-12-25"


def test_export_workbook_executive_summary_uses_dynamic_run_metrics(tmp_path):
    from openpyxl import load_workbook

    from scripts.export_benchmark_sheets import export_workbook

    def _rec(model: str, provider: str, **extra):
        rec = {
            "model": model,
            "provider": provider,
            "reports": 2,
            "candidates": 30,
            "malicious": 12,
            "benign": 10,
            "uncertain": 8,
            "verified_true": 29,
            "verified_false": 1,
            "verify_rate_pct": 96.7,
            "errors": 0,
            "stix_exported": 12,
            "agreement_vs_first_pct": 100.0,
            "elapsed_seconds": 15.0,
            "sec_per_candidate": 0.75,
            "input_tokens": 2000,
            "cached_input_tokens": 0,
            "output_tokens": 400,
            "total_tokens": 2400,
            "est_cost_usd": 0.02,
            "cost_per_1k_reports_usd": 4.12,
            "cost_per_10k_reports_usd": 41.2,
            "accuracy_pct": 88.5,
            "malicious_precision_pct": 91.0,
            "malicious_recall_pct": 89.0,
            "malicious_f1_pct": 90.0,
        }
        rec.update(extra)
        return rec

    def _exec_text(xlsx_path):
        wb = load_workbook(xlsx_path)
        ws = wb["Executive Summary"]
        rows = [list(r) for r in ws.iter_rows(values_only=True)]
        flat = "\n".join(str(cell) for r in rows for cell in r if cell is not None)
        return rows, flat

    # Case 1: cloud-only (no colab), includes an extra provider (gemini) and alternate winner names.
    root = tmp_path / "dyn_exec"
    (root / "cloud").mkdir(parents=True)
    (root / "baselines_summary.json").write_text(
        json.dumps([_rec("baseline-a", "deterministic")]),
        encoding="utf-8",
    )
    (root / "cloud" / "summary.json").write_text(
        json.dumps({
            "timestamp": "2026-12-25T10:00:00+00:00",
            "temperature": 0.0,
            "use_cache": False,
            "prompt_versions": ["v2-batch"],
            "models": [
                _rec("deepseek-v4-pro", "deepseek", accuracy_pct=88.5, cost_per_1k_reports_usd=4.12, sec_per_candidate=0.75, batch_size=8),
                _rec("gemini-2.5-flash", "gemini", accuracy_pct=87.9, cost_per_1k_reports_usd=2.50, sec_per_candidate=0.55, batch_size=8),
                _rec("gpt-4.1-mini", "openai", accuracy_pct=84.0, cost_per_1k_reports_usd=9.25, sec_per_candidate=1.10, batch_size=8),
            ],
        }),
        encoding="utf-8",
    )
    rows, flat = _exec_text(export_workbook(root, tmp_path / "dyn_exec.xlsx"))

    # Subtitle uses dynamic candidate count (30).
    assert "Evaluated on 30 candidates" in rows[1][0]
    # Zero leftover historical v1 hardcoded figures or default model names.
    for stale in (
        "96.2%",
        "$3.24",
        "$5.67",
        "$19.61",
        "1.98s/cand",
        "deepseek-flash",
        "claude-haiku-5-5",
        "gpt-5.4-mini",
        "qwen4-35b-a3b",
    ):
        assert stale not in flat
    # Dynamic winners & extra provider appear with actual numbers.
    assert "deepseek-v4-pro" in flat
    assert "88.5% accuracy" in flat
    assert "$4.12/1k reports" in flat
    assert "0.75s/cand" in flat
    assert "gemini-2.5-flash" in flat
    assert "$2.50/1k reports" in flat
    # Primary Default picks gemini-2.5-flash (within 2% of 88.5% and cheaper than deepseek-v4-pro)
    rec_start = next(i for i, r in enumerate(rows) if r and r[0] == "Overall Production Business Recommendation")
    rec_rows = [r for r in rows[rec_start + 1 :] if r and r[0]]
    assert [(r[0], r[1]) for r in rec_rows] == [
        ("Primary Default", "gemini-2.5-flash"),
        ("DeepSeek Option", "deepseek-v4-pro"),
        ("OpenAI Ecosystem", "gpt-4.1-mini"),
    ]
    # No duplicate model entries in recommendations.
    rec_models = [r[1] for r in rec_rows]
    assert len(rec_models) == len(set(rec_models))

    # Case 2: colab-only (no cloud models) does not crash and emits self-hosted GPU rationale.
    colab_only = tmp_path / "colab_only"
    (colab_only / "cloud").mkdir(parents=True)
    (colab_only / "colab").mkdir(parents=True)
    (colab_only / "baselines_summary.json").write_text(
        json.dumps([_rec("baseline-a", "deterministic")]),
        encoding="utf-8",
    )
    (colab_only / "cloud" / "summary.json").write_text(
        json.dumps({"timestamp": "2026-12-25T10:00:00+00:00", "models": []}),
        encoding="utf-8",
    )
    (colab_only / "colab" / "summary.json").write_text(
        json.dumps({
            "timestamp": "2026-12-25T11:00:00+00:00",
            "models": [
                _rec(
                    "qwen4-35b-a3b",
                    "colab",
                    accuracy_pct=82.0,
                    errors=1,
                    cost_per_1k_reports_usd=0.0,
                    sec_per_candidate=12.5,
                    batch_size=4,
                )
            ],
        }),
        encoding="utf-8",
    )
    colab_rows, colab_flat = _exec_text(export_workbook(colab_only, tmp_path / "colab_only.xlsx"))
    assert "qwen4-35b-a3b" in colab_flat
    assert "82.0% accuracy" in colab_flat
    assert "1 error," in colab_flat
    assert "$0/1M API tokens (self-hosted ~$0.11/hr GPU)" in colab_flat
    assert "12.50s/cand" in colab_flat
    assert "Primary Default" not in colab_flat
    c_rec_start = next(i for i, r in enumerate(colab_rows) if r and r[0] == "Overall Production Business Recommendation")
    c_rec_rows = [r for r in colab_rows[c_rec_start + 1 :] if r and r[0]]
    assert [(r[0], r[1]) for r in c_rec_rows] == [("Self-Hosted / Air-Gapped", "qwen4-35b-a3b")]

    # Case 3: empty winners (no cloud or colab LLM models) & unpriced self-hosted model helper.
    empty_root = tmp_path / "empty_llm"
    (empty_root / "cloud").mkdir(parents=True)
    (empty_root / "baselines_summary.json").write_text(
        json.dumps([_rec("baseline-a", "deterministic")]),
        encoding="utf-8",
    )
    (empty_root / "cloud" / "summary.json").write_text(
        json.dumps({"timestamp": "2026-12-25T10:00:00+00:00", "models": []}),
        encoding="utf-8",
    )
    empty_rows, _ = _exec_text(export_workbook(empty_root, tmp_path / "empty_llm.xlsx"))
    e_rec_start = next(i for i, r in enumerate(empty_rows) if r and r[0] == "Overall Production Business Recommendation")
    assert [r for r in empty_rows[e_rec_start + 1 :] if r and r[0]] == []

    from scripts.export_benchmark_sheets import _format_provider_rationale

    unpriced = _format_provider_rationale(
        "colab",
        {
            "model": "custom-local-llm",
            "accuracy_pct": None,
            "verify_rate_pct": None,
            "errors": 0,
            "sec_per_candidate": 5.0,
            "cost_per_1k_reports_usd": 0.0,
        },
    )
    assert "(self-hosted)." in unpriced
    assert "0.0% accuracy" in unpriced
