"""Unit tests for the multi-model comparison staging script."""
import csv
import json
from pathlib import Path

from scripts.compare_models import _parse_models_arg, main as compare_main, run_comparison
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
