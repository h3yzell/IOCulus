"""Regression checks for Homedroid deployment configuration files."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_start_sh_uses_lf_and_prefers_venv_python() -> None:
    start_sh = REPO_ROOT / "start.sh"
    raw = start_sh.read_bytes()
    assert b"\r\n" not in raw, "start.sh must use LF line endings"

    text = raw.decode("utf-8")
    venv_idx = text.find('.venv/bin/python')
    fallback_idx = text.find("command -v python")
    assert venv_idx != -1, "start.sh must check .venv/bin/python"
    assert fallback_idx != -1, "start.sh must retain fallback to system python"
    assert venv_idx < fallback_idx, "start.sh must prefer .venv/bin/python over system python"


def test_homedroid_pipeline_prefers_venv_python() -> None:
    pipeline_path = REPO_ROOT / ".homedroid" / "pipeline.json"
    data = json.loads(pipeline_path.read_text(encoding="utf-8"))

    steps = data.get("steps")
    assert isinstance(steps, list) and len(steps) > 0, "pipeline.json must define non-empty steps"

    for step in steps:
        assert isinstance(step, dict)
        assert isinstance(step.get("name"), str) and step["name"].strip()
        run_cmd = step.get("run")
        assert isinstance(run_cmd, str) and run_cmd.strip()
        assert ".venv/bin/python" in run_cmd, f"pipeline step {step['name']!r} must prefer .venv/bin/python"
