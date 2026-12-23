# IOCulus Agent Notes

Pipeline: `CAPE report -> parser -> candidates -> baseline A/B or LLM (C) -> verifier -> STIX 2.1`

## Commands

```powershell
# Tests (tests requiring real reports in data/ skip automatically)
python -m pytest -q

# Lint, typecheck, and syntax check
ruff check .
mypy ioculus
python -m compileall -q ioculus scripts app.py login_view.py
```

## Boundaries & Invariants

- Shared Pydantic contracts live in `ioculus/models.py` (`Candidate`, `ExtractionResult`, `Evidence`, `Prediction`).
- `ioculus/verifier.py` must remain deterministic: any prediction failing path or snippet verification is downgraded to `verified=False`, `label="uncertain"` so unverified indicators never reach STIX 2.1 export.
- `ioculus/ui_helpers.py` holds pure Python logic for the Streamlit UI (`app.py`) so it stays unit-testable without running Streamlit.
- Do not commit `data/`, `.env`, or real CAPEv2 sandbox reports.
- `scripts/*.py` may insert the repo root into `sys.path` before importing `ioculus` (per-file `E402` ignore in `pyproject.toml`).
- Keep `ruff format` scoped to new/touched code unless explicitly doing a formatting-only PR.
