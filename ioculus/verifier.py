"""Deterministic evidence verifier for LLM IoC classifications.

Checks every prediction produced by the LLM classifier against the original
CAPEv2 report and the deterministic parser's candidate list:
1. Rejects / flags invented candidates that were not extracted by the parser.
2. Verifies that the candidate's parser source paths resolve in the report.
3. Requires at least one cited evidence item (`path` + `snippet`).
4. Resolves every cited JSON path against the raw report via `jsonpath.resolve`.
5. When `allowed_paths` is supplied, requires every cited path to be present
   in that candidate's own context block.
6. Checks that every cited snippet matches the resolved report value.

Any prediction that fails verification is set to `verified = False` and
downgraded to `label = "uncertain"`, preventing unverified indicators from
being exported to STIX 2.1.
"""
import json
import re
from collections.abc import Collection
from typing import Any

from .context import sanitize_snippet
from .jsonpath import PathError, resolve
from .models import Candidate, ExtractionResult, Prediction

_WS_RE = re.compile(r"\s+")


def _norm(text: str) -> str:
    """Normalise whitespace and case for deterministic substring checks."""
    return _WS_RE.sub(" ", text).strip().lower()


def _value_strings(val: Any) -> list[str]:
    """Return candidate string representations of a resolved report node."""
    reps: list[str] = []
    if isinstance(val, (dict, list)):
        raw_json = json.dumps(val, ensure_ascii=False)
        reps.append(raw_json)
        reps.append(sanitize_snippet(val))
    else:
        raw_str = str(val)
        reps.append(raw_str)
        reps.append(sanitize_snippet(val))
    return reps


def snippet_matches(cited_snippet: str, resolved_val: Any) -> bool:
    """Return True if `cited_snippet` is a non-empty contiguous match in `resolved_val`."""
    norm_cited = _norm(cited_snippet)
    # Strip optional trailing ellipsis if an LLM added "..." when quoting
    if norm_cited.endswith("..."):
        norm_cited = norm_cited[:-3].strip()
    if not norm_cited:
        return False

    for rep in _value_strings(resolved_val):
        norm_rep = _norm(rep)
        if norm_cited in norm_rep:
            return True
    return False


def _downgrade(pred: Prediction, notes: list[str]) -> Prediction:
    """Return a copy of `pred` marked unverified and downgraded to uncertain."""
    final_notes = list(notes)
    new_label = pred.label
    if pred.label != "uncertain":
        final_notes.append(f"downgraded from {pred.label} to uncertain")
        new_label = "uncertain"
    return pred.model_copy(
        update={
            "label": new_label,
            "verified": False,
            "verification_notes": final_notes,
        }
    )


def verify_prediction(
    pred: Prediction,
    report: dict,
    candidate_map: dict[tuple[str, str], Candidate] | None = None,
    allowed_paths: Collection[str] | None = None,
) -> Prediction:
    """Verify a single `Prediction` against the original `report` and parser candidates."""
    notes: list[str] = []
    key = (pred.type, pred.value)

    # 1. Check candidate membership against parser output (if provided)
    if candidate_map is not None:
        cand = candidate_map.get(key)
        if cand is None:
            notes.append(f"invented candidate not in parser output: {pred.type}={pred.value}")
            return _downgrade(pred, notes)

        # Verify parser source paths resolve in the report
        if not cand.sources:
            notes.append("candidate has no parser source paths")
            return _downgrade(pred, notes)
        for src_path in cand.sources:
            try:
                resolve(report, src_path)
            except PathError:
                notes.append(f"candidate source path does not resolve: {src_path}")
                return _downgrade(pred, notes)

    # 2. Require at least one cited evidence item
    if not pred.evidence:
        notes.append("no evidence cited")
        return _downgrade(pred, notes)

    # 3. Verify every cited path and snippet against the original report
    for ev in pred.evidence:
        if not ev.path or not ev.path.strip():
            notes.append("empty evidence path")
            continue
        try:
            resolved = resolve(report, ev.path)
        except PathError:
            notes.append(f"path does not resolve: {ev.path}")
            continue

        if allowed_paths is not None and ev.path not in allowed_paths:
            notes.append(f"path not in candidate context: {ev.path}")
            continue

        if not snippet_matches(ev.snippet, resolved):
            preview = sanitize_snippet(resolved, max_len=80)
            notes.append(
                f"snippet mismatch at {ev.path}: cited {ev.snippet!r}, actual {preview!r}"
            )

    if notes:
        return _downgrade(pred, notes)

    return pred.model_copy(
        update={
            "verified": True,
            "verification_notes": [],
        }
    )


def verify_predictions(
    predictions: list[Prediction],
    report: dict,
    extraction: ExtractionResult,
    drop_invented: bool = False,
    allowed_paths_by_candidate: dict[tuple[str, str], Collection[str]] | None = None,
) -> list[Prediction]:
    """Verify a list of predictions against `report` and `extraction`.

    If `drop_invented` is True, predictions for candidates not in
    `extraction.candidates` are omitted completely; otherwise they are kept
    in the audit list with `verified=False` and `label="uncertain"`.
    """
    cand_map: dict[tuple[str, str], Candidate] = {(c.type, c.value): c for c in extraction.candidates}
    verified_list: list[Prediction] = []
    for p in predictions:
        key = (p.type, p.value)
        if drop_invented and key not in cand_map:
            continue
        allowed = (
            allowed_paths_by_candidate.get(key, ())
            if allowed_paths_by_candidate is not None
            else None
        )
        verified_list.append(verify_prediction(p, report, cand_map, allowed_paths=allowed))
    return verified_list
