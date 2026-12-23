"""Non-UI helpers for the IOCulus web UI (`streamlit run app.py`).

Everything here is plain Python, so it can be unit tested without Streamlit:
choosing input reports, protecting the held-out eval split, running the
pipeline through `ioculus.cli.run_report`, turning predictions into table rows,
filtering, summary counts, method comparison and user-facing error messages.
No pipeline logic lives here: extraction, classification, verification and
STIX export are all done by the existing pipeline functions.

Nothing in this module renders anything. The strings it returns that come from
a report or a prediction are untrusted and must be shown as plain text.
"""
from __future__ import annotations

import csv
import json
import os
import re
import secrets
import shutil
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .classifier import DEFAULT_MODEL
from .cli import DEFAULT_OUT_DIR, run_report
from .models import ExtractionResult, Prediction
from .parser import MAX_REPORT_MB, extract, load_report
from .ratelimit import QuotaExceededError, ServerBusyError
from .warninglists import WarninglistsMissing

DEV_DIR = Path("data") / "raw" / "dev"
EVAL_DIR = Path("data") / "raw" / "eval"
MANIFEST_PATH = Path("data") / "manifest.csv"
# UI runs never write into the evaluation outputs under data/processed/{predictions,stix}.
UI_OUT_DIR = DEFAULT_OUT_DIR / "ui_runs"
SESSION_RUNS_ROOT = Path(tempfile.gettempdir()) / "ioculus_sessions"
UI_MAX_UPLOAD_MB = 25

METHODS = ("A", "B", "C")
METHOD_TITLES = {
    "A": "A · Deterministic extraction",
    "B": "B · Rules + MISP warning lists",
    "C": "C · LLM + evidence verifier",
}
METHOD_DESCRIPTIONS = {
    "A": "Every valid candidate is treated as malicious.",
    "B": "Fixed rules B1-B5 and MISP warning lists remove known-benign values.",
    "C": "An LLM labels each candidate from behavioural context; every citation is checked.",
}
# Models offered in the sidebar (the same set scripts/compare_models.py compares).
MODEL_CHOICES = (DEFAULT_MODEL, "claude-haiku-5-5", "gpt-5.4-mini", "qwen4-35b-a3b")

LABELS = ("malicious", "benign", "uncertain")
VERIFICATION_STATES = ("verified", "failed", "n/a")
IOC_TYPE_ORDER = ("ip", "domain", "url", "sha256", "sha1", "md5")
RATIONALE_PREVIEW_CHARS = 90


@dataclass(frozen=True)
class Badge:
    """How one status is shown everywhere: a glyph and text (never colour alone)."""
    glyph: str
    text: str
    color: str  # a Streamlit palette colour name, themed in .streamlit/config.toml

    @property
    def display(self) -> str:
        return f"{self.glyph} {self.text}"


LABEL_BADGES = {
    "malicious": Badge("▲", "Malicious", "red"),
    "benign": Badge("●", "Benign", "green"),
    "uncertain": Badge("◆", "Uncertain", "yellow"),
}
VERIFICATION_BADGES = {
    "verified": Badge("✓", "Verified", "blue"),
    "failed": Badge("✕", "Failed", "red"),
    "n/a": Badge("–", "N/A", "gray"),
}
# Overall risk of a Method C run. "none" means no candidates, which is not the same as low risk.
RISK_BADGES = {
    "high": Badge("▲", "HIGH", "red"),
    "medium": Badge("◆", "MEDIUM", "yellow"),
    "low": Badge("●", "LOW", "green"),
    "none": Badge("–", "No indicators found", "gray"),
}
DISPLAY_COLORS = {b.display: b.color for b in (*LABEL_BADGES.values(), *VERIFICATION_BADGES.values())}

_DOWNGRADE_RE = re.compile(r"^downgraded from (malicious|benign) to uncertain$")
_CLASSIFIER_ERROR_PREFIX = "classifier error:"
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SECRET_RE = re.compile(r"\b(sk-[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._~+/=-]{12,})")


# ---------------------------------------------------------------- statuses
def verification_state(pred: Prediction) -> str:
    """'verified', 'failed' or 'n/a' (baselines make no evidence claims)."""
    if pred.verified is None:
        return "n/a"
    return "verified" if pred.verified else "failed"


def label_badge(label: str) -> Badge:
    return LABEL_BADGES[label]


def verification_badge(pred: Prediction) -> Badge:
    return VERIFICATION_BADGES[verification_state(pred)]


def downgraded_from(pred: Prediction) -> str | None:
    """The label the verifier took away ('malicious' or 'benign'), if it downgraded `pred`."""
    for note in pred.verification_notes:
        m = _DOWNGRADE_RE.match(note.strip())
        if m:
            return m.group(1)
    return None


def failure_reasons(pred: Prediction) -> list[str]:
    """Verification notes explaining a failure, without the 'downgraded from' summary line."""
    return [n for n in pred.verification_notes if not _DOWNGRADE_RE.match(n.strip())]


def is_classifier_error(pred: Prediction) -> bool:
    return any(n.startswith(_CLASSIFIER_ERROR_PREFIX) for n in pred.verification_notes)


def classifier_errors(preds: Iterable[Prediction]) -> list[str]:
    """Every 'classifier error: ...' note (an LLM/API failure, not a verification failure)."""
    return [n for p in preds for n in p.verification_notes if n.startswith(_CLASSIFIER_ERROR_PREFIX)]


_ERROR_CATEGORY_ORDER = ("rate_limit", "server_or_network", "auth_or_config", "parse", "other")
_ERROR_CATEGORY_LABELS = {
    "rate_limit": "rate limit",
    "server_or_network": "server/network",
    "auth_or_config": "auth/config",
    "parse": "invalid JSON",
    "other": "other",
}


def classify_error_kind(note: str) -> str:
    """Bucket a `classifier error: ...` note into a fixed display category."""
    low = (note or "").lower()
    # Check parse errors first so untrusted LLM text cannot spoof HTTP/auth categories.
    if (
        low.startswith("classifier error: invalid llm json")
        or "invalid llm json" in low
        or "did not contain a json object" in low
        or "validationerror" in low
        or "jsondecodeerror" in low
    ):
        return "parse"
    # Check explicit HTTP status codes before generic body-text keywords.
    if re.search(r"\bhttp\s+429\b", low):
        return "rate_limit"
    if re.search(r"\bhttp\s+40[13]\b", low):
        return "auth_or_config"
    if re.search(r"\bhttp\s+(?:408|500|502|503|504|529)\b", low):
        return "server_or_network"
    if "rate limit" in low or "too many requests" in low or "quota" in low:
        return "rate_limit"
    if (
        "api key" in low
        or "is not set" in low
        or "unauthorized" in low
        or "forbidden" in low
        or "invalid_api_key" in low
    ):
        return "auth_or_config"
    if (
        "request timeout" in low
        or "network error" in low
        or "connectionerror" in low
        or "sslerror" in low
        or "overloaded" in low
        or "timed out" in low
    ):
        return "server_or_network"
    return "other"


def classifier_error_breakdown(errors: Iterable[str]) -> dict[str, int]:
    """Count non-zero error categories in a fixed display order."""
    counts = {kind: 0 for kind in _ERROR_CATEGORY_ORDER}
    for note in errors:
        kind = classify_error_kind(note)
        counts[kind] += 1
    return {kind: counts[kind] for kind in _ERROR_CATEGORY_ORDER if counts[kind] > 0}


def format_classifier_error_banner(
    failed_count: int,
    total_count: int,
    errors: Sequence[str],
) -> str:
    """Build fixed-text + integer-count warning copy without untrusted report text."""
    breakdown = classifier_error_breakdown(errors)
    parts = [f"{count} {_ERROR_CATEGORY_LABELS[kind]}" for kind, count in breakdown.items()]
    summary = f" ({', '.join(parts)})" if parts else ""
    header = (
        f"The LLM call failed for {failed_count} of {total_count} candidates{summary}. "
        "They defaulted to Uncertain and are not exported."
    )
    if "auth_or_config" in breakdown:
        advice = " Check the API key, endpoint URL, and account permissions, then run again."
    elif "rate_limit" in breakdown:
        advice = " Wait a moment for the provider rate limit to reset (or lower concurrency), then run again."
    elif "server_or_network" in breakdown:
        advice = " The provider API or network had a transient outage; wait a moment and run again."
    elif "parse" in breakdown:
        advice = " The model returned malformed JSON; try running again or switching models."
    else:
        advice = " Check the API key, credit, and network, then run again."
    return header + advice


# ---------------------------------------------------------------- table rows, filters, counts
def shorten(text: str, limit: int = RATIONALE_PREVIEW_CHARS) -> str:
    """Collapse whitespace and cut `text` to `limit` characters with an ellipsis."""
    flat = " ".join((text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


def prediction_rows(preds: Sequence[Prediction], indices: Iterable[int] | None = None) -> list[dict]:
    """One table row per prediction (all of them, or only `indices`, in that order)."""
    rows = []
    for i in (range(len(preds)) if indices is None else indices):
        p = preds[i]
        rows.append({
            "#": i + 1,
            "Type": p.type,
            "Value": p.value,
            "Label": label_badge(p.label).display,
            "Verified": verification_badge(p).display,
            "Citations": len(p.evidence),
            "Rationale": shorten(p.reason),
        })
    return rows


def present_types(preds: Iterable[Prediction]) -> list[str]:
    """IoC types that occur in `preds`, in a fixed reading order."""
    found = {p.type for p in preds}
    return [str(t) for t in IOC_TYPE_ORDER if t in found] + sorted(found - set(IOC_TYPE_ORDER))


def present_states(preds: Iterable[Prediction]) -> list[str]:
    found = {verification_state(p) for p in preds}
    return [s for s in VERIFICATION_STATES if s in found]


def filter_indices(
    preds: Sequence[Prediction],
    types: Iterable[str] | None = None,
    labels: Iterable[str] | None = None,
    states: Iterable[str] | None = None,
) -> list[int]:
    """Indices of predictions matching every filter. `None` means no filter on that field;
    an empty selection matches nothing."""
    t = None if types is None else set(types)
    lab = None if labels is None else set(labels)
    s = None if states is None else set(states)
    return [
        i for i, p in enumerate(preds)
        if (t is None or p.type in t)
        and (lab is None or p.label in lab)
        and (s is None or verification_state(p) in s)
    ]


@dataclass(frozen=True)
class RunSummary:
    total: int
    by_label: dict[str, int]
    verified: int
    failed: int
    not_applicable: int
    downgraded: int
    classifier_errors: int
    stix_indicators: int


def summarize(preds: Sequence[Prediction], stix_indicators: int) -> RunSummary:
    by_label = {lab: 0 for lab in LABELS}
    for p in preds:
        by_label[p.label] = by_label.get(p.label, 0) + 1
    states = [verification_state(p) for p in preds]
    return RunSummary(
        total=len(preds),
        by_label=by_label,
        verified=states.count("verified"),
        failed=states.count("failed"),
        not_applicable=states.count("n/a"),
        downgraded=sum(1 for p in preds if downgraded_from(p)),
        classifier_errors=sum(1 for p in preds if is_classifier_error(p)),
        stix_indicators=stix_indicators,
    )


# ---------------------------------------------------------------- overall risk level
@dataclass(frozen=True)
class RiskAssessment:
    level: str | None       # a RISK_BADGES key, or None when the method gives no level (A and B)
    reason: str             # fixed wording and numbers only, never report text
    counts: dict[str, int]  # verified_malicious, unverified_malicious, uncertain, benign


def assess_risk(preds: Sequence[Prediction], method: str) -> RiskAssessment:
    """Overall risk level of a run, by fixed rules. Pass ALL predictions, never a filtered list.

    Only Method C gets a level, because Baselines A and B do not verify evidence.
    """
    malicious = [p for p in preds if p.label == "malicious"]
    verified = sum(1 for p in malicious if p.verified is True)
    counts = {
        "verified_malicious": verified,
        "unverified_malicious": len(malicious) - verified,
        "uncertain": sum(1 for p in preds if p.label == "uncertain"),
        "benign": sum(1 for p in preds if p.label == "benign"),
    }
    if method.upper() != "C":
        return RiskAssessment(
            None, "Risk level is available with Method C, which checks its evidence.", counts)
    if not preds:
        return RiskAssessment("none", "The parser found no candidate indicators in this report.", counts)

    parts = [f"{verified} verified malicious indicator{'' if verified == 1 else 's'}"]
    if counts["unverified_malicious"]:
        parts.append(f"{counts['unverified_malicious']} unverified malicious")
    parts += [f"{counts['uncertain']} uncertain", f"{counts['benign']} benign"]
    if verified:
        level = "high"
    elif counts["unverified_malicious"] or counts["uncertain"]:
        level = "medium"
    else:
        level = "low"
    return RiskAssessment(level, ", ".join(parts), counts)


# ---------------------------------------------------------------- suggested next step
_UNCERTAIN_STEP = ("Do not block yet. Review the cited evidence and look for related activity "
                   "before deciding.")
_BENIGN_STEP = "No action suggested. Review it again if other evidence links it to an attack."
_HASH_STEP = "Search other machines for this file hash. Isolate any machine where it is found."
_MALICIOUS_STEPS = {
    "ip": "Check firewall logs for machines that contacted this address. Consider blocking it after "
          "confirming it is not shared hosting.",
    "domain": "Consider blocking this domain, and check DNS logs for other machines that looked it up.",
    "url": "Consider blocking this URL, and check web proxy logs for anyone who visited it. Do not open it.",
    "sha256": _HASH_STEP,
    "sha1": _HASH_STEP,
    "md5": _HASH_STEP,
}
# Fixed advice keyed by (IoC type, label).
NEXT_STEPS = {
    (ioc_type, label): step
    for ioc_type, malicious_step in _MALICIOUS_STEPS.items()
    for label, step in (("malicious", malicious_step), ("uncertain", _UNCERTAIN_STEP),
                        ("benign", _BENIGN_STEP))
}
UNVERIFIED_METHOD_NOTE = "This method does not verify evidence, so review it manually first."


def next_step(ioc_type: str, label: str, verified: bool | None, method: str) -> str:
    """Fixed advice for one prediction; unknown types get the uncertain advice."""
    if (ioc_type, label) not in NEXT_STEPS:
        return _UNCERTAIN_STEP
    step = NEXT_STEPS[ioc_type, label]
    if label == "malicious":
        if method.upper() != "C":
            return f"{step} {UNVERIFIED_METHOD_NOTE}"
        if verified is not True:
            return _UNCERTAIN_STEP
    return step


def count_stix_indicators(bundle_text: str) -> int:
    """Number of Indicator objects in a serialised STIX 2.1 bundle."""
    bundle = json.loads(bundle_text)
    return sum(1 for o in bundle.get("objects", []) if isinstance(o, dict) and o.get("type") == "indicator")


def candidate_sources(extraction: ExtractionResult, pred: Prediction) -> list[str]:
    """Every JSON path where the parser found the prediction's value."""
    for c in extraction.candidates:
        if c.type == pred.type and c.value == pred.value:
            return list(c.sources)
    return []


def format_elapsed(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, secs = divmod(int(round(seconds)), 60)
    return f"{minutes} min {secs:02d} s"


# ---------------------------------------------------------------- inputs and the held-out split
def is_inside(path: Path, folder: Path) -> bool:
    """True if `path` resolves to a location inside `folder` (symlinks followed)."""
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


def list_dev_reports(dev_dir: Path = DEV_DIR, eval_dir: Path = EVAL_DIR) -> list[Path]:
    """The .json reports directly inside the dev folder. Nothing that resolves outside it
    (or into the eval folder) is ever listed."""
    if not dev_dir.is_dir():
        return []
    return [
        p for p in sorted(dev_dir.glob("*.json"))
        if p.is_file() and is_inside(p, dev_dir) and not is_inside(p, eval_dir)
    ]


def resolve_dev_report(name: str, dev_dir: Path = DEV_DIR, eval_dir: Path = EVAL_DIR) -> Path:
    """Map a file name chosen in the UI back to a listed dev report, or refuse it."""
    for p in list_dev_reports(dev_dir, eval_dir):
        if p.name == name:
            return p
    raise ValueError(f"{name!r} is not a report in {dev_dir}")


@dataclass(frozen=True)
class EvalIndex:
    """File names and sample hashes of the held-out eval split, read from the manifest
    (so no eval report has to be opened to recognise one)."""
    names: frozenset[str] = field(default_factory=frozenset)
    hashes: frozenset[str] = field(default_factory=frozenset)


def load_eval_index(manifest_path: Path = MANIFEST_PATH) -> EvalIndex:
    if not manifest_path.is_file():
        return EvalIndex()
    names, hashes = set(), set()
    with manifest_path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if (row.get("split") or "").strip().lower() != "eval":
                continue
            if row.get("file"):
                names.add(Path(row["file"].replace("\\", "/")).name.lower())
            if row.get("sha256"):
                hashes.add(row["sha256"].strip().lower())
    return EvalIndex(frozenset(names), frozenset(hashes))


class HeldOutReport(ValueError):
    """The report belongs to the held-out evaluation split and must not be used."""


class UploadTooLargeError(ValueError):
    """The uploaded report exceeds the configured UI upload limit."""

    def __init__(self, message: str, *, limit_mb: int) -> None:
        super().__init__(message)
        self.limit_mb = limit_mb


class ModelNotAllowedError(ValueError):
    """The requested model is not enabled for the signed-in user's role."""


def get_max_upload_mb() -> int:
    """UI upload limit in MB (`IOCULUS_MAX_UPLOAD_MB`, default 25, clamped to 1..MAX_REPORT_MB)."""
    raw = os.environ.get("IOCULUS_MAX_UPLOAD_MB")
    if raw is None or not raw.strip():
        return min(UI_MAX_UPLOAD_MB, MAX_REPORT_MB)
    try:
        value = int(raw.strip())
    except ValueError:
        return min(UI_MAX_UPLOAD_MB, MAX_REPORT_MB)
    return max(1, min(value, MAX_REPORT_MB))


def validate_upload_size(data: bytes, max_mb: int | None = None) -> None:
    """Reject uploaded bytes larger than `max_mb` (defaults to `get_max_upload_mb()`)."""
    limit = get_max_upload_mb() if max_mb is None else max_mb
    size_mb = len(data) / 1_000_000
    if size_mb > limit:
        raise UploadTooLargeError(
            f"Upload is {size_mb:.1f} MB (limit {limit} MB)",
            limit_mb=limit,
        )


def standard_model_allowlist() -> tuple[str, ...]:
    """Models allowed for `standard` users (`IOCULUS_STANDARD_MODELS`, else all `MODEL_CHOICES`)."""
    raw = os.environ.get("IOCULUS_STANDARD_MODELS", "")
    parsed = tuple(m.strip() for m in raw.split(",") if m.strip())
    return parsed if parsed else MODEL_CHOICES


def allowed_models_for_role(role: str) -> tuple[str, ...]:
    """Selectable model list for a user role."""
    if role.strip().lower() == "admin":
        return MODEL_CHOICES
    return standard_model_allowlist()


def validate_model_for_role(
    model: str | None,
    role: str,
    *,
    method: str,
    mock: bool,
) -> None:
    """Enforce the role model allowlist for live Method C runs."""
    if role.strip().lower() == "admin" or method.upper() != "C" or mock:
        return
    if not model or model not in standard_model_allowlist():
        raise ModelNotAllowedError(f"Model {model!r} is not enabled for role {role!r}.")


def held_out_reason(report_name: str, sample_sha256: str | None, index: EvalIndex) -> str | None:
    if report_name.lower() in index.names:
        return f"{report_name} is listed in the eval split of {MANIFEST_PATH.as_posix()}"
    if sample_sha256 and sample_sha256.lower() in index.hashes:
        return "its sample SHA-256 is listed in the eval split of the manifest"
    return None


def safe_report_name(upload_name: str | None) -> str:
    """A file name safe to write into a temp folder: no folders, no odd characters, '.json'."""
    stem = Path((upload_name or "").replace("\\", "/")).name
    if stem.lower().endswith(".json"):
        stem = stem[:-5]
    stem = _SAFE_NAME_RE.sub("_", stem).strip("._-")[:80]
    return f"{stem or 'uploaded_report'}.json"


@contextmanager
def staged_upload(
    data: bytes,
    upload_name: str | None,
    *,
    max_mb: int | None = None,
) -> Iterator[Path]:
    """Write uploaded bytes to a fresh temp folder (never into data/) and delete it afterwards."""
    validate_upload_size(data, max_mb=max_mb)
    tmp = Path(tempfile.mkdtemp(prefix="ioculus_upload_"))
    try:
        path = tmp / safe_report_name(upload_name)
        path.write_bytes(data)
        yield path
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def prune_stale_session_dirs(
    root: Path = SESSION_RUNS_ROOT,
    *,
    max_age_seconds: int = 3600,
    now: float | None = None,
) -> int:
    """Remove session output folders under `root` older than `max_age_seconds`."""
    if not root.is_dir():
        return 0
    current = time.time() if now is None else now
    removed = 0
    for child in root.iterdir():
        if child.is_symlink() or not child.is_dir():
            continue
        if child.resolve() == root.resolve() or not is_inside(child, root):
            continue
        try:
            age = current - child.stat().st_mtime
        except OSError:
            continue
        if age > max_age_seconds:
            shutil.rmtree(child, ignore_errors=True)
            if not child.exists():
                removed += 1
    return removed


def create_session_out_dir(
    root: Path = SESSION_RUNS_ROOT,
    *,
    max_age_seconds: int = 3600,
) -> Path:
    """Create an isolated temp output folder for one UI session and prune stale siblings."""
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    prune_stale_session_dirs(root, max_age_seconds=max_age_seconds)
    session_dir = root / f"sess_{secrets.token_hex(12)}"
    session_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    return session_dir


def cleanup_session_out_dir(path: Path | None, root: Path = SESSION_RUNS_ROOT) -> None:
    """Delete a single session output folder only if it resolves strictly inside `root`."""
    if path is None:
        return
    if path.resolve() == root.resolve() or not is_inside(path, root):
        return
    shutil.rmtree(path, ignore_errors=True)


def validate_report_input(
    report_path: Path,
    *,
    eval_index: EvalIndex | None = None,
    report_name: str | None = None,
    max_mb: int | None = None,
) -> None:
    """Validate report name, size, JSON structure, and held-out split before any LLM call."""
    name = report_name or report_path.name
    index = eval_index or EvalIndex()

    reason = held_out_reason(name, None, index)
    if reason:
        raise HeldOutReport(f"Refused: {reason}. The eval split is held out until the final evaluation.")

    if max_mb is not None:
        size_mb = report_path.stat().st_size / 1_000_000
        if size_mb > max_mb:
            raise UploadTooLargeError(
                f"{name} is {size_mb:.1f} MB (limit {max_mb} MB)",
                limit_mb=max_mb,
            )

    report = load_report(report_path)
    reason = held_out_reason(name, extract(report, name).sample_sha256, index)
    del report
    if reason:
        raise HeldOutReport(f"Refused: {reason}. The eval split is held out until the final evaluation.")


# ---------------------------------------------------------------- running the pipeline
@dataclass
class RunOutcome:
    method: str
    report_name: str
    extraction: ExtractionResult
    predictions: list[Prediction]
    audit_path: Path
    stix_path: Path
    audit_bytes: bytes
    stix_bytes: bytes
    stix_indicators: int
    elapsed_seconds: float
    mock: bool
    model: str | None

    @property
    def sample_sha256(self) -> str | None:
        return self.extraction.sample_sha256

    @property
    def summary(self) -> RunSummary:
        return summarize(self.predictions, self.stix_indicators)


def ensure_ui_out_dir(out_dir: Path) -> Path:
    """Refuse an output folder that would overwrite the evaluation outputs."""
    protected = DEFAULT_OUT_DIR.resolve()
    target = out_dir.resolve()
    if target == protected or target in protected.parents:
        raise ValueError(f"UI output folder {out_dir} would overwrite evaluation outputs in {DEFAULT_OUT_DIR}")
    return out_dir


def run_method(
    report_path: Path,
    method: str,
    model: str | None = None,
    mock: bool = False,
    out_dir: Path = UI_OUT_DIR,
    eval_index: EvalIndex | None = None,
    report_name: str | None = None,
    role: str | None = None,
    max_mb: int | None = None,
    skip_validation: bool = False,
) -> RunOutcome:
    """Run the existing pipeline (`ioculus.cli.run_report`) on one report for the UI.

    Before running, the report is checked against the optional role model
    allowlist, size guard, JSON object guard (`load_report`), and held-out eval
    split (unless `skip_validation=True` after a caller already ran
    `validate_report_input`). `model` is ignored for A/B and in mock mode, where
    the pipeline's own default ("mock-deepseek") is used, as with `--mock` on the CLI.
    """
    method = method.upper()
    if method not in METHODS:
        raise ValueError(f"Unsupported method {method!r} (expected A, B or C)")
    if role is not None:
        validate_model_for_role(model, role, method=method, mock=mock)
    ensure_ui_out_dir(out_dir)
    name = report_name or report_path.name
    index = eval_index or EvalIndex()

    t0 = time.perf_counter()
    # A held-out file name is refused before the file is even opened; a renamed
    # held-out report is caught by its sample hash once the guarded load succeeds.
    if not skip_validation:
        validate_report_input(report_path, eval_index=index, report_name=name, max_mb=max_mb)

    use_model = model if (method == "C" and not mock) else None
    extraction, preds, audit_path, stix_path = run_report(
        report_path, method=method, out_dir=out_dir, model=use_model, mock=(method == "C" and mock),
        quiet=True,
    )
    elapsed = time.perf_counter() - t0
    stix_bytes = stix_path.read_bytes()
    return RunOutcome(
        method=method,
        report_name=name,
        extraction=extraction,
        predictions=preds,
        audit_path=audit_path,
        stix_path=stix_path,
        audit_bytes=audit_path.read_bytes(),
        stix_bytes=stix_bytes,
        stix_indicators=count_stix_indicators(stix_bytes.decode("utf-8")),
        elapsed_seconds=elapsed,
        mock=(method == "C" and mock),
        model=next((p.model for p in preds if p.model), None),
    )


# ---------------------------------------------------------------- comparing A, B and C
def comparison_rows(results: Mapping[str, Sequence[Prediction]]) -> list[dict]:
    """One row per candidate with each method's label; `agree` is False when they differ.

    All methods label the same parser candidate list, so rows follow the first
    method's order; a candidate missing from a method shows None for it.
    """
    methods = [m for m in METHODS if m in results]
    by_method = {m: {(p.type, p.value): p for p in results[m]} for m in methods}
    order = dict.fromkeys((p.type, p.value) for m in methods for p in results[m])
    rows = []
    for key in order:
        labels = {m: (by_method[m][key].label if key in by_method[m] else None) for m in methods}
        rows.append({"type": key[0], "value": key[1], "labels": labels,
                     "agree": len(set(labels.values())) == 1})
    return rows


def disagreement_count(rows: Iterable[dict], a: str | None = None, b: str | None = None) -> int:
    """Rows where all methods disagree in some way, or (given a and b) where those two differ."""
    if a is None or b is None:
        return sum(1 for r in rows if not r["agree"])
    return sum(1 for r in rows if r["labels"].get(a) != r["labels"].get(b))


# ---------------------------------------------------------------- errors
def redact_secrets(text: str, environ: Mapping[str, str] | None = None) -> str:
    """Remove API keys from text before it is shown (defence in depth for error messages)."""
    env = os.environ if environ is None else environ
    out = text
    for k, v in env.items():
        v = (v or "").strip()
        if k.upper().endswith(("_API_KEY", "_TOKEN")) and len(v) >= 8:
            out = out.replace(v, "[redacted]")
    return _SECRET_RE.sub("[redacted]", out)


_TEMP_PATH_RE = re.compile(
    r"(?:[A-Za-z]:)?[^\s'\"]*ioculus_(?:sessions|upload_)[^\s'\"]*",
    re.IGNORECASE,
)


def describe_error(err: BaseException) -> tuple[str, str]:
    """(headline, detail) for a failed run.

    The headline is fixed text written here, safe to show as Markdown. The detail
    is the exception message, which may quote report content, so it must be
    shown as plain text only.
    """
    detail = _TEMP_PATH_RE.sub("[temp-path]", redact_secrets(f"{type(err).__name__}: {err}"))
    if isinstance(err, HeldOutReport):
        headline = "This report belongs to the held-out evaluation set, so it was not analysed."
    elif isinstance(err, UploadTooLargeError):
        headline = f"The uploaded report exceeds the {err.limit_mb} MB size limit and was refused."
    elif isinstance(err, ServerBusyError):
        headline = "Server busy, try again shortly."
    elif isinstance(err, QuotaExceededError):
        headline = "Live LLM quota reached. You can still use Mock LLM or Baselines A and B."
    elif isinstance(err, ModelNotAllowedError):
        headline = "This model is not enabled for your account role."
    elif isinstance(err, UnicodeDecodeError):
        headline = "The file is not UTF-8 text, so it cannot be a CAPEv2 JSON report."
    elif isinstance(err, json.JSONDecodeError):
        headline = "The file is not valid JSON. Upload a CAPEv2 report in JSON format."
    elif isinstance(err, WarninglistsMissing):
        headline = ("Baseline B needs the MISP warning lists, which are not installed. "
                    "Run `python scripts/update_warninglists.py`.")
    elif isinstance(err, ValueError) and "MB (limit" in str(err):
        headline = "The report is larger than the 200 MB input limit and was refused."
    elif isinstance(err, ValueError) and "is not a JSON object" in str(err):
        headline = "The JSON file is not a CAPEv2 report (its top level is not an object)."
    elif isinstance(err, OSError):
        headline = "The report file could not be read or the outputs could not be written."
    elif isinstance(err, (ValueError, RuntimeError)):
        headline = "The pipeline stopped with an error."
    else:
        headline = "Unexpected error while running the pipeline."
    return headline, detail
