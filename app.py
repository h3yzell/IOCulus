"""IOCulus web UI: a Streamlit front end for the existing IOCulus pipeline.

Run from the project folder:
    streamlit run app.py

The UI adds no detection logic. It calls the pipeline in-process through
`ioculus.ui_helpers.run_method`, which calls `ioculus.cli.run_report` (parser ->
Baseline A / Baseline B / LLM classifier + evidence verifier -> STIX 2.1).
Outputs go to session-isolated temporary folders, never to the evaluation outputs.

SECURITY RULES FOR THIS FILE (report content is malware-controlled):
- Text that comes from a report, a prediction or an uploaded file is shown ONLY
  with st.text, st.code or st.dataframe, which display it as plain text.
- Calls that render Markdown (st.markdown, st.caption, st.error, st.badge, widget
  labels, st.pills options, ...) only receive fixed strings and numbers written
  in this file or in ioculus/ui_helpers.py.
- inject_styles() is the only place raw HTML is used, and it holds fixed CSS only.
  No call in this app uses unsafe_allow_html.
- Nothing from a report is ever opened, fetched or executed.
"""
from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from ioculus import ui_helpers as ui
from ioculus.classifier import check_provider_key, load_dotenv
from ioculus.ratelimit import get_limiter
from login_view import render_auth_sidebar, render_login

log = logging.getLogger("ioculus.ui")

st.set_page_config(
    page_title="IOCulus",
    page_icon=":material/policy:",
    layout="wide",
    initial_sidebar_state="expanded",
)

DEFAULT_DEV_REPORT = "qakbot_29f25586761f.json"
SOURCE_DEV, SOURCE_UPLOAD = "Development set", "Upload"

LEGEND = {
    "malicious": "Malware artefact or attacker infrastructure. Exported to STIX unless verification failed.",
    "benign": "Legitimate OS, CDN, DNS or certificate traffic. Never exported.",
    "uncertain": "Dual-use service, or not enough context to decide. Never exported.",
    "verified": "Every cited JSON path resolves in the original report and every snippet matches it.",
    "failed": "A citation did not check out, so the prediction was downgraded to Uncertain.",
    "n/a": "Baselines A and B make no evidence claims, so there is nothing to verify.",
}

RISK_RULES = """
Fixed rules, checked in this order. No AI is used in this step, and table filters do not change it.

1. **No indicators found:** the parser found no candidates.
2. **HIGH:** at least one indicator is malicious and its evidence was verified.
3. **MEDIUM:** no verified malicious indicator, but at least one is uncertain, or malicious without verified evidence.
4. **LOW:** every indicator is benign.
"""

# Static CSS for what the theme in .streamlit/config.toml cannot express.
_STYLES = """
<style>
/* Tabular figures so counts and timings line up across the summary cards. */
[data-testid="stMetricValue"] { font-variant-numeric: tabular-nums; }
/* Respect the operating system's reduced-motion setting. */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition: none !important; }
}
</style>
"""


def inject_styles() -> None:
    """The ONLY raw-HTML call in this app: a fixed CSS string, never any report value.

    st.html sanitises its input (DOMPurify) and runs no JavaScript; a style-only
    block takes no space on the page.
    """
    st.html(_STYLES)


# ---------------------------------------------------------------- small render helpers
def theme_text_color(color_name: str) -> str | None:
    """Text colour for a palette name, read from the theme in .streamlit/config.toml."""
    return st.get_option(f"theme.{color_name}TextColor")


def color_md(badge: ui.Badge) -> str:
    """Markdown for a fixed status badge, e.g. ':red[▲ Malicious]' (fixed text only)."""
    return f":{badge.color}[{badge.display}]"


def styled_table(rows: list[dict], status_columns: list[str]) -> Any:
    """A DataFrame whose status cells are coloured with the theme's palette.

    Cell values are only used as dictionary keys here; the table itself is drawn
    by st.dataframe as plain text.
    """
    df = pd.DataFrame(rows)

    def cell_style(value: Any) -> str:
        name = ui.DISPLAY_COLORS.get(value)
        color = theme_text_color(name) if name else None
        return f"color: {color}; font-weight: 600" if color else ""

    return df.style.map(cell_style, subset=[c for c in status_columns if c in df.columns])


def field(label: str, value: str, *, code: bool = False) -> None:
    """A fixed caption above a plain-text value."""
    st.caption(label)
    if code:
        st.code(value, language=None, wrap_lines=True)
    else:
        st.text(value)


def table_height(n_rows: int, max_rows: int = 12) -> int:
    return 38 + 35 * max(1, min(n_rows, max_rows))


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def model_text(outcome: ui.RunOutcome) -> str:
    if outcome.method != "C":
        return "none (deterministic)"
    return f"{outcome.model or 'unknown'}{' · offline mock' if outcome.mock else ''}"


# ---------------------------------------------------------------- state and settings
@dataclass(frozen=True)
class Settings:
    method: str
    mock: bool
    model: str
    key_configured: bool

    @property
    def llm_ready(self) -> bool:
        return self.mock or self.key_configured

    @property
    def ready(self) -> bool:
        return self.method != "C" or self.llm_ready

    def llm_key(self) -> tuple:
        return ("mock",) if self.mock else ("live", self.model)


@dataclass(frozen=True)
class InputChoice:
    kind: str           # "dev" or "upload"
    name: str           # dev file name, or the sanitised upload name
    ident: str          # changes whenever a different file is chosen
    upload: Any = None  # streamlit UploadedFile for uploads


def init_state() -> None:
    defaults = {
        "outcome": None, "run_error": None, "run_id": 0, "run_key": None,
        "compare": None, "compare_error": None, "compare_id": 0, "compare_key": None,
    }
    for k, v in defaults.items():
        st.session_state.setdefault(k, v)


def current_user_identity() -> tuple[str, str]:
    """Read `(username, role)` from `st.session_state['auth_user']` if set.

    Only called after the login gate in `main()`, so no user in the session means
    login is off for local development: `('local', 'admin')`. Fails least-privilege
    to `'standard'` if an auth object omits `role`.
    """
    auth_user = st.session_state.get("auth_user")
    if auth_user is None:
        return ("local", "admin")
    username = str(getattr(auth_user, "username", "unknown")).strip() or "unknown"
    role = str(getattr(auth_user, "role", "standard")).strip().lower() or "standard"
    return (username, role)


def effective_upload_limit_mb() -> int:
    """Upload cap aligned between `ui.get_max_upload_mb()` and Streamlit's server setting."""
    configured_limit = st.get_option("server.maxUploadSize")
    max_ui_mb = ui.get_max_upload_mb()
    return min(max_ui_mb, int(configured_limit)) if configured_limit else max_ui_mb


def get_session_out_dir() -> Path:
    """Return this session's isolated temporary output directory, refreshing its mtime."""
    existing = st.session_state.get("session_out_dir")
    if isinstance(existing, Path) and existing.is_dir() and ui.is_inside(existing, ui.SESSION_RUNS_ROOT):
        try:
            os.utime(existing, None)
        except OSError:
            pass
        return existing
    session_dir = ui.create_session_out_dir()
    st.session_state["session_out_dir"] = session_dir
    return session_dir


@contextmanager
def report_path(choice: InputChoice, *, max_mb: int | None = None) -> Iterator[Path]:
    """The report file for a run: a listed dev report, or the upload in a temp folder."""
    if choice.kind == "dev":
        yield ui.resolve_dev_report(choice.name)
    else:
        with ui.staged_upload(choice.upload.getvalue(), choice.upload.name, max_mb=max_mb) as path:
            yield path


def render_quota_caption(slot: Any, username: str, role: str) -> None:
    if role.strip().lower() == "admin" or slot is None:
        return
    qs = get_limiter().get_quota_status(username, role)
    extra = (
        f" · global **{qs.global_daily_remaining}/{qs.global_daily_limit}**"
        if qs.global_daily_remaining < qs.daily_remaining
        else ""
    )
    slot.caption(
        f":material/speed: Live LLM quota: **{qs.hourly_remaining}/{qs.hourly_limit}** "
        f"this hour · **{qs.daily_remaining}/{qs.daily_limit}** today{extra}"
    )


# ---------------------------------------------------------------- sidebar
def render_sidebar(username: str, role: str) -> tuple[Settings, Any]:
    is_admin = role.strip().lower() == "admin"
    model_choices = ui.allowed_models_for_role(role)
    quota_slot = None
    with st.sidebar:
        st.subheader("Classification method", anchor=False)
        method = st.radio(
            "Classification method",
            ui.METHODS,
            index=2,
            format_func=lambda m: ui.METHOD_TITLES[m],
            captions=[ui.METHOD_DESCRIPTIONS[m] for m in ui.METHODS],
            label_visibility="collapsed",
        )

        st.subheader("LLM settings", anchor=False)
        st.caption("Used by Method C and by Compare A / B / C.")
        mock = st.toggle(
            "Mock LLM (offline)",
            value=True,
            help="A deterministic fake LLM: no API call, no key, no report data leaves this machine.",
        )
        model_help = (
            "Type another model name to use a different provider."
            if is_admin
            else "Choose from the approved models for your account."
        )
        model = st.selectbox(
            "Model",
            model_choices,
            index=0,
            disabled=mock,
            accept_new_options=is_admin,
            help=model_help,
        )
        provider, env_var, configured = check_provider_key(model)
        if mock:
            st.badge("Mock mode · no API key needed", icon=":material/cloud_off:", color="gray")
        elif configured:
            st.badge(f"{env_var} configured", icon=":material/key:", color="blue")
        else:
            st.badge(f"{env_var} not set", icon=":material/key_off:", color="red")
            st.caption("Add it to `.env`, or turn on Mock LLM.")

        if not is_admin:
            quota_slot = st.empty()
            render_quota_caption(quota_slot, username, role)

        st.divider()
        st.caption(":material/folder: Outputs are stored in an isolated temporary session folder "
                   "and removed automatically.")
        st.caption(":material/shield: **Untrusted input.** Report content is shown as plain "
                   "text only. URLs in reports are never opened.")
    return Settings(method=method, mock=mock, model=model, key_configured=configured), quota_slot


# ---------------------------------------------------------------- header and input
def render_header() -> None:
    st.title("IOCulus", anchor=False)
    st.caption("Indicator of Compromise extraction and classification for CAPEv2 malware sandbox reports.")
    with st.container(horizontal=True, gap="small", vertical_alignment="center"):
        steps = [
            ("CAPEv2 report", ":material/description:"),
            ("Deterministic parser", ":material/data_object:"),
            ("Method A · B · C", ":material/rule:"),
            ("Evidence verifier", ":material/fact_check:"),
            ("STIX 2.1 export", ":material/share:"),
        ]
        for i, (text, icon) in enumerate(steps):
            if i:
                st.caption(":material/arrow_forward:", width="content")
            st.badge(text, icon=icon, color="gray")


def render_input(settings: Settings) -> tuple[InputChoice | None, bool]:
    """Report picker and the Run button. Returns (choice, run_clicked)."""
    with st.container(border=True):
        st.subheader("Report", anchor=False)
        src_col, pick_col, run_col = st.columns([1.3, 3.2, 1.2], vertical_alignment="bottom")
        dev_names = [p.name for p in ui.list_dev_reports()]
        source = src_col.segmented_control(
            "Source",
            [SOURCE_DEV, SOURCE_UPLOAD],
            default=SOURCE_DEV if dev_names else SOURCE_UPLOAD,
            required=True,
        )
        choice: InputChoice | None = None
        if source == SOURCE_DEV:
            if not dev_names:
                pick_col.warning("No reports in `data/raw/dev`. See *Getting the data* in the README.")
            else:
                name = pick_col.selectbox(
                    "Development report (data/raw/dev)",
                    dev_names,
                    index=dev_names.index(DEFAULT_DEV_REPORT) if DEFAULT_DEV_REPORT in dev_names else 0,
                    help="Only the development split is listed. The held-out eval split is never shown.",
                )
                choice = InputChoice("dev", name, f"dev:{name}")
        else:
            upload_limit_mb = effective_upload_limit_mb()
            upload = pick_col.file_uploader(
                "CAPEv2 report (.json)",
                type=["json"],
                max_upload_size=upload_limit_mb,
                help=f"Up to {upload_limit_mb} MB. Written to a temporary folder outside data/ "
                     "and deleted after the run.",
            )
            if upload is not None:
                choice = InputChoice("upload", ui.safe_report_name(upload.name),
                                     f"upload:{upload.file_id}", upload)

        clicked = run_col.button(
            "Run analysis",
            type="primary",
            icon=":material/play_arrow:",
            disabled=choice is None or not settings.ready,
            width="stretch",
        )
        if choice is not None and not settings.ready:
            st.caption(":material/key_off: Method C needs an API key in `.env`, or turn on Mock LLM in the sidebar.")
    return choice, clicked


# ---------------------------------------------------------------- running
def run_analysis(choice: InputChoice, settings: Settings, username: str, role: str) -> None:
    st.session_state.run_error = None
    try:
        with st.spinner(f"Running Method {settings.method}…", show_time=True):
            with get_limiter().concurrency_slot():
                upload_limit = effective_upload_limit_mb() if choice.kind == "upload" else None
                with report_path(choice, max_mb=upload_limit) as path:
                    index = ui.load_eval_index()
                    ui.validate_model_for_role(
                        settings.model, role, method=settings.method, mock=settings.mock,
                    )
                    ui.validate_report_input(
                        path, eval_index=index, report_name=choice.name, max_mb=upload_limit,
                    )
                    out_dir = get_session_out_dir()
                    if settings.method == "C" and not settings.mock:
                        get_limiter().consume_llm_quota(username, role)
                    outcome = ui.run_method(
                        path, settings.method, model=settings.model, mock=settings.mock,
                        out_dir=out_dir, eval_index=index, report_name=choice.name,
                        role=role, max_mb=upload_limit, skip_validation=True,
                    )
    except Exception as err:  # every failure becomes a clear message instead of a traceback
        log.exception("IOCulus UI run failed")
        st.session_state.outcome = None
        st.session_state.run_error = ui.describe_error(err)
        return
    st.session_state.outcome = outcome
    st.session_state.run_key = run_key(choice, settings)
    st.session_state.run_id += 1


def run_compare(choice: InputChoice, settings: Settings, username: str, role: str) -> None:
    st.session_state.compare_error = None
    try:
        with st.spinner("Running Methods A, B and C…", show_time=True):
            with get_limiter().concurrency_slot():
                upload_limit = effective_upload_limit_mb() if choice.kind == "upload" else None
                with report_path(choice, max_mb=upload_limit) as path:
                    index = ui.load_eval_index()
                    ui.validate_model_for_role(
                        settings.model, role, method="C", mock=settings.mock,
                    )
                    ui.validate_report_input(
                        path, eval_index=index, report_name=choice.name, max_mb=upload_limit,
                    )
                    out_dir = get_session_out_dir()
                    if not settings.mock:
                        get_limiter().check_llm_quota(username, role)
                    outcomes: dict[str, ui.RunOutcome] = {}
                    for m in ui.METHODS:
                        if m == "C" and not settings.mock:
                            get_limiter().consume_llm_quota(username, role)
                        outcomes[m] = ui.run_method(
                            path, m, model=settings.model, mock=settings.mock,
                            out_dir=out_dir, eval_index=index, report_name=choice.name,
                            role=role, max_mb=upload_limit, skip_validation=True,
                        )
    except Exception as err:  # every failure becomes a clear message instead of a traceback
        log.exception("IOCulus UI comparison failed")
        st.session_state.compare = None
        st.session_state.compare_error = ui.describe_error(err)
        return
    st.session_state.compare = outcomes
    st.session_state.compare_key = compare_key(choice, settings)
    st.session_state.compare_id += 1


def run_key(choice: InputChoice | None, settings: Settings) -> tuple:
    llm = settings.llm_key() if settings.method == "C" else ()
    return (choice.ident if choice else None, settings.method, *llm)


def compare_key(choice: InputChoice | None, settings: Settings) -> tuple:
    return (choice.ident if choice else None, *settings.llm_key())


def render_error(error: tuple[str, str]) -> None:
    headline, detail = error
    st.error(headline, icon=":material/error:")      # fixed text from ui.describe_error
    st.code(detail, language=None, wrap_lines=True)  # may quote report content: plain text


# ---------------------------------------------------------------- results tab
def render_legend() -> None:
    st.markdown("**How to read the results**")
    cols = st.columns(3, gap="medium")
    entries = [*ui.LABEL_BADGES.items(), *ui.VERIFICATION_BADGES.items()]
    for i, (key, badge) in enumerate(entries):
        with cols[i % 3]:
            st.badge(badge.display, color=badge.color)
            st.caption(LEGEND[key])


def render_run_details(outcome: ui.RunOutcome, elapsed: float | None = None,
                       methods: str | None = None) -> None:
    cols = st.columns([3, 3, 3, 1.5], gap="medium")
    with cols[0]:
        field("Report", outcome.report_name)
    with cols[1]:
        field("Method", methods or ui.METHOD_TITLES[outcome.method])
    with cols[2]:
        field("Model (Method C)" if methods else "Model", model_text(outcome))
    with cols[3]:
        field("Elapsed", ui.format_elapsed(outcome.elapsed_seconds if elapsed is None else elapsed))
    field("Sample SHA-256", outcome.sample_sha256 or "not recorded", code=True)


def render_risk_banner(outcome: ui.RunOutcome) -> None:
    """Overall risk level, from every prediction of the run (table filters never change it)."""
    risk = ui.assess_risk(outcome.predictions, outcome.method)
    if risk.level is None:
        st.info(risk.reason, icon=":material/info:")
        return
    with st.container(border=True):
        badge = color_md(ui.RISK_BADGES[risk.level])
        st.subheader(badge if risk.level == "none" else f"Overall risk level: {badge}", anchor=False)
        st.markdown(risk.reason)
        if risk.level == "low":
            st.markdown("No malicious indicators were identified. This does not prove the file is safe.")
        if outcome.mock:
            st.warning("**Simulated result.** Mock LLM was on, so these labels and this level do not "
                       "come from a real model.", icon=":material/science:")
        with st.expander("How is this calculated?"):
            st.markdown(RISK_RULES)


def render_summary(outcome: ui.RunOutcome) -> None:
    s = outcome.summary
    is_c = outcome.method == "C"
    na_help = "Not applicable: Baselines A and B cite no evidence."
    cards = [
        ("Candidates", s.total, ":material/list:", "Unique values the deterministic parser extracted."),
        (color_md(ui.LABEL_BADGES["malicious"]), s.by_label["malicious"], None, None),
        (color_md(ui.LABEL_BADGES["benign"]), s.by_label["benign"], None, None),
        (color_md(ui.LABEL_BADGES["uncertain"]), s.by_label["uncertain"], None, None),
        (color_md(ui.VERIFICATION_BADGES["verified"]), s.verified if is_c else "–", None,
         "Predictions whose citations all checked out." if is_c else na_help),
        (color_md(ui.VERIFICATION_BADGES["failed"]), s.failed if is_c else "–", None,
         "Predictions with a citation that did not check out (downgraded)." if is_c else na_help),
        ("STIX indicators", s.stix_indicators, None,
         "Malicious predictions that did not fail verification, exported to STIX 2.1."),
    ]
    for col, (label, value, icon, help_text) in zip(st.columns(len(cards)), cards, strict=True):
        col.metric(label, value, icon=icon, help=help_text, border=True)


def render_alerts(outcome: ui.RunOutcome, current_key: tuple) -> None:
    errors = ui.classifier_errors(outcome.predictions)
    if errors:
        st.warning(
            f"The LLM call failed for {len(errors)} of {outcome.summary.total} candidates. They "
            "defaulted to Uncertain and are not exported. Check the API key, credit and network, "
            "then run again.",
            icon=":material/cloud_off:",
        )
        st.code(ui.redact_secrets(errors[0]), language=None, wrap_lines=True)
    if st.session_state.run_key != current_key:
        st.info("The report or settings changed since this run. Press **Run analysis** to update.",
                icon=":material/info:")


def render_candidates(outcome: ui.RunOutcome) -> int | None:
    """Filters and the results table. Returns the index of the selected prediction."""
    preds = outcome.predictions
    run_id = st.session_state.run_id
    st.subheader("Candidates", anchor=False)
    f_type, f_label, f_state = st.columns([1.2, 1.4, 1.2], gap="medium")
    present = ui.present_types(preds)
    types = f_type.pills("IoC type", present, selection_mode="multi", default=present,
                         key=f"f_type_{run_id}")
    labels = f_label.pills("Label", ui.LABELS, selection_mode="multi", default=list(ui.LABELS),
                           format_func=lambda lab: color_md(ui.LABEL_BADGES[lab]),
                           key=f"f_label_{run_id}")
    states = None
    if outcome.method == "C":
        options = ui.present_states(preds)
        states = f_state.pills("Verification", options, selection_mode="multi", default=options,
                               format_func=lambda s: color_md(ui.VERIFICATION_BADGES[s]),
                               key=f"f_state_{run_id}")
    else:
        with f_state:
            st.caption("Verification")
            st.badge(ui.VERIFICATION_BADGES["n/a"].display + " for Baselines A and B", color="gray")

    indices = ui.filter_indices(preds, types, labels, states)
    if not indices:
        st.info("No candidates match these filters. Select at least one option in each filter.",
                icon=":material/filter_alt_off:")
        return None

    rows = ui.prediction_rows(preds, indices)
    event = st.dataframe(
        styled_table(rows, ["Label", "Verified"]),
        hide_index=True,
        height=table_height(len(rows)),
        lazy=False,
        column_config={
            "#": st.column_config.NumberColumn("#", width="small", format="%d"),
            "Type": st.column_config.TextColumn("Type", width="small"),
            "Value": st.column_config.TextColumn("Value", width="large"),
            "Label": st.column_config.TextColumn("Label", width=124),
            "Verified": st.column_config.TextColumn("Verified", width=112),
            "Citations": st.column_config.NumberColumn(
                "Citations", width="small", help="Evidence items the method cited from the report."),
            "Rationale": st.column_config.TextColumn("Rationale", width="large"),
        },
        on_select="rerun",
        selection_mode="single-row-required",
        selection_default={"selection": {"rows": [0]}},
        key=f"table_{run_id}_{hash(tuple(indices))}",
    )
    st.caption(f"{len(rows)} of {len(preds)} candidates shown. Select a row to inspect its evidence.")
    selected = event.selection.rows if event is not None else []
    pos = selected[0] if selected and selected[0] < len(indices) else 0
    return indices[pos]


def render_verification(outcome: ui.RunOutcome, pred) -> None:
    state = ui.verification_state(pred)
    if state == "verified":
        st.success("Passed. Every cited JSON path resolves in the original report and every "
                   "snippet matches the value at that path.", icon=":material/verified:")
        return
    if state == "n/a":
        st.info(f"Not applicable. Baseline {outcome.method} cites no evidence; the reason "
                "above names the rule that decided.", icon=":material/rule:")
        return
    if ui.is_classifier_error(pred):
        st.error("Failed. The LLM call did not return a usable answer, so this candidate "
                 "defaulted to Uncertain and is not exported to STIX.", icon=":material/cloud_off:")
    else:
        original = ui.downgraded_from(pred)  # 'malicious' or 'benign' (regex-checked)
        if original:
            st.error(f"Failed. Downgraded from **{ui.LABEL_BADGES[original].text}** to "
                     "**Uncertain**, so it is not exported to STIX.", icon=":material/gpp_bad:")
        else:
            st.error("Failed. The citations did not check out, so this prediction is not "
                     "exported to STIX.", icon=":material/gpp_bad:")
    st.caption("Why it failed (verifier notes)")
    for note in ui.failure_reasons(pred):
        st.code(note, language=None, wrap_lines=True)


def render_evidence(outcome: ui.RunOutcome, index: int) -> None:
    pred = outcome.predictions[index]
    with st.container(border=True):
        st.subheader(f"Evidence · candidate #{index + 1}", anchor=False)
        st.code(pred.value, language=None, wrap_lines=True)
        with st.container(horizontal=True, gap="small"):
            lb, vb = ui.label_badge(pred.label), ui.verification_badge(pred)
            st.badge(lb.display, color=lb.color)
            st.badge(f"Evidence: {vb.display}", color=vb.color)
            st.badge(pred.type.upper(), color="gray")
            st.badge(plural(len(pred.evidence), "citation"), color="gray")

        left, right = st.columns(2, gap="large")
        with left:
            st.markdown("**Rationale**")
            st.text(pred.reason or "No rationale recorded.")
            if pred.model:
                field("Model · prompt version", f"{pred.model} · {pred.prompt_version or 'n/a'}")
            st.markdown("**Verification**")
            render_verification(outcome, pred)
        with right:
            st.markdown("**Cited evidence**")
            if not pred.evidence:
                st.caption("No citations." if outcome.method == "C"
                           else "Baselines do not cite evidence.")
            for n, ev in enumerate(pred.evidence, 1):
                st.caption(f"Citation {n} · JSON path")
                st.code(ev.path, language=None, wrap_lines=True)
                st.caption(f"Citation {n} · snippet")
                st.code(ev.snippet, language=None, wrap_lines=True)
            sources = ui.candidate_sources(outcome.extraction, pred)
            with st.expander(f"Where the parser found this value ({plural(len(sources), 'JSON path')})"):
                st.code("\n".join(sources) or "none", language=None)

        st.markdown("**Suggested next step**")
        st.text(ui.next_step(pred.type, pred.label, pred.verified, outcome.method))
        st.caption("General guidance, not generated by AI. Confirm before taking action.")


def render_downloads(outcome: ui.RunOutcome) -> None:
    with st.container(border=True):
        st.subheader("Export", anchor=False)
        stem = Path(outcome.report_name).stem
        c1, c2, c3 = st.columns([1, 1, 2.4], vertical_alignment="center")
        c1.download_button(
            "STIX 2.1 bundle", data=outcome.stix_bytes, file_name=f"{stem}.{outcome.method}.stix.json",
            mime="application/json", icon=":material/download:", on_click="ignore", width="stretch",
        )
        c2.download_button(
            "Audit JSON", data=outcome.audit_bytes, file_name=f"{stem}.{outcome.method}.audit.json",
            mime="application/json", icon=":material/download:", on_click="ignore", width="stretch",
        )
        c3.caption(
            f"The STIX bundle holds {plural(outcome.stix_indicators, 'indicator')}: only malicious predictions "
            "that did not fail verification. The audit JSON keeps every candidate with its label, "
            "rationale, evidence and verification notes."
        )
        with st.expander("STIX 2.1 preview"):
            st.code(outcome.stix_bytes.decode("utf-8"), language="json", height=360)


def render_results_tab(current_key: tuple) -> None:
    if st.session_state.run_error:
        render_error(st.session_state.run_error)
        return
    outcome: ui.RunOutcome | None = st.session_state.outcome
    if outcome is None:
        st.info("Choose a report and press **Run analysis**. Method C runs offline while "
                "Mock LLM is on.", icon=":material/play_arrow:")
        render_legend()
        return
    render_risk_banner(outcome)
    render_run_details(outcome)
    render_alerts(outcome, current_key)
    render_summary(outcome)
    index = render_candidates(outcome)
    if index is not None:
        render_evidence(outcome, index)
    render_downloads(outcome)


# ---------------------------------------------------------------- compare tab
def render_compare_tab(
    choice: InputChoice | None,
    settings: Settings,
    username: str,
    role: str,
    quota_slot: Any = None,
) -> None:
    intro, action = st.columns([3, 1], vertical_alignment="center")
    intro.markdown("Runs Baselines A and B and Method C on the same report and lists the "
                   "candidates whose labels disagree. Method C uses the LLM settings in the sidebar.")
    clicked = action.button("Run A, B and C", icon=":material/compare_arrows:",
                            disabled=choice is None or not settings.llm_ready, width="stretch")
    if choice is not None and not settings.llm_ready:
        st.caption(":material/key_off: Method C needs an API key in `.env`, or turn on Mock LLM.")
    if clicked and choice is not None:
        run_compare(choice, settings, username, role)
        render_quota_caption(quota_slot, username, role)

    if st.session_state.compare_error:
        render_error(st.session_state.compare_error)
        return
    outcomes: dict[str, ui.RunOutcome] | None = st.session_state.compare
    if not outcomes:
        return
    if st.session_state.compare_key != compare_key(choice, settings):
        st.info("The report or LLM settings changed since this comparison. Press "
                "**Run A, B and C** to update.", icon=":material/info:")

    render_run_details(outcomes["C"], elapsed=sum(o.elapsed_seconds for o in outcomes.values()),
                       methods="A, B and C")

    rows = ui.comparison_rows({m: o.predictions for m, o in outcomes.items()})
    stix = " / ".join(str(outcomes[m].stix_indicators) for m in ui.METHODS)
    cards = [
        ("Candidates", len(rows), "Same parser candidate list for all three methods."),
        ("Labels differ", ui.disagreement_count(rows), "Candidates where at least one method disagrees."),
        ("A vs B differ", ui.disagreement_count(rows, "A", "B"), None),
        ("A vs C differ", ui.disagreement_count(rows, "A", "C"), None),
        ("B vs C differ", ui.disagreement_count(rows, "B", "C"), None),
        ("STIX A / B / C", stix, "STIX 2.1 indicators each method exports."),
    ]
    for col, (label, value, help_text) in zip(st.columns(len(cards)), cards, strict=True):
        col.metric(label, value, help=help_text, border=True)

    only = st.toggle("Show only disagreements", value=True, key=f"cmp_only_{st.session_state.compare_id}")
    shown = [r for r in rows if not (only and r["agree"])]
    if not shown:
        st.success("All three methods agree on every candidate.", icon=":material/check_circle:")
        return

    table = [{
        "Type": r["type"],
        "Value": r["value"],
        **{f"Method {m}": (ui.LABEL_BADGES[r["labels"][m]].display if r["labels"].get(m) else "–")
           for m in ui.METHODS},
        "Agreement": "= agree" if r["agree"] else "≠ differ",
    } for r in shown]
    event = st.dataframe(
        styled_table(table, [f"Method {m}" for m in ui.METHODS]),
        hide_index=True,
        height=table_height(len(table)),
        lazy=False,
        column_config={
            "Type": st.column_config.TextColumn("Type", width="small"),
            "Value": st.column_config.TextColumn("Value", width="large"),
            "Agreement": st.column_config.TextColumn("Agreement", width="small"),
        },
        on_select="rerun",
        selection_mode="single-row-required",
        selection_default={"selection": {"rows": [0]}},
        key=f"cmp_table_{st.session_state.compare_id}_{only}",
    )
    st.caption(f"{len(shown)} of {len(rows)} candidates shown. Select a row to compare each method's reason.")
    selected = event.selection.rows if event is not None else []
    row = shown[selected[0] if selected and selected[0] < len(shown) else 0]

    with st.container(border=True):
        st.subheader("Why the methods differ", anchor=False)
        st.code(row["value"], language=None, wrap_lines=True)
        for col, m in zip(st.columns(3, gap="large"), ui.METHODS, strict=True):
            pred = next((p for p in outcomes[m].predictions
                         if (p.type, p.value) == (row["type"], row["value"])), None)
            with col:
                st.markdown(f"**{ui.METHOD_TITLES[m]}**")
                if pred is None:
                    st.caption("No prediction.")
                    continue
                with st.container(horizontal=True, gap="small"):
                    lb, vb = ui.label_badge(pred.label), ui.verification_badge(pred)
                    st.badge(lb.display, color=lb.color)
                    if m == "C":
                        st.badge(f"Evidence: {vb.display}", color=vb.color)
                st.text(pred.reason or "No reason recorded.")
                if m == "C" and pred.verified is False:
                    for note in ui.failure_reasons(pred):
                        st.code(note, language=None, wrap_lines=True)


# ---------------------------------------------------------------- page
def main() -> None:
    inject_styles()
    load_dotenv()  # the login settings may be in .env
    user = render_login()
    if user is None:
        st.stop()
    init_state()
    username, role = current_user_identity()
    render_auth_sidebar(user)
    settings, quota_slot = render_sidebar(username, role)
    render_header()
    choice, run_clicked = render_input(settings)
    if run_clicked and choice is not None:
        run_analysis(choice, settings, username, role)
        render_quota_caption(quota_slot, username, role)

    results_tab, compare_tab = st.tabs(["Results", "Compare A / B / C"])
    with results_tab:
        render_results_tab(run_key(choice, settings))
    with compare_tab:
        render_compare_tab(choice, settings, username, role, quota_slot)


main()
