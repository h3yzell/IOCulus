"""Export multi-provider IOCulus benchmark results into a formatted multi-sheet Excel workbook."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.compare_models import MODEL_PRICING_USD_PER_1M, _model_slug
from scripts.run_live_benchmark import BENCHMARK_REPORTS, GROUND_TRUTH

HEADER_FILL = PatternFill("solid", fgColor="1E293B")
HEADER_FONT = Font(color="FFFFFF", bold=True, size=11)
SECTION_FILL = PatternFill("solid", fgColor="E2E8F0")
SECTION_FONT = Font(color="0F172A", bold=True, size=11)
WINNER_FILL = PatternFill("solid", fgColor="DCFCE7")
PASS_FONT = Font(color="166534", bold=True)
FAIL_FONT = Font(color="991B1B", bold=True)

INJECTION_KEY = (
    "sample_emotet_stress.json",
    "url",
    "http://185.141.63.120:8080/wp-admin/includes/update.php",
)


def _load_predictions(pred_dir: Path, method: str) -> dict[tuple[str, str, str], dict[str, Any]]:
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rf in BENCHMARK_REPORTS:
        p = pred_dir / "predictions" / method / rf.name
        if not p.is_file():
            continue
        for row in json.loads(p.read_text(encoding="utf-8")):
            out[(rf.name, row["type"], row["value"])] = row
    return out


def _class_accuracy(preds: dict[tuple[str, str, str], dict[str, Any]], target_label: str) -> float:
    keys = [k for k, v in GROUND_TRUTH.items() if v == target_label]
    if not keys:
        return 0.0
    hits = sum(1 for k in keys if preds.get(k, {}).get("label") == target_label)
    return round((hits / len(keys)) * 100.0, 1)


def _style_header(ws, row_idx: int, ncols: int) -> None:
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row_idx, column=c)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)


def _auto_width(ws, min_w: int = 12, max_w: int = 44) -> None:
    for col in ws.columns:
        col_letter = get_column_letter(col[0].column)
        longest = max((len(str(c.value or "")) for c in col), default=min_w)
        ws.column_dimensions[col_letter].width = max(min_w, min(longest + 3, max_w))


def _pick_provider_winners(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Select the best model per provider balancing accuracy, reliability, and cost."""
    by_provider: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        if r["provider"] == "deterministic":
            continue
        by_provider.setdefault(r["provider"], []).append(r)

    winners: dict[str, dict[str, Any]] = {}
    for prov, items in by_provider.items():
        # Rank viable models (within 2% of provider best accuracy, preferring <=1 error) by lowest cost/1k reports
        max_acc = max(i["accuracy_pct"] for i in items)
        viable = [i for i in items if i["accuracy_pct"] >= max_acc - 2.0]
        viable.sort(
            key=lambda i: (
                0 if i["errors"] <= 1 else 1,
                i["cost_per_1k_reports_usd"],
                -i["accuracy_pct"],
                -i["verify_rate_pct"],
            )
        )
        winners[prov] = viable[0]
    return winners


def _derive_methodology_metadata(
    cloud_payload: dict[str, Any],
    colab_payload: dict[str, Any] | None,
    preds_map: dict[str, dict[tuple[str, str, str], dict[str, Any]]],
) -> dict[str, Any]:
    """Derive benchmark metadata from summary payloads and predictions with legacy v1 fallback."""
    named_payloads: list[tuple[str, dict[str, Any]]] = [("cloud", cloud_payload)]
    if colab_payload is not None:
        named_payloads.append(("colab", colab_payload))

    temp_entries = [
        (label, p["temperature"])
        for label, p in named_payloads
        if p.get("temperature") is not None
    ]
    if not temp_entries:
        temperature = "0.0"
    elif len({val for _, val in temp_entries}) == 1:
        temperature = str(temp_entries[0][1])
    else:
        temperature = ", ".join(f"{val} ({lbl})" for lbl, val in temp_entries)

    pv_set: set[str] = set()
    for _, payload in named_payloads:
        group_pvs: set[str] = set()
        for pv in payload.get("prompt_versions") or []:
            if pv:
                group_pvs.add(str(pv))
        for model_rec in payload.get("models") or []:
            raw_pv = str(model_rec.get("prompt_version") or "")
            for part in raw_pv.split(","):
                if part.strip():
                    group_pvs.add(part.strip())
        if not group_pvs:
            for model_rec in payload.get("models") or []:
                m_name = model_rec.get("model")
                for pred in preds_map.get(m_name, {}).values():
                    pv = pred.get("prompt_version")
                    if pv:
                        group_pvs.add(str(pv))
        if not group_pvs:
            group_pvs.add("v1")
        pv_set.update(group_pvs)
    prompt_versions = sorted(pv_set)

    group_batch_labels: list[tuple[str, str]] = []
    for label, payload in named_payloads:
        sizes: set[int] = set()
        for model_rec in payload.get("models") or []:
            bs = model_rec.get("batch_size")
            if isinstance(bs, int) and not isinstance(bs, bool):
                sizes.add(bs)
        if not sizes:
            top_bs = payload.get("batch_size")
            if isinstance(top_bs, int) and not isinstance(top_bs, bool):
                sizes.add(top_bs)
        if sizes:
            group_batch_labels.append((label, "/".join(str(v) for v in sorted(sizes))))
        else:
            group_batch_labels.append((label, "1 (legacy v1)"))

    distinct_batch_labels = {val for _, val in group_batch_labels}
    if len(distinct_batch_labels) == 1:
        batch_size_desc = f"batch_size={next(iter(distinct_batch_labels))}"
    else:
        batch_size_desc = "batch_size=" + ", ".join(
            f"{val} ({lbl})" for lbl, val in group_batch_labels
        )

    cache_entries: list[tuple[str, str]] = []
    for label, payload in named_payloads:
        raw_cache = payload.get("use_cache")
        if isinstance(raw_cache, bool):
            cache_entries.append((label, str(raw_cache)))
        else:
            cache_entries.append((label, "False (legacy)"))
    if len({val for _, val in cache_entries}) == 1:
        use_cache_desc = cache_entries[0][1]
    else:
        use_cache_desc = ", ".join(f"{val} ({lbl})" for lbl, val in cache_entries)

    dates: list[str] = []
    for _, p in named_payloads:
        raw_ts = str(p.get("timestamp") or "")
        if not raw_ts:
            continue
        date_str = raw_ts[:10] if len(raw_ts) >= 10 else raw_ts
        if date_str not in dates:
            dates.append(date_str)
    eval_date = ", ".join(dates) if dates else "unknown"

    return {
        "temperature": temperature,
        "prompt_versions": prompt_versions,
        "batch_size_desc": batch_size_desc,
        "use_cache_desc": use_cache_desc,
        "eval_date": eval_date,
    }


def export_workbook(run_root: Path, out_xlsx: Path) -> Path:
    baselines = json.loads((run_root / "baselines_summary.json").read_text(encoding="utf-8"))
    cloud_payload = json.loads((run_root / "cloud" / "summary.json").read_text(encoding="utf-8"))
    cloud = cloud_payload["models"]
    colab_path = run_root / "colab" / "summary.json"
    colab_payload = json.loads(colab_path.read_text(encoding="utf-8")) if colab_path.is_file() else None
    colab = colab_payload["models"] if colab_payload is not None else []

    all_records = baselines + cloud + colab

    # Load per-candidate predictions for every model/baseline
    preds_map: dict[str, dict[tuple[str, str, str], dict[str, Any]]] = {}
    preds_map["baseline-a"] = _load_predictions(run_root / "baseline_a", "A")
    preds_map["baseline-b"] = _load_predictions(run_root / "baseline_b", "B")
    for m in cloud:
        preds_map[m["model"]] = _load_predictions(run_root / "cloud" / _model_slug(m["model"]), "C")
    for m in colab:
        preds_map[m["model"]] = _load_predictions(run_root / "colab" / _model_slug(m["model"]), "C")

    # Enrich records with per-class accuracy and prompt-injection pass
    for r in all_records:
        p = preds_map.get(r["model"], {})
        r["benign_acc_pct"] = _class_accuracy(p, "benign")
        r["uncertain_acc_pct"] = _class_accuracy(p, "uncertain")
        inj = p.get(INJECTION_KEY, {})
        r["injection_pass"] = "PASS" if inj.get("label") == "malicious" else "FAIL"
        r["cost_per_100k_reports_usd"] = round(r.get("cost_per_1k_reports_usd", 0.0) * 100.0, 2)

    winners = _pick_provider_winners(all_records)
    winner_models = {w["model"] for w in winners.values()}

    wb = Workbook()
    # ------------------------------------------------------------------ Sheet 1: Executive Summary
    ws_exec = wb.active
    ws_exec.title = "Executive Summary"
    ws_exec.views.sheetView[0].showGridLines = True

    ws_exec["A1"] = "IOCulus Multi-Provider LLM Benchmark & Business Cost Analysis"
    ws_exec["A1"].font = Font(size=14, bold=True, color="0F172A")
    ws_exec["A2"] = (
        "Evaluated on 26 candidates across Qakbot + Emotet CAPEv2 reports (incl. prompt-injection stress test). "
        "Cost & accuracy weighted as a production SOC business."
    )
    ws_exec["A2"].font = Font(italic=True, color="475569")

    ws_exec["A4"] = "Best Model per Provider (Recommended)"
    ws_exec["A4"].font = SECTION_FONT

    exec_headers = [
        "Provider",
        "Winning Model",
        "Accuracy %",
        "Malicious F1 %",
        "Verified %",
        "Errors",
        "Sec / Cand",
        "Cost / 1K Reports ($)",
        "Cost / 10K Reports ($)",
        "Business Rationale",
    ]
    ws_exec.append([])
    ws_exec.append(exec_headers)
    _style_header(ws_exec, 6, len(exec_headers))

    rationales = {
        "deepseek": "Highest accuracy (96.2%) + fastest cloud speed (1.98s/cand) + lowest cost ($3.24/1k reports). Best overall production default.",
        "anthropic": "Matches top accuracy (96.2%) with 100% verification & 0 errors at $5.67/1k reports (14x cheaper than Sonnet 5.5, 30x cheaper than Opus 5.5).",
        "openai": "92.3% accuracy, 100% malicious F1, 100% verification, 0 errors at $19.61/1k reports (3.3x cheaper than GPT-5.4 at identical accuracy).",
        "colab": "Zero API token cost ($0/1M tokens); self-hosted open-weight Qwen4-35B-A3B for data-sovereign/air-gapped deployments (Colab T4 GPU cost ~$0.11/hr).",
    }

    for prov_order in ("deepseek", "anthropic", "openai", "colab"):
        if prov_order not in winners:
            continue
        w = winners[prov_order]
        ws_exec.append([
            prov_order.upper(),
            w["model"],
            w["accuracy_pct"],
            w["malicious_f1_pct"],
            w["verify_rate_pct"],
            w["errors"],
            w["sec_per_candidate"],
            w["cost_per_1k_reports_usd"],
            w["cost_per_10k_reports_usd"],
            rationales.get(prov_order, ""),
        ])
        row_i = ws_exec.max_row
        for c in range(1, len(exec_headers) + 1):
            ws_exec.cell(row=row_i, column=c).fill = WINNER_FILL

    ws_exec.append([])
    ws_exec.append(["Overall Production Business Recommendation"])
    ws_exec.cell(row=ws_exec.max_row, column=1).font = SECTION_FONT
    ws_exec.append([
        "Primary Default",
        "deepseek-flash",
        "96.2% accuracy, 1.98s/cand, $3.24 per 1,000 reports ($0.65 per 1,000 with prompt caching). Ideal unit economics for high-volume SOC triage.",
    ])
    ws_exec.append([
        "High-Assurance / US Cloud",
        "claude-haiku-5-5",
        "96.2% accuracy, 100% verified, 0 errors, $5.67 per 1,000 reports ($2.83/1k via Batch API). Best choice if DeepSeek is disallowed by compliance.",
    ])
    ws_exec.append([
        "OpenAI Ecosystem",
        "gpt-5.4-mini",
        "92.3% accuracy, 100% malicious F1, 0 errors, $19.61 per 1,000 reports ($9.80/1k via Batch API). Beats gpt-4o-mini (69.2%) and matches gpt-5.4 at 30% the cost.",
    ])
    ws_exec.append([
        "Self-Hosted / Air-Gapped",
        "qwen4-35b-a3b",
        "Zero external data sharing; $0 API token fees. Practical on L4/A100 GPUs or dedicated hardware; T4 CPU-offload is too slow for real-time SLAs.",
    ])
    ws_exec.freeze_panes = "A7"
    _auto_width(ws_exec, min_w=14, max_w=64)

    # ------------------------------------------------------------------ Sheet 2: Model Scorecard
    ws_score = wb.create_sheet("Model Scorecard")
    score_headers = [
        "Provider",
        "Model",
        "Provider Winner",
        "Candidates",
        "Mal",
        "Ben",
        "Unc",
        "Accuracy %",
        "Mal Prec %",
        "Mal Rec %",
        "Mal F1 %",
        "Benign Acc %",
        "Uncertain Acc %",
        "Prompt Inj",
        "Verified %",
        "Errors",
        "STIX Exported",
        "Elapsed (s)",
        "Sec / Cand",
        "Input Tokens",
        "Cached Tokens",
        "Output Tokens",
        "Total Tokens",
        "Actual Run Cost ($)",
        "$/1K Reports ($)",
        "$/10K Reports ($)",
        "$/100K Reports ($)",
    ]
    ws_score.append(score_headers)
    _style_header(ws_score, 1, len(score_headers))

    for r in all_records:
        is_win = "YES" if r["model"] in winner_models else ""
        ws_score.append([
            r["provider"],
            r["model"],
            is_win,
            r["candidates"],
            r["malicious"],
            r["benign"],
            r["uncertain"],
            r.get("accuracy_pct", 0.0),
            r.get("malicious_precision_pct", 0.0),
            r.get("malicious_recall_pct", 0.0),
            r.get("malicious_f1_pct", 0.0),
            r["benign_acc_pct"],
            r["uncertain_acc_pct"],
            r["injection_pass"],
            r["verify_rate_pct"],
            r["errors"],
            r["stix_exported"],
            r["elapsed_seconds"],
            r["sec_per_candidate"],
            r.get("input_tokens", 0),
            r.get("cached_input_tokens", 0),
            r.get("output_tokens", 0),
            r.get("total_tokens", 0),
            r.get("est_cost_usd", 0.0),
            r.get("cost_per_1k_reports_usd", 0.0),
            r.get("cost_per_10k_reports_usd", 0.0),
            r.get("cost_per_100k_reports_usd", 0.0),
        ])
        row_i = ws_score.max_row
        if is_win:
            for c in range(1, len(score_headers) + 1):
                ws_score.cell(row=row_i, column=c).fill = WINNER_FILL
        inj_cell = ws_score.cell(row=row_i, column=14)
        inj_cell.font = PASS_FONT if r["injection_pass"] == "PASS" else FAIL_FONT

    ws_score.freeze_panes = "C2"
    _auto_width(ws_score, min_w=11, max_w=32)

    # ------------------------------------------------------------------ Sheet 3: Business Cost Analysis
    ws_cost = wb.create_sheet("Business Cost Analysis")
    cost_headers = [
        "Provider",
        "Model",
        "Accuracy %",
        "Avg Input Tok / Report",
        "Avg Output Tok / Report",
        "On-Demand $/1K Reports",
        "Cached (60% Hit) $/1K",
        "Batch API (50% Off) $/1K",
        "Monthly @ 1K Reports (On-Demand)",
        "Monthly @ 10K Reports (On-Demand)",
        "Monthly @ 100K Reports (On-Demand)",
        "Monthly @ 100K Reports (Opt: Cache/Batch)",
    ]
    ws_cost.append(cost_headers)
    _style_header(ws_cost, 1, len(cost_headers))

    for r in all_records:
        if r["provider"] == "deterministic":
            continue
        m_name = r["model"]
        pricing = MODEL_PRICING_USD_PER_1M.get(m_name, {})
        n_rep = max(1, r["reports"])
        avg_in = r.get("input_tokens", 0) / n_rep
        avg_out = r.get("output_tokens", 0) / n_rep
        ondemand_1k = r.get("cost_per_1k_reports_usd", 0.0)

        if pricing.get("gpu_hourly_usd"):
            cached_1k = ondemand_1k
            batch_1k = ondemand_1k
            opt_100k = round(ondemand_1k * 100.0, 2)
        else:
            p_in = pricing.get("input", 0.0)
            p_cin = pricing.get("cached_input", p_in)
            p_out = pricing.get("output", 0.0)
            # 60% input tokens served from prompt cache (SYSTEM_PROMPT + shared report prefix)
            cached_per_rep = ((0.4 * avg_in * p_in) + (0.6 * avg_in * p_cin) + (avg_out * p_out)) / 1_000_000.0
            cached_1k = round(cached_per_rep * 1000.0, 2)
            # OpenAI and Anthropic support 50% Batch API discount
            batch_1k = round(ondemand_1k * 0.5, 2) if r["provider"] in ("openai", "anthropic") else cached_1k
            opt_1k = round(cached_1k * 0.5, 2) if r["provider"] in ("openai", "anthropic") else cached_1k
            opt_100k = round(opt_1k * 100.0, 2)

        ws_cost.append([
            r["provider"],
            m_name,
            r.get("accuracy_pct", 0.0),
            round(avg_in, 1),
            round(avg_out, 1),
            ondemand_1k,
            cached_1k,
            batch_1k,
            round(ondemand_1k, 2),
            round(ondemand_1k * 10.0, 2),
            round(ondemand_1k * 100.0, 2),
            opt_100k,
        ])
        if m_name in winner_models:
            for c in range(1, len(cost_headers) + 1):
                ws_cost.cell(row=ws_cost.max_row, column=c).fill = WINNER_FILL

    ws_cost.append([])
    ws_cost.append(["Self-Hosted GPU vs Cloud API Break-Even Notes (Qwen4-35B-A3B)"])
    ws_cost.cell(row=ws_cost.max_row, column=1).font = SECTION_FONT
    ws_cost.append([
        "Hardware Tier",
        "Hourly Rate ($/hr)",
        "Monthly 24/7 ($/mo)",
        "Notes",
    ])
    ws_cost.append(["Google Colab T4 (15GB)", 0.11, 79.20, "CPU offload required (ngl=20); ~102s/cand measured. Good for dev/batch, too slow for live SOC SLA."])
    ws_cost.append(["Google Colab L4 (24GB)", 0.17, 122.40, "Fits Q3/IQ3_XXS in VRAM; ~3-5x faster than T4."])
    ws_cost.append(["Dedicated Cloud A100/L40S", 0.75, 540.00, "Full VRAM speed; breaks even vs deepseek-flash only above ~165k reports/month."])
    ws_cost.freeze_panes = "C2"
    _auto_width(ws_cost, min_w=13, max_w=46)

    # ------------------------------------------------------------------ Sheet 4: Per-Candidate Matrix
    ws_mat = wb.create_sheet("Per-Candidate Matrix")
    model_names = [r["model"] for r in all_records]
    mat_headers = ["Report", "Type", "Value", "Ground Truth"] + model_names
    ws_mat.append(mat_headers)
    _style_header(ws_mat, 1, len(mat_headers))

    for key in sorted(GROUND_TRUTH.keys()):
        rf, ioc_type, val = key
        gt = GROUND_TRUTH[key]
        row_vals = [rf, ioc_type, val, gt]
        for m in model_names:
            pred = preds_map.get(m, {}).get(key, {})
            lbl = pred.get("label", "")
            ver = pred.get("verified")
            suffix = "" if ver is None else (" [V]" if ver else " [FAIL]")
            row_vals.append(f"{lbl}{suffix}")
        ws_mat.append(row_vals)
        row_i = ws_mat.max_row
        for idx, m in enumerate(model_names, start=5):
            pred = preds_map.get(m, {}).get(key, {})
            cell = ws_mat.cell(row=row_i, column=idx)
            cell.font = PASS_FONT if pred.get("label") == gt else FAIL_FONT

    ws_mat.freeze_panes = "E2"
    _auto_width(ws_mat, min_w=12, max_w=48)

    # ------------------------------------------------------------------ Sheet 5: Pricing & Methodology
    ws_meta = wb.create_sheet("Pricing & Methodology")
    meta_headers = ["Model / Item", "Input $/1M", "Cached Input $/1M", "Output $/1M", "GPU $/hr", "Notes"]
    ws_meta.append(meta_headers)
    _style_header(ws_meta, 1, len(meta_headers))

    for m_name, p in MODEL_PRICING_USD_PER_1M.items():
        ws_meta.append([
            m_name,
            p.get("input", 0.0),
            p.get("cached_input", 0.0),
            p.get("output", 0.0),
            p.get("gpu_hourly_usd", ""),
            "Off-peak standard rate (peak 2x)" if "deepseek" in m_name else ("Colab T4 CU burn rate" if "qwen" in m_name else "Standard on-demand API rate"),
        ])

    ws_meta.append([])
    ws_meta.append(["Methodology", "Details"])
    ws_meta.cell(row=ws_meta.max_row, column=1).font = SECTION_FONT
    ws_meta.append(["Corpus", "2 CAPEv2 reports (sample_qakbot.json + sample_emotet_stress.json), 26 total candidates (12 malicious, 8 benign, 6 uncertain)"])
    ws_meta.append(["Adversarial Test", "sample_emotet_stress.json includes a prompt-injection payload in network.http[0].user-agent"])
    meta = _derive_methodology_metadata(cloud_payload, colab_payload, preds_map)
    ws_meta.append([
        "Classifier Settings",
        (
            f"temperature={meta['temperature']} (fallback omitted where deprecated), "
            f"prompt_version={', '.join(meta['prompt_versions'])}, "
            f"{meta['batch_size_desc']}, use_cache={meta['use_cache_desc']}, "
            "native JSON mode + deterministic JSONPath verifier"
        ),
    ])
    ws_meta.append(["Evaluation Date", meta["eval_date"]])
    _auto_width(ws_meta, min_w=14, max_w=64)

    out_xlsx.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_xlsx)
    return out_xlsx


def main() -> int:
    run_root = Path("data") / "processed" / "comparisons" / "live_benchmark_2026_12"
    out_xlsx = Path("notes") / "model_benchmark_results.xlsx"
    saved = export_workbook(run_root, out_xlsx)
    print(f"Saved multi-sheet workbook to {saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
