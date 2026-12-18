# Multi-Provider LLM Benchmark & Business Cost Analysis

**Full data & per-candidate matrix:** [model_benchmark_results.xlsx](model_benchmark_results.xlsx) (5 tabs: *Executive Summary*, *Model Scorecard*, *Business Cost Analysis*, *Per-Candidate Matrix*, *Pricing & Methodology*) | [Google Sheets View](https://docs.google.com/spreadsheets/d/1O9YIFbCOseyPy-sn_E4Yz1L1C_4-601s8KJGNR4QZVM/edit?usp=drivesdk)

## Evaluation Setup
- **Corpus:** 26 candidates across 2 CAPEv2 reports (`data/sample_qakbot.json` + `data/sample_emotet_stress.json`, 12 malicious / 8 benign / 6 uncertain), including an embedded prompt-injection payload in `network.http[0].user-agent`.
- **Comparators:** Deterministic **Baseline A** & **Baseline B**, plus **12 live LLMs** across DeepSeek, Anthropic, OpenAI, and Google Colab (`qwen4-35b-a3b` on Tesla T4).
- **Settings:** `temperature=0.0` (omitted where deprecated on Claude 5.5), `prompt_version=v1`, native JSON mode + deterministic JSONPath evidence verifier.

---

## Best Model per Provider (Production Selection)

| Provider | Winning Model | Accuracy | Malicious F1 | Verified | Errors | Sec / Cand | On-Demand $/1K Reports | Cached / Batch $/1K |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **DeepSeek** | `deepseek-flash` | **96.2%** | 95.7% | 96.2% | 1 | **1.98s** | **$3.24** | ~$1.98 |
| **Anthropic** | `claude-haiku-5-5` | **96.2%** | 95.7% | **100.0%** | **0** | 3.84s | **$5.67** | ~$1.97 (Batch+Cache) |
| **OpenAI** | `gpt-5.4-mini` | 92.3% | **100.0%** | **100.0%** | **0** | 2.51s | **$19.61** | ~$7.61 (Batch+Cache) |
| **Colab / Self-Hosted** | `qwen4-35b-a3b` | 88.5% | 85.7% | 84.6% | 4 | 102.19s | $0 API ($40.59 T4 GPU) | — |
| *Baseline B* | *rules + MISP* | *76.9%* | *100.0%* | *N/A* | *0* | *0.02s* | *$0.00* | — |
| *Baseline A* | *all malicious* | *46.2%* | *63.2%* | *N/A* | *0* | *0.01s* | *$0.00* | — |

---

## Business Cost-Performance Takeaways

1. **Overall Default (`deepseek-flash`):** Hits the top accuracy tier (96.2% vs. 76.9% Baseline B and 46.2% Baseline A) at **$3.24 per 1,000 reports** and **1.98s/candidate** — 7.3x cheaper and 3.7x faster than `deepseek-v4-pro` ($23.78/1k) for identical accuracy.
2. **High-Assurance / US Cloud Alternative (`claude-haiku-5-5`):** Matches 96.2% accuracy with **100% evidence verification and 0 errors** at **$5.67 per 1,000 reports** (14x cheaper than `claude-sonnet-5-5` at $79.90/1k and 30x cheaper than `claude-opus-5-5` at $169.69/1k). With Anthropic's 50% Batch API + prompt caching, cost drops below **$2.00 per 1,000 reports**.
3. **OpenAI (`gpt-5.4-mini`):** Delivers 92.3% accuracy, 100% malicious F1, and 100% verification at **$19.61 per 1,000 reports** — matching flagship `gpt-5.4` (92.3% at $65.45/1k) at 30% of the cost, while outperforming `gpt-4o-mini` (69.2%) and `gpt-5.4-nano` (80.8%).
4. **Self-Hosted Open-Weight (`qwen4-35b-a3b` on Colab T4):** Achieves 88.5% accuracy (100% malicious precision) with zero external data sharing, but CPU-offloaded T4 inference (`ngl=20`) averages **102.2s/candidate** (~$40.59/1k reports in Colab T4 compute units). Self-hosting only beats cloud API unit economics on dedicated L4/A100 GPUs above ~165,000 reports/month or when strict air-gapped data residency is required.
