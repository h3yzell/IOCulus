# Comparative Analysis: IOCulus vs. Related Systems

This document compares **IOCulus** ([README.md](../README.md)) against the **four closest comparable systems**, chosen to cover each core axis of the project:

1. **`idaholab/cape2stix`** — deterministic CAPEv2-to-STIX conversion (mirrors IOCulus **Baseline A**).
2. **MISP + CAPEv2/Cuckoo Importers & `misp-warninglists`** — deterministic sandbox extraction plus static allowlist filtering (mirrors IOCulus **Baseline B**, planned for Week 8).
3. **CG-CTI (Kekatos et al., 2026)** — the closest academic CAPEv2-to-STIX pipeline with confidence gating and grounded LLM summarisation.
4. **IntelEX (Xu et al., 2024)** — LLM-driven CTI extraction using probabilistic **LLM-as-a-judge** filtering, contrasting directly with IOCulus's deterministic evidence verifier ([verifier.py](../ioculus/verifier.py)).

---

## Comparison Matrix

| System | Type | Input Source | Core Method | Benign / Dual-Use Noise Filtering | Evidence / Hallucination Verification | Prompt-Injection Guard | Output Format | Open & Reproducible |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **IOCulus (Ours)** | FYP Research Prototype | CAPEv2 JSON (Avast-CTU) | Hybrid: deterministic parser + bounded context slicer + LLM 3-way classifier | Contextual 3-way (`malicious` / `benign` / `uncertain`) vs. Baselines A & B | **Deterministic**: all-citations-must-pass JSONPath + substring check; fails to `uncertain` | **Yes** (`<untrusted_report_data>` boundary + regex/tag guard) | Validated STIX 2.1 + `Note` provenance + audit JSON | Yes (CLI + mock mode) |
| **CG-CTI** (Kekatos et al., 2026) | Academic (CRITIS 2026) | CAPEv2 + critical-infra sensors | Deterministic STIX conversion + KG corroboration + LLM summarisation | Cross-source confidence qualification & enforcement gating | Grounded LLM summary (claims must cite STIX object or marked unsupported) | Not reported | STIX 2.1 + KG + grounded narrative | Partial (consortium project) |
| **`idaholab/cape2stix`** (INL) | Open-Source Tool | CAPEv2 JSON | Deterministic schema/rule mapping | None (maps raw sandbox artefacts directly) | N/A (deterministic) | N/A | STIX 2.1 | Yes (archived GitHub) |
| **MISP + CAPEv2/Cuckoo & Warninglists** | Open-Source Operational Stack | CAPEv2 / Cuckoo JSON | Deterministic import (`misp.py` / `cuckoo_import.py`) + static allowlists | Static lists (`misp-warninglists`: Cloudflare, Google, Akamai, etc.) | N/A (deterministic) | N/A | MISP events (exportable to STIX) | Yes |
| **IntelEX** (Xu et al., 2024) | Academic (`arXiv:2412.10872`) | Unstructured CTI reports | LLM attack-level extraction + **LLM-as-a-judge** | Probabilistic LLM judge filters extraction noise | **Probabilistic** (LLM-as-a-judge) | Not reported | Structured attack-level CTI | Research code |

---

## System-by-System Comparison

### 1. CG-CTI — *From Sandbox to Enforcement* (Kekatos et al., CRITIS 2026, `arXiv:2610.07310`)
CG-CTI is the closest academic peer to IOCulus. Developed under the CYBERGUARD consortium, it converts CAPEv2 sandbox outputs into STIX 2.1, correlates them in a knowledge graph alongside critical-infrastructure sensor telemetry, and assigns each object a confidence status based on provenance, cross-source corroboration, and observation durability. Only corroborated intelligence passes the gate for automated blocking; lower-confidence items are routed to analysts. It also includes a grounded LLM summarisation stage where every statement must cite a supporting intelligence object or be flagged as unsupported.

* **How IOCulus differs:** CG-CTI relies on external multi-sensor corroboration to separate reliable indicators from noise and uses its LLM *after* conversion for narrative summarisation. IOCulus operates in a self-contained single-report setting and puts the LLM *inline* on individual candidate IoCs, using bounded, cross-referenced CAPEv2 behavioural context ([context.py](../ioculus/context.py)) to disambiguate benign infrastructure (e.g., Let's Encrypt `x1.c.lencr.org`) and dual-use reconnaissance (`www.ip-adress.com`) from C2 servers—backed by a deterministic JSONPath verifier before STIX export.

### 2. `idaholab/cape2stix` (Idaho National Laboratory)
An open-source utility (Zachary Priest, [github.com/idaholab/cape2stix](https://github.com/idaholab/cape2stix), now archived) built specifically to translate CAPEv2 sandbox reports and extracted malware configs into STIX 2.1 bundles for Threat Intelligence Platforms and graph databases.

* **How IOCulus differs:** `cape2stix` performs purely deterministic structural translation. Conceptually, it corresponds to IOCulus's **Baseline A**: if a sandbox VM contacts a benign Google IP (`172.217.23.227`) or Akamai CDN during execution, deterministic conversion exports it without evaluating behavioural intent. IOCulus explicitly measures how much precision improves when contextual LLM classification and deterministic evidence verification sit between parsing and STIX serialisation.

### 3. MISP + CAPEv2/Cuckoo Importers & `misp-warninglists`
In operational SOC workflows, the standard open-source baseline uses CAPEv2's built-in MISP reporting module (`modules/reporting/misp.py`) or `MISP/misp-modules` (`cuckoo_import.py`) to extract hashes, IPs, domains, and URLs into MISP, then suppresses known false positives with `MISP/misp-warninglists` (curated JSON lists of public DNS resolvers, cloud IP ranges, top domains, and RFC1918 blocks).

* **How IOCulus differs:** This stack is what IOCulus's **Baseline B** (planned for Week 8) is designed to model and benchmark against. Static warning lists catch well-known shared infrastructure cheaply and deterministically, but they are brittle: they require continuous list maintenance, miss uncommon benign services, and cannot make contextual calls on dual-use services (e.g., a legitimate "what-is-my-IP" site contacted by Qakbot) that warrant an `uncertain` label for analyst review rather than silent dropping or blind blocking.

### 4. IntelEX (Xu et al., Dec 2024, `arXiv:2412.10872`)
An LLM-driven framework for extracting attack-level threat intelligence from unstructured CTI reports. To reduce false positives and extraction noise, IntelEX uses an **LLM-as-a-judge** module—a second LLM stage that cross-examines extracted outputs against the source text.

* **How IOCulus differs:** IntelEX operates on human-written threat prose rather than noisy sandbox JSON, and its verification step remains **probabilistic** (a judge LLM can still misread context, agree with plausible-sounding hallucinations, or vary across runs). IOCulus decouples semantic classification (LLM) from factual grounding by running a **deterministic Python verifier** ([verifier.py](../ioculus/verifier.py)) that resolves every cited JSON path against the raw report and checks contiguous substring match, guaranteeing that zero invented candidates and zero unresolvable citations ever reach the STIX 2.1 bundle.

---

## Positioning IOCulus: Gap & Trade-offs

### The Gap IOCulus Fills
None of the four comparators combines all four properties in a single open, single-report sandbox pipeline:
* **Behavioural disambiguation of sandbox noise** (`malicious` / `benign` / `uncertain`) from raw CAPEv2 JSON, moving beyond unfiltered conversion (`cape2stix`) and static allowlists (`misp-warninglists`).
* **Deterministic anti-hallucination verification** (all-citations-must-pass JSONPath + substring check that automatically downgrades failed predictions to `uncertain`), replacing probabilistic LLM-as-a-judge checks (IntelEX).
* **Adversarial input hardening** (`<untrusted_report_data>` XML delimiters, control-char stripping, and prompt-injection pattern detection on malware-controlled strings).
* **Controlled A / B / C ablation design** benchmarking LLM classification directly against deterministic extraction (Baseline A) and planned MISP warning-list filtering (Baseline B) on the exact same candidate set.

### Honest Limitations / Trade-offs
* **Single-Report Context vs. Multi-Sensor Corroboration:** Unlike CG-CTI, IOCulus judges each indicator from a single CAPEv2 report without cross-source sensor correlation or live threat-feed lookups.
* **Atomic IoCs vs. Broader Artefacts & Attack Graphs:** IOCulus exports STIX 2.1 `Indicator`, `Identity`, and `Note` objects for four core IoC types (IP, domain, URL, SHA-256) across Emotet and Qakbot, whereas `cape2stix` also maps host artefacts (mutexes, registry keys) and IntelEX targets higher-level attack-step semantics.

---

## References

1. **Kekatos, N., et al. (2026).** *From Sandbox to Enforcement: Confidence-Qualified Threat Intelligence for Critical Infrastructure* (CG-CTI). CRITIS 2026 / `arXiv:2610.07310`.
2. **Xu, M., Wang, H., Liu, J., Lin, Y., Xu, C., Lim, H. W., & Dong, J. S. (2024).** *IntelEX: A LLM-driven Attack-level Threat Intelligence Extraction Framework*. `arXiv:2412.10872`.
3. **Priest, Z. / Idaho National Laboratory.** *cape2stix: Convert CAPEv2 reports to STIX 2.1*. [github.com/idaholab/cape2stix](https://github.com/idaholab/cape2stix).
4. **MISP Project.** *MISP Warninglists & MISP Modules (`cuckoo_import`)*. [github.com/MISP/misp-warninglists](https://github.com/MISP/misp-warninglists).
5. **Avast & CTU Prague (2022).** *Avast-CTU Public CAPE Dataset*. [github.com/avast/avast-ctu-cape-dataset](https://github.com/avast/avast-ctu-cape-dataset).
