# Comparative Research: Projects Similar to IOCulus

This report surveys academic papers, open-source tools, and commercial sandbox platforms that overlap with **IOCulus** ([README.md](../README.md))—an LLM-driven pipeline for extracting candidate Indicators of Compromise (IoCs) from CAPEv2 malware sandbox JSON reports, disambiguating malicious indicators from benign Windows/CDN noise and dual-use services (`malicious` / `benign` / `uncertain`), verifying every LLM citation deterministically against the raw JSON ([verifier.py](../ioculus/verifier.py)), and exporting validated **STIX 2.1** bundles with `Note`-based provenance.

---

## Master Comparison Matrix

| System / Project | Type | Input Source | Core Method | Benign / Dual-Use Noise Filtering | Evidence / Hallucination Verification | Prompt-Injection Guard | Output Format | Open & Reproducible |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **IOCulus (Ours)** | FYP Research Prototype | CAPEv2 JSON (Avast-CTU) | Hybrid: deterministic parser + bounded context slicer + LLM 3-way classifier | Contextual 3-way (`malicious` / `benign` / `uncertain`) vs. Baselines A & B | **Deterministic**: all-citations-must-pass JSONPath + substring check; fails to `uncertain` | **Yes** (`<untrusted_report_data>` boundary + regex/tag guard) | Validated STIX 2.1 + `Note` provenance + audit JSON | Yes (CLI + mock mode) |
| **CG-CTI** (Kekatos et al., 2026) | Academic (CRITIS 2026) | CAPEv2 + critical-infra sensors | Deterministic STIX conversion + KG corroboration + LLM summarization | Cross-source confidence qualification & enforcement gating | Grounded LLM summary (claims must cite STIX object or marked unsupported) | Not reported | STIX 2.1 + KG + grounded narrative | Partial (consortium project) |
| **`idaholab/cape2stix`** (INL) | Open-Source Tool | CAPEv2 JSON | Deterministic rule/schema mapping | None (maps raw sandbox artifacts directly) | N/A (deterministic) | N/A | STIX 2.1 | Yes (archived GitHub) |
| **MISP + CAPEv2/Cuckoo & Warninglists** | Open-Source Operational Stack | CAPEv2 / Cuckoo JSON | Deterministic import (`misp.py` / `cuckoo_import.py`) + static allowlists | Static lists (`misp-warninglists`: Cloudflare, Google, Akamai, etc.) | N/A (deterministic) | N/A | MISP events (exportable to STIX) | Yes |
| **VMRay / Joe Sandbox** | Commercial Sandboxes | Live malware detonation | Hypervisor VTI scoring (VMRay); rules + GenAI summary (Joe Sandbox) | Proprietary artifact-vs-IoC engines & OS baseline filtering | Closed / proprietary rules | Proprietary / closed | STIX 2.1 / TAXII / JSON | No (commercial) |
| **aCTIon** (Siracusano et al., 2023) | Academic (`arXiv:2307.10214`) | Unstructured CTI blogs/PDFs | LLM (GPT-3.5) structured extraction pipeline | Assumes prose IoCs are already analyst-curated | Basic source-text string-existence check | Not reported | STIX 2.1 (SDOs + SROs) | Yes (204-report benchmark) |
| **IntelEX** (Xu et al., 2024) | Academic (`arXiv:2412.10872`) | Unstructured CTI reports | LLM attack-level extraction + **LLM-as-a-judge** | Probabilistic LLM judge filters extraction noise | **Probabilistic** (LLM-as-a-judge) | Not reported | Structured attack-level CTI | Research code |
| **AZERG** (Lekssays et al., 2025) | Academic (`arXiv:2507.16576`) | Unstructured CTI text | LLM entity & relationship extraction | Not designed for sandbox OS telemetry noise | Schema/evaluation validation | Not reported | STIX 2.1 entity/relation graphs | Research prototype |
| **iACE** (2016) / **CyNER** (2022) | Academic NLP Baselines | Unstructured CTI articles | Dependency-graph mining (iACE); BERT/RoBERTa NER + heuristics (CyNER) | Context terms / keyphrases for finding IoCs in text, not sandbox noise | N/A (extractive NLP) | N/A | OpenIOC (iACE) / STIX (CyNER) | Yes (CyNER library) |
| **BEACON** (Perera & Jiang, 2025) | Academic (`arXiv:2509.14519`) | CAPEv2 JSON (**Avast-CTU**) | LLM text embeddings + 1D CNN | N/A (sample-level malware family classification, not IoCs) | N/A | N/A | Malware family label | Research prototype |
| **IcePorge CAPEv2 AI** | Open-Source Plugin | CAPEv2 JSON | Direct LLM summarization (AWS Bedrock / Ollama) | Ad-hoc prompt instructions only | None (free-form JSON summary) | Not reported | Custom `llm_analysis.json` | Yes (GitHub) |

---

## Detailed Comparison by Category

### 1. Sandbox-to-STIX & Operational IoC Filtering (Closest Direct Comparators)

These projects operate on the same raw data domain as IOCulus—dynamic malware sandbox reports—and confront the same operational problem: raw sandbox logs mix true C2 traffic with harmless OS background noise.

#### CG-CTI — *From Sandbox to Enforcement* (Kekatos et al., CRITIS 2026, `arXiv:2610.07310`)
CG-CTI is the closest academic peer to IOCulus. Developed under the CYBERGUARD consortium, it converts CAPEv2 sandbox outputs into STIX 2.1, feeds them into a knowledge graph alongside other infrastructure sensor data, and assigns each object a confidence tier based on provenance, cross-source corroboration, and observation durability. Only corroborated intelligence passes the gate for automated blocking; lower-confidence items go to analysts. It also includes a grounded LLM summarization stage where every claim must cite a supporting intelligence object or be flagged as unsupported.

* **How IOCulus differs:** CG-CTI relies on external multi-sensor corroboration to tell reliable indicators from noise and uses its LLM *after* conversion to narrate summaries. IOCulus works in a self-contained single-report setting and puts the LLM *inline* on individual candidate IoCs, using cross-referenced behavioural context (DNS answers, HTTP URIs, CAPE signatures, commands) to separate benign infrastructure (like `x1.c.lencr.org`) and dual-use reconnaissance (`www.ip-adress.com`) from C2 servers—backed by a deterministic JSONPath verifier before STIX export.

#### `idaholab/cape2stix` (Idaho National Laboratory)
An open-source utility (Zachary Priest, [github.com/idaholab/cape2stix](https://github.com/idaholab/cape2stix), now archived) built specifically to translate CAPEv2 sandbox reports and extracted malware configs into STIX 2.1 bundles for Threat Intelligence Platforms and graph databases.

* **How IOCulus differs:** `cape2stix` performs purely deterministic structural translation. Conceptually, it sits in the same tier as IOCulus's **Baseline A**: if a sandbox VM reaches out to a Google IP (`172.217.23.227`) or Akamai CDN during detonation, deterministic translation exports it without questioning behavioural intent. IOCulus explicitly measures how much precision improves when contextual LLM classification and verification sit between parsing and STIX serialization.

#### MISP + CAPEv2/Cuckoo Importers & `misp-warninglists`
In real SOC workflows, the standard open-source setup uses CAPEv2's built-in MISP reporting module (`modules/reporting/misp.py`) or `MISP/misp-modules` (`cuckoo_import.py`) to extract hashes, IPs, domains, and URLs into MISP, then filters false positives with `MISP/misp-warninglists` (curated JSON lists of public DNS resolvers, cloud IP ranges, top domains, and RFC1918 blocks).

* **How IOCulus differs:** This exact stack is what IOCulus's **Baseline B** (planned for Week 8) is designed to model and benchmark against. Static warning lists catch well-known shared infrastructure quickly and cheaply, but they are brittle: they require continuous maintenance, miss less-common benign services, and cannot make nuanced calls on dual-use services (e.g., a legitimate "what-is-my-IP" site abused by Qakbot) that warrant an `uncertain` label for analyst review rather than silent dropping or blind blocking.

#### Commercial Enterprise Sandboxes: VMRay & Joe Sandbox
Commercial platforms explicitly distinguish raw **analysis artifacts** from high-confidence **IoCs**. VMRay uses hypervisor-level monitoring and proprietary **VMRay Threat Identifiers (VTIs)** to score behaviors and strip out OS noise before exporting clean STIX 2.1 feeds. Joe Sandbox combines static/dynamic heuristics (YARA, Sigma, Suricata) with generative AI summarization to contextualize anomalies before indicator export.

* **How IOCulus differs:** Both platforms are closed-source commercial products whose filtering rules and AI prompts cannot be audited or reproduced academically. IOCulus delivers an open, inspectable pipeline where every exported STIX `Indicator` carries a standard STIX `Note` linking back to the exact CAPEv2 JSON paths and verification status.

---

### 2. LLM-Driven CTI & STIX 2.1 Extraction Frameworks

Most published LLM-to-STIX research starts from **unstructured threat intelligence prose** (vendor blogs, APT PDFs, advisories) rather than raw sandbox telemetry. They are still essential comparators because they tackle the same LLM reliability challenges: schema conformance and hallucination control.

#### aCTIon — *Time for aCTIon* (Siracusano et al., 2023, `arXiv:2307.10214`)
A widely cited benchmark and tool that uses LLMs (originally GPT-3.5) to turn unstructured CTI reports into structured STIX 2.1 objects, releasing an open benchmark of 204 real-world threat reports. To curb hallucinations, aCTIon constrains prompts to the input text and runs string-existence checks confirming extracted entities appear in the source document.

* **How IOCulus differs:** Threat blogs are already filtered by human analysts—if an IP appears in an APT report, it is almost always malicious, so the hard task is finding entities and relationships in prose. In CAPEv2 JSON, finding candidate strings is trivial (`parser.py` handles it deterministically); the hard task is deciding which valid strings are actually malicious. IOCulus also strengthens grounding from simple text presence to **structural JSONPath resolution + contiguous substring verification** with an all-citations-must-pass rule.

#### IntelEX (Xu et al., Dec 2024, `arXiv:2412.10872`)
An LLM-driven framework for extracting fine-grained, attack-level threat intelligence from unstructured reports. To tackle false positives and extraction noise, IntelEX introduces an **LLM-as-a-judge** module that cross-examines extracted outputs.

* **How IOCulus differs:** Using an LLM to verify another LLM remains probabilistic—the judge can still hallucinate or reinforce shared biases. IOCulus decouples semantic judgment (LLM) from factual grounding (**deterministic Python verifier** in [verifier.py](../ioculus/verifier.py)), guaranteeing zero invented candidates and zero unresolvable JSON citations ever reach the STIX 2.1 output.

#### AZERG — *From Text to Actionable Intelligence* (Lekssays, Sencar & Yu, Jul 2025, `arXiv:2507.16576`)
Automates STIX 2.1 entity (SDO) and relationship (SRO) extraction from unstructured CTI narratives using LLMs, focusing on richer threat-graph reconstruction than simple indicator lists.

* **How IOCulus differs:** AZERG targets full relational STIX graphs from narrative text, whereas IOCulus focuses deeply on indicator-level precision, sandbox noise reduction, prompt-injection defense against untrusted malware telemetry, and verifiable STIX `Indicator` + `Note` provenance.

---

### 3. Pre-LLM NLP IoC Extraction Baselines (Historical Context)

#### iACE (Liao et al., ACM CCS 2016) & CyNER (Alam et al., 2022, `arXiv:2204.05754`)
These two systems represent the pre-LLM evolution of automated IoC extraction from unstructured text:
* **iACE** uses grammatical dependency parsing and graph mining to link putative IoC tokens to surrounding context verbs (e.g., "downloads from") and export OpenIOC records.
* **CyNER** combines transformer NER (BERT/RoBERTa) with regex heuristics and keyphrase extraction to handle both in-prose entities and raw "orphan" IoC lists at the bottom of reports, exporting STIX.

* **Why include them in the FYP comparison:** They anchor the literature review by showing why classic NLP extraction does not solve the sandbox problem. Both assume the main challenge is *locating* IoCs inside free text. Applying them to CAPEv2 JSON would either be redundant (the JSON schema already separates IPs, domains, URLs, and hashes) or still fail to filter benign Windows/CDN traffic.

---

### 4. LLM & ML Systems on CAPEv2 / Avast-CTU Data (Same Dataset, Different Task)

#### BEACON (Perera & Jiang, Sep 2025, `arXiv:2509.14519`)
Uses the exact same **Avast-CTU Public CAPEv2 Dataset** as IOCulus. BEACON converts raw CAPEv2 behavioural logs into dense LLM text embeddings (using Gemini embedding models) and feeds them into a 1D CNN for malware family classification. (Related work like **MicroscoPE**, 2026, similarly uses Hierarchical Multiple Instance Learning on Avast-CTU CAPEv2 JSON.)

* **How IOCulus differs:** BEACON answers a *sample-level* question ("Which malware family does this binary belong to?"). IOCulus answers an *indicator-level* CTI question ("Given this report, which specific IPs, domains, URLs, and dropped hashes are malicious enough to share as STIX 2.1 indicators, and what verbatim evidence proves it?").

#### IcePorge / CAPEv2 AI Analysis (`github.com/IcePorge`)
An open-source extension that wires CAPEv2 directly to AWS Bedrock (Claude) or local Ollama models to produce automated static/dynamic behavioural summaries cached as `llm_analysis.json`.

* **How IOCulus differs:** Community LLM plugins for CAPEv2 treat the LLM as a general report summarizer. They lack bounded per-candidate cross-referenced context slicing ([context.py](../ioculus/context.py)), explicit prompt-injection sanitization for untrusted strings embedded by malware authors, deterministic evidence verification, and validated STIX 2.1 output.

---

## Positioning IOCulus: Research Gap & Honest Trade-offs

### The Specific Gap IOCulus Fills
Looking across all ten comparators, existing work splits into three disconnected silos:
1. **Unstructured CTI-to-STIX tools** (iACE, CyNER, aCTIon, IntelEX, AZERG) work on clean, human-curated threat blogs rather than noisy dynamic sandbox telemetry.
2. **Sandbox-to-CTI converters** (`cape2stix`, MISP importers + warning lists) handle CAPEv2 JSON directly, but rely on unfiltered mapping or brittle static allowlists that cannot reason about behavioural context or dual-use infrastructure.
3. **Sandbox ML/LLM tools** (BEACON, IcePorge) ingest CAPEv2/Avast-CTU reports, but output sample-level family labels or unverified narrative summaries rather than grounded, shareable STIX 2.1 indicators.

Even the closest peer (**CG-CTI**, 2026) depends on multi-source enterprise infrastructure telemetry for confidence scoring and leaves the LLM at the summarization layer rather than per-candidate disambiguation.

IOCulus sits directly at the intersection of these gaps by combining **four design properties rarely found together in open research**:
* **Behavioural disambiguation of sandbox noise** (3-way `malicious` / `benign` / `uncertain` classification using bounded, cross-referenced CAPEv2 context).
* **Deterministic anti-hallucination verification** (all-citations-must-pass JSONPath + substring check that automatically downgrades ungrounded predictions to `uncertain` before STIX export).
* **Adversarial input hardening** (explicit `<untrusted_report_data>` XML delimiters, control-char stripping, and prompt-injection pattern detection on malware-controlled strings).
* **Controlled A / B / C ablation design** (benchmarking LLM classification against both deterministic extraction and planned MISP warning-list filtering on the exact same candidate set).

### Honest Limitations / Trade-offs
A balanced comparative analysis also notes where other systems go further than IOCulus:
* **Atomic IoCs vs. Full Attack Graphs:** Unlike AZERG or aCTIon, IOCulus exports `Indicator`, `Identity`, and `Note` objects rather than full STIX SDO/SRO graphs (`attack-pattern`, `threat-actor`, MITRE ATT&CK relationships).
* **Single-Report Context vs. Cross-Source Corroboration:** Unlike CG-CTI or commercial platforms with global prevalence telemetry (VMRay, ANY.RUN), IOCulus judges each indicator using only one CAPEv2 report at a time (without live threat-feed lookups or multi-sandbox correlation).
* **Scope of Malware Families & IoC Types:** Evaluation currently targets two banking trojan families (Emotet and Qakbot) and four core indicator types (IP, domain, URL, SHA-256), whereas full sandbox parsers like `cape2stix` also serialize host artifacts such as mutexes and registry keys.

---

## References

1. **Kekatos, N., et al. (2026).** *From Sandbox to Enforcement: Confidence-Qualified Threat Intelligence for Critical Infrastructure* (CG-CTI). CRITIS 2026 / `arXiv:2610.07310`.
2. **Perera, W. S., & Jiang, H. (2025).** *BEACON: Behavioral Malware Classification with Large Language Model Embeddings and Deep Learning*. `arXiv:2509.14519`.
3. **Lekssays, A., Sencar, H. T., & Yu, T. (2025).** *From Text to Actionable Intelligence: Automating STIX Entity and Relationship Extraction* (AZERG). `arXiv:2507.16576`.
4. **Xu, M., Wang, H., Liu, J., Lin, Y., Xu, C., Lim, H. W., & Dong, J. S. (2024).** *IntelEX: A LLM-driven Attack-level Threat Intelligence Extraction Framework*. `arXiv:2412.10872`.
5. **Siracusano, G., Sanvito, D., et al. (2023).** *Time for aCTIon: Automated Analysis of Cyber Threat Intelligence in the Wild*. `arXiv:2307.10214`.
6. **Alam, M. T., Bhusal, D., Park, Y., & Rastogi, N. (2022).** *CyNER: A Python Library for Cybersecurity Named Entity Recognition*. `arXiv:2204.05754`.
7. **Liao, X., Yuan, K., Wang, X., Li, Z., Xing, L., & Beyah, R. (2016).** *Acing the IOC Game: Toward Automatic Discovery and Analysis of Open-Source Cyber Threat Intelligence* (iACE). ACM CCS 2016.
8. **Priest, Z. / Idaho National Laboratory.** *cape2stix: Convert CAPEv2 reports to STIX 2.1*. [github.com/idaholab/cape2stix](https://github.com/idaholab/cape2stix).
9. **MISP Project.** *MISP Warninglists & MISP Modules (`cuckoo_import`)*. [github.com/MISP/misp-warninglists](https://github.com/MISP/misp-warninglists).
10. **Avast & CTU Prague (2022).** *Avast-CTU Public CAPE Dataset*. [github.com/avast/avast-ctu-cape-dataset](https://github.com/avast/avast-ctu-cape-dataset).
11. **IcePorge.** *CAPEv2 AI Analysis Extension*. [github.com/IcePorge](https://github.com/IcePorge).
