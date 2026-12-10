# IOCulus

**IOCulus: LLM-Driven Indicator of Compromise Extraction from Sandbox Reports**
Final Year Project, Bachelor of Computer Science, IIUM - Nabil Alif bin Azmi & Mukhriz bin Faizal Ibrahim

IOCulus is a Python command-line prototype that reads CAPEv2 malware sandbox reports (JSON),
extracts candidate Indicators of Compromise (IP addresses, domains, URLs, file hashes) and
decides which ones are actually security-relevant. Sandbox reports mix malware activity with
normal Windows traffic (e.g. Google, Microsoft, Let's Encrypt), so a valid-looking value is not
automatically malicious. IOCulus compares three methods:

| Method | What it does |
|---|---|
| **A** - deterministic extraction | Every valid candidate is treated as malicious |
| **B** - rule-based filtering | A, minus candidates removed by fixed rules and MISP warning lists |
| **C** - LLM classification | An LLM labels each candidate malicious / benign / uncertain using behavioural context, with evidence checked against the original report |

Malicious, verified results are exported as **STIX 2.1** bundles.

```
CAPE report -> parser -> candidates -> baseline A / B or LLM (C) -> evidence verifier -> STIX 2.1
```

> **Status (FYP1, Week 7 milestone complete):** parser, Baseline A, context builder,
> LLM classifier (Method C, DeepSeek `deepseek-chat`), evidence verifier, STIX 2.1 export
> and the end-to-end `python -m ioculus run` CLI are working. Baseline B is next in Week 8.

---

## Project structure

```
ioculus/
├── ioculus/              # main package
│   ├── models.py         # shared data models (Candidate, ExtractionResult, Evidence, Prediction)
│   ├── parser.py         # deterministic IoC extraction from CAPEv2 JSON
│   ├── jsonpath.py       # resolves paths like network.dns[0].answers[2].data
│   ├── baselines.py      # Baseline A (and later B)
│   ├── context.py        # bounded behavioural context slice + prompt-injection guards
│   ├── classifier.py     # Method C: DeepSeek / Claude LLM classifier + run metadata logger
│   ├── verifier.py       # deterministic evidence verifier (path, snippet, candidate checks)
│   ├── stix_export.py    # STIX 2.1 bundle export
│   └── cli.py            # unified `python -m ioculus run` end-to-end command
├── scripts/
│   ├── select_reports.py # picks a reproducible sample of reports from the dataset zip
│   └── explore.py        # prints the structure of a report
├── tests/                # pytest test suite (45 unit & integration tests)
├── notes/devlog.md       # development log
├── data/                 # NOT in Git (see "Getting the data")
└── requirements.txt
```

---

## Setup on a new device

**Requirements:** Python 3.11 or newer, Git, about 20 GB free disk space for the dataset zip
(selected reports use under 1 GB).

### 1. Clone and create a virtual environment

**Windows (PowerShell)**
```powershell
git clone https://github.com/<username>/ioculus.git
cd ioculus
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
If `Activate.ps1` is blocked, run once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

**macOS / Linux**
```bash
git clone https://github.com/<username>/ioculus.git
cd ioculus
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Check the install

```powershell
python -m pytest -v
```
All tests should pass. Tests that need real reports are skipped automatically until the
data is in place.

---

## Getting the data

Reports are **not** stored in this repository (dataset redistribution terms). IOCulus uses the
[Avast-CTU Public CAPEv2 Dataset](https://github.com/avast/avast-ctu-cape-dataset).

1. From the dataset page, download the **full** version (`public_full_reports.zip`, about
   18.6 GB) and `public_labels.csv`. The reduced version has no network data and will not work.
2. Put both files in one folder, e.g. `~/Downloads/Public_Avast_CTU_CAPEv2_Dataset_Full/`.
   **Do not unzip** - the extracted archive is about 560 GB.
3. If your folder is elsewhere, edit `DATASET` at the top of `scripts/select_reports.py`.
4. Run:
   ```powershell
   python scripts/select_reports.py
   ```
   This reads reports directly from the zip and writes 15 Emotet + 15 Qakbot reports
   (10 dev + 5 eval each, fixed random seed 42) to `data/raw/dev` and `data/raw/eval`,
   plus a provenance file `data/manifest.csv`. It takes about 5-15 minutes.

> `data/raw/eval` is the held-out set. Do not open it or tune anything on it until the final
> evaluation.

---

## Running the pipeline

All commands are run from the project folder with the virtual environment active.
(On macOS/Linux use `/` instead of `\` in paths.)

**Run the whole pipeline in one command (`ioculus run`)**
```powershell
# Offline dry-run (deterministic mock LLM, no API key needed)
python -m ioculus run data\raw\dev\qakbot_29f25586761f.json --mock

# Live Method C (DeepSeek + evidence verifier; requires DEEPSEEK_API_KEY in .env)
python -m ioculus run data\raw\dev\qakbot_29f25586761f.json
python -m ioculus run data\raw\dev

# Baseline A end-to-end
python -m ioculus run data\raw\dev --method A
```
Outputs:
- Candidates: `data/processed/candidates/<report>.candidates.json`
- Audit JSON (every candidate with label, rationale, evidence, verification status): `data/processed/predictions/<method>/<report>.json`
- STIX 2.1 bundle (verified malicious indicators only): `data/processed/stix/<method>/<report>.stix.json`
- Run metadata log (model, prompt version, settings, elapsed seconds): `data/processed/runs/run_log.jsonl`

**Look at a report's structure or bounded LLM context**
```powershell
python scripts\explore.py data\raw\dev\qakbot_29f25586761f.json
python -m ioculus.context data\raw\dev\qakbot_29f25586761f.json --limit 3
```

**1. Extract candidate IoCs**
```powershell
python -m ioculus.parser data\raw\dev\qakbot_29f25586761f.json   # one report, shows a table
python -m ioculus.parser data\raw\dev --save                       # all dev reports
```
Output: `data/processed/candidates/<report>.candidates.json`

**2. Run Baseline A or Method C (LLM Classifier + Verifier)**
```powershell
python -m ioculus.baselines a data\processed\candidates
python -m ioculus.classifier data\raw\dev --save
```
Output: `data/processed/predictions/A/<report>.json` or `data/processed/predictions/C/<report>.json`

**3. Export to STIX 2.1**
```powershell
python -m ioculus.stix_export A
python -m ioculus.stix_export C
```
Output: `data/processed/stix/<method>/<report>.stix.json`

To view a bundle, open the [OASIS STIX Visualizer](https://oasis-open.github.io/cti-stix-visualization/)
and load the `.stix.json` file.

**Run the tests**
```powershell
python -m pytest -v
```

---

## Safety notes

- The dataset contains JSON reports only, **no malware binaries**.
- Never visit URLs or run commands found inside reports; treat all report content as untrusted.
- API keys (for the LLM step) go in a `.env` file, which is excluded from Git.
- `data/` is excluded from Git; never commit reports or derived outputs.

---

## References

- CAPE Sandbox documentation: https://capev2.readthedocs.io/
- Avast-CTU Public CAPEv2 Dataset: https://github.com/avast/avast-ctu-cape-dataset
- STIX 2.1 specification: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- MISP warning lists: https://github.com/MISP/misp-warninglists
