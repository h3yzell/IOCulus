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
| **B** - rule-based filtering | A, minus candidates removed by fixed rules and MISP warning lists (removed = benign, the rest malicious) |
| **C** - LLM classification | An LLM labels each candidate malicious / benign / uncertain using behavioural context, with evidence checked against the original report |

Malicious, verified results are exported as **STIX 2.1** bundles.

```
CAPE report -> parser -> candidates -> baseline A / B or LLM (C) -> evidence verifier -> STIX 2.1
```

> **Status (FYP1, Week 8):** parser, Baseline A, Baseline B (fixed rules + MISP warning
> lists), context builder, multi-provider LLM classifier (Method C, DeepSeek `deepseek-flash`
> default), evidence verifier, STIX 2.1 export, the end-to-end `python -m ioculus run` CLI,
> and a Streamlit web UI (`streamlit run app.py`) are working.

---

## Project structure

```
ioculus/
├── ioculus/              # main package
│   ├── models.py         # shared data models (Candidate, ExtractionResult, Evidence, Prediction)
│   ├── parser.py         # deterministic IoC extraction from CAPEv2 JSON
│   ├── jsonpath.py       # resolves paths like network.dns[0].answers[2].data
│   ├── baselines.py      # Baseline A and Baseline B (fixed rules B1-B5 + MISP warning lists)
│   ├── warninglists.py   # loads MISP warning lists and matches IoC values against them
│   ├── misp_warninglists/ # pinned MISP warning-list snapshot used by Baseline B
│   ├── context.py        # bounded behavioural context slice + prompt-injection guards
│   ├── classifier.py     # Method C: multi-provider LLM classifier (DeepSeek default) + run metadata logger
│   ├── verifier.py       # deterministic evidence verifier (path, snippet, candidate checks)
│   ├── stix_export.py    # STIX 2.1 bundle export
│   ├── cli.py            # unified `python -m ioculus run` end-to-end command
│   ├── auth.py           # web UI accounts, roles and password checks
│   ├── ratelimit.py      # login lockout, LLM quotas and concurrency cap
│   └── ui_helpers.py     # non-UI logic behind the web UI (inputs, rows, filters, counts)
├── app.py                # Streamlit web UI (`streamlit run app.py`)
├── login_view.py         # login page and Log out button for the web UI
├── .env.example          # template for provider API keys and model overrides
├── .streamlit/config.toml # web UI theme, upload limit and security settings
├── static/fonts/         # self-hosted Fira Sans / Fira Code for the web UI (SIL OFL 1.1)
├── notebooks/
│   └── qwen4_colab_server.ipynb # Colab server notebook for self-hosted Qwen
├── scripts/
│   ├── compare_models.py # multi-model comparison runner for Method C
│   ├── select_reports.py # picks a reproducible sample of reports from the dataset zip
│   ├── update_warninglists.py # installs a pinned snapshot of MISP warning lists
│   └── explore.py        # prints the structure of a report
├── tests/                # pytest unit and integration tests
├── notes/
│   ├── comparative_analysis.md # comparison against related systems
│   └── devlog.md         # development log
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

# Baseline B end-to-end (needs the MISP warning lists, see below)
python -m ioculus run data\raw\dev --method B
```
Outputs:
- Candidates: `data/processed/candidates/<report>.candidates.json`
- Audit JSON (every candidate with label, rationale, evidence, verification status): `data/processed/predictions/<method>/<report>.json`
- STIX 2.1 bundle (verified malicious indicators only): `data/processed/stix/<method>/<report>.stix.json`
- Run metadata log (model, prompt version, settings, elapsed seconds): `data/processed/runs/run_log.jsonl`

**MISP warning lists (for Baseline B)**

A pinned snapshot of the lists is committed in `ioculus/misp_warninglists/` (`manifest.json`
records the MISP commit and every list's version), so after cloning Baseline B runs directly.
The snapshot (MISP commit `bef9bd8`) holds these lists:

| List | Contents | Type |
|---|---|---|
| `akamai` | Known Akamai IP ranges | CIDR |
| `cloudflare` | Known Cloudflare IP ranges | CIDR |
| `fastly` | Known Fastly IP ranges | CIDR |
| `crl-hostname` | CRL and OCSP domains | string |
| `crl-ip` | CRL and OCSP IP addresses | CIDR |
| `empty-hashes` | Known hashes of empty files | string |
| `microsoft-win10-connection-endpoints` | Known Windows 10 connection endpoints | hostname |
| `public-dns-hostname` | Known public DNS resolvers (hostnames) | hostname |
| `public-dns-v4` | Known public DNS resolvers (IPv4) | CIDR |
| `public-dns-v6` | Known public DNS resolvers (IPv6) | CIDR |
| `sinkholes` | Known sinkholes | CIDR |
| `whats-my-ip` | Domains used to look up the external IP | hostname |

Only re-run the installer to update or change the lists, and commit the result so everyone
uses the same snapshot:
```powershell
python scripts/update_warninglists.py
```
It downloads the selected lists from [MISP/misp-warninglists](https://github.com/MISP/misp-warninglists)
at one commit. The list selection and the reasons for it are at the top of the script. Nothing
is installed if a list name does not exist (`--allow-missing` installs the rest). Baseline B
refuses to run without the lists.

If GitHub answers `403` or `429 Too Many Requests` (common on shared networks), pass the commit
yourself, which skips the rate-limited API call:
```powershell
git ls-remote https://github.com/MISP/misp-warninglists.git refs/heads/main   # copy the 40-character SHA
python scripts/update_warninglists.py --ref <sha>
```
`ModuleNotFoundError: No module named 'requests'` means the virtual environment is not active
(`.venv\Scripts\Activate.ps1`).

Baseline B labels a candidate **benign** when the first matching rule removes it, otherwise
**malicious** (it never says *uncertain*). The audit reason names the rule:

| Rule | Removes / keeps |
|---|---|
| B1 | keeps the analysed sample's own SHA-256 (never filtered) |
| B2 | removes values on an installed MISP warning list |
| B3 | removes domains under a fixed benign hostname (Windows endpoints, CRL/OCSP hosts) |
| B4 | removes IPs and CNAMEs seen only as DNS answers of removed domains |
| B5 | removes URLs whose host is removed |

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

**2. Run Baseline A, Baseline B or Method C (LLM Classifier + Verifier)**
```powershell
python -m ioculus.baselines a data\processed\candidates
python -m ioculus.baselines b data\processed\candidates
python -m ioculus.classifier data\raw\dev --save
```
Output: `data/processed/predictions/<A|B|C>/<report>.json`

**3. Export to STIX 2.1**
```powershell
python -m ioculus.stix_export A
python -m ioculus.stix_export B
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

## Recommended Models by Provider

Based on our multi-provider performance and business-cost benchmark ([summary](notes/model_benchmark.md), [5-sheet workbook](notes/model_benchmark_results.xlsx)):

| Provider | Recommended Model | Role |
|---|---|---|
| **DeepSeek** | `deepseek-flash` *(default)* | Best overall unit economics (96.2% acc, 1.98s/cand, ~$3.24 / 1K reports) |
| **Anthropic** | `claude-haiku-5-5` | Best US-cloud / zero-error option (96.2% acc, 100% verified, ~$5.67 / 1K reports) |
| **OpenAI** | `gpt-5.4-mini` | Best OpenAI balance (92.3% acc, 100% Mal F1, ~$19.61 / 1K reports) |
| **Colab / Self-Hosted** | `qwen4-35b-a3b` | Best air-gapped / open-weight option (88.5% acc, $0 API token cost) |

---

## Running the web UI

A browser front end for the same pipeline (no extra detection logic). From the project folder
with the virtual environment active:
```powershell
pip install -r requirements.txt     # once, installs Streamlit
streamlit run app.py
```
Streamlit opens http://localhost:8501. On the very first run it may ask for an email address
in the terminal; press Enter to skip.

1. **Sidebar:** pick Method A, B or C. For C, *Mock LLM (offline)* is on by default (no API
   call, no key, no report data leaves the machine). Turn it off to use the selected model; the
   status line shows whether that provider's key (e.g. `DEEPSEEK_API_KEY`) is set in `.env`.
2. **Report:** choose a report from `data/raw/dev` or upload a CAPEv2 `.json` (max 200 MB).
   The held-out `data/raw/eval` split is never listed, and a report whose file name or sample
   SHA-256 is in the eval split of `data/manifest.csv` is refused.
3. **Run analysis**, then read the summary cards, filter the candidate table by IoC type, label
   and verification status, and select a row to see its rationale, cited JSON paths and
   snippets, and why a failed prediction was downgraded.
4. **Export:** download the STIX 2.1 bundle and the audit JSON.
5. **Compare A / B / C** tab: runs all three methods on the same report and lists the
   candidates whose labels disagree (try `qakbot_25d96bf3eb88`, Google IP `172.217.23.227`).

UI runs are written to `data/processed/ui_runs/` (candidates, predictions, STIX, run log), so
they never overwrite the evaluation outputs in `data/processed/predictions` and
`data/processed/stix`. Uploads go to a temporary folder outside `data/` and are deleted after
the run.

Security settings (in `app.py` and `.streamlit/config.toml`): report content is shown as plain
text only (`st.text`, `st.code`, `st.dataframe`), never as Markdown or HTML; the only raw HTML is
a fixed CSS block in `inject_styles()`; table CSV export is disabled (CSV-injection risk); usage
telemetry is off; fonts are served locally, so the page makes no third-party requests.

### Login accounts

The web UI needs a login. Without a valid accounts file it stays locked. To work locally without
one, set `IOCULUS_AUTH_DISABLED=1` in `.env` (never on a public server).

1. Make a password hash. This asks for the password and prints the hash:
   ```powershell
   python -c "import getpass; from ioculus.auth import hash_password; print(hash_password(getpass.getpass()))"
   ```
2. Put it in `data/auth/users.json` (not in Git), or in another file set with `IOCULUS_USERS_FILE`:
   ```json
   {
     "users": {
       "nabil": {"role": "admin", "password": "scrypt$16384$8$5$..."},
       "examiner1": {"role": "standard", "password": "scrypt$16384$8$5$..."}
     }
   }
   ```

`admin` accounts can use any model with no LLM quota. `standard` accounts are limited to the
approved models and the live LLM quotas. Five failed sign-ins for the same username and IP address
lock that pair for up to 15 minutes. Refreshing the page signs you out. One invalid account locks the
whole login; the server log says which one.

### Deploying on Homedroid

This repo includes `start.sh` (binds Streamlit headless to `$HOST:$PORT` with file watching off)
and `.homedroid/pipeline.json` (runs bytecode and unit-test checks before Homedroid switches to
a new build). Because `data/` is gitignored, the UI defaults to **Upload** mode when
`data/raw/dev` is absent.

In the Homedroid dashboard, add a **Git deployment** with:

| Setting | Value |
|---|---|
| Repository | `https://github.com/h3yzell/IOCulus.git` *(private: supply a read-only GitHub PAT)* |
| Branch | `main` |
| Runtime | Python |
| Install / build command | *(leave empty — Python runtime auto-installs `requirements.txt` into `.venv`; if set, use `.venv/bin/pip install -r requirements.txt`)* |
| Start command | `sh start.sh` |
| Environment variables | `IOCULUS_USERS_FILE` (accounts file, see *Login accounts*). Optional provider keys (e.g. `DEEPSEEK_API_KEY`); Mock LLM works without any |

Notes:
- Homedroid's Alpine Linux environment enforces PEP 668 (`externally-managed-environment`) on system `pip`, so running bare `pip install -r requirements.txt` fails outside `.venv`. Both `start.sh` and `.homedroid/pipeline.json` automatically prefer `.venv/bin/python`.
- Homedroid sets `PORT` automatically; `start.sh` falls back to `8501` if unset.
- `load_dotenv()` never overrides environment variables already configured in the dashboard.
- Create the accounts file on the device before deploying, or the UI stays locked. Keep it outside
  the deployed checkout so that a new build cannot remove it.
- Before making the deployment public, follow `notes/public_deploy_runbook.md`.
- On a phone with limited RAM, you can optionally set `STREAMLIT_SERVER_MAX_UPLOAD_SIZE=50`
  (and `STREAMLIT_SERVER_MAX_MESSAGE_SIZE=50`) in the deployment environment.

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
