# IOCulus development log

## Mon 16 Nov 2026

**Done**
- Set up the project: Python virtual environment, Git repository, folder structure
  (`ioculus/`, `scripts/`, `tests/`, `notes/`, `data/raw/dev`, `data/raw/eval`), `.gitignore`.
- Installed dependencies: pydantic, pytest, rich, stix2 (pinned in `requirements.txt`).
- Downloaded the Avast-CTU Public CAPEv2 Dataset (reduced/"small" version).

**Decided**
- Data source: Avast-CTU Public CAPEv2 Dataset (48,976 CAPEv2 reports, 10 families,
  collected Jul-Sep 2021 at CTU Prague). Existing reports only; no live malware execution.
- Families: Emotet and Qakbot (both banking trojans with network activity, large sample counts:
  14,429 and 4,895).
- Reports and any derived data are never committed to Git (redistribution permissions).

**Problems / findings**
- The reduced reports contain only `behavior.summary` and `static.pe`. They have **no
  `network`, `target`, `dropped` or `signatures` sections**, so no IPs, domains or URLs
  can be extracted from them. The only URLs present were certificate CRL/OCSP addresses
  from the file's code-signing certificate (e.g. `crl.certum.pl`) - benign noise.
  -> The reduced version is unsuitable as the main data source; need the full version.

---

## Tue 17 Nov 2026

**Done**
- Downloaded the full Avast-CTU dataset (`public_full_reports.zip`, 18.6 GB compressed).

**Problems / findings**
- Unzipped size of the full dataset is about **560 GB** (average ~11 MB per report),
  which exceeds available disk space. Extracting the whole archive is not feasible.

---

## Wed 18 Nov 2026

**Done**
- Wrote `scripts/select_reports.py`: selects reports **directly from inside the zip**
  without extracting the archive. Steps: read the zip index -> filter Emotet/Qakbot hashes
  from `public_labels.csv` -> shuffle with fixed seed 42 -> open reports one at a time ->
  keep only reports with network data (`hosts`, `domains`, `dns` or `http`) and size
  <= 100 MB -> write original bytes unchanged -> write `data/manifest.csv` (provenance:
  sha256, family, type, detection date, split, size, network counts, source).
- Result: 15 Emotet + 15 Qakbot reports selected (10 dev + 5 eval per family).
  Emotet: 16 checked, 1 rejected for no network data. Qakbot: 15 checked, 0 rejected.
  Total disk use < 1 GB.
- Inspected the structure of full reports. Confirmed sections: `target.file` (hashes),
  `network.hosts` (list of {ip, country_name, ...}), `network.dead_hosts` ([ip, port] pairs),
  `network.domains`, `network.dns` (request + answers), `network.http` (uri, host, port,
  method, ...), `dropped` (files with sha256), plus `signatures`, `suricata`, `behavior`,
  `ttps` for later LLM context.
- Wrote the deterministic parser and supporting code:
  - `ioculus/models.py` - `Candidate` (type, value, sources), `Skipped`, `ExtractionResult`.
  - `ioculus/parser.py` - extraction, validation, normalisation, deduplication; CLI
    (`python -m ioculus.parser <file|folder> [--save]`).
  - `ioculus/jsonpath.py` - resolves paths like `network.dns[0].answers[2].data`
    (to be reused by the evidence verifier).
  - `scripts/explore.py` - prints a report's structure.
  - `tests/test_parser.py` - 16 pytest tests (expected values, deduplication with all
    sources kept, rejection reasons, malformed/missing sections, every source path resolves,
    smoke test over real dev reports). All passing.

**Decided**
- **Selection method:** random sampling with a fixed seed instead of manual picking,
  to avoid selection bias and make the dataset reproducible.
- **Inclusion criterion:** a report must contain at least one network artefact; reports
  > 100 MB are skipped (impractical to process and to send as LLM context).
- **Dev/eval split fixed now** (about 70/30); `data/raw/eval` will not be opened or used
  for tuning until the held-out evaluation in FYP2.
- **Extracted fields:** `target.file.sha256`, `network.hosts[].ip`, `network.dead_hosts[][0]`,
  `network.domains[].domain/.ip`, `network.dns[].request`, DNS A/AAAA/CNAME answers,
  `network.http[].uri` and `.host`, `dropped[].sha256`.
- **Only SHA-256 for files** (not MD5/SHA-1), so each file is counted once in evaluation.
- **Non-routable IPs rejected** (e.g. sandbox network `172.20.x.x` / `172.21.x.x`) and
  recorded with a reason. This is input cleaning, separate from Baseline B's filtering rules.
- **Also rejected with reasons:** invalid IPs/domains/hashes, reverse-DNS names (`.arpa`),
  non-HTTP(S) URLs.
- **`dead_hosts` included:** failed connections are often offline C2 servers.
- **Input guard:** reports > 200 MB are refused; reports are treated as untrusted data.
- Every candidate keeps **all** JSON paths where it appeared, so the evidence verifier can
  later check the LLM's citations against the original report.

**Findings (useful for the report)**
- `emotet_5d57ea583cd1` has a single host, `172.217.23.227` (a Google IP) - likely benign
  OS traffic inside a malware report; Baseline A would label it malicious.
- Emotet reports are mostly bare IP hosts with no DNS/domains, consistent with Emotet's
  hardcoded C2 IP lists. One report contacted 10 hosts across several countries;
  CAPE flagged `network_multiple_direct_ip_connections`.
- Qakbot contacts `www.ip-adress.com` (a legitimate "what is my IP" service used by malware
  for reconnaissance) - a "benign service, suspicious use" case for the *uncertain* label.
- `qakbot_29f25586761f` produced 37 candidates mixing likely C2 IPs with clearly benign
  infrastructure: Let's Encrypt (`x1.c.lencr.org`, `crl.root-x1.letsencrypt.org`),
  Akamai CDN (`e8652.dscx.akamaiedge.net`) and Cloudflare DNS (`1.1.1.1`).
  This illustrates the core problem the project addresses.

**Baseline A and STIX export**

*Done*
- Added a shared `Prediction` model (`type`, `value`, `label`, `method`, `reason`,
  `verified`) so Baseline A, Baseline B and the LLM (C) all produce the same output format
  and can be scored by the same evaluation code.
- Implemented **Baseline A** (`ioculus/baselines.py`): every valid candidate is predicted
  malicious. Runs over the saved candidate files
  (`python -m ioculus.baselines a data\processed\candidates`) and writes
  `data/processed/predictions/A/`. Ran on all 20 dev reports. 2 tests.
- Implemented **STIX 2.1 export** (`ioculus/stix_export.py`): one bundle per report
  containing an Identity ("IOCulus prototype"), one Indicator per exportable prediction,
  and one Note per Indicator holding provenance (report file, sample SHA-256, method,
  verified flag, JSON source paths). Output in `data/processed/stix/<method>/`.
  9 tests (pattern format and validity per IoC type, quote escaping, export filtering,
  provenance Note linkage, round-trip through the stix2 parser). 27 tests passing in total.
- Checked an exported bundle (`emotet_5d57ea583cd1.stix.json`) in the OASIS STIX
  Visualizer: parsed as valid STIX 2.1; Indicators and Notes linked by `refers-to`;
  provenance visible in the Note content. Screenshot kept for Chapter 3.

*Decided*
- Baselines read the saved candidate files instead of re-parsing reports, so every method
  is scored on the identical candidate list.
- **Export rule:** only `malicious` predictions are exported, and never ones with
  `verified = False` (failed evidence check). Benign and uncertain results stay in the
  audit output only. Baselines use `verified = None` (not applicable).
- Provenance is stored in STIX **Note** objects (as in the proposal), not custom properties,
  so bundles stay standard-compliant.
- Pattern values are escaped (quotes, backslashes) and every pattern is validated with
  `stix2patterns` before export, because report content is untrusted.
- A fixed Identity ID is used so all bundles share the same creator.

*Findings*
- Baseline A exports the Google IP `172.217.23.227` as a "malicious-activity" Indicator,
  showing why unfiltered extraction makes a poor threat-intelligence feed.
- The visualizer does not draw `created_by_ref` as an edge, so the Identity appears
  unconnected; this is display behaviour, not a bundle error.

**Next**
- Choose the LLM (cost, privacy, hardware, structured JSON output).
- Context builder, LLM classifier v1, evidence verifier.
- `ioculus run` command joining parser -> classifier -> verifier -> STIX;
  then Baseline B.

---

## Thu 19 Nov 2026

**Done**
- Extended `ioculus/models.py` with `Evidence(path, snippet)` and updated `Prediction`
  to hold `evidence`, `verification_notes`, `model`, `prompt_version` and accept
  `rationale` interchangeably with `reason`.
- Built the behavioural context builder (`ioculus/context.py`) and 6 unit tests
  (`tests/test_context.py`):
  - Resolves every `Candidate.sources` path and expands sibling record fields
    (host country/ASN, dead-host port, DNS query/answers, HTTP method/URI/user-agent,
    dropped file name/type/guest path).
  - Cross-references candidates across network tables (e.g. linking an IP candidate to
    the DNS query that resolved to it, plus TCP/UDP destination ports and HTTP requests).
  - Prioritises CAPE signatures and executed commands that directly mention the candidate,
    followed by highest-severity behavioural signatures.
  - Enforces input size guards (`MAX_SNIPPET_CHARS = 300`, `MAX_CONTEXT_ITEMS = 25`,
    `MAX_CONTEXT_CHARS = 6000`) and prompt-injection detection / tag neutralisation.

**Decided**
- **LLM choice:** **DeepSeek** (`deepseek-chat` via `DEEPSEEK_API_KEY` in `.env`, with
  Anthropic `claude-3-5-haiku-latest` also supported) at `temperature = 0.0`. Chosen for
  very low cost (~$0.05 for all 20 dev reports with prompt-prefix caching), lower minimum
  top-up, and native API-level JSON mode (`response_format = {"type": "json_object"}`).
- Calls the DeepSeek OpenAI-compatible `/chat/completions` REST API
  directly via `requests` (already pinned in `requirements.txt`), keeping both team members'
  virtual environments identical without extra transitive dependencies.
- Every item in the prompt context is formatted as
  `- [exact.json.path] snippet` and pre-checked with `jsonpath.resolve`, so the LLM never
  has to guess CAPEv2 field names or array indices.

---

## Fri 20 Nov 2026

**Done**
- Implemented the deterministic **Evidence Verifier** (`ioculus/verifier.py`) and 7 unit
  tests (`tests/test_verifier.py`):
  - Rejects or flags invented candidates not present in the parser's `ExtractionResult`.
  - Verifies that the candidate's parser `sources` resolve in the original report.
  - Requires at least one cited `Evidence(path, snippet)` item.
  - Checks that every cited JSON path resolves via `ioculus.jsonpath.resolve` and every
    cited snippet is a normalised contiguous substring of the resolved report value.
  - Downgrades any prediction that fails verification to `label = "uncertain"` with
    `verified = False` and detailed `verification_notes`.

**Decided**
- **All-citations-must-pass rule:** If an LLM cites two real paths and one fabricated
  path, verification still fails and downgrades to `uncertain`. Allowing partial passes
  could let hallucinated rationales leak into STIX 2.1 exports.
- Failed checks both set `verified = False` and downgrade `label` to `"uncertain"`, so
  `stix_export.exportable()` never exports an unverified indicator.

---

## Sat 21 Nov 2026

**Done**
- Implemented **LLM Classifier v1** (`ioculus/classifier.py`) and 5 unit tests
  (`tests/test_classifier.py`):
  - System prompt `v1` with explicit `<untrusted_report_data>` security boundary,
    three-way label definitions (`malicious`, `benign`, `uncertain`), and strict verbatim
    `[path]` + `snippet` citation rules.
  - JSON parser that handles raw JSON or markdown-fenced responses, falling back to
    `uncertain` (`verified = False`) on malformed output or API errors.
  - Deterministic offline `--mock` mode (`mock_llm_caller`) for unit tests and zero-cost
    pipeline dry-runs.
  - Per-run metadata and processing-time logging to `data/processed/runs/run_log.jsonl`
    (timestamp, report, sample SHA-256, model, prompt version, temperature, candidate
    counts, verification pass/fail counts, elapsed seconds).
- Implemented the unified CLI (`ioculus/cli.py` and `ioculus/__main__.py`) plus end-to-end
  integration tests (`tests/test_cli.py`):
  - Single command `python -m ioculus run <report.json|folder> [--method C|A] [--mock]`
    runs candidate extraction -> classification -> evidence verification -> audit JSON +
    STIX 2.1 bundle export.

---

## Sun 22 Nov 2026

**Done**
- Verified the end-to-end pipeline (`python -m ioculus run`) across both Method A
  (Baseline A) and Method C (DeepSeek LLM classifier + evidence verifier).
- Confirmed all **45 unit and integration tests** pass (`pytest -v`).
- Updated `README.md` and `notes/devlog.md` and pushed all Week 7 deliverables to GitHub.

**Findings / focus for Week 8**
- Cross-referencing DNS answers into IP candidate contexts allows Method C to recognise
  when an IP belongs to benign infrastructure (e.g. Let's Encrypt `x1.c.lencr.org`) or
  an ambiguous reconnaissance service (`www.ip-adress.com`), whereas Baseline A exports
  all of them as malicious STIX indicators.
- Week 8 priorities:
  - Nabil: Baseline B (fixed filtering rules + MISP warning lists).
  - Mukhriz: prompt tuning on the 20 dev reports, edge-case testing on large reports.
  - Both: write the annotation guideline and independently label 5 dev reports each.

---

## Fri 18 Dec 2026

**Done**
- Implemented **Baseline B** (`baseline_b` in `ioculus/baselines.py`): Baseline A minus the
  candidates removed by fixed rules and MISP warning lists. Removed candidates are labelled
  `benign`, all others `malicious`, in the same `Prediction` format as A and C
  (`method = "B"`, `verified = None`). Every audit reason names the rule that decided:
  - **B1** the analysed sample's own SHA-256 is always malicious (never filtered).
  - **B2** the value is on an installed MISP warning list.
  - **B3** the domain is (a subdomain of) a fixed benign hostname: Windows connectivity
    check, time and update endpoints, and public CA revocation hosts (`FIXED_BENIGN_HOSTNAMES`).
  - **B4** an IP or CNAME that the report only shows as the DNS answer (or
    `network.domains` IP) of removed domains is removed too, repeated until nothing changes.
  - **B5** a URL whose host is removed is removed too.
- Wrote `ioculus/warninglists.py`: loads the official MISP `list.json` format and supports
  all five match types (`cidr`, `hostname`, `string`, `substring`, `regex`), with MISP
  `matching_attributes` mapped onto IOCulus IoC types. Lookups are indexed (105k CIDR
  entries parse in 0.4 s; 11k lookups take 45 ms).
- Wrote `scripts/update_warninglists.py`: downloads the selected lists from
  `MISP/misp-warninglists` at one pinned commit into `ioculus/misp_warninglists/`, unchanged,
  with a `manifest.json` (commit, download time, list versions, entry counts).
- `python -m ioculus run <path> --method B` and `python -m ioculus.baselines b <folder>`.
  Output in `data/processed/predictions/B/` and `data/processed/stix/B/`.
- 23 new tests (95 in total): matcher semantics per list type, every B rule, CLI end-to-end,
  installer (GitHub faked, no network).
- Dry run of the fixed rules only (no MISP lists) on the 20 dev reports: 7 of 204 candidates
  removed: the Let's Encrypt chain in `qakbot_29f25586761f` (`x1.c.lencr.org`, its two
  CNAMEs, its IP and URL) and the Symantec CRL host `tl.symcb.com` with its IP in
  `qakbot_c8c60c10dbab`.

**Decided**
- **B is binary**, as a filter: it never outputs `uncertain`. Dual-use services such as
  `www.ip-adress.com`, which the annotation guideline labels `uncertain`, can only be
  removed (benign) or kept (malicious) by B. This is the gap Method C targets.
- **B4 needs every source domain to be removed.** An IP that answers for both a removed and
  a kept domain stays malicious. An answer whose queried name the parser rejected is kept.
- **Warning-list selection rule:** include shared, multi-tenant infrastructure that a
  sandbox VM contacts by itself and where one address cannot identify an attacker (public
  DNS resolvers, CRL/OCSP, CDN ranges, Windows endpoints, IP-lookup services, sinkholes,
  empty-file hashes). Exclude cloud/hosting ranges (an IP there can be the attacker's own
  server), dynamic DNS and URL shorteners (attacker-controlled names), popularity rankings
  (contain compromised sites) and reserved ranges (already dropped by the parser).
- **Pinned snapshot, committed to Git**, so both of us and the final eval run use identical
  lists. B refuses to run without installed lists rather than silently falling back to
  fixed rules only.
- Fixed hostnames are written once from general knowledge of Windows and CA traffic and
  are not tuned per report.

**Web UI (high-fidelity browser prototype for the FYP1 showcase)**

*Done*
- Built a Streamlit front end, `app.py` (`streamlit run app.py`), with no pipeline changes:
  method selector (A / B / C), mock-LLM toggle, model selector with API-key status (variable
  name only, never the key), dev-report picker or upload, summary cards, filterable results
  table, evidence view (rationale, cited paths and snippets, verifier notes, why a prediction
  was downgraded), STIX 2.1 and audit JSON downloads, and a Compare A / B / C tab.
- Non-UI logic in `ioculus/ui_helpers.py` (input listing, held-out guard, pipeline wrapper,
  table rows, filters, counts, comparison, error messages); 26 tests in
  `tests/test_ui_helpers.py` (121 in total, all passing).
- Theme in `.streamlit/config.toml`: dark navy palette, one colour per status reused by the
  table, badges and cards (red malicious / failed, green benign, amber uncertain, blue
  verified, grey not applicable), always paired with a glyph and text. Fira Sans + Fira Code,
  self-hosted in `static/fonts/`. All text colours meet WCAG AA (4.5:1) on the background.
- `requirements.txt` converted from UTF-16 to UTF-8 and `streamlit==1.68.0` added.
- Tested end to end in a browser: mock C, A and B on `qakbot_29f25586761f`, Compare on
  `qakbot_25d96bf3eb88`, bad JSON, a non-object JSON, a renamed report with an eval-split hash,
  and a report whose URL holds Markdown/HTML/script payloads.

*Decided*
- **In-process:** the UI calls `ioculus.cli.run_report` directly instead of starting the CLI
  as a subprocess, so it gets the typed `Prediction` objects back, shares one code path with the
  CLI and tests, and needs no shell command built from user input.
- **Separate outputs:** UI runs write to `data/processed/ui_runs/` (an out-dir that resolves to
  `data/processed` itself is refused), so a demo click can never overwrite the candidates,
  predictions, STIX bundles or run log used for evaluation. Uploads go to a temp folder outside
  `data/` and are deleted after the run.
- **Untrusted content:** report- and LLM-derived strings are shown only with `st.text`,
  `st.code` and `st.dataframe`; Markdown-rendering calls only get fixed text. The only raw HTML
  is a fixed CSS block in `inject_styles()`. Table CSV export is off (CSV injection), error
  details are shown as plain text with API keys redacted, telemetry is off.
- **Held-out set:** only `data/raw/dev` is listed; a file whose name or sample SHA-256 is in
  the eval split of `data/manifest.csv` is refused (the name check runs before the file is
  opened), so the eval set stays unopened.
- Mock LLM is on by default, so an accidental click sends no report data to a third party.

*Findings*
- The parser keeps a URL like `http://evil-c2.com/gate.php?q=**bold**<img src=x ...>` verbatim,
  which confirms the UI must never render values as Markdown or HTML. In the browser test no
  element was injected and the payload showed as literal text.

---

## Sat 19 Dec 2026

**Done**
- Added per-call token usage (`input_tokens`, `cached_input_tokens`, `output_tokens`), latency
  tracking, and business cost estimation (`MODEL_PRICING_USD_PER_1M`, `$/1k` and `$/10k` reports)
  to `ioculus/models.py`, `ioculus/classifier.py`, and `scripts/compare_models.py`.
- Fixed parameter compatibility for newer APIs: Claude 5.5 (`max_tokens=2048` + `temperature`
  deprecation fallback), GPT-5 (`max_completion_tokens` + `temperature` fallback), and Colab
  `qwen4-35b-a3b` (`max_tokens=2048`, `timeout=180`).
- Ran live benchmarks across **12 LLMs** (DeepSeek, Anthropic, OpenAI, and `qwen4-35b-a3b`
  served on Google Colab T4 GPU) plus **Baselines A & B** on 26 candidates (Qakbot + Emotet
  with prompt-injection stress test).
- Exported a 5-sheet Excel workbook (`notes/model_benchmark_results.xlsx`) and uploaded it to
  Google Sheets, plus added `notes/model_benchmark.md`.

**Decided (Winning Model per Provider)**
- **DeepSeek (`deepseek-flash`, new default):** 96.2% accuracy, 1.98s/cand, $3.24 / 1K reports
  (7.3x cheaper than `deepseek-v4-pro` at the same accuracy).
- **Anthropic (`claude-haiku-5-5`):** 96.2% accuracy, 100% verified, 0 errors, $5.67 / 1K reports
  (14x cheaper than `claude-sonnet-5-5`, 30x cheaper than `claude-opus-5-5`).
- **OpenAI (`gpt-5.4-mini`):** 92.3% accuracy, 100% malicious F1, $19.61 / 1K reports (matches
  `gpt-5.4` at 30% of the cost).
- **Colab / Self-Hosted (`qwen4-35b-a3b`):** 88.5% accuracy, $0 API cost, 102.2s/cand on T4
  (~$40.59 / 1K reports in Colab T4 compute) — viable for air-gapped or high-volume dedicated
  L4/A100 deployments.
- Updated `DEFAULT_MODEL`, `DEFAULT_MODELS`, `MODEL_CHOICES`, and `README.md`.

---

## Wed 23 Dec 2026

**Done**
- Added two features from the user survey (N = 31) to the web UI: an overall risk level banner above
  the summary cards, and a fixed "Suggested next step" under the evidence of the selected IoC.
- Logic is in `ioculus/ui_helpers.py` (`assess_risk`, `next_step`), display in `app.py`. The
  pipeline, audit JSON and STIX output are unchanged.

**Decided**
- **Risk rules (Method C only, checked in this order):**
  1. No candidates: "No indicators found" (not Low).
  2. HIGH: at least one malicious prediction with `verified` True.
  3. MEDIUM: no verified malicious prediction, but at least one uncertain, or malicious without
     verified evidence.
  4. LOW: every prediction is benign. The banner adds that this does not prove the file is safe.
- Methods A and B get no level, because they do not verify evidence.
- The level uses all predictions, so table filters never change it. Mock runs are marked as simulated.
- **Why deterministic:** the same predictions always give the same level and advice, each result can
  be explained from the counts and tested, and there is no extra LLM step for report text to steer.
  The labels underneath still come from the LLM, so a wrong label can still give a wrong level.
- `sha1` and `md5` reuse the `sha256` advice. The parser only emits `sha256` today.
- Added the web UI login from `notes/public_deploy_prd.md` (section 3): `ioculus/auth.py` (accounts,
  roles, salted scrypt hashes) and `login_view.py` (login page, role badge, Log out). It uses the
  lockout in `ioculus/ratelimit.py`, and the signed-in role turns on the model allowlist and quotas.
- The app stays locked if the accounts file is missing or has any invalid entry. Only
  `IOCULUS_AUTH_DISABLED=1` turns the login off, for local development.
