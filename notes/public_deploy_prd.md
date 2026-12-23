# Product Spec: Public IOCulus Deployment (Custom DNS, Login Gate & Rate Limiting)

## 1. Problem & User Outcome

IOCulus currently runs as an unauthenticated Streamlit app (`app.py`) on a Homedroid Android host (~4 GB free RAM, port `6767`) reachable only over LAN/Tailscale, with paid DeepSeek, OpenAI, and Anthropic API keys configured in its environment. For FYP evaluation and live demos, supervisors, examiners, and teammates need to open IOCulus from any browser via a clean public HTTPS URL without installing Tailscale.

**Measurable outcome:** Authorised users reach IOCulus over a custom HTTPS domain backed by Cloudflare Tunnel, sign in through a teammate-built Streamlit login screen, and run analyses without risking unauthorised API spend, Homedroid OOM crashes, or exposure of any other Homedroid service.

---

## 2. Explicit Non-Goals

1. **No public self-registration, email verification, or password-reset flow** — accounts are pre-provisioned by the project owner via a local CLI helper.
2. **No standalone auth microservice or external reverse-proxy login frontend** — authentication stays Streamlit-native inside the existing single-process app.
3. **No browser cookie / third-party JS session persistence** — login lives in `st.session_state` to preserve IOCulus's zero-JS (`unsafe_allow_html`-free), zero-third-party-request security rule.
4. **No exposure of non-IOCulus Homedroid services** — Homedroid dashboard, SSH, reverse-proxy admin ports, and other self-hosted services remain strictly private on LAN/Tailscale.
5. **No multi-node scaling or persistent per-user run history** — this targets single-node FYP demo traffic on Homedroid, with ephemeral isolated run outputs.

---

## 3. Architecture Summary & Teammate Handoff Contract

```mermaid
flowchart LR
    U["Browser (Evaluator / Team)"] -->|HTTPS| CF["Cloudflare DNS + Free WAF (Edge HTTP Rate Limit)"]
    CF -->|Named Cloudflare Tunnel| HD["Homedroid Host (cloudflared to 127.0.0.1:6767)"]
    HD --> APP["Streamlit app.py"]
    APP --> LOGIN["Teammate Login UI (render_login + sidebar logout)"]
    LOGIN --> AUTH["ioculus/auth.py (scrypt hashes, roles, lockout)"]
    APP --> RL["ioculus/ratelimit.py (LLM quotas + concurrency cap)"]
    RL --> PIPE["IOCulus Pipeline (Isolated temp ui_runs, <= 25 MB)"]
```

### Teammate Boundary (Login Page)

- **Backend module (`ioculus/auth.py`, pure Python, unit-tested):** exposes a small contract:
  - `AuthUser(username: str, role: Literal["admin", "standard"])`
  - `is_auth_configured() -> bool` / `is_auth_disabled() -> bool`
  - `authenticate(username: str, password: str) -> AuthResult` (constant-time salted hash check via stdlib `hashlib.scrypt`, integrates brute-force lockout, returns generic failure message or cooldown seconds)
- **Teammate UI module (`ioculus/login_view.py` + hook in `app.py`):**
  - Renders the login screen before any workspace content when `st.session_state["auth_user"]` is unset; stops execution via `st.stop()`.
  - Renders the signed-in username/role badge and **Log out** button in the sidebar (clearing `st.session_state` on logout).
  - Follows existing `app.py` rules: uses `.streamlit/config.toml` dark theme (`Fira Sans` / `#0B1120`), no `unsafe_allow_html`, no external fonts/CDNs/scripts.

---

## 4. User Journeys & Acceptance Criteria

### Journey 1: Public Custom-Domain Access (Cloudflare Tunnel)
- **Given** a free 1-year GitHub Student Developer Pack domain delegated to Cloudflare DNS (auto-renew disabled) and Homedroid's built-in `Cloudflare Tunnel` module enabled as a Named Tunnel targeting `http://127.0.0.1:6767`,
- **When** an external user visits `https://ioculus.<domain>` from a network without Tailscale,
- **Then** the page loads over valid HTTPS without browser certificate warnings, shows the IOCulus login screen, and no other Homedroid service port is reachable from the public internet.
- **Verification:** External curl/browser check over mobile data or non-LAN network (`HTTP 200` on `https://ioculus.<domain>`); verify `cloudflared` ingress config contains only `127.0.0.1:6767` + catch-all `http_status:404`.

### Journey 2: Pre-Provisioned Login, Roles & Fail-Closed Guard
- **Given** an untracked users file (e.g., `data/auth/users.json`, path overridable via `IOCULUS_USERS_FILE`) containing salted password hashes for `admin` and `standard` accounts,
- **When** a user enters valid credentials on the login page,
- **Then** they enter the IOCulus workspace with their role active:
  - `standard` users see only the approved model allowlist (arbitrary free-text model entry `accept_new_options` is disabled).
  - `admin` users retain full access to all configured models.
- **When** a user clicks **Log out** or refreshes the browser tab,
- **Then** `st.session_state` (including loaded report outcomes) is cleared and the login page is shown again.
- **When** the users file is missing, empty, or malformed (and `IOCULUS_AUTH_DISABLED=1` is **not** set),
- **Then** the app fails closed—never rendering the analysis workspace—and shows a plain configuration notice without leaking file paths or secrets.
- **Verification:** `pytest` unit tests for `ioculus/auth.py` (valid/invalid login, role parsing, missing/corrupt config fail-closed, local bypass flag) + manual UI check in browser for both roles and logout.

### Journey 3: Two-Layer Rate Limiting & Concurrency Protection
- **Cloudflare Edge (HTTP/WebSocket handshake floods):**
  - **Given** a Cloudflare Free WAF rate-limiting rule on `ioculus.<domain>`,
  - **When** a single IP floods HTTP requests above the edge threshold,
  - **Then** Cloudflare blocks excess requests (`429`) before traffic reaches Homedroid.
  - **Verification:** Cloudflare WAF rule review + quick burst test against the public hostname (`HTTP 429` observed).
- **Login Brute-Force Lockout (In-App):**
  - **Given** 5 consecutive failed login attempts for a username within 15 minutes,
  - **When** a 6th login attempt is submitted,
  - **Then** authentication is rejected immediately with a cooldown notice (without revealing whether the username exists).
  - **Verification:** `pytest` unit test for lockout window, reset after cooldown, and generic error message.
- **Live LLM Quotas & Concurrency Cap (In-App, `ioculus/ratelimit.py`):**
  - **Given** default configurable caps (`10` live LLM runs/hour and `30`/day per `standard` user, a global daily cap e.g. `50`/day across non-admin users, and `max 2` concurrent pipeline runs across all sessions),
  - **When** a `standard` user triggers Method C or live `Compare A / B / C` (1 live run credit),
  - **Then** their remaining quota decrements and is visible in the sidebar; once exhausted, live LLM runs are blocked with a clear message while **Mock LLM** and **Baselines A/B** remain usable.
  - **When** 2 pipeline runs are already executing concurrently and a 3rd starts,
  - **Then** the 3rd request fails fast with a "Server busy, try again shortly" notice instead of queueing unbounded memory on Homedroid.
  - **Verification:** `pytest` unit tests covering per-user rolling hourly/daily limits, global daily cap, Mock/A/B bypass of LLM budget, and thread-safe concurrency semaphore.

### Journey 4: Safe Public Uploads & Isolated Ephemeral Outputs
- **Given** an authenticated user uploading a custom CAPEv2 `.json` report on the public deploy,
- **When** the file is `<= 25 MB` (configurable via env, defaulting to `25 MB` on public deploy vs. Cloudflare Free's `100 MB` HTTP cap),
- **Then** the run writes outputs into a session-isolated temporary directory (never colliding in a shared flat `data/processed/ui_runs/` path), allows STIX/audit JSON download, and auto-prunes old session outputs on cleanup/TTL.
- **When** a file exceeds `25 MB`,
- **Then** the uploader rejects it before parsing with a clear size-limit message.
- **Verification:** `pytest` unit tests for upload size guard and isolated/pruned output directories + UI check uploading a sample report and an oversized file.

---

## 5. Edge-Case & Failure-Mode Matrix

| Category | Scenario | Expected Behaviour |
|---|---|---|
| **Inputs & state** | Missing/corrupt users file on Homedroid | Fail closed; workspace unreachable; generic admin notice shown (no secrets/tracebacks). |
| **Inputs & state** | Unknown username vs. wrong password | Identical generic error message; both increment lockout tracking safely without unbounded memory growth (bounded LRU/TTL dict). |
| **Inputs & state** | Two users run the same report name simultaneously | Isolated per-session output dirs prevent overwrites and cross-user data leakage. |
| **Inputs & state** | User types a custom expensive model name | `standard` role cannot enter custom models (`accept_new_options=False`); backend also validates model against the role allowlist. |
| **Inputs & state** | Upload > 25 MB (or > 100 MB Cloudflare cap) | Rejected cleanly at 25 MB by Streamlit/app guard before JSON parsing; never reaches OOM or raw Cloudflare `413`. |
| **Dependencies** | Streamlit WebSocket bypasses Cloudflare HTTP rate limits | In-app `ratelimit.py` enforces login lockout, LLM run quotas, and concurrency semaphore inside the Python process. |
| **Dependencies** | Homedroid process restarts (`ioculus` restarts) | In-memory rate-limit counters reset (acceptable for FYP demo); persisted daily counter optional via lightweight JSON/SQLite if strict cross-restart budget tracking is needed. |
| **Dependencies** | Cloudflare Tunnel drops or phone loses Wi-Fi | Tunnel auto-reconnects when network returns; Cloudflare returns `502/530` cleanly without exposing home IP. |
| **Rollout & data** | Local development (`streamlit run app.py`) | Works with either a local test users file or explicit `IOCULUS_AUTH_DISABLED=1`; `python -m pytest -q`, `ruff check .`, and `mypy ioculus` stay green without live secrets. |
| **Rollout & data** | Student Pack domain nears 1-year expiry | Auto-renew disabled on day 1; app remains ingress-agnostic so swapping to Tailscale Funnel or another domain requires zero code changes. |

---

## 6. Hand-Off

1. **Share Section 3 (Teammate Boundary)** with the teammate building the Streamlit login page (`ioculus/login_view.py`) so UI work can proceed in parallel against `ioculus/auth.py`.
2. **Next step:** Once approved, break implementation into vertical slices via `/plan` (auth + CLI user provisioning, rate limiter + model allowlist, isolated uploads/outputs, Homedroid Cloudflare Tunnel + DNS setup, and verification tests).
