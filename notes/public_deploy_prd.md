# Product Spec: Public IOCulus Deployment (Custom DNS, Login Gate & Rate Limiting)

## 1. Problem & User Outcome

IOCulus currently runs as an unauthenticated Streamlit app (`app.py`) on a Homedroid Android host (~4 GB free RAM, running `start.sh` on `$PORT`, e.g., `6767`) reachable only over LAN/Tailscale, with paid DeepSeek, OpenAI, and Anthropic API keys configured in its environment. For FYP evaluation and live demos, supervisors, examiners, and teammates need to open IOCulus from any browser via a clean public HTTPS URL without installing Tailscale.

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
    CF -->|Named Cloudflare Tunnel| HD["Homedroid Host (cloudflared to 127.0.0.1:$PORT)"]
    HD --> APP["Streamlit app.py"]
    APP --> LOGIN["Teammate login_view.py (render_login + render_auth_sidebar)"]
    LOGIN --> AUTH["ioculus/auth.py (scrypt hashes, roles)"]
    AUTH --> RL["ioculus/ratelimit.py (lockout, LLM quotas, concurrency cap)"]
    APP --> RL
    RL --> PIPE["IOCulus Pipeline (Isolated temp ui_runs, <= 25 MB)"]
```

### Teammate Boundary (Login Page)

To preserve `ioculus/` as pure Python with zero `streamlit` imports (matching `AGENTS.md` and `mypy ioculus`), the login UI lives alongside `app.py` while auth and rate-limit logic live inside `ioculus/`:

- **Backend module (`ioculus/auth.py`, pure Python, unit-tested):**
  - `AuthUser(username: str, role: Literal["admin", "standard"])`
  - `AuthResult(ok: bool, user: AuthUser | None, error: str | None, retry_after_seconds: int | None)`
  - `is_auth_configured() -> bool` / `is_auth_disabled() -> bool`
  - `authenticate(username: str, password: str, *, client_key: str | None = None) -> AuthResult` (constant-time salted hash check via stdlib `hashlib.scrypt`; delegates brute-force lockout tracking to `ioculus/ratelimit.py`)
- **Teammate UI module (`login_view.py` next to `app.py` + hook in `app.py`):**
  - `render_login() -> AuthUser | None` — renders the login form before any workspace content when `st.session_state["auth_user"]` is unset, calls `authenticate(...)` (passing `CF-Connecting-IP` from `st.context.headers` when available), stores `AuthUser` in `st.session_state["auth_user"]` on success, and shows `result.error` / cooldown on failure. `app.py` calls `st.stop()` while unauthenticated.
  - `render_auth_sidebar(user: AuthUser) -> None` — renders the signed-in username/role badge and **Log out** button in the sidebar (clearing `st.session_state` and triggering `st.rerun()` on logout).
  - Follows existing `app.py` rules: uses `.streamlit/config.toml` dark theme (`Fira Sans` / `#0B1120`), no `unsafe_allow_html`, no external fonts/CDNs/scripts, and passes `ruff check .` + `python -m compileall -q`.

---

## 4. User Journeys & Acceptance Criteria

### Journey 1: Public Custom-Domain Access (Cloudflare Tunnel)
- **Given** a free 1-year GitHub Student Developer Pack domain delegated to Cloudflare DNS (auto-renew disabled) and Homedroid's built-in `Cloudflare Tunnel` module enabled as a Named Tunnel targeting `http://127.0.0.1:<PORT>` (matching Homedroid's assigned `$PORT` for `start.sh`, e.g., `6767`),
- **When** an external user visits `https://ioculus.<domain>` from a network without Tailscale,
- **Then** the page loads over valid HTTPS without browser certificate warnings, shows the IOCulus login screen, and no other Homedroid service port is reachable from the public internet.
- **Verification:** External curl/browser check over mobile data or non-LAN network (`HTTP 200` on `https://ioculus.<domain>`); verify `cloudflared` ingress config contains only `127.0.0.1:<PORT>` + catch-all `http_status:404`.

### Journey 2: Pre-Provisioned Login, Roles & Fail-Closed Guard
- **Given** an untracked users file (e.g., `data/auth/users.json`, path overridable via `IOCULUS_USERS_FILE`) containing salted password hashes for `admin` and `standard` accounts,
- **When** a user enters valid credentials on the login page,
- **Then** they enter the IOCulus workspace with their role active:
  - `standard` users see only the approved model allowlist (arbitrary free-text model entry `accept_new_options` is disabled, and the backend also validates the model against the role allowlist).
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
- **Login Brute-Force Lockout (In-App, owned by `ioculus/ratelimit.py`):**
  - **Given** 5 consecutive failed login attempts for the same `(client_ip, username)` pair (falling back to `username` if no `CF-Connecting-IP` header is present) within 15 minutes,
  - **When** a 6th login attempt is submitted,
  - **Then** authentication is rejected immediately with a cooldown notice (without revealing whether the username exists).
  - **Verification:** `pytest` unit test for lockout window, reset after cooldown, generic error message, and bounded key storage.
- **Live LLM Quotas & Concurrency Cap (In-App, owned by `ioculus/ratelimit.py`):**
  - **Given** default configurable caps (`10` live LLM runs/hour and `30`/day per `standard` user, a global daily cap e.g. `50`/day across non-admin users, and `max 2` concurrent pipeline runs across all sessions),
  - **When** a `standard` user triggers Method C or live `Compare A / B / C` (1 live run credit),
  - **Then** their remaining quota decrements and is visible in the sidebar; once exhausted, live LLM runs are blocked with a clear message while **Mock LLM** and **Baselines A/B** remain usable.
  - **When** a run is rejected *before* LLM execution (concurrency cap hit, oversized upload, invalid JSON, or held-out report guard),
  - **Then** no live LLM quota credit is deducted.
  - **When** 2 pipeline runs are already executing concurrently and a 3rd starts,
  - **Then** the 3rd request fails fast with a "Server busy, try again shortly" notice instead of queueing unbounded memory on Homedroid.
  - **Verification:** `pytest` unit tests covering per-user rolling hourly/daily limits, global daily cap, no-deduction on pre-LLM rejections, Mock/A/B bypass of LLM budget, and thread-safe concurrency semaphore.

### Journey 4: Safe Public Uploads & Isolated Ephemeral Outputs
- **Given** an authenticated user uploading a custom CAPEv2 `.json` report on the public deploy,
- **When** the file is `<= 25 MB` (configured via `STREAMLIT_SERVER_MAX_UPLOAD_SIZE` / `maxMessageSize` and aligned in `app.py` + `ioculus/ui_helpers.py` error messages, well under Cloudflare Free's `100 MB` HTTP cap),
- **Then** the run writes outputs into a session-isolated temporary directory (never colliding in a shared flat `data/processed/ui_runs/` path), allows STIX/audit JSON download without displaying raw host temp filesystem paths in `render_downloads()` or the sidebar, and auto-prunes old session outputs on cleanup/TTL.
- **When** a browser user selects a file exceeding `25 MB`,
- **Then** the uploader rejects it before parsing with a clear size-limit message.
- **Verification:** `pytest` unit tests for upload size guard, isolated/pruned output directories, and no raw host temp paths in public download metadata + UI check uploading a sample report and an oversized file.

---

## 5. Edge-Case & Failure-Mode Matrix

| Category | Scenario | Expected Behaviour |
|---|---|---|
| **Inputs & state** | Missing/corrupt users file on Homedroid | Fail closed; workspace unreachable; generic admin notice shown (no secrets/tracebacks). |
| **Inputs & state** | Unknown username vs. wrong password | Identical generic error message; both increment lockout tracking safely in a bounded LRU/TTL store to prevent memory exhaustion. |
| **Inputs & state** | Demo-day lockout DoS (someone tries guessing `admin` / demo account) | Keying lockout by `(CF-Connecting-IP, username)` isolates offenders by IP; restarting the service or switching to a pre-provisioned backup evaluator account recovers immediately. |
| **Inputs & state** | Two users run the same report name simultaneously | Isolated per-session output dirs prevent overwrites and cross-user data leakage; UI omits raw server temp paths. |
| **Inputs & state** | User types a custom expensive model name | `standard` role cannot enter custom models (`accept_new_options=False`); backend also validates model against the role allowlist. |
| **Inputs & state** | Upload > 25 MB (or raw POST > 100 MB) | Browser uploads > 25 MB are rejected cleanly before parsing; raw HTTP POSTs > 100 MB are dropped at Cloudflare (`413`) before reaching Homedroid. |
| **Dependencies** | Streamlit WebSocket bypasses Cloudflare HTTP rate limits | In-app `ioculus/ratelimit.py` enforces login lockout, LLM run quotas, and concurrency semaphore inside the Python process. |
| **Dependencies** | Homedroid process restarts (`ioculus` restarts) | In-memory rate-limit counters reset (acceptable for FYP demo); persisted daily counter optional via lightweight JSON/SQLite if strict cross-restart budget tracking is needed. |
| **Dependencies** | Cloudflare Tunnel drops or phone loses Wi-Fi | Tunnel auto-reconnects when network returns; Cloudflare returns `502/530` cleanly without exposing home IP. |
| **Rollout & data** | Local development (`streamlit run app.py`) | Works with either a local test users file or explicit `IOCULUS_AUTH_DISABLED=1`; `python -m pytest -q`, `ruff check .`, `mypy ioculus`, and `python -m compileall -q ioculus scripts app.py` stay green without live secrets. |
| **Rollout & data** | Student Pack domain nears 1-year expiry | Auto-renew disabled on day 1; app remains ingress-agnostic so swapping to Tailscale Funnel or another domain requires zero code changes. |

---

## 6. Hand-Off

1. **Share Section 3 (Teammate Boundary)** with the teammate building the Streamlit login page (`login_view.py`) so UI work can proceed in parallel against `ioculus/auth.py`.
2. **Next step:** Once approved, break implementation into vertical slices via `/plan` (auth + CLI user provisioning, rate limiter + model allowlist, isolated uploads/outputs, Homedroid Cloudflare Tunnel + DNS setup, and verification tests).
