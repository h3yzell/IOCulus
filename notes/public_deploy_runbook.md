# Public IOCulus Deployment Runbook (Cloudflare Tunnel + Homedroid + Free WAF)

This runbook covers the infrastructure and edge-security steps for [public_deploy_prd.md](public_deploy_prd.md) (Journeys 1 and 3, edge layer). It excludes the teammate-owned auth backend and login UI (`ioculus/auth.py`, `login_view.py`, and the login gate hook in `app.py`).

## Prerequisites

- Teammate's auth/login PR (`ioculus/auth.py`, `login_view.py`, login gate in `app.py`) merged into `main`.
- Homedroid `ioculus` deployment build failure resolved ([issue #16](https://github.com/h3yzell/IOCulus/issues/16)) so `ioculus` starts cleanly on port `6767`.
- GitHub Student Developer Pack account and a free Cloudflare account.

## 1. Custom Domain & Cloudflare DNS

1. Claim a free 1-year domain through the GitHub Student Developer Pack (e.g., Namecheap `.me` or Name.com).
2. **Disable auto-renew immediately** on the registrar so there is no surprise charge after 1 year.
3. Add the domain to Cloudflare (Free plan) and update the registrar's nameservers to the pair Cloudflare assigns.
4. Wait for Cloudflare to mark the zone **Active** (HTTPS certificate issued automatically under Full/Edge TLS).

## 2. Cloudflare Named Tunnel (Single Service Only)

1. In Cloudflare Zero Trust, go to **Networks → Tunnels → Create a tunnel**.
2. Choose **Cloudflared**, name it `ioculus-homedroid`, and copy the tunnel token (store securely; never commit it).
3. Under **Public Hostname**, add **only one** route:
   - Subdomain: `ioculus`
   - Domain: `<domain>`
   - Service Type: `HTTP`
   - URL: `127.0.0.1:6767` (matches the Homedroid `ioculus` deployment port)
4. Verify the tunnel's catch-all rule is `http_status:404`.
5. Confirm **no** other Homedroid service ports are added to the tunnel ingress (keep SSH `8022`, Web hosting `8080`, AI `8090`, Jellyfin `8096`, and all other self-hosted services strictly private on LAN/Tailscale).

## 3. Homedroid Host Setup

1. Ensure the teammate's `users.json` (with salted `scrypt` password hashes for `admin` and `standard` accounts) is placed at the path configured via `IOCULUS_USERS_FILE` (default: `data/auth/users.json`) outside git tracking.
2. Review optional env vars on the `ioculus` deployment (defaults shown):
   - `IOCULUS_MAX_UPLOAD_MB=25`
   - `IOCULUS_MAX_CONCURRENT_RUNS=2`
   - `IOCULUS_LLM_HOURLY_LIMIT=10`
   - `IOCULUS_LLM_DAILY_LIMIT=30`
   - `IOCULUS_LLM_GLOBAL_DAILY_LIMIT=50`
   - `IOCULUS_LOGIN_MAX_FAILURES=5`
   - `IOCULUS_LOGIN_WINDOW_SECONDS=900`
   - `IOCULUS_STANDARD_MODELS=deepseek-flash,claude-haiku-5-5,gpt-5.4-mini,qwen4-35b-a3b` (optional override; defaults to all 4 `MODEL_CHOICES`)
3. Enable Homedroid's built-in **Cloudflare Tunnel** core module (`tunnel`) with the tunnel token from Step 2.
4. Redeploy and start the `ioculus` deployment on port `6767`. Note that `start.sh` remains ingress-agnostic, so swapping away from Cloudflare Tunnel later (e.g., to Tailscale Funnel) requires zero code changes. Optionally set `HOST=127.0.0.1` if `ioculus` should listen on loopback behind `cloudflared` only (default `0.0.0.0` keeps LAN/Tailscale access working).

## 4. Cloudflare Free WAF Rate-Limiting Rule

Because Cloudflare Free HTTP rate limiting does not inspect messages inside an already-open Streamlit WebSocket, it acts as the first layer against HTTP/WebSocket handshake floods while `ioculus/ratelimit.py` protects login, LLM spend, and concurrency inside Python.

1. In Cloudflare Dashboard, go to **Security → WAF → Rate limiting rules → Create rule**.
2. Set:
   - Expression: `(http.host eq "ioculus.<domain>")`
   - Characteristic: **IP**
   - Requests: `60` per `10 seconds` (adjust after testing normal Streamlit page loads)
   - Action: **Block** (`HTTP 429`) for `10 seconds`
3. Save and deploy the rule.

## 5. External Verification Checklist

Run from a network **without** Tailscale (e.g., mobile data or an external machine):

1. **Public HTTPS access:**
   ```bash
   curl -I https://ioculus.<domain>
   ```
   Expect `HTTP 200` (valid TLS certificate, no browser warnings) and the login screen in a browser.
2. **Ingress isolation:** Confirm `cloudflared` ingress contains only `127.0.0.1:6767` plus catch-all `http_status:404`. Verify Homedroid dashboard, SSH (`8022`), and other services are unreachable via the public domain.
3. **Edge rate limit (`429`):** Send a short HTTP burst above the rule threshold against `https://ioculus.<domain>` and confirm Cloudflare returns `HTTP 429`.
4. **Upload size guards:**
   - Browser upload `<= 25 MB`: succeeds, downloads work, no raw server temp paths appear in the UI.
   - Browser upload `> 25 MB`: rejected cleanly before parsing.
   - Raw HTTP POST `> 100 MB`: dropped at Cloudflare (`HTTP 413`) before reaching Homedroid.
5. **In-app guards (post-auth merge):**
   - Sign in as `standard`, confirm live LLM quota decrements in the sidebar, and confirm custom free-text model input is disabled.
   - Confirm Mock LLM and Baselines A/B still work after exhausting live LLM quota.
   - Confirm 5 consecutive failed logins from the same IP/username trigger cooldown without leaking whether the username exists.
   - Confirm restarting the `ioculus` process or switching to a backup evaluator account recovers immediately from any demo-day lockout.
