"""Install a pinned snapshot of MISP warning lists for Baseline B.

Downloads the selected lists from https://github.com/MISP/misp-warninglists at
one commit, checks that IOCulus can parse each of them, and writes them
unchanged to ioculus/misp_warninglists/<slug>/list.json, together with a
manifest.json recording the commit, the download time and every list's version.
Commit that folder so both team members, and every run, use the same lists.

Nothing is installed unless every selected list is found and parses, so a
typo in a list name cannot silently weaken Baseline B.

Usage:
    python scripts/update_warninglists.py                       # default lists, latest commit
    python scripts/update_warninglists.py --ref <commit-sha>    # reinstall a pinned snapshot
    python scripts/update_warninglists.py --lists public-dns-v4,akamai
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

# Ensure repo root is importable when invoked as `python scripts/update_warninglists.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ioculus.warninglists import DEFAULT_DIR, parse_warninglist  # noqa: E402

REPO = "MISP/misp-warninglists"
COMMIT_API = "https://api.github.com/repos/" + REPO + "/commits/{ref}"
RAW_LIST = "https://raw.githubusercontent.com/" + REPO + "/{commit}/lists/{slug}/list.json"
BROWSE_URL = "https://github.com/" + REPO + "/tree/main/lists"
SHA_RE = re.compile(r"[0-9a-f]{40}")
SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")

# Selection rule: shared, multi-tenant infrastructure that a sandbox VM contacts
# by itself, where one address or hostname cannot identify an attacker (blocking
# it would hit everyone). Left out on purpose:
#   - cloud and hosting ranges (AWS, Azure, GCP, OVH): one IP there can be an
#     attacker's own server
#   - dynamic DNS and URL shorteners: attacker-controlled subdomains and paths
#   - popularity rankings (Tranco, Cisco Umbrella, Majestic): they include
#     compromised and abused sites
#   - RFC 1918 / reserved ranges: the parser already drops non-routable IPs
DEFAULT_LISTS = (
    "public-dns-v4",                         # public DNS resolvers (8.8.8.8, 1.1.1.1, ...)
    "public-dns-v6",
    "public-dns-hostname",                   # resolver hostnames
    "crl-hostname",                          # certificate revocation (CRL/OCSP) hosts
    "crl-ip",
    "akamai",                                # shared CDN ranges
    "cloudflare",
    "fastly",
    "microsoft-win10-connection-endpoints",  # Windows' own endpoints
    "whats-my-ip",                           # IP-lookup services
    "sinkholes",                             # sinkhole servers, not attacker infrastructure
    "empty-hashes",                          # hashes of empty files
)


def resolve_commit(ref: str, session: requests.Session) -> str:
    """Turn a branch, tag or commit into a full commit SHA, so the snapshot is pinned."""
    if SHA_RE.fullmatch(ref.lower()):
        return ref.lower()
    r = session.get(COMMIT_API.format(ref=ref),
                    headers={"Accept": "application/vnd.github.sha"}, timeout=30)
    r.raise_for_status()
    sha = r.text.strip().lower()
    if not SHA_RE.fullmatch(sha):
        raise RuntimeError(f"GitHub returned no commit SHA for ref {ref!r}")
    return sha


def download(slugs: list[str], commit: str,
             session: requests.Session) -> tuple[dict[str, bytes], list[str]]:
    """Fetch each list.json. Returns ({slug: raw bytes}, [slugs that do not exist])."""
    found: dict[str, bytes] = {}
    missing: list[str] = []
    for slug in slugs:
        r = session.get(RAW_LIST.format(commit=commit, slug=slug), timeout=60)
        if r.status_code == 404:
            missing.append(slug)
            continue
        r.raise_for_status()
        found[slug] = r.content
    return found, missing


def install(found: dict[str, bytes], out_dir: Path, ref: str, commit: str) -> dict:
    """Check and write the lists plus manifest.json; remove lists no longer selected.

    Raises ValueError, before writing anything, if a list cannot be parsed.
    """
    parsed = {}
    for slug, raw in found.items():
        data = json.loads(raw.decode("utf-8-sig"))
        parsed[slug] = (data, parse_warninglist(slug, data))

    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*/list.json"):
        if old.parent.name not in found:
            shutil.rmtree(old.parent)

    lists = []
    for slug in sorted(found):
        (out_dir / slug).mkdir(exist_ok=True)
        (out_dir / slug / "list.json").write_bytes(found[slug])
        data, wl = parsed[slug]
        lists.append({
            "slug": slug,
            "name": wl.name,
            "version": wl.version,
            "type": wl.type,
            "category": data.get("category"),
            "matching_attributes": data.get("matching_attributes") or [],
            "entries": wl.size,
            "unparsed_entries": wl.skipped,
        })
    manifest = {
        "source": f"https://github.com/{REPO}",
        "ref": ref,
        "commit": commit,
        "downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "lists": lists,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                           encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install MISP warning lists for Baseline B")
    ap.add_argument("--lists", help="comma-separated list names (default: the IOCulus selection)")
    ap.add_argument("--ref", default="main",
                    help="branch, tag or commit of MISP/misp-warninglists (default: main)")
    ap.add_argument("--out", type=Path, default=DEFAULT_DIR,
                    help=f"install folder (default: {DEFAULT_DIR})")
    ap.add_argument("--allow-missing", action="store_true",
                    help="install the lists that exist even if some names are not found")
    args = ap.parse_args(argv)

    names = args.lists.split(",") if args.lists else DEFAULT_LISTS
    slugs = list(dict.fromkeys(s.strip() for s in names if s.strip()))
    bad = [s for s in slugs if not SLUG_RE.fullmatch(s)]
    if not slugs or bad:
        print(f"ERROR: invalid list name(s): {', '.join(bad) or '(none given)'}")
        return 1

    session = requests.Session()
    try:
        commit = resolve_commit(args.ref, session)
        found, missing = download(slugs, commit, session)
    except (requests.RequestException, RuntimeError) as err:
        print(f"ERROR: download from GitHub failed: {err}")
        return 1

    if missing:
        level = "WARNING" if args.allow_missing and found else "ERROR"
        print(f"{level}: not found in {REPO}@{commit[:12]}: {', '.join(missing)}")
        print(f"Check the names at {BROWSE_URL}")
        if level == "ERROR":
            print("Nothing was installed (use --allow-missing to install the rest).")
            return 1

    try:
        manifest = install(found, args.out, args.ref, commit)
    except ValueError as err:
        print(f"ERROR: {err}; nothing was installed")
        return 1

    for wl in manifest["lists"]:
        extra = f", {wl['unparsed_entries']} unparsed" if wl["unparsed_entries"] else ""
        print(f"  {wl['slug']:<40} {wl['type']:<9} {wl['entries']:>7} entries"
              f"  (version {wl['version']}{extra})")
    print(f"Installed {len(manifest['lists'])} MISP warning lists from {REPO}@{commit[:12]} "
          f"into {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
