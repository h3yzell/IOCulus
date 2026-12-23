"""Accounts, roles and password checks for the IOCulus web UI login.

Pure Python with no Streamlit imports; `login_view.py` renders the login page.
Accounts are created by the project owner in a JSON file outside Git
(`data/auth/users.json`, or the path in `IOCULUS_USERS_FILE`):

    {"users": {"nabil": {"role": "admin", "password": "scrypt$16384$8$5$<salt>$<hash>"}}}

A missing, empty or malformed file means nobody can sign in (fail closed). The
reason is written to the server log only. `hash_password` makes the hash.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .ratelimit import get_limiter

log = logging.getLogger("ioculus.auth")

Role = Literal["admin", "standard"]

DEFAULT_USERS_FILE = Path("data") / "auth" / "users.json"
MAX_USERNAME_CHARS = 64
MAX_PASSWORD_CHARS = 256

# scrypt cost: about 16 MB of memory per hash, so it also fits the Homedroid phone.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 5
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_SALT_BYTES, _HASH_BYTES = 16, 32
_HASH_PREFIX = f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
_USERNAME_RE = re.compile(rf"[a-z0-9._-]{{1,{MAX_USERNAME_CHARS}}}")

# Checked when the username is unknown, so that case takes as long as a wrong password.
_DUMMY_SALT, _DUMMY_HASH = bytes(_SALT_BYTES), bytes(_HASH_BYTES)

# One password check at a time: bounds memory, and makes "check lockout, verify,
# record failure" one step so parallel guesses cannot exceed the attempt limit.
_VERIFY_LOCK = threading.Lock()

_BAD_CREDENTIALS = "Incorrect username or password."
_NOT_CONFIGURED = "Sign-in is not available."


@dataclass(frozen=True)
class AuthUser:
    username: str
    role: Role


@dataclass(frozen=True)
class AuthResult:
    ok: bool
    user: AuthUser | None = None
    error: str | None = None  # fixed wording and numbers only, safe to show
    retry_after_seconds: int | None = None


@dataclass(frozen=True)
class _Account:
    user: AuthUser
    salt: bytes
    digest: bytes


# ---------------------------------------------------------------- password hashes
def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8", "surrogatepass"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
        p=_SCRYPT_P, maxmem=_SCRYPT_MAXMEM, dklen=_HASH_BYTES,
    )


def hash_password(password: str) -> str:
    """The salted hash to store in the accounts file for `password`."""
    if not password or len(password) > MAX_PASSWORD_CHARS:
        raise ValueError(f"Password must be 1 to {MAX_PASSWORD_CHARS} characters long")
    salt = secrets.token_bytes(_SALT_BYTES)
    parts = (base64.b64encode(b).decode("ascii") for b in (salt, _scrypt(password, salt)))
    return _HASH_PREFIX + "$".join(parts)


def _parse_hash(stored: object) -> tuple[bytes, bytes]:
    if not isinstance(stored, str) or not stored.startswith(_HASH_PREFIX):
        raise ValueError("password is not a hash made by hash_password")
    parts = stored[len(_HASH_PREFIX):].split("$")
    try:
        salt, digest = (base64.b64decode(p, validate=True) for p in parts)
    except (binascii.Error, ValueError):
        raise ValueError("password hash is damaged") from None
    if len(salt) != _SALT_BYTES or len(digest) != _HASH_BYTES:
        raise ValueError("password hash is damaged")
    return salt, digest


# ---------------------------------------------------------------- accounts file
def _users_file() -> Path:
    configured = os.environ.get("IOCULUS_USERS_FILE", "").strip()
    return Path(configured) if configured else DEFAULT_USERS_FILE


def _normalize(username: str) -> str:
    return username.strip().lower()


def _parse_accounts(text: str) -> dict[str, _Account]:
    """Every account in the file, or ValueError if any part of it is wrong."""
    data = json.loads(text)
    users = data.get("users") if isinstance(data, dict) else None
    if not isinstance(users, dict) or not users:
        raise ValueError("no accounts under 'users'")
    accounts: dict[str, _Account] = {}
    for number, (raw_name, entry) in enumerate(users.items(), 1):
        name = _normalize(raw_name)
        if not _USERNAME_RE.fullmatch(name):
            raise ValueError(f"account {number}: username may only use a-z, 0-9, '.', '_' and '-'")
        if name in accounts:
            raise ValueError(f"account {number}: duplicate username")
        if not isinstance(entry, dict):
            raise ValueError(f"account {number}: entry is not an object")
        role = entry.get("role")
        if role not in ("admin", "standard"):
            raise ValueError(f"account {number}: role must be 'admin' or 'standard'")
        try:
            salt, digest = _parse_hash(entry.get("password"))
        except ValueError as err:
            raise ValueError(f"account {number}: {err}") from None
        accounts[name] = _Account(AuthUser(name, role), salt, digest)
    return accounts


def _load_accounts() -> dict[str, _Account] | None:
    """The accounts, or None when sign-in is not configured correctly."""
    path = _users_file()
    try:
        # utf-8-sig: PowerShell 5.1 writes UTF-8 files with a byte order mark.
        return _parse_accounts(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as err:
        log.error("Login is unavailable, accounts file %s cannot be used: %s", path, err)
        return None


def is_auth_configured() -> bool:
    """True if the accounts file exists and every account in it is valid."""
    return _load_accounts() is not None


def is_auth_disabled() -> bool:
    """True only for the explicit local-development setting IOCULUS_AUTH_DISABLED=1."""
    return os.environ.get("IOCULUS_AUTH_DISABLED", "").strip() == "1"


# ---------------------------------------------------------------- signing in
def _locked_out(retry_after: int) -> AuthResult:
    minutes = math.ceil(retry_after / 60)
    unit = "minute" if minutes == 1 else "minutes"
    return AuthResult(False, error=f"Too many failed attempts. Try again in {minutes} {unit}.",
                      retry_after_seconds=retry_after)


def authenticate(username: str, password: str, *, client_key: str | None = None) -> AuthResult:
    """Check a username and password; `client_key` is the visitor's IP address if known.

    Unknown usernames and wrong passwords give the same answer and both count
    towards the lockout kept by `ioculus.ratelimit`.
    """
    accounts = _load_accounts()
    if accounts is None:
        return AuthResult(False, error=_NOT_CONFIGURED)

    name = _normalize(username)
    key = name[:MAX_USERNAME_CHARS + 1]  # bounded, so long input cannot fill the lockout store
    limiter = get_limiter()
    retry_after = limiter.check_login_lockout(client_key, key)  # refuse without waiting for the lock
    if retry_after is not None:
        return _locked_out(retry_after)

    with _VERIFY_LOCK:
        retry_after = limiter.check_login_lockout(client_key, key)
        if retry_after is not None:
            return _locked_out(retry_after)
        account = accounts.get(name)
        salt, expected = (account.salt, account.digest) if account else (_DUMMY_SALT, _DUMMY_HASH)
        matches = hmac.compare_digest(_scrypt(password[:MAX_PASSWORD_CHARS], salt), expected)
        if account and matches and len(password) <= MAX_PASSWORD_CHARS:
            limiter.reset_login_failures(client_key, key)
            return AuthResult(True, user=account.user)
        retry_after = limiter.record_login_failure(client_key, key)
    return AuthResult(False, error=_BAD_CREDENTIALS) if retry_after is None else _locked_out(retry_after)
