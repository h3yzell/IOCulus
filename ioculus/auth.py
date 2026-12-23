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
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .ratelimit import get_limiter

log = logging.getLogger("ioculus.auth")

Role = Literal["admin", "standard"]

DEFAULT_USERS_FILE = Path("data") / "auth" / "users.json"
MAX_USERNAME_CHARS = 64
MAX_PASSWORD_CHARS = 256
SESSION_COOKIE_NAME = "ioculus_session"
DEFAULT_SESSION_TTL_SECONDS = 24 * 60 * 60
MIN_SESSION_TTL_SECONDS = 60
MAX_SESSION_TTL_SECONDS = 30 * 24 * 60 * 60
MAX_SESSIONS = 256
MAX_TOKEN_CHARS = 256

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


# ---------------------------------------------------------------- sessions
def session_ttl_seconds() -> int:
    """Session lifetime from `IOCULUS_SESSION_TTL_SECONDS`, clamped to safe bounds."""
    raw = os.environ.get("IOCULUS_SESSION_TTL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_SESSION_TTL_SECONDS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_SESSION_TTL_SECONDS
    return max(MIN_SESSION_TTL_SECONDS, min(MAX_SESSION_TTL_SECONDS, value))


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SessionStore:
    """Bounded, in-memory store mapping hashed opaque session tokens to account state."""

    def __init__(
        self,
        *,
        max_sessions: int = MAX_SESSIONS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_sessions = max_sessions
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, tuple[str, str, float]] = OrderedDict()

    def _prune_expired(self, now: float) -> None:
        expired = [key for key, (_, _, expires_at) in self._sessions.items() if expires_at <= now]
        for key in expired:
            self._sessions.pop(key, None)

    def create(self, username: str, credential_fingerprint: str, ttl_seconds: int) -> tuple[str, int]:
        token = secrets.token_urlsafe(32)
        ttl = max(MIN_SESSION_TTL_SECONDS, min(MAX_SESSION_TTL_SECONDS, int(ttl_seconds)))
        now = self._clock()
        token_hash = _hash_token(token)
        with self._lock:
            self._prune_expired(now)
            self._sessions[token_hash] = (_normalize(username), credential_fingerprint, now + ttl)
            self._sessions.move_to_end(token_hash)
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)
        return token, ttl

    def lookup(self, token: str | None) -> tuple[str, str] | None:
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            return None
        now = self._clock()
        token_hash = _hash_token(token)
        with self._lock:
            entry = self._sessions.get(token_hash)
            if entry is None:
                return None
            username, credential_fingerprint, expires_at = entry
            if expires_at <= now:
                self._sessions.pop(token_hash, None)
                return None
            return username, credential_fingerprint

    def revoke(self, token: str | None) -> None:
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            return
        token_hash = _hash_token(token)
        with self._lock:
            self._sessions.pop(token_hash, None)


_SESSION_STORE = SessionStore()


def get_session_store() -> SessionStore:
    """Return the shared in-memory session store."""
    return _SESSION_STORE


def reset_sessions_for_tests(store: SessionStore | None = None) -> None:
    """Replace the shared session store (tests only)."""
    global _SESSION_STORE
    _SESSION_STORE = store if store is not None else SessionStore()


def _credential_fingerprint(account: _Account) -> str:
    return hashlib.sha256(account.salt + account.digest).hexdigest()


def create_session(user: AuthUser) -> tuple[str, int]:
    """Issue a new opaque session token for `user` and return `(token, ttl_seconds)`."""
    accounts = _load_accounts()
    account = accounts.get(_normalize(user.username)) if accounts is not None else None
    fingerprint = _credential_fingerprint(account) if account is not None else ""
    return _SESSION_STORE.create(user.username, fingerprint, session_ttl_seconds())


def resolve_session(token: str | None) -> AuthUser | None:
    """Resolve a session cookie token against the active store and accounts file."""
    accounts = _load_accounts()
    if accounts is None:
        return None
    entry = _SESSION_STORE.lookup(token)
    if entry is None:
        return None
    username, stored_fingerprint = entry
    account = accounts.get(username)
    if account is None or not hmac.compare_digest(_credential_fingerprint(account), stored_fingerprint):
        _SESSION_STORE.revoke(token)
        return None
    return account.user


def revoke_session(token: str | None) -> None:
    """Invalidate a session token immediately."""
    _SESSION_STORE.revoke(token)
