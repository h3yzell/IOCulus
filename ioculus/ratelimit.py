"""In-process rate limiting, login lockout tracking, and concurrency caps.

Pure Python with zero Streamlit imports so both `app.py` and the teammate's
`ioculus/auth.py` module can share it directly and unit tests run without a UI.
"""
from __future__ import annotations

import math
import os
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

DEFAULT_LOGIN_MAX_FAILURES = 5
DEFAULT_LOGIN_WINDOW_SECONDS = 900  # 15 minutes
DEFAULT_LLM_HOURLY_LIMIT = 10
DEFAULT_LLM_DAILY_LIMIT = 30
DEFAULT_LLM_GLOBAL_DAILY_LIMIT = 50
DEFAULT_MAX_CONCURRENT_RUNS = 2
DEFAULT_MAX_LOGIN_KEYS = 4096

_HOUR_SECONDS = 3600.0
_DAY_SECONDS = 86400.0


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


class QuotaExceededError(RuntimeError):
    """Raised when a standard user or the global non-admin daily LLM quota is exhausted."""

    def __init__(self, message: str, *, retry_after_seconds: int | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class ServerBusyError(RuntimeError):
    """Raised when all concurrent pipeline execution slots are currently occupied."""


@dataclass(frozen=True)
class QuotaStatus:
    hourly_used: int
    hourly_limit: int
    daily_used: int
    daily_limit: int
    global_daily_used: int
    global_daily_limit: int
    exempt: bool = False

    @property
    def hourly_remaining(self) -> int:
        return max(0, self.hourly_limit - self.hourly_used)

    @property
    def daily_remaining(self) -> int:
        return max(0, self.daily_limit - self.daily_used)

    @property
    def global_daily_remaining(self) -> int:
        return max(0, self.global_daily_limit - self.global_daily_used)


class RateLimiter:
    """Thread-safe in-memory limiter for login lockout, LLM quotas, and concurrency."""

    def __init__(
        self,
        *,
        login_max_failures: int | None = None,
        login_window_seconds: int | None = None,
        llm_hourly_limit: int | None = None,
        llm_daily_limit: int | None = None,
        llm_global_daily_limit: int | None = None,
        max_concurrent_runs: int | None = None,
        max_login_keys: int = DEFAULT_MAX_LOGIN_KEYS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.login_max_failures = (
            _env_int("IOCULUS_LOGIN_MAX_FAILURES", DEFAULT_LOGIN_MAX_FAILURES)
            if login_max_failures is None
            else max(1, login_max_failures)
        )
        self.login_window_seconds = (
            _env_int("IOCULUS_LOGIN_WINDOW_SECONDS", DEFAULT_LOGIN_WINDOW_SECONDS)
            if login_window_seconds is None
            else max(1, login_window_seconds)
        )
        self.llm_hourly_limit = (
            _env_int("IOCULUS_LLM_HOURLY_LIMIT", DEFAULT_LLM_HOURLY_LIMIT)
            if llm_hourly_limit is None
            else max(1, llm_hourly_limit)
        )
        self.llm_daily_limit = (
            _env_int("IOCULUS_LLM_DAILY_LIMIT", DEFAULT_LLM_DAILY_LIMIT)
            if llm_daily_limit is None
            else max(1, llm_daily_limit)
        )
        self.llm_global_daily_limit = (
            _env_int("IOCULUS_LLM_GLOBAL_DAILY_LIMIT", DEFAULT_LLM_GLOBAL_DAILY_LIMIT)
            if llm_global_daily_limit is None
            else max(1, llm_global_daily_limit)
        )
        self.max_concurrent_runs = (
            _env_int("IOCULUS_MAX_CONCURRENT_RUNS", DEFAULT_MAX_CONCURRENT_RUNS)
            if max_concurrent_runs is None
            else max(1, max_concurrent_runs)
        )
        self.max_login_keys = max(1, max_login_keys)
        self._clock = clock

        self._lock = threading.RLock()
        self._sem = threading.BoundedSemaphore(self.max_concurrent_runs)
        self._login_failures: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._user_llm_runs: dict[str, deque[float]] = {}
        self._global_llm_runs: deque[float] = deque()

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _login_key(client_key: str | None, username: str) -> tuple[str, str]:
        return ((client_key or "").strip(), username.strip().lower())

    @staticmethod
    def _is_admin(role: str) -> bool:
        return role.strip().lower() == "admin"

    @staticmethod
    def _prune_deque(events: deque[float], now: float, window_seconds: float) -> None:
        cutoff = now - window_seconds
        while events and events[0] <= cutoff:
            events.popleft()

    def _retry_after(self, events: deque[float], now: float, window_seconds: float) -> int:
        if not events:
            return 1
        return max(1, math.ceil(window_seconds - (now - events[0])))

    def _evict_login_keys(self, now: float) -> None:
        expired_keys: list[tuple[str, str]] = []
        for key, events in self._login_failures.items():
            self._prune_deque(events, now, self.login_window_seconds)
            if not events:
                expired_keys.append(key)
        for key in expired_keys:
            del self._login_failures[key]
        while len(self._login_failures) > self.max_login_keys:
            self._login_failures.popitem(last=False)

    # ---------------------------------------------------------------- login lockout
    def check_login_lockout(self, client_key: str | None, username: str) -> int | None:
        """Return remaining cooldown seconds if locked out, otherwise None."""
        key = self._login_key(client_key, username)
        with self._lock:
            now = self._clock()
            events = self._login_failures.get(key)
            if not events:
                return None
            self._prune_deque(events, now, self.login_window_seconds)
            if not events:
                del self._login_failures[key]
                return None
            if len(events) >= self.login_max_failures:
                self._login_failures.move_to_end(key)
                return self._retry_after(events, now, self.login_window_seconds)
            return None

    def record_login_failure(self, client_key: str | None, username: str) -> int | None:
        """Record a failed login attempt; return cooldown seconds if lockout is active."""
        key = self._login_key(client_key, username)
        with self._lock:
            now = self._clock()
            events = self._login_failures.get(key)
            if events is None:
                events = deque()
                self._login_failures[key] = events
            else:
                self._prune_deque(events, now, self.login_window_seconds)
            events.append(now)
            self._login_failures.move_to_end(key)
            if len(self._login_failures) > self.max_login_keys:
                self._evict_login_keys(now)
            if len(events) >= self.login_max_failures:
                return self._retry_after(events, now, self.login_window_seconds)
            return None

    def reset_login_failures(self, client_key: str | None, username: str) -> None:
        """Clear failed login history for `(client_key, username)` after a valid login."""
        key = self._login_key(client_key, username)
        with self._lock:
            self._login_failures.pop(key, None)

    # ---------------------------------------------------------------- LLM quotas
    def _prune_llm(self, user_key: str, now: float) -> deque[float]:
        self._prune_deque(self._global_llm_runs, now, _DAY_SECONDS)
        events = self._user_llm_runs.get(user_key)
        if events is not None:
            self._prune_deque(events, now, _DAY_SECONDS)
            if not events:
                del self._user_llm_runs[user_key]
                return deque()
            return events
        return deque()

    def _build_status(self, user_events: deque[float], now: float, *, exempt: bool) -> QuotaStatus:
        hour_cutoff = now - _HOUR_SECONDS
        hourly_used = sum(1 for ts in user_events if ts > hour_cutoff)
        return QuotaStatus(
            hourly_used=hourly_used,
            hourly_limit=self.llm_hourly_limit,
            daily_used=len(user_events),
            daily_limit=self.llm_daily_limit,
            global_daily_used=len(self._global_llm_runs),
            global_daily_limit=self.llm_global_daily_limit,
            exempt=exempt,
        )

    def _raise_if_exhausted(self, user_events: deque[float], now: float) -> None:
        hour_cutoff = now - _HOUR_SECONDS
        hourly_events = deque(ts for ts in user_events if ts > hour_cutoff)
        if len(hourly_events) >= self.llm_hourly_limit:
            retry = self._retry_after(hourly_events, now, _HOUR_SECONDS)
            raise QuotaExceededError(
                f"Hourly live LLM limit reached ({self.llm_hourly_limit}/hour). Try again later.",
                retry_after_seconds=retry,
            )
        if len(user_events) >= self.llm_daily_limit:
            retry = self._retry_after(user_events, now, _DAY_SECONDS)
            raise QuotaExceededError(
                f"Daily live LLM limit reached ({self.llm_daily_limit}/day). Try again tomorrow.",
                retry_after_seconds=retry,
            )
        if len(self._global_llm_runs) >= self.llm_global_daily_limit:
            retry = self._retry_after(self._global_llm_runs, now, _DAY_SECONDS)
            raise QuotaExceededError(
                f"Global daily live LLM limit reached ({self.llm_global_daily_limit}/day).",
                retry_after_seconds=retry,
            )

    def get_quota_status(self, username: str, role: str) -> QuotaStatus:
        """Return current rolling LLM quota usage for `(username, role)`."""
        user_key = username.strip().lower()
        exempt = self._is_admin(role)
        with self._lock:
            now = self._clock()
            user_events = self._prune_llm(user_key, now)
            return self._build_status(user_events, now, exempt=exempt)

    def check_llm_quota(self, username: str, role: str) -> None:
        """Raise `QuotaExceededError` if a live LLM run is not allowed; never deducts credit."""
        if self._is_admin(role):
            return
        user_key = username.strip().lower()
        with self._lock:
            now = self._clock()
            user_events = self._prune_llm(user_key, now)
            self._raise_if_exhausted(user_events, now)

    def consume_llm_quota(self, username: str, role: str) -> QuotaStatus:
        """Atomically verify and deduct 1 live LLM credit for a non-admin user."""
        user_key = username.strip().lower()
        if self._is_admin(role):
            return self.get_quota_status(username, role)
        with self._lock:
            now = self._clock()
            user_events = self._prune_llm(user_key, now)
            self._raise_if_exhausted(user_events, now)
            stored = self._user_llm_runs.setdefault(user_key, deque())
            stored.append(now)
            self._global_llm_runs.append(now)
            return self._build_status(stored, now, exempt=False)

    # ---------------------------------------------------------------- concurrency cap
    @contextmanager
    def concurrency_slot(self) -> Iterator[None]:
        """Acquire a non-blocking pipeline execution slot or fail fast."""
        if not self._sem.acquire(blocking=False):
            raise ServerBusyError("Server busy, try again shortly.")
        try:
            yield
        finally:
            self._sem.release()


_limiter_lock = threading.Lock()
_singleton_limiter: RateLimiter | None = None


def get_limiter() -> RateLimiter:
    """Return the process-wide shared `RateLimiter` instance."""
    global _singleton_limiter
    if _singleton_limiter is None:
        with _limiter_lock:
            if _singleton_limiter is None:
                _singleton_limiter = RateLimiter()
    return _singleton_limiter


def reset_limiter_for_tests(limiter: RateLimiter | None = None) -> RateLimiter:
    """Replace the process-wide limiter (for deterministic tests) and return it."""
    global _singleton_limiter
    with _limiter_lock:
        _singleton_limiter = limiter if limiter is not None else RateLimiter()
        return _singleton_limiter
