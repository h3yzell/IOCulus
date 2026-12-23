"""Unit tests for the pure-Python rate limiter (`ioculus/ratelimit.py`)."""
from __future__ import annotations

import threading
import time

import pytest

from ioculus import ratelimit as rl


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------- login lockout
def test_login_lockout_triggers_after_max_failures_and_expires():
    clock = FakeClock()
    limiter = rl.RateLimiter(login_max_failures=5, login_window_seconds=900, clock=clock)

    for _ in range(4):
        assert limiter.record_login_failure("203.0.113.10", "Alice") is None
        assert limiter.check_login_lockout("203.0.113.10", "alice") is None

    # 5th failure activates lockout for the remaining window.
    cooldown = limiter.record_login_failure("203.0.113.10", "ALICE")
    assert cooldown == 900
    assert limiter.check_login_lockout("203.0.113.10", "alice") == 900

    # 6th attempt midway through cooldown reports reduced retry_after_seconds.
    clock.advance(300)
    assert limiter.check_login_lockout("203.0.113.10", "alice") == 600

    # Once the window rolls past the oldest failure, lockout clears automatically.
    clock.advance(600)
    assert limiter.check_login_lockout("203.0.113.10", "alice") is None


def test_login_lockout_isolates_ips_and_handles_missing_client_key():
    clock = FakeClock()
    limiter = rl.RateLimiter(login_max_failures=2, login_window_seconds=600, clock=clock)

    assert limiter.record_login_failure("198.51.100.1", "demo") is None
    assert limiter.record_login_failure("198.51.100.1", "demo") == 600
    # Another IP trying the same username is NOT locked out.
    assert limiter.check_login_lockout("198.51.100.2", "demo") is None

    # Missing client_key falls back to username-scoped bucket.
    assert limiter.record_login_failure(None, "demo") is None
    assert limiter.record_login_failure("", "demo") == 600
    assert limiter.check_login_lockout(None, "demo") == 600
    assert limiter.check_login_lockout("198.51.100.2", "demo") is None


def test_login_lockout_resets_on_success():
    clock = FakeClock()
    limiter = rl.RateLimiter(login_max_failures=3, login_window_seconds=600, clock=clock)

    assert limiter.record_login_failure("203.0.113.5", "bob") is None
    assert limiter.record_login_failure("203.0.113.5", "bob") is None
    limiter.reset_login_failures("203.0.113.5", "BOB")
    assert limiter.check_login_lockout("203.0.113.5", "bob") is None
    assert limiter.record_login_failure("203.0.113.5", "bob") is None


def test_login_lockout_bounded_lru_eviction():
    clock = FakeClock()
    limiter = rl.RateLimiter(
        login_max_failures=2,
        login_window_seconds=600,
        max_login_keys=3,
        clock=clock,
    )

    # Fill 3 keys: u0 is oldest, u1 is middle, u2 is newest.
    limiter.record_login_failure("1.1.1.1", "u0")
    clock.advance(1)
    limiter.record_login_failure("1.1.1.1", "u1")
    clock.advance(1)
    limiter.record_login_failure("1.1.1.1", "u2")
    clock.advance(1)
    # Adding u3 evicts u0 (LRU).
    limiter.record_login_failure("1.1.1.1", "u3")
    assert len(limiter._login_failures) == 3
    assert ("1.1.1.1", "u0") not in limiter._login_failures
    assert ("1.1.1.1", "u3") in limiter._login_failures

    # Expired keys are purged before evicting active keys.
    clock.advance(601)
    limiter.record_login_failure("1.1.1.1", "u4")
    assert len(limiter._login_failures) == 1
    assert ("1.1.1.1", "u4") in limiter._login_failures


# ---------------------------------------------------------------- LLM quotas
def test_llm_quota_per_user_hourly_and_daily_rolling_windows():
    clock = FakeClock()
    limiter = rl.RateLimiter(
        llm_hourly_limit=2,
        llm_daily_limit=3,
        llm_global_daily_limit=10,
        clock=clock,
    )

    status = limiter.get_quota_status("eval1", "standard")
    assert status.hourly_remaining == 2
    assert status.daily_remaining == 3
    assert status.global_daily_remaining == 10
    assert status.exempt is False

    # Check does not deduct.
    limiter.check_llm_quota("eval1", "standard")
    assert limiter.get_quota_status("eval1", "standard").hourly_used == 0

    limiter.consume_llm_quota("eval1", "standard")
    clock.advance(10)
    status = limiter.consume_llm_quota("eval1", "standard")
    assert status.hourly_used == 2 and status.hourly_remaining == 0
    assert status.daily_used == 2 and status.daily_remaining == 1

    with pytest.raises(rl.QuotaExceededError) as info:
        limiter.consume_llm_quota("eval1", "standard")
    assert info.value.retry_after_seconds is not None and info.value.retry_after_seconds > 0

    # After 1 hour passes, hourly window clears; 3rd run succeeds and hits daily cap.
    clock.advance(3600)
    status = limiter.consume_llm_quota("eval1", "standard")
    assert status.hourly_used == 1
    assert status.daily_used == 3 and status.daily_remaining == 0

    with pytest.raises(rl.QuotaExceededError) as info:
        limiter.check_llm_quota("eval1", "standard")
    assert info.value.retry_after_seconds is not None and info.value.retry_after_seconds > 0

    # After 24 hours from the first run, 1 daily slot opens.
    clock.advance(86400 - 3600 - 10)
    status = limiter.get_quota_status("eval1", "standard")
    assert status.daily_used == 2 and status.daily_remaining == 1


def test_llm_quota_global_daily_cap_across_standard_users():
    clock = FakeClock()
    limiter = rl.RateLimiter(
        llm_hourly_limit=10,
        llm_daily_limit=10,
        llm_global_daily_limit=2,
        clock=clock,
    )

    limiter.consume_llm_quota("user_a", "standard")
    limiter.consume_llm_quota("user_b", "standard")

    with pytest.raises(rl.QuotaExceededError) as info:
        limiter.check_llm_quota("user_c", "standard")
    assert "global" in str(info.value).lower()
    assert info.value.retry_after_seconds is not None and info.value.retry_after_seconds > 0


def test_llm_quota_admin_is_exempt_and_does_not_burn_global_cap():
    clock = FakeClock()
    limiter = rl.RateLimiter(
        llm_hourly_limit=1,
        llm_daily_limit=1,
        llm_global_daily_limit=1,
        clock=clock,
    )

    for _ in range(5):
        status = limiter.consume_llm_quota("owner", "admin")
        assert status.exempt is True
        assert status.global_daily_used == 0

    # Standard user still has the full global slot available.
    limiter.consume_llm_quota("eval1", "standard")
    assert limiter.get_quota_status("eval1", "standard").global_daily_used == 1


# ---------------------------------------------------------------- concurrency cap
def test_concurrency_slot_fails_fast_and_releases_on_error():
    limiter = rl.RateLimiter(max_concurrent_runs=2)

    with limiter.concurrency_slot():
        with limiter.concurrency_slot():
            with pytest.raises(rl.ServerBusyError, match="Server busy"):
                with limiter.concurrency_slot():
                    pass
    # After exiting, slots are released.
    with limiter.concurrency_slot():
        pass


def test_concurrency_slot_thread_safe():
    limiter = rl.RateLimiter(max_concurrent_runs=2)
    entered = threading.Barrier(2, timeout=5)
    release = threading.Event()
    third_busy = threading.Event()
    errors: list[BaseException] = []

    def holder() -> None:
        try:
            with limiter.concurrency_slot():
                entered.wait()
                release.wait(timeout=5)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t1 = threading.Thread(target=holder)
    t2 = threading.Thread(target=holder)
    t1.start()
    t2.start()

    # Wait until both workers hold slots.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with limiter.concurrency_slot():
                pass
        except rl.ServerBusyError:
            third_busy.set()
            break
        time.sleep(0.01)

    release.set()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert not errors
    assert third_busy.is_set()


# ---------------------------------------------------------------- singleton & env config
def test_llm_quota_consume_thread_safe():
    limiter = rl.RateLimiter(
        llm_hourly_limit=5,
        llm_daily_limit=5,
        llm_global_daily_limit=5,
    )
    barrier = threading.Barrier(10, timeout=5)
    granted = 0
    denied = 0
    counter_lock = threading.Lock()

    def worker() -> None:
        nonlocal granted, denied
        barrier.wait()
        try:
            limiter.consume_llm_quota("shared", "standard")
            with counter_lock:
                granted += 1
        except rl.QuotaExceededError:
            with counter_lock:
                denied += 1

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert granted == 5
    assert denied == 5


def test_singleton_and_env_overrides(monkeypatch):
    monkeypatch.setenv("IOCULUS_LOGIN_MAX_FAILURES", "7")
    monkeypatch.setenv("IOCULUS_LLM_HOURLY_LIMIT", "4")
    monkeypatch.setenv("IOCULUS_LLM_DAILY_LIMIT", "12")
    monkeypatch.setenv("IOCULUS_LLM_GLOBAL_DAILY_LIMIT", "25")
    monkeypatch.setenv("IOCULUS_MAX_CONCURRENT_RUNS", "3")
    monkeypatch.setenv("IOCULUS_LOGIN_WINDOW_SECONDS", "bad-int")

    limiter = rl.reset_limiter_for_tests()
    assert limiter is rl.get_limiter()
    assert limiter.login_max_failures == 7
    assert limiter.login_window_seconds == rl.DEFAULT_LOGIN_WINDOW_SECONDS
    assert limiter.llm_hourly_limit == 4
    assert limiter.llm_daily_limit == 12
    assert limiter.llm_global_daily_limit == 25
    assert limiter.max_concurrent_runs == 3
