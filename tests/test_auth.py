"""Tests for web UI accounts and password checks (`ioculus/auth.py`)."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from ioculus import auth
from ioculus import ratelimit as rl

PASSWORDS = {"owner": "owner test phrase", "examiner1": "examiner test phrase"}
HASHES = {name: auth.hash_password(pw) for name, pw in PASSWORDS.items()}
USERS = {
    "owner": {"role": "admin", "password": HASHES["owner"]},
    "Examiner1": {"role": "standard", "password": HASHES["examiner1"]},
}


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    """A fresh shared limiter (5 failures in 15 minutes) with a clock the test controls."""
    previous, clock = rl.get_limiter(), Clock()
    rl.reset_limiter_for_tests(rl.RateLimiter(login_max_failures=5, login_window_seconds=900, clock=clock))
    yield clock
    rl.reset_limiter_for_tests(previous)


@pytest.fixture
def users_file(tmp_path, monkeypatch, clock):
    path = tmp_path / "users.json"
    path.write_text(json.dumps({"users": USERS}), encoding="utf-8")
    monkeypatch.setenv("IOCULUS_USERS_FILE", str(path))
    return path


def test_hashes_are_salted_and_do_not_contain_the_password():
    again = auth.hash_password(PASSWORDS["owner"])
    assert again != HASHES["owner"] and PASSWORDS["owner"] not in again
    for bad in ("", "x" * (auth.MAX_PASSWORD_CHARS + 1)):
        with pytest.raises(ValueError):
            auth.hash_password(bad)


def test_valid_login_returns_the_role_and_ignores_username_case(users_file):
    assert auth.authenticate("owner", PASSWORDS["owner"]).user == auth.AuthUser("owner", "admin")
    result = auth.authenticate(" EXAMINER1 ", PASSWORDS["examiner1"])
    assert result == auth.AuthResult(True, user=auth.AuthUser("examiner1", "standard"))


def test_wrong_password_and_unknown_user_look_the_same(users_file):
    wrong = auth.authenticate("owner", "nope")
    assert wrong == auth.authenticate("nobody", "nope")
    assert not wrong.ok and wrong.user is None and wrong.error
    assert not auth.authenticate("owner", PASSWORDS["examiner1"]).ok
    assert not auth.authenticate("owner", "").ok


@pytest.mark.parametrize("username", ["owner", "nobody"])
def test_lockout_refuses_the_correct_password_until_the_cooldown_ends(users_file, clock, username):
    results = [auth.authenticate(username, "nope", client_key="1.1.1.1") for _ in range(5)]
    assert [r.retry_after_seconds for r in results] == [None] * 4 + [900]
    locked = auth.authenticate(username, PASSWORDS["owner"], client_key="1.1.1.1")
    assert not locked.ok and locked.retry_after_seconds == 900 and "15 minutes" in locked.error

    # Someone else's failures do not lock out the owner on another address.
    assert auth.authenticate("owner", PASSWORDS["owner"], client_key="2.2.2.2").ok
    clock.now += 901
    assert auth.authenticate("owner", PASSWORDS["owner"], client_key="1.1.1.1").ok


def test_success_resets_the_failure_count(users_file):
    for _ in range(2):
        for _ in range(4):
            assert auth.authenticate("owner", "nope").retry_after_seconds is None
        assert auth.authenticate("owner", PASSWORDS["owner"]).ok


def test_parallel_guesses_get_no_extra_attempts(users_file, monkeypatch):
    checks = []
    real = auth._scrypt
    monkeypatch.setattr(auth, "_scrypt", lambda *a: checks.append(1) or real(*a))
    with ThreadPoolExecutor(12) as pool:
        results = list(pool.map(lambda _: auth.authenticate("owner", "nope"), range(12)))
    assert not any(r.ok for r in results)
    assert len(checks) == 5


def _with(**changes):
    return json.dumps({"users": {"owner": {**USERS["owner"], **changes}}})


@pytest.mark.parametrize("content", [
    "", "{broken", "[]", "{}", '{"users": {}}', '{"users": []}', '{"users": {"owner": null}}',
    _with(role="superuser"), _with(role=None), _with(role=["admin"]),
    _with(password="plain text"), _with(password=None), _with(password=HASHES["owner"][:-10]),
    _with(password=HASHES["owner"] + "$extra"),
    json.dumps({"users": {**USERS, "bad name": USERS["owner"]}}),   # one bad entry locks everyone
    json.dumps({"users": {"owner": USERS["owner"], "OWNER": USERS["Examiner1"]}}),
])
def test_malformed_accounts_file_fails_closed(users_file, content):
    users_file.write_text(content, encoding="utf-8")
    assert not auth.is_auth_configured()
    result = auth.authenticate("owner", PASSWORDS["owner"])
    assert not result.ok and str(users_file) not in result.error


def test_missing_accounts_file_fails_closed_and_bom_is_accepted(users_file):
    users_file.write_text(json.dumps({"users": USERS}), encoding="utf-8-sig")
    assert auth.is_auth_configured()
    users_file.write_bytes(b"\xff\xfe\x00bad")
    assert not auth.is_auth_configured()
    users_file.unlink()
    assert not auth.is_auth_configured()
    assert not auth.authenticate("owner", PASSWORDS["owner"]).ok


def test_only_the_value_1_disables_login(monkeypatch):
    monkeypatch.delenv("IOCULUS_AUTH_DISABLED", raising=False)
    assert not auth.is_auth_disabled()
    for value, disabled in {"1": True, "0": False, "": False, "true": False, "yes": False}.items():
        monkeypatch.setenv("IOCULUS_AUTH_DISABLED", value)
        assert auth.is_auth_disabled() is disabled


@pytest.fixture
def session_clock(clock):
    previous = auth.get_session_store()
    auth.reset_sessions_for_tests(auth.SessionStore(max_sessions=3, clock=clock))
    yield clock
    auth.reset_sessions_for_tests(previous)


def test_session_create_resolve_and_revoke(users_file, session_clock):
    owner = auth.AuthUser("owner", "admin")
    token, ttl = auth.create_session(owner)
    assert isinstance(token, str) and len(token) >= 32 and ttl == auth.DEFAULT_SESSION_TTL_SECONDS
    assert auth.resolve_session(token) == owner
    assert auth.resolve_session("wrong-token") is None
    assert auth.resolve_session(None) is None
    assert auth.resolve_session("x" * (auth.MAX_TOKEN_CHARS + 1)) is None

    auth.revoke_session(token)
    assert auth.resolve_session(token) is None


def test_session_expires_after_ttl(users_file, session_clock, monkeypatch):
    monkeypatch.setenv("IOCULUS_SESSION_TTL_SECONDS", "120")
    token, ttl = auth.create_session(auth.AuthUser("owner", "admin"))
    assert ttl == 120
    session_clock.now += 119
    assert auth.resolve_session(token) == auth.AuthUser("owner", "admin")
    session_clock.now += 1
    assert auth.resolve_session(token) is None


def test_session_store_evicts_oldest_when_full(users_file, session_clock):
    user = auth.AuthUser("owner", "admin")
    t1, _ = auth.create_session(user)
    t2, _ = auth.create_session(user)
    t3, _ = auth.create_session(user)
    t4, _ = auth.create_session(user)
    assert auth.resolve_session(t1) is None
    assert all(auth.resolve_session(t) == user for t in (t2, t3, t4))


def test_session_rechecks_accounts_file_for_removals_and_role_changes(users_file, session_clock):
    token, _ = auth.create_session(auth.AuthUser("examiner1", "standard"))
    assert auth.resolve_session(token) == auth.AuthUser("examiner1", "standard")

    promoted = {**USERS, "Examiner1": {**USERS["Examiner1"], "role": "admin"}}
    users_file.write_text(json.dumps({"users": promoted}), encoding="utf-8")
    assert auth.resolve_session(token) == auth.AuthUser("examiner1", "admin")

    rotated = {**USERS, "Examiner1": {**USERS["Examiner1"], "password": auth.hash_password("new phrase")}}
    users_file.write_text(json.dumps({"users": rotated}), encoding="utf-8")
    assert auth.resolve_session(token) is None

    # Restoring the old hash does not resurrect the revoked session token.
    users_file.write_text(json.dumps({"users": USERS}), encoding="utf-8")
    assert auth.resolve_session(token) is None

    token2, _ = auth.create_session(auth.AuthUser("examiner1", "standard"))
    without_examiner = {"owner": USERS["owner"]}
    users_file.write_text(json.dumps({"users": without_examiner}), encoding="utf-8")
    assert auth.resolve_session(token2) is None

    users_file.write_text(json.dumps({"users": USERS}), encoding="utf-8")
    assert auth.resolve_session(token2) is None


def test_session_ttl_env_clamping(monkeypatch):
    monkeypatch.delenv("IOCULUS_SESSION_TTL_SECONDS", raising=False)
    assert auth.session_ttl_seconds() == auth.DEFAULT_SESSION_TTL_SECONDS
    monkeypatch.setenv("IOCULUS_SESSION_TTL_SECONDS", "not-a-number")
    assert auth.session_ttl_seconds() == auth.DEFAULT_SESSION_TTL_SECONDS
    monkeypatch.setenv("IOCULUS_SESSION_TTL_SECONDS", "5")
    assert auth.session_ttl_seconds() == auth.MIN_SESSION_TTL_SECONDS
    monkeypatch.setenv("IOCULUS_SESSION_TTL_SECONDS", str(auth.MAX_SESSION_TTL_SECONDS + 999))
    assert auth.session_ttl_seconds() == auth.MAX_SESSION_TTL_SECONDS
