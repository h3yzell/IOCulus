"""Tests for the login page in front of the workspace (`login_view.py` + `app.py`, no browser)."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from ioculus import auth
from ioculus import ratelimit as rl
from ioculus import ui_helpers as ui

PASSWORD = "login page test phrase"
STORED = auth.hash_password(PASSWORD)


@pytest.fixture
def users_file(tmp_path, monkeypatch):
    path = tmp_path / "users.json"
    path.write_text(json.dumps({"users": {
        "owner": {"role": "admin", "password": STORED},
        "examiner1": {"role": "standard", "password": STORED},
    }}), encoding="utf-8")
    monkeypatch.setenv("IOCULUS_USERS_FILE", str(path))
    # Set, not deleted: a developer's own .env must not switch the login off here.
    monkeypatch.setenv("IOCULUS_AUTH_DISABLED", "0")
    monkeypatch.setattr(ui, "list_dev_reports", lambda *a, **k: [])
    previous = rl.get_limiter()
    rl.reset_limiter_for_tests(rl.RateLimiter(login_max_failures=5, login_window_seconds=900))
    previous_sessions = auth.get_session_store()
    auth.reset_sessions_for_tests(auth.SessionStore())
    yield path
    auth.reset_sessions_for_tests(previous_sessions)
    rl.reset_limiter_for_tests(previous)


def open_app():
    at = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=60).run()
    assert not at.exception
    return at


def sign_in(at, username, password):
    at.text_input[0].input(username)
    at.text_input[1].input(password)
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert not at.exception
    return at


def workspace_visible(at):
    return any(b.label == "Run analysis" for b in at.button) or bool(at.radio)


def test_workspace_is_hidden_until_sign_in(users_file):
    at = open_app()
    assert not workspace_visible(at) and len(at.text_input) == 2
    sign_in(at, "owner", "wrong")
    assert not workspace_visible(at) and at.error[0].value == "Incorrect username or password."
    sign_in(at, "owner", "")
    assert not workspace_visible(at) and at.warning
    sign_in(at, "owner", PASSWORD)
    assert workspace_visible(at) and not at.text_input


@pytest.mark.parametrize(("username", "limited"), [("owner", False), ("examiner1", True)])
def test_role_reaches_the_workspace(users_file, username, limited):
    at = sign_in(open_app(), username, PASSWORD)
    assert at.session_state["auth_user"].username == username
    assert username in [t.value for t in at.sidebar.text]
    assert any("Live LLM quota" in c.value for c in at.sidebar.caption) is limited


def test_password_is_not_kept_in_the_session(users_file):
    at = sign_in(open_app(), "owner", PASSWORD)
    # The inner state also holds widget values, which the public view leaves out.
    assert PASSWORD not in repr(at.session_state._state._state)


def test_lockout_is_shown_and_refuses_the_correct_password(users_file):
    at = open_app()
    for _ in range(5):
        sign_in(at, "owner", "wrong")
    sign_in(at, "owner", PASSWORD)
    assert not workspace_visible(at) and "Too many failed attempts" in at.error[0].value


def test_log_out_clears_results_and_output_files(users_file, tmp_path, monkeypatch):
    at = sign_in(open_app(), "owner", PASSWORD)
    out_dir = ui.create_session_out_dir()
    try:
        at.session_state["session_out_dir"] = out_dir
        at.session_state["run_error"] = ("Earlier result", "detail")
        at.run()
        assert at.error
        next(b for b in at.button if b.label == "Log out").click().run()
        assert not at.exception and not workspace_visible(at) and len(at.text_input) == 2
        assert "auth_user" not in at.session_state and "run_error" not in at.session_state
        assert not out_dir.exists()
    finally:
        ui.cleanup_session_out_dir(out_dir)


def test_missing_accounts_file_locks_the_app_even_when_signed_in(users_file):
    at = sign_in(open_app(), "owner", PASSWORD)
    users_file.unlink()
    for page in (at.run(), open_app()):
        assert not page.exception and not workspace_visible(page) and not page.text_input
        assert "not set up" in page.error[0].value and users_file.name not in page.error[0].value


def test_local_bypass_opens_the_workspace_without_log_out(users_file, monkeypatch):
    monkeypatch.setenv("IOCULUS_AUTH_DISABLED", "1")
    at = open_app()
    assert workspace_visible(at) and not any(b.label == "Log out" for b in at.button)


def _capture_cookie_ops(monkeypatch):
    import login_view

    cookie_calls = []
    real_cookie_sync = login_view._cookie_sync
    monkeypatch.setattr(
        login_view,
        "_cookie_sync",
        lambda *, data, key=None: cookie_calls.append(data) or real_cookie_sync(data=data, key=key),
    )
    return login_view, cookie_calls


def test_refresh_restores_session_from_valid_cookie(users_file, monkeypatch):
    login_view, cookie_calls = _capture_cookie_ops(monkeypatch)

    at = sign_in(open_app(), "examiner1", PASSWORD)
    token = at.session_state["auth_session_token"]
    assert any(c.get("action") == "set" and c.get("value") == token for c in cookie_calls)

    # Simulate a full browser tab refresh: empty session state, cookie sent by browser.
    monkeypatch.setattr(login_view, "_cookie_token", lambda: token)
    refreshed = open_app()
    assert workspace_visible(refreshed)
    assert refreshed.session_state["auth_user"] == auth.AuthUser("examiner1", "standard")
    assert refreshed.session_state["auth_session_token"] == token


def test_active_session_revalidates_on_rerun(users_file, monkeypatch):
    _, cookie_calls = _capture_cookie_ops(monkeypatch)

    at = sign_in(open_app(), "owner", PASSWORD)
    token = at.session_state["auth_session_token"]
    auth.revoke_session(token)

    at.run()
    assert not at.exception and not workspace_visible(at) and len(at.text_input) == 2
    assert any(c.get("action") == "clear" and c.get("name") == auth.SESSION_COOKIE_NAME for c in cookie_calls)


def test_invalid_cookie_shows_login_and_clears_cookie(users_file, monkeypatch):
    login_view, cookie_calls = _capture_cookie_ops(monkeypatch)
    monkeypatch.setattr(login_view, "_cookie_token", lambda: "stale-or-invalid-token")

    at = open_app()
    assert not workspace_visible(at) and len(at.text_input) == 2
    assert any(c.get("action") == "clear" and c.get("name") == auth.SESSION_COOKIE_NAME for c in cookie_calls)


def test_log_out_revokes_server_session_token(users_file, monkeypatch):
    _, cookie_calls = _capture_cookie_ops(monkeypatch)

    at = sign_in(open_app(), "owner", PASSWORD)
    token = at.session_state["auth_session_token"]
    assert auth.resolve_session(token) == auth.AuthUser("owner", "admin")

    next(b for b in at.button if b.label == "Log out").click().run()
    assert not at.exception and not workspace_visible(at)
    assert auth.resolve_session(token) is None
    assert any(c.get("action") == "clear" and c.get("name") == auth.SESSION_COOKIE_NAME for c in cookie_calls)
