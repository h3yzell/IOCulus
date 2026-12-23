"""Login page and signed-in user controls for the IOCulus web UI (`app.py`).

Passwords, roles, lockout and opaque server-side sessions are handled by
`ioculus/auth.py`; this file renders the page and syncs an opaque first-party
session cookie (`SameSite=Lax`, `Secure` over HTTPS) via a minimal, fixed
`st.components.v2` module with no third-party requests or untrusted HTML.
Note: because Streamlit has no server-side `Set-Cookie` API, the cookie is
written via `document.cookie` and therefore cannot carry the `HttpOnly` flag.
"""
from __future__ import annotations

import streamlit as st

from ioculus import ui_helpers as ui
from ioculus.auth import (
    MAX_PASSWORD_CHARS,
    MAX_USERNAME_CHARS,
    SESSION_COOKIE_NAME,
    AuthUser,
    authenticate,
    create_session,
    is_auth_configured,
    is_auth_disabled,
    resolve_session,
    revoke_session,
)

LOCAL_USER = AuthUser("local", "admin")

_COOKIE_SYNC_JS = """
export default function ({ data }) {
  if (!data || !data.name) return;
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  if (data.action === "set" && typeof data.value === "string" && data.value.length > 0) {
    const maxAge = Number.isFinite(data.maxAge) ? Math.max(0, Math.floor(data.maxAge)) : 0;
    document.cookie = `${encodeURIComponent(data.name)}=${encodeURIComponent(data.value)}; Path=/; Max-Age=${maxAge}; SameSite=Lax${secure}`;
  } else if (data.action === "clear") {
    document.cookie = `${encodeURIComponent(data.name)}=; Path=/; Max-Age=0; SameSite=Lax${secure}`;
  }
}
"""

_cookie_sync = st.components.v2.component("ioculus.cookie_sync", js=_COOKIE_SYNC_JS)


def _client_ip() -> str | None:
    """The visitor's address as set by Cloudflare; None on a direct LAN or local connection."""
    return st.context.headers.get("CF-Connecting-IP")


def _cookie_token() -> str | None:
    """Read the opaque session cookie sent with this browser session, if any."""
    try:
        value = st.context.cookies.get(SESSION_COOKIE_NAME)
    except Exception:
        return None
    return value if isinstance(value, str) and value else None


def _flush_cookie_op() -> None:
    """Execute any pending set/clear browser cookie update once."""
    op = st.session_state.pop("_cookie_op", None)
    if op is None:
        return
    if op[0] == "set":
        _, token, max_age = op
        _cookie_sync(
            data={"action": "set", "name": SESSION_COOKIE_NAME, "value": token, "maxAge": max_age},
            key="ioculus_cookie_sync",
        )
    elif op[0] == "clear":
        _cookie_sync(
            data={"action": "clear", "name": SESSION_COOKIE_NAME},
            key="ioculus_cookie_sync",
        )


def render_login() -> AuthUser | None:
    """The signed-in user, or None after drawing the login page (the caller must then stop)."""
    user: AuthUser | None = st.session_state.get("auth_user")
    if is_auth_disabled():
        return user or LOCAL_USER
    configured = is_auth_configured()
    if configured and user is not None:
        session_token = st.session_state.get("auth_session_token")
        resolved = resolve_session(session_token)
        if resolved is not None:
            st.session_state["auth_user"] = resolved
            _flush_cookie_op()
            return resolved
        st.session_state.pop("auth_user", None)
        st.session_state.pop("auth_session_token", None)
        st.session_state["_cookie_op"] = ("clear",)
        user = None
    if configured and user is None:
        cookie_token = _cookie_token()
        if cookie_token is not None:
            restored = resolve_session(cookie_token)
            if restored is not None:
                st.session_state["auth_user"] = restored
                st.session_state["auth_session_token"] = cookie_token
                _flush_cookie_op()
                return restored
            st.session_state["_cookie_op"] = ("clear",)

    if not configured:
        pending = st.session_state.get("_cookie_op")
        if pending is not None and pending[0] == "set":
            st.session_state.pop("_cookie_op", None)
    _flush_cookie_op()
    _, middle, _ = st.columns([1, 1.2, 1])
    with middle:
        st.title("IOCulus", anchor=False)
        st.caption("Indicator of Compromise extraction and classification for CAPEv2 malware sandbox reports.")
        if not configured:
            st.error("Sign-in is not set up correctly, so IOCulus is locked. Contact the project owner.",
                     icon=":material/lock:")
            return None
        # clear_on_submit: the password does not stay in the form or the session.
        with st.form("login", clear_on_submit=True):
            st.subheader("Sign in", anchor=False)
            username = st.text_input("Username", max_chars=MAX_USERNAME_CHARS, autocomplete="username")
            password = st.text_input("Password", type="password", max_chars=MAX_PASSWORD_CHARS,
                                     autocomplete="current-password")
            submitted = st.form_submit_button("Sign in", type="primary", width="stretch")
        if submitted:
            if not username.strip() or not password:
                st.warning("Enter your username and password.", icon=":material/info:")
                return None
            with st.spinner("Signing in…"):
                result = authenticate(username, password, client_key=_client_ip())
            if result.ok and result.user is not None:
                token, max_age = create_session(result.user)
                st.session_state["auth_user"] = result.user
                st.session_state["auth_session_token"] = token
                st.session_state["_cookie_op"] = ("set", token, max_age)
                st.rerun()
            st.error(result.error or "Sign-in failed.", icon=":material/error:")
        st.caption("Accounts are created by the project owner. You stay signed in across refreshes until you log out or your session expires.")
    return None


def _log_out() -> None:
    revoke_session(st.session_state.get("auth_session_token"))
    ui.cleanup_session_out_dir(st.session_state.get("session_out_dir"))
    st.session_state.clear()
    st.session_state["_cookie_op"] = ("clear",)
    st.rerun()


def render_auth_sidebar(user: AuthUser) -> None:
    """Who is signed in, with a Log out button."""
    with st.sidebar:
        if is_auth_disabled():
            st.badge("Login off (local)", icon=":material/lock_open:", color="gray")
        else:
            with st.container(horizontal=True, vertical_alignment="center"):
                st.text(user.username)
                st.badge("Admin" if user.role == "admin" else "Standard", icon=":material/person:",
                         color="blue" if user.role == "admin" else "gray")
            if st.button("Log out", icon=":material/logout:", width="stretch"):
                _log_out()
        st.divider()
