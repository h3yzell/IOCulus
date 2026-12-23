"""Login page and signed-in user controls for the IOCulus web UI (`app.py`).

Passwords, roles and the lockout are handled by `ioculus/auth.py`; this file only
draws the page. The login lives in `st.session_state["auth_user"]`, so refreshing
the browser tab signs the user out. It follows the security rules in `app.py`:
no raw HTML, scripts, cookies or third-party requests.
"""
from __future__ import annotations

import streamlit as st

from ioculus import ui_helpers as ui
from ioculus.auth import (
    MAX_PASSWORD_CHARS,
    MAX_USERNAME_CHARS,
    AuthUser,
    authenticate,
    is_auth_configured,
    is_auth_disabled,
)

LOCAL_USER = AuthUser("local", "admin")


def _client_ip() -> str | None:
    """The visitor's address as set by Cloudflare; None on a direct LAN or local connection."""
    return st.context.headers.get("CF-Connecting-IP")


def render_login() -> AuthUser | None:
    """The signed-in user, or None after drawing the login page (the caller must then stop)."""
    user: AuthUser | None = st.session_state.get("auth_user")
    if is_auth_disabled():
        return user or LOCAL_USER
    configured = is_auth_configured()
    if configured and user is not None:
        return user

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
            if result.ok:
                st.session_state["auth_user"] = result.user
                st.rerun()
            st.error(result.error or "Sign-in failed.", icon=":material/error:")
        st.caption("Accounts are created by the project owner. Refreshing the page signs you out.")
    return None


def _log_out() -> None:
    ui.cleanup_session_out_dir(st.session_state.get("session_out_dir"))
    st.session_state.clear()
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
