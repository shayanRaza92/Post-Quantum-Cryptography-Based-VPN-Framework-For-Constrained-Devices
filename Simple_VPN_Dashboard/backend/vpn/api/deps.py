"""Request helpers: the app state, the logged-in admin (cookie + CSRF header), the audit actor."""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from .auth import Session
from .state import AppState

COOKIE = "vpn_session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def state(request: Request) -> AppState:
    return request.app.state.vpn


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_admin(request: Request) -> Session:
    st: AppState = request.app.state.vpn
    session = st.auth.session(request.cookies.get(COOKIE))
    if session is None:
        raise HTTPException(401, "log in first")
    if request.method not in SAFE_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        import hmac
        if not hmac.compare_digest(header, session.csrf):
            raise HTTPException(403, "missing or wrong CSRF token")
    return session


def actor(request: Request, _: Session = Depends(require_admin)) -> str:
    return f"admin@{client_ip(request)}"
