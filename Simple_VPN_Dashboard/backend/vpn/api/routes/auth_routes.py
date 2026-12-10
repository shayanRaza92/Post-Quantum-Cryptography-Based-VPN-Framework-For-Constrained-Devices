"""/api/auth: first-visit setup, login, logout, password change."""
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel

from ..auth import SESSION_HOURS, AuthError
from ..deps import COOKIE, actor, client_ip, require_admin, state

router = APIRouter(prefix="/api/auth", tags=["auth"])


class PasswordBody(BaseModel):
    password: str


class ChangeBody(BaseModel):
    current: str
    new: str


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=False, path="/api",
                        max_age=int(SESSION_HOURS * 3600))


@router.get("/status")
def status(request: Request):
    st = state(request)
    session = st.auth.session(request.cookies.get(COOKIE))
    return {"configured": st.auth.configured(), "logged_in": session is not None,
            "csrf": session.csrf if session else None, "expires": session.expires if session else None}


@router.post("/setup")
def setup(body: PasswordBody, request: Request, response: Response):
    st = state(request)
    st.auth.setup(body.password)
    st.audit.record(f"admin@{client_ip(request)}", "admin_password_created", "Admin password created")
    token, csrf = st.auth.login(body.password, client_ip(request), request.headers.get("user-agent", ""))
    _set_cookie(response, token)
    return {"configured": True, "logged_in": True, "csrf": csrf}


@router.post("/login")
def login(body: PasswordBody, request: Request, response: Response):
    st = state(request)
    try:
        token, csrf = st.auth.login(body.password, client_ip(request), request.headers.get("user-agent", ""))
    except AuthError as e:
        if e.status in (401, 429):
            st.audit.record(f"unknown@{client_ip(request)}", "login_failed", f"Failed login ({e})", ok=False)
        raise
    st.audit.record(f"admin@{client_ip(request)}", "login", "Admin logged in")
    _set_cookie(response, token)
    return {"logged_in": True, "csrf": csrf}


@router.post("/logout")
def logout(request: Request, response: Response, who: str = Depends(actor)):
    st = state(request)
    st.auth.logout(request.cookies.get(COOKIE))
    st.audit.record(who, "logout", "Admin logged out")
    response.delete_cookie(COOKIE, path="/api")
    return {"logged_in": False}


@router.post("/password")
def change_password(body: ChangeBody, request: Request, response: Response, who: str = Depends(actor)):
    st = state(request)
    st.auth.change(body.current, body.new)
    st.audit.record(who, "admin_password_changed", "Admin password changed (all sessions logged out)")
    response.delete_cookie(COOKIE, path="/api")
    return {"changed": True, "logged_in": False}
