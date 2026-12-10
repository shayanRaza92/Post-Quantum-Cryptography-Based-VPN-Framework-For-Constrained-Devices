"""
Admin login. One admin password, set on the first visit (at least 12 characters), stored only as a
scrypt hash. Logging in creates a session: a random token in an HttpOnly, SameSite=Strict cookie
(only its SHA-256 is stored) plus a CSRF token that every state-changing request must send back in
the X-CSRF-Token header. Failed logins are rate-limited per IP.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Optional

from vpn.core.db import Database

MIN_PASSWORD = 12
MAX_PASSWORD = 256
SESSION_HOURS = 12.0
IDLE_HOURS = 2.0
MAX_FAILURES = 5
FAILURE_WINDOW_S = 300.0
_SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}


class AuthError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    return "scrypt$%d$%d$%d$%s$%s" % (_SCRYPT["n"], _SCRYPT["r"], _SCRYPT["p"],
                                      base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, digest = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), dklen=32, n=int(n), r=int(r),
                             p=int(p), maxmem=_SCRYPT["maxmem"])
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_new_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise AuthError(400, f"the password must have at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise AuthError(400, "the password is too long")


@dataclass(frozen=True)
class Session:
    token_hash: str
    csrf: str
    created: float
    expires: float


class Auth:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------ password
    def configured(self) -> bool:
        return bool(self.db.query("SELECT 1 FROM admin WHERE id = 1"))

    def setup(self, password: str) -> None:
        if self.configured():
            raise AuthError(409, "the admin password is already set")
        check_new_password(password)
        now = time.time()
        self.db.execute("INSERT INTO admin (id, password_hash, created, changed) VALUES (1, ?, ?, ?)",
                        (hash_password(password), now, now))

    def change(self, current: str, new: str) -> None:
        row = self.db.query("SELECT password_hash FROM admin WHERE id = 1")
        if not row or not verify_password(current, row[0]["password_hash"]):
            raise AuthError(403, "the current password is wrong")
        check_new_password(new)
        self.db.execute("UPDATE admin SET password_hash = ?, changed = ? WHERE id = 1", (hash_password(new), time.time()))
        self.db.execute("DELETE FROM auth_sessions")                 # log out everywhere

    def reset(self) -> None:
        """./run.sh --reset-password: forget the password and every session."""
        self.db.execute("DELETE FROM admin")
        self.db.execute("DELETE FROM auth_sessions")
        self.db.execute("DELETE FROM login_failures")

    # ------------------------------------------------------------------ sessions
    def login(self, password: str, ip: str, user_agent: str = "") -> tuple:
        """Returns (session token for the cookie, csrf token)."""
        now = time.time()
        self.db.execute("DELETE FROM login_failures WHERE ts < ?", (now - FAILURE_WINDOW_S,))
        fails = self.db.query("SELECT COUNT(*) AS c FROM login_failures WHERE ip = ?", (ip,))[0]["c"]
        if fails >= MAX_FAILURES:
            raise AuthError(429, "too many failed logins; wait a few minutes")
        row = self.db.query("SELECT password_hash FROM admin WHERE id = 1")
        if not row:
            raise AuthError(409, "create the admin password first")
        if not verify_password(password or "", row[0]["password_hash"]):
            self.db.execute("INSERT INTO login_failures (ip, ts) VALUES (?, ?)", (ip, now))
            raise AuthError(401, "wrong password")
        self.db.execute("DELETE FROM login_failures WHERE ip = ?", (ip,))
        self.db.execute("DELETE FROM auth_sessions WHERE expires < ?", (now,))
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        self.db.execute("INSERT INTO auth_sessions (token_hash, csrf, created, expires, last_seen, ip, user_agent) "
                        "VALUES (?,?,?,?,?,?,?)", (_token_hash(token), csrf, now, now + SESSION_HOURS * 3600, now,
                                                   ip, (user_agent or "")[:200]))
        return token, csrf

    def session(self, token: Optional[str]) -> Optional[Session]:
        if not token:
            return None
        now = time.time()
        rows = self.db.query("SELECT * FROM auth_sessions WHERE token_hash = ?", (_token_hash(token),))
        if not rows:
            return None
        r = rows[0]
        if r["expires"] < now or now - r["last_seen"] > IDLE_HOURS * 3600:
            self.db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (r["token_hash"],))
            return None
        if now - r["last_seen"] > 30:
            self.db.execute("UPDATE auth_sessions SET last_seen = ? WHERE token_hash = ?", (now, r["token_hash"]))
        return Session(r["token_hash"], r["csrf"], r["created"], r["expires"])

    def logout(self, token: Optional[str]) -> None:
        if token:
            self.db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_token_hash(token),))
