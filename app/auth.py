"""Session management, CSRF verification, and per-request role lookup."""

from __future__ import annotations

import datetime
import hmac
import http.cookies
import secrets
import sqlite3
from dataclasses import dataclass

from app.config import SESSION_COOKIE_NAME, SESSION_TTL_SECONDS
from app.db import utc_now_iso


@dataclass
class SessionContext:
    """Authenticated user and session metadata for the current HTTP request."""

    session_id: str
    user_id: int
    username: str
    display_name: str
    is_global_admin: bool
    csrf_token: str
    must_change_password: bool = False


def create_session(conn: sqlite3.Connection, user_id: int) -> tuple[str, str]:
    """Create a new revocable session and return (session_id, csrf_token)."""
    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    now = datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(seconds=SESSION_TTL_SECONDS)
    conn.execute(
        """
        INSERT INTO sessions (session_id, user_id, csrf_token, created_at, expires_at, revoked_at)
        VALUES (?, ?, ?, ?, ?, NULL)
        """,
        (
            session_id,
            user_id,
            csrf_token,
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )
    conn.commit()
    return session_id, csrf_token


def revoke_session(conn: sqlite3.Connection, session_id: str) -> None:
    """Revoke a session immediately."""
    conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
        (utc_now_iso(), session_id),
    )
    conn.commit()


def extract_session_id(cookie_header: str | None) -> str | None:
    """Extract session ID from Cookie header."""
    if not cookie_header:
        return None
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(cookie_header)
    except http.cookies.CookieError:
        return None
    morsel = jar.get(SESSION_COOKIE_NAME)
    if morsel is None:
        return None
    val = morsel.value.strip()
    return val or None


def get_current_session(conn: sqlite3.Connection, cookie_header: str | None) -> SessionContext | None:
    """Look up active, non-expired, non-revoked session from SQLite."""
    sid = extract_session_id(cookie_header)
    if not sid:
        return None
    now_iso = utc_now_iso()
    row = conn.execute(
        """
        SELECT s.session_id, s.user_id, s.csrf_token, s.expires_at, s.revoked_at,
               u.username, u.display_name, u.is_global_admin,
               EXISTS (SELECT 1 FROM initial_password_users i WHERE i.user_id = u.id) AS must_change_password
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.session_id = ? AND NOT EXISTS (SELECT 1 FROM disabled_users d WHERE d.user_id = u.id)
          AND NOT EXISTS (SELECT 1 FROM pending_enrollment p WHERE p.user_id = u.id)
        """,
        (sid,),
    ).fetchone()
    if row is None:
        return None
    if row["revoked_at"] is not None:
        return None
    if row["expires_at"] <= now_iso:
        return None
    return SessionContext(
        session_id=row["session_id"],
        user_id=int(row["user_id"]),
        username=row["username"],
        display_name=row["display_name"],
        is_global_admin=bool(row["is_global_admin"]),
        csrf_token=row["csrf_token"],
        must_change_password=bool(row["must_change_password"]),
    )


def verify_csrf(session: SessionContext, submitted_token: str | None) -> bool:
    """Verify submitted CSRF token against session CSRF token in constant time."""
    if not submitted_token or not submitted_token.isascii():
        return False
    return hmac.compare_digest(session.csrf_token, submitted_token)


def build_session_cookie(session_id: str) -> str:
    """Build Set-Cookie header value for an authenticated session."""
    return (
        f"{SESSION_COOKIE_NAME}={session_id}; "
        f"Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}"
    )


def build_clear_session_cookie() -> str:
    """Build Set-Cookie header value to clear the session cookie."""
    return f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"


def get_user_project_role(conn: sqlite3.Connection, user_id: int, project_id: int) -> str | None:
    """Query fresh project membership role ('manager', 'uploader', 'viewer') or None."""
    row = conn.execute(
        "SELECT role FROM project_members WHERE project_id = ? AND user_id = ?",
        (project_id, user_id),
    ).fetchone()
    return str(row["role"]) if row is not None else None
