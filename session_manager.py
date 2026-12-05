import secrets
import time
from functools import wraps
from flask import request, g, abort, redirect, url_for
from db import get_db

COOKIE_NAME = "session_id"
IDLE_TIMEOUT_SEC = 30 * 60       # 30 minutes (REQ-5)
ABSOLUTE_TIMEOUT_SEC = 4 * 60 * 60  # 4 hours (REQ-5)

def create_session(user_id=None, role="anonymous", theme="light"):
    """Generates a 256-bit CSPRNG session token stored server-side (REQ-1, REQ-2)."""
    sid = secrets.token_urlsafe(32)
    now = time.time()
    expires_at = now + ABSOLUTE_TIMEOUT_SEC

    conn = get_db()
    conn.execute(
        """INSERT INTO sessions (session_id, user_id, role, theme, created_at, last_active, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (sid, user_id, role, theme, now, now, expires_at),
    )
    conn.commit()
    conn.close()
    return sid

def delete_session(sid):
    """Immediately revokes a session server-side (REQ-3, REQ-4)."""
    if not sid:
        return
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))
    conn.commit()
    conn.close()

def get_active_session():
    """Validates cookie against SQLite, enforcing idle & absolute timeouts (REQ-2, REQ-5)."""
    sid = request.cookies.get(COOKIE_NAME)
    if not sid:
        return None

    conn = get_db()
    row = conn.execute(
        """SELECT s.*, u.username
           FROM sessions s
           LEFT JOIN users u ON s.user_id = u.id
           WHERE s.session_id = ?""",
        (sid,),
    ).fetchone()

    if not row:
        conn.close()
        return None

    now = time.time()
    if now > row["expires_at"] or (now - row["last_active"]) > IDLE_TIMEOUT_SEC:
        conn.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))
        conn.commit()
        conn.close()
        return None

    # Update sliding idle timestamp
    conn.execute("UPDATE sessions SET last_active = ? WHERE session_id = ?", (now, sid))
    conn.commit()
    conn.close()
    return dict(row)

def set_session_cookie(response, sid):
    """Sets HttpOnly, SameSite=Lax cookie (REQ-2)."""
    response.set_cookie(
        COOKIE_NAME,
        sid,
        httponly=True,
        samesite="Lax",
        # secure=True should be enabled behind HTTPS in production
        path="/",
    )
    return response

def require_auth(f):
    """Blocks unauthenticated or anonymous users from protected routes."""
    @wraps(f)
    def decorated(*args, **kwargs):
        sess = g.get("session")
        if not sess or sess["user_id"] is None:
            if request.accept_mimetypes.best == "application/json":
                abort(401)
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def require_admin(f):
    """Enforces admin-only access strictly from server-side session role (REQ-6)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        sess = g.get("session")
        if not sess or sess["user_id"] is None:
            return redirect(url_for("login"))
        if sess["role"] != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated