"""Local account provisioning and first-sign-in credential setup."""

import re
import sqlite3

from app.db import hash_password, record_audit, utc_now_iso, verify_password


def validate_password(password: str) -> None:
    if not 12 <= len(password) <= 128:
        raise ValueError("パスワードは12〜128文字で入力してください。")


def create_account(
    conn: sqlite3.Connection, username: str, display_name: str, password: str = "", *, actor: int | None = None
) -> int:
    """Create the first global admin (CLI) or a project-less ordinary user (web)."""
    username = username.strip()
    display_name = display_name.strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{2,39}", username):
        raise ValueError("ユーザーIDは英字で始め、英数字・ピリオド・アンダースコア・ハイフンで3〜40文字にしてください。")
    if not 1 <= len(display_name) <= 80:
        raise ValueError("表示名は1〜80文字で入力してください。")
    if actor is None:
        validate_password(password)
        salt, digest = hash_password(password)
    else:
        salt, digest = "", ""  # Pending accounts cannot log in.
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if actor is None:
            if conn.execute("SELECT 1 FROM users WHERE is_global_admin = 1").fetchone():
                raise ValueError("全体管理者は既に登録されています。")
        elif not conn.execute("SELECT 1 FROM users WHERE id = ? AND is_global_admin = 1", (actor,)).fetchone():
            raise PermissionError("全体管理者権限が必要です。")
        if conn.execute("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone():
            raise ValueError("このユーザーIDは既に登録されています。")
        cur = conn.execute(
            """
            INSERT INTO users (username, display_name, password_salt, password_hash, is_global_admin, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (username, display_name, salt, digest, int(actor is None), utc_now_iso()),
        )
        user_id = int(cur.lastrowid)
        if actor is not None:
            conn.execute("INSERT INTO pending_enrollment(user_id) VALUES (?)", (user_id,))
        record_audit(conn, actor if actor is not None else user_id,
                     "USER_CREATE" if actor is not None else "ADMIN_BOOTSTRAP", target_user_id=user_id)
    return user_id


def finish_initial_password(conn: sqlite3.Connection, user_id: int, old: str, new: str) -> None:
    validate_password(new)
    if not 1 <= len(old) <= 128 or new == old:
        raise ValueError("初期パスワードとは異なるパスワードを設定してください。")
    salt, digest = hash_password(new)
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT u.password_salt, u.password_hash
            FROM initial_password_users i JOIN users u ON u.id = i.user_id
            WHERE i.user_id = ?
            """,
            (user_id,),
        ).fetchone()
        if not row or not verify_password(old, row["password_salt"], row["password_hash"]):
            raise ValueError("初期パスワードを確認してください。")
        conn.execute("UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?", (salt, digest, user_id))
        conn.execute("DELETE FROM initial_password_users WHERE user_id = ?", (user_id,))
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                     (utc_now_iso(), user_id))
        record_audit(conn, user_id, "INITIAL_PASSWORD_CHANGED", target_user_id=user_id)

def manage_account(conn: sqlite3.Connection, actor: int, target: int, action: str) -> None:
    """Suspend or re-enable an ordinary account without issuing credentials."""
    if action not in ("disable", "enable"):
        raise ValueError("操作が不正です。")
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM users WHERE id = ? AND is_global_admin = 1", (actor,)).fetchone():
            raise PermissionError("全体管理者権限が必要です。")
        if not conn.execute("SELECT 1 FROM users WHERE id = ? AND is_global_admin = 0", (target,)).fetchone():
            raise ValueError("一般利用者のみ操作できます。")
        if action == "disable":
            conn.execute("INSERT OR IGNORE INTO disabled_users(user_id) VALUES (?)", (target,))
        else:
            conn.execute("DELETE FROM disabled_users WHERE user_id = ?", (target,))
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                     (utc_now_iso(), target))
        record_audit(conn, actor, "USER_DISABLE" if action == "disable" else "USER_ENABLE", target_user_id=target)


def issue_initial_password(conn: sqlite3.Connection, username: str, password: str) -> None:
    """Host-only enrollment/recovery. The caller must verify the recipient outside the app."""
    validate_password(password)
    salt, digest = hash_password(password)
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT id FROM users WHERE username = ? AND is_global_admin = 0",
                           (username,)).fetchone()
        if row is None:
            raise ValueError("対象の一般利用者が見つかりません。")
        uid = row["id"]
        conn.execute("UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?", (salt, digest, uid))
        conn.execute("DELETE FROM pending_enrollment WHERE user_id = ?", (uid,))
        conn.execute("INSERT OR IGNORE INTO initial_password_users(user_id) VALUES (?)", (uid,))
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                     (utc_now_iso(), uid))
        # The legacy audit schema requires a user ID; display the actual actor role for this event.
        record_audit(conn, uid, "HOST_PASSWORD_ISSUED", target_user_id=uid, details={"actor_kind": "host_operator"})
