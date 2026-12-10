"""SQLite database schema, helpers, audit logging, and opt-in demo seed."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import io
import json
import secrets
import sqlite3
import zipfile
from typing import Any

from app.config import PASSWORD_ITERATIONS


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys and Row factory enabled."""
    conn = sqlite3.connect(db_path, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create database tables and indexes if they do not exist."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_global_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS disabled_users (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS pending_enrollment (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS app_migrations (name TEXT PRIMARY KEY);

        CREATE TABLE IF NOT EXISTS initial_password_users (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        );

        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_code TEXT NOT NULL UNIQUE,
            client TEXT NOT NULL,
            department TEXT NOT NULL,
            request_date TEXT,
            next_doc_seq INTEGER NOT NULL DEFAULT 1,
            created_by_user_id INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS project_members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK(role IN ('manager', 'uploader', 'viewer')),
            granted_by_user_id INTEGER NOT NULL REFERENCES users(id),
            granted_at TEXT NOT NULL,
            UNIQUE(project_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            doc_code TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            creator TEXT NOT NULL,
            owner_user_id INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            current_version_id INTEGER,
            is_withdrawn INTEGER NOT NULL DEFAULT 0,
            next_version_number INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS document_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            version_number INTEGER NOT NULL,
            generated_filename TEXT NOT NULL UNIQUE,
            original_filename TEXT NOT NULL,
            file_ext TEXT NOT NULL CHECK(file_ext IN ('pdf', 'csv', 'xlsx')),
            mime_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            content BLOB NOT NULL,
            uploaded_by_user_id INTEGER NOT NULL REFERENCES users(id),
            uploaded_at TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 0,
            UNIQUE(document_id, version_number)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER NOT NULL REFERENCES users(id),
            action TEXT NOT NULL,
            project_id INTEGER,
            document_id INTEGER,
            version_id INTEGER,
            target_user_id INTEGER,
            details TEXT,
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_pm_project_user ON project_members(project_id, user_id);
        CREATE INDEX IF NOT EXISTS idx_docs_project ON documents(project_id);
        CREATE INDEX IF NOT EXISTS idx_versions_doc ON document_versions(document_id);
        CREATE INDEX IF NOT EXISTS idx_versions_filename ON document_versions(generated_filename);
        CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_user_id);
        """
    )
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        marker = conn.execute("INSERT OR IGNORE INTO app_migrations VALUES ('operator-enrollment-v1')")
        if marker.rowcount:
            # Previously issued initial passwords may have been known to the web administrator.
            conn.execute("INSERT OR IGNORE INTO pending_enrollment SELECT user_id FROM initial_password_users")
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL "
                "AND user_id IN (SELECT user_id FROM pending_enrollment)", (utc_now_iso(),)
            )
    conn.commit()


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Return (salt_hex, hash_hex) using PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PASSWORD_ITERATIONS,
    )
    return salt, dk.hex()


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    """Verify password in constant time."""
    _, actual_hash = hash_password(password, salt)
    return hmac.compare_digest(actual_hash, expected_hash)


def record_audit(
    conn: sqlite3.Connection,
    actor_user_id: int,
    action: str,
    *,
    project_id: int | None = None,
    document_id: int | None = None,
    version_id: int | None = None,
    target_user_id: int | None = None,
    details: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> None:
    """Insert an immutable audit log record within the current transaction."""
    conn.execute(
        """
        INSERT INTO audit_logs (
            actor_user_id, action, project_id, document_id, version_id,
            target_user_id, details, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor_user_id,
            action,
            project_id,
            document_id,
            version_id,
            target_user_id,
            json.dumps(details, ensure_ascii=False) if details is not None else None,
            created_at or utc_now_iso(),
        ),
    )


def make_sample_pdf_bytes(text: str = "Demo PDF") -> bytes:
    """Generate minimal valid PDF bytes for demo seeding."""
    safe_text = text.replace("(", "[").replace(")", "]")
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] >> endobj\n"
        b"% " + safe_text.encode("ascii", errors="replace") + b"\n"
        b"%%EOF\n"
    )


def make_sample_xlsx_bytes() -> bytes:
    """Generate minimal valid XLSX (ZIP with [Content_Types].xml) bytes for demo seeding."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            "</Types>",
        )
        zf.writestr("xl/workbook.xml", "<workbook/>")
    return buf.getvalue()


def seed_demo(conn: sqlite3.Connection) -> bool:
    """Populate synthetic demo fixture if not already present. Returns True if seeded."""
    existing = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
    if existing is not None:
        return False

    now = utc_now_iso()
    users_spec = [
        ("admin", "管理者 太郎", "AdminPass!2026", 1),
        ("manager", "鈴木 一郎", "ManagerPass!2026", 0),
        ("uploader", "佐藤 花子", "UploaderPass!2026", 0),
        ("viewer", "高橋 次郎", "ViewerPass!2026", 0),
    ]
    user_ids: dict[str, int] = {}
    for uname, dname, pw, is_admin in users_spec:
        salt, pw_hash = hash_password(pw)
        cur = conn.execute(
            """
            INSERT INTO users (username, display_name, password_salt, password_hash, is_global_admin, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (uname, dname, salt, pw_hash, is_admin, now),
        )
        user_ids[uname] = int(cur.lastrowid)

    # Create 2 projects
    cur = conn.execute(
        """
        INSERT INTO projects (project_code, client, department, request_date, next_doc_seq, created_by_user_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        ("PRJ042", "株式会社テックアルファ", "開発推進部", "2026-10-15", 3, user_ids["admin"], now),
    )
    prj042_id = int(cur.lastrowid)
    record_audit(conn, user_ids["admin"], "PROJECT_CREATE", project_id=prj042_id, details={"project_code": "PRJ042"})

    cur = conn.execute(
        """
        INSERT INTO projects (project_code, client, department, request_date, next_doc_seq, created_by_user_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        ("PRJ099", "株式会社ベータ産業", "営業企画部", "2026-11-01", 2, user_ids["admin"], now),
    )
    prj099_id = int(cur.lastrowid)
    record_audit(conn, user_ids["admin"], "PROJECT_CREATE", project_id=prj099_id, details={"project_code": "PRJ099"})

    # Memberships:
    # PRJ042: manager, uploader, viewer
    # PRJ099: manager as viewer (multi-role demo), uploader as uploader
    memberships = [
        (prj042_id, user_ids["manager"], "manager", user_ids["admin"], "MANAGER_APPOINT"),
        (prj042_id, user_ids["uploader"], "uploader", user_ids["manager"], "MEMBER_GRANT"),
        (prj042_id, user_ids["viewer"], "viewer", user_ids["manager"], "MEMBER_GRANT"),
        (prj099_id, user_ids["manager"], "viewer", user_ids["admin"], "MEMBER_GRANT"),
        (prj099_id, user_ids["uploader"], "uploader", user_ids["admin"], "MEMBER_GRANT"),
    ]
    for pid, uid, role, actor, action in memberships:
        conn.execute(
            """
            INSERT INTO project_members (project_id, user_id, role, granted_by_user_id, granted_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (pid, uid, role, actor, now),
        )
        record_audit(conn, actor, action, project_id=pid, target_user_id=uid, details={"role": role})

    # Doc 1 in PRJ042: 2 versions (v01 old, v02 current)
    cur = conn.execute(
        """
        INSERT INTO documents (project_id, doc_code, title, creator, owner_user_id, created_at, current_version_id, is_withdrawn, next_version_number)
        VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 3)
        """,
        (prj042_id, "PRJ042_0001", "システム基本設計書", "山田 健太", user_ids["uploader"], "2026-10-16T09:00:00Z"),
    )
    doc1_id = int(cur.lastrowid)

    pdf_v1 = make_sample_pdf_bytes("PRJ042_0001 v01")
    cur = conn.execute(
        """
        INSERT INTO document_versions (
            document_id, version_number, generated_filename, original_filename,
            file_ext, mime_type, file_size, sha256, content, uploaded_by_user_id, uploaded_at, is_current
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc1_id,
            1,
            "PRJ042_0001_v01.pdf",
            "kihon_sekkei_draft.pdf",
            "pdf",
            "application/pdf",
            len(pdf_v1),
            hashlib.sha256(pdf_v1).hexdigest(),
            pdf_v1,
            user_ids["uploader"],
            "2026-10-16T09:00:00Z",
            0,
        ),
    )
    v1_id = int(cur.lastrowid)
    record_audit(conn, user_ids["uploader"], "DOC_CREATE", project_id=prj042_id, document_id=doc1_id, version_id=v1_id)

    pdf_v2 = make_sample_pdf_bytes("PRJ042_0001 v02")
    cur = conn.execute(
        """
        INSERT INTO document_versions (
            document_id, version_number, generated_filename, original_filename,
            file_ext, mime_type, file_size, sha256, content, uploaded_by_user_id, uploaded_at, is_current
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc1_id,
            2,
            "PRJ042_0001_v02.pdf",
            "kihon_sekkei_final.pdf",
            "pdf",
            "application/pdf",
            len(pdf_v2),
            hashlib.sha256(pdf_v2).hexdigest(),
            pdf_v2,
            user_ids["uploader"],
            "2026-10-20T14:30:00Z",
            1,
        ),
    )
    v2_id = int(cur.lastrowid)
    conn.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (v2_id, doc1_id))
    record_audit(conn, user_ids["uploader"], "VERSION_UPLOAD", project_id=prj042_id, document_id=doc1_id, version_id=v2_id)

    # Doc 2 in PRJ042: CSV
    cur = conn.execute(
        """
        INSERT INTO documents (project_id, doc_code, title, creator, owner_user_id, created_at, current_version_id, is_withdrawn, next_version_number)
        VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 2)
        """,
        (prj042_id, "PRJ042_0002", "要件定義課題一覧", "佐藤 花子", user_ids["uploader"], "2026-10-22T11:00:00Z"),
    )
    doc2_id = int(cur.lastrowid)
    csv_bytes = "ID,課題,担当,状態\n1,認証方式の確認,山田,完了\n2,検索項目の整理,佐藤,対応中\n".encode("utf-8")
    cur = conn.execute(
        """
        INSERT INTO document_versions (
            document_id, version_number, generated_filename, original_filename,
            file_ext, mime_type, file_size, sha256, content, uploaded_by_user_id, uploaded_at, is_current
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc2_id,
            1,
            "PRJ042_0002_v01.csv",
            "kadai_list.csv",
            "csv",
            "text/csv; charset=utf-8",
            len(csv_bytes),
            hashlib.sha256(csv_bytes).hexdigest(),
            csv_bytes,
            user_ids["uploader"],
            "2026-10-22T11:00:00Z",
            1,
        ),
    )
    doc2_v1_id = int(cur.lastrowid)
    conn.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (doc2_v1_id, doc2_id))
    record_audit(conn, user_ids["uploader"], "DOC_CREATE", project_id=prj042_id, document_id=doc2_id, version_id=doc2_v1_id)

    # Doc 3 in PRJ099: XLSX
    cur = conn.execute(
        """
        INSERT INTO documents (project_id, doc_code, title, creator, owner_user_id, created_at, current_version_id, is_withdrawn, next_version_number)
        VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 2)
        """,
        (prj099_id, "PRJ099_0001", "見積明細集計表", "伊藤 美咲", user_ids["uploader"], "2026-11-02T10:15:00Z"),
    )
    doc3_id = int(cur.lastrowid)
    xlsx_bytes = make_sample_xlsx_bytes()
    cur = conn.execute(
        """
        INSERT INTO document_versions (
            document_id, version_number, generated_filename, original_filename,
            file_ext, mime_type, file_size, sha256, content, uploaded_by_user_id, uploaded_at, is_current
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc3_id,
            1,
            "PRJ099_0001_v01.xlsx",
            "mitsumori.xlsx",
            "xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            len(xlsx_bytes),
            hashlib.sha256(xlsx_bytes).hexdigest(),
            xlsx_bytes,
            user_ids["uploader"],
            "2026-11-02T10:15:00Z",
            1,
        ),
    )
    doc3_v1_id = int(cur.lastrowid)
    conn.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (doc3_v1_id, doc3_id))
    record_audit(conn, user_ids["uploader"], "DOC_CREATE", project_id=prj099_id, document_id=doc3_id, version_id=doc3_v1_id)

    conn.commit()
    return True
