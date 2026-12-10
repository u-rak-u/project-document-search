"""Operator-only local SQLite backup and restore, never overwriting existing files."""
import hashlib
import os
from pathlib import Path
import sqlite3

_REQUIRED = {"users", "sessions", "projects", "project_members", "documents", "document_versions", "audit_logs"}


def copy_snapshot(source: str, target: str) -> None:
    """Copy a consistent snapshot and remove web sessions from the copy."""
    src = Path(source).resolve(strict=True)
    dst = Path(target).absolute()
    if src == dst.resolve():
        raise ValueError("コピー元と保存先には別のファイルを指定してください。")
    origin = sqlite3.connect(src.as_uri() + "?mode=ro", uri=True, timeout=15)
    made_target = False
    try:
        tables = {r[0] for r in origin.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not _REQUIRED <= tables:
            raise ValueError("資料検索のDBではありません。")
        fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        made_target = True
        os.close(fd)
        target_conn = sqlite3.connect(dst)
        try:
            origin.backup(target_conn)
            with target_conn:
                target_conn.execute("DELETE FROM sessions")
            target_conn.execute("PRAGMA journal_mode = DELETE").fetchone()
            if target_conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("復元したDBの整合性を確認できません。")
            if target_conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("復元したDBに参照切れがあります。")
            for name, expected, data in target_conn.execute(
                "SELECT generated_filename, sha256, content FROM document_versions"
            ):
                if hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError(f"保存ファイルの内容が一致しません: {name}")
        finally:
            target_conn.close()
    except BaseException:
        if made_target:
            dst.unlink(missing_ok=True)
        raise
    finally:
        origin.close()
