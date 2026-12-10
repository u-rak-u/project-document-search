"""HTTP request routing and authorization handlers."""

from __future__ import annotations

import hashlib
import hmac
from http.cookies import CookieError, SimpleCookie
import secrets
import http.server
import re
import sqlite3
import urllib.parse
from typing import Any

from app.accounts import create_account, finish_initial_password, manage_account
from app.auth import (
    SessionContext,
    build_clear_session_cookie,
    build_session_cookie,
    create_session,
    get_current_session,
    get_user_project_role,
    revoke_session,
    verify_csrf,
)
from app.config import MAX_REQUEST_BYTES
from app.db import record_audit, utc_now_iso, verify_password
from app.validation import (
    escape_like,
    parse_multipart_form_data,
    validate_non_empty,
    validate_optional_date,
    validate_project_code,
    validate_uploaded_file,
)
from app.views import (
    render_admin_page,
    render_audit_page,
    render_initial_password_page,
    render_document_detail_page,
    render_error_page,
    render_login_page,
    render_manage_page,
    render_search_page,
    render_upload_page,
)

SEARCH_FIELDS = {
    "title", "filename", "creator", "client", "department", "code",
    "date_from", "date_to", "first_from", "first_to", "version_from", "version_to",
    "version_scope", "sort", "page",
}
PAGE_SIZE = 20
SORT_ORDERS = {
    "newest": "v.uploaded_at DESC, v.id DESC",
    "oldest": "v.uploaded_at ASC, v.id ASC",
    "title": "d.title ASC, v.uploaded_at DESC, v.id DESC",
}


def clean_search_query(raw: str) -> str:
    pairs = urllib.parse.parse_qsl(raw[:4096], keep_blank_values=False)
    return urllib.parse.urlencode({k: v[:240] for k, v in pairs if k in SEARCH_FIELDS})


DOC_DETAIL_RE = re.compile(r"^/documents/(\d+)$")
DOC_WITHDRAW_RE = re.compile(r"^/documents/(\d+)/withdraw$")
DOC_METADATA_RE = re.compile(r"^/documents/(\d+)/metadata$")
VERSION_DL_RE = re.compile(r"^/versions/(\d+)/download$")


class DocSearchHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer carrying the SQLite database path."""

    def __init__(self, server_address: tuple[str, int], RequestHandlerClass: type, db_path: str):
        self.db_path = db_path
        super().__init__(server_address, RequestHandlerClass)


class DocSearchHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler for the internal document search MVP."""

    server: DocSearchHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Quiet default stderr logging during tests unless overridden
        pass

    def _get_conn(self) -> sqlite3.Connection:
        from app.db import get_connection

        return get_connection(self.server.db_path)

    def _send_html(
        self,
        status: int,
        html_body: str,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        encoded = html_body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(encoded)

    def _redirect(
        self,
        location: str,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()

    def _read_body_bounded(self) -> bytes:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            raise ValueError("Content-Length ヘッダが必要です。")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Content-Length が不正です。") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise OverflowError("リクエストサイズが上限を超えています。")
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("リクエストボディの読み取りに失敗しました。")
        return data

    def _parse_urlencoded(self) -> dict[str, str]:
        body = self._read_body_bounded()
        parsed = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
        return {k: v[0] for k, v in parsed.items()}

    def _nav_flags(self, conn: sqlite3.Connection, user_id: int) -> dict[str, bool]:
        rows = conn.execute(
            "SELECT DISTINCT role FROM project_members WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        roles = {r["role"] for r in rows}
        return {
            "can_upload": bool(roles & {"manager", "uploader"}),
            "is_manager": "manager" in roles,
            "has_any": bool(roles),
        }

    def _require_session(self, conn: sqlite3.Connection) -> SessionContext | None:
        session = get_current_session(conn, self.headers.get("Cookie"))
        if session is None:
            self._redirect("/login")
            return None
        return session

    def _send_error_page(
        self,
        status: int,
        title: str,
        message: str,
        session: SessionContext | None = None,
        nav_flags: dict[str, bool] | None = None,
    ) -> None:
        self._send_html(
            status,
            render_error_page(status, title, message, session=session, nav_flags=nav_flags),
        )

    def _send_login(self, status: int = 200, error: str | None = None, username: str = "") -> None:
        token = secrets.token_urlsafe(32)
        self._send_html(status, render_login_page(error=error, username=username, login_token=token),
                        extra_headers=[("Set-Cookie", f"docsearch_login={token}; Path=/login; HttpOnly; SameSite=Strict; Max-Age=600")])

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        msg = qs.get("msg", [None])[0] or None
        err = qs.get("err", [None])[0] or None

        conn = self._get_conn()
        try:
            if path == "/login":
                session = get_current_session(conn, self.headers.get("Cookie"))
                if session is not None:
                    self._redirect("/")
                    return
                self._send_login(error=err)
                return

            session = self._require_session(conn)
            if session is None:
                return
            if session.must_change_password:
                if path != "/account/initial-password":
                    self._redirect("/account/initial-password")
                else:
                    self._send_html(200, render_initial_password_page(session))
                return
            if path == "/account/initial-password":
                self._redirect("/")
                return
            if session.is_global_admin and path not in ("/", "/admin", "/audit"):
                self._send_error_page(404, "Not Found", "指定されたページは存在しません。", session)
                return
            nav = {"can_upload": False, "is_manager": False, "has_any": False} if session.is_global_admin else self._nav_flags(conn, session.user_id)

            if path == "/":
                self._handle_search(conn, session, nav, qs, msg=msg, err=err)
                return

            if path == "/upload":
                self._handle_upload_get(conn, session, nav, qs, msg=msg, err=err)
                return

            if path == "/manage":
                self._handle_manage_get(conn, session, nav, msg=msg, err=err)
                return

            if path == "/audit":
                self._handle_audit(conn, session, nav, qs.get("scope", ["project"])[0])
                return

            if path == "/admin":
                self._handle_admin_get(conn, session, nav, msg=msg, err=err)
                return

            m_doc = DOC_DETAIL_RE.match(path)
            if m_doc:
                back = clean_search_query(qs.get("back", [""])[0])
                self._handle_doc_detail(conn, session, nav, int(m_doc.group(1)), msg=msg, err=err, back_query=back)
                return

            m_dl = VERSION_DL_RE.match(path)
            if m_dl:
                self._handle_version_download(conn, session, nav, int(m_dl.group(1)))
                return

            self._send_error_page(404, "Not Found", "指定されたページは存在しません。", session, nav)
        finally:
            conn.close()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        conn = self._get_conn()
        try:
            if path == "/login":
                self._handle_login_post(conn)
                return

            session = self._require_session(conn)
            if session is None:
                return
            nav = {"can_upload": False, "is_manager": False, "has_any": False} if session.is_global_admin else self._nav_flags(conn, session.user_id)

            if path == "/logout":
                form = self._parse_urlencoded()
                if not verify_csrf(session, form.get("csrf_token")):
                    self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
                    return
                revoke_session(conn, session.session_id)
                self._redirect("/login", extra_headers=[("Set-Cookie", build_clear_session_cookie())])
                return

            if session.must_change_password:
                if path == "/account/initial-password":
                    self._handle_initial_password(conn, session)
                else:
                    self._redirect("/account/initial-password")
                return

            if session.is_global_admin and not path.startswith("/admin/"):
                self._send_error_page(403, "Forbidden", "この操作は利用者向けです。", session, nav)
                return

            if path == "/admin/users/manage":
                self._handle_admin_manage_user(conn, session, nav)
                return

            if path == "/admin/users/create":
                self._handle_admin_create_user(conn, session, nav)
                return

            if path == "/upload/new":
                self._handle_upload_new_post(conn, session, nav)
                return

            if path == "/upload/version":
                self._handle_upload_version_post(conn, session, nav)
                return

            m_wd = DOC_WITHDRAW_RE.match(path)
            if m_wd:
                self._handle_withdraw_post(conn, session, nav, int(m_wd.group(1)))
                return

            m_meta = DOC_METADATA_RE.match(path)
            if m_meta:
                self._handle_metadata_post(conn, session, nav, int(m_meta.group(1)))
                return

            if path == "/manage/members/grant":
                self._handle_member_grant_post(conn, session, nav)
                return

            if path == "/manage/members/revoke":
                self._handle_member_revoke_post(conn, session, nav)
                return

            if path == "/admin/projects/create":
                self._handle_admin_create_project(conn, session, nav)
                return

            if path == "/admin/projects/appoint":
                self._handle_admin_appoint_manager(conn, session, nav)
                return

            self._send_error_page(404, "Not Found", "指定されたエンドポイントは存在しません。", session, nav)
        except OverflowError as exc:
            self._send_error_page(413, "Payload Too Large", str(exc))
        except ValueError as exc:
            self._send_error_page(400, "Bad Request", str(exc))
        finally:
            conn.close()

    def _handle_login_post(self, conn: sqlite3.Connection) -> None:
        form = self._parse_urlencoded()
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except CookieError:
            pass
        cookie = jar.get("docsearch_login")
        token = form.get("login_token", "")
        if not cookie or not (token.isascii() and len(token) == 43 and len(cookie.value) == 43
                               and cookie.value.isascii() and hmac.compare_digest(token, cookie.value)):
            self._send_login(403, "ログイン画面を開き直してください。")
            return
        username = form.get("username", "").strip()
        password = form.get("password", "")
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT u.id, u.password_salt, u.password_hash,
                       EXISTS (SELECT 1 FROM initial_password_users i WHERE i.user_id = u.id) AS must_change
                FROM users u WHERE u.username = ?
                  AND NOT EXISTS (SELECT 1 FROM disabled_users d WHERE d.user_id = u.id)
                  AND NOT EXISTS (SELECT 1 FROM pending_enrollment p WHERE p.user_id = u.id)
                """,
                (username,),
            ).fetchone()
            if row is None or not 1 <= len(password) <= 128 or not verify_password(password, row["password_salt"], row["password_hash"]):
                self._send_login(401, "ユーザーIDまたはパスワードが正しくありません。", username)
                return
            sid, _ = create_session(conn, int(row["id"]))
        destination = "/account/initial-password" if row["must_change"] else "/"
        self._redirect(destination, extra_headers=[
            ("Set-Cookie", build_session_cookie(sid)),
            ("Set-Cookie", "docsearch_login=; Path=/login; HttpOnly; SameSite=Strict; Max-Age=0"),
        ])

    def _handle_initial_password(self, conn: sqlite3.Connection, session: SessionContext) -> None:
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session)
            return
        try:
            new = form.get("new_password", "")
            if new != form.get("confirm_password", ""):
                raise ValueError("確認用パスワードが一致していません。")
            finish_initial_password(conn, session.user_id, form.get("initial_password", ""), new)
        except ValueError as exc:
            self._send_html(400, render_initial_password_page(session, error=str(exc)))
            return
        self._redirect("/login", extra_headers=[("Set-Cookie", build_clear_session_cookie())])

    def _handle_search(
        self,
        conn: sqlite3.Connection,
        session: SessionContext,
        nav: dict[str, bool],
        qs: dict[str, list[str]],
        *,
        msg: str | None = None,
        err: str | None = None,
    ) -> None:
        filters = {
            "title": qs.get("title", [""])[0].strip(),
            "filename": qs.get("filename", [""])[0].strip(),
            "creator": qs.get("creator", [""])[0].strip(),
            "client": qs.get("client", [""])[0].strip(),
            "department": qs.get("department", [""])[0].strip(),
            "code": qs.get("code", [""])[0].strip(),
            "date_from": qs.get("date_from", [""])[0].strip(),
            "date_to": qs.get("date_to", [""])[0].strip(),
            **{key: qs.get(key, [""])[0].strip() for key in
               ("first_from", "first_to", "version_from", "version_to")},
            "sort": qs.get("sort", ["newest"])[0],
            "version_scope": qs.get("version_scope", ["current"])[0].strip() or "current",
        }
        if filters["version_scope"] not in ("current", "old", "both"):
            filters["version_scope"] = "current"

        where_clauses = ["pm.user_id = ?", "0 = 1"] if session.is_global_admin else ["pm.user_id = ?"]
        params: list[Any] = [session.user_id]

        scope = filters["version_scope"]
        if scope == "current":
            where_clauses.append("v.is_current = 1")
        elif scope == "old":
            where_clauses.append("v.is_current = 0 AND pm.role = 'manager'")
        else:  # both
            where_clauses.append("(v.is_current = 1 OR pm.role = 'manager')")

        if filters["title"]:
            where_clauses.append("d.title LIKE ? ESCAPE '\\'")
            params.append(f"%{escape_like(filters['title'])}%")
        if filters["filename"]:
            where_clauses.append("v.generated_filename LIKE ? ESCAPE '\\'")
            params.append(f"%{escape_like(filters['filename'])}%")
        if filters["creator"]:
            where_clauses.append("d.creator LIKE ? ESCAPE '\\'")
            params.append(f"%{escape_like(filters['creator'])}%")
        if filters["client"]:
            where_clauses.append("p.client LIKE ? ESCAPE '\\'")
            params.append(f"%{escape_like(filters['client'])}%")
        if filters["department"]:
            where_clauses.append("p.department LIKE ? ESCAPE '\\'")
            params.append(f"%{escape_like(filters['department'])}%")
        if filters["code"]:
            pat = f"%{escape_like(filters['code'])}%"
            where_clauses.append("(p.project_code LIKE ? ESCAPE '\\' OR d.doc_code LIKE ? ESCAPE '\\')")
            params.extend([pat, pat])
        for prefix, column in (
            ("date", "p.request_date"),
            ("first", "substr(d.created_at, 1, 10)"),
            ("version", "substr(v.uploaded_at, 1, 10)"),
        ):
            for suffix, operator in (("from", ">="), ("to", "<=")):
                raw = filters[f"{prefix}_{suffix}"]
                if raw:
                    try:
                        value = validate_optional_date(raw)
                    except ValueError:
                        self._send_html(400, render_search_page(
                            session, nav, filters, [],
                            has_any_membership=nav["has_any"],
                            is_any_manager=nav["is_manager"],
                            error="日付の形式を確認してください。",
                        ))
                        return
                    where_clauses.append(f"{column} {operator} ?")
                    params.append(value)

        if filters["sort"] not in SORT_ORDERS:
            filters["sort"] = "newest"
        try:
            page = max(1, int(qs.get("page", ["1"])[0]))
        except ValueError:
            page = 1
        from_clause = f"""
            FROM document_versions v
            JOIN documents d ON d.id = v.document_id
            JOIN projects p ON p.id = d.project_id
            JOIN project_members pm ON pm.project_id = p.id
            WHERE {' AND '.join(where_clauses)}
        """
        with conn:
            # Count and page use the same read snapshot and authorization filter.
            conn.execute("BEGIN")
            total = conn.execute("SELECT COUNT(*) " + from_clause, params).fetchone()[0]
            pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
            page = min(page, pages)
            sql = """
                SELECT d.id AS document_id, d.doc_code, d.title, d.creator,
                       p.project_code, p.client, p.department, p.request_date,
                       v.id AS version_id, v.version_number, v.generated_filename,
                       v.uploaded_at, v.is_current
            """ + from_clause + f"ORDER BY {SORT_ORDERS[filters['sort']]} LIMIT ? OFFSET ?"
            rows = [dict(r) for r in conn.execute(sql, [*params, PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()]
        self._send_html(
            200,
            render_search_page(
                session,
                nav,
                filters,
                rows,
                has_any_membership=nav["has_any"],
                is_any_manager=nav["is_manager"],
                total=total, page=page, pages=pages,
                message=msg,
                error=err,
            ),
        )

    def _handle_doc_detail(
        self,
        conn: sqlite3.Connection,
        session: SessionContext,
        nav: dict[str, bool],
        doc_id: int,
        *,
        msg: str | None = None,
        err: str | None = None,
        back_query: str = "",
    ) -> None:
        doc = conn.execute(
            """
            SELECT d.*, p.project_code, p.client, p.department, p.request_date,
                   u.username AS owner_username, u.display_name AS owner_display_name
            FROM documents d
            JOIN projects p ON p.id = d.project_id
            JOIN users u ON u.id = d.owner_user_id
            WHERE d.id = ?
            """,
            (doc_id,),
        ).fetchone()
        if doc is None:
            self._send_error_page(404, "Not Found", "指定された文書が見つかりません。", session, nav)
            return

        role = get_user_project_role(conn, session.user_id, int(doc["project_id"]))
        if role is None:
            self._send_error_page(404, "Not Found", "指定された文書が見つかりません。", session, nav)
            return

        is_owner = int(doc["owner_user_id"]) == session.user_id
        can_update_or_withdraw = (role == "manager") or (role == "uploader" and is_owner)

        if doc["is_withdrawn"]:
            if role == "manager":
                versions = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT v.id, v.version_number, v.generated_filename, v.file_ext,
                               v.file_size, v.uploaded_at, v.is_current,
                               u.display_name AS uploaded_by_name
                        FROM document_versions v
                        JOIN users u ON u.id = v.uploaded_by_user_id
                        WHERE v.document_id = ?
                        ORDER BY v.version_number DESC
                        """,
                        (doc_id,),
                    ).fetchall()
                ]
                self._send_html(
                    200,
                    render_document_detail_page(
                        session,
                        nav,
                        dict(doc),
                        role,
                        None,
                        versions,
                        can_update_or_withdraw=True,
                        back_query=back_query,
                        message=msg,
                        error=err,
                    ),
                )
                return
            if role == "uploader" and is_owner:
                self._send_html(
                    200,
                    render_document_detail_page(
                        session,
                        nav,
                        dict(doc),
                        role,
                        None,
                        None,
                        can_update_or_withdraw=True,
                        is_owner_withdrawn_minimal=True,
                        back_query=back_query,
                        message=msg,
                        error=err,
                    ),
                )
                return
            self._send_error_page(404, "Not Found", "指定された文書が見つかりません。", session, nav)
            return

        cur_ver = conn.execute(
            """
            SELECT v.id, v.version_number, v.generated_filename, v.file_ext,
                   v.file_size, v.uploaded_at, v.is_current,
                   u.display_name AS uploaded_by_name
            FROM document_versions v
            JOIN users u ON u.id = v.uploaded_by_user_id
            WHERE v.id = ?
            """,
            (doc["current_version_id"],),
        ).fetchone()

        all_versions = None
        if role == "manager":
            all_versions = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT v.id, v.version_number, v.generated_filename, v.file_ext,
                           v.file_size, v.uploaded_at, v.is_current,
                           u.display_name AS uploaded_by_name
                    FROM document_versions v
                    JOIN users u ON u.id = v.uploaded_by_user_id
                    WHERE v.document_id = ?
                    ORDER BY v.version_number DESC
                    """,
                    (doc_id,),
                ).fetchall()
            ]

        self._send_html(
            200,
            render_document_detail_page(
                session,
                nav,
                dict(doc),
                role,
                dict(cur_ver) if cur_ver else None,
                all_versions,
                can_update_or_withdraw=can_update_or_withdraw,
                back_query=back_query,
                message=msg,
                error=err,
            ),
        )

    def _handle_version_download(
        self,
        conn: sqlite3.Connection,
        session: SessionContext,
        nav: dict[str, bool],
        version_id: int,
    ) -> None:
        row = conn.execute(
            """
            SELECT v.generated_filename, v.mime_type, v.content
            FROM document_versions v
            JOIN documents d ON d.id = v.document_id
            JOIN project_members pm ON pm.project_id = d.project_id
            WHERE v.id = ? AND pm.user_id = ?
              AND (v.is_current = 1 OR pm.role = 'manager')
            """,
            (version_id, session.user_id),
        ).fetchone()
        if row is None:
            self._send_error_page(404, "Not Found", "指定されたファイルが見つかりません。", session, nav)
            return

        data = bytes(row["content"])
        fname = str(row["generated_filename"])
        encoded_fname = urllib.parse.quote(fname)

        self.send_response(200)
        self.send_header("Content-Type", row["mime_type"])
        self.send_header("Content-Length", str(len(data)))
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="{fname}"; filename*=UTF-8\'\'{encoded_fname}',
        )
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _get_upload_context(
        self, conn: sqlite3.Connection, user_id: int
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        uploadable_projects = [
            dict(r)
            for r in conn.execute(
                """
                SELECT p.id, p.project_code, p.client, p.department
                FROM projects p
                JOIN project_members pm ON pm.project_id = p.id
                WHERE pm.user_id = ? AND pm.role IN ('manager', 'uploader')
                ORDER BY p.project_code
                """,
                (user_id,),
            ).fetchall()
        ]
        updatable_docs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT d.id, d.doc_code, d.title, d.is_withdrawn
                FROM documents d
                JOIN project_members pm ON pm.project_id = d.project_id
                WHERE pm.user_id = ?
                  AND (
                      pm.role = 'manager'
                      OR (pm.role = 'uploader' AND d.owner_user_id = ?)
                  )
                ORDER BY d.doc_code
                """,
                (user_id, user_id),
            ).fetchall()
        ]
        return uploadable_projects, updatable_docs

    def _handle_upload_get(
        self,
        conn: sqlite3.Connection,
        session: SessionContext,
        nav: dict[str, bool],
        qs: dict[str, list[str]],
        *,
        msg: str | None = None,
        err: str | None = None,
    ) -> None:
        uploadable_projects, updatable_docs = self._get_upload_context(conn, session.user_id)
        if not uploadable_projects:
            self._send_error_page(403, "Forbidden", "文書を登録できる案件権限がありません。", session, nav)
            return
        mode = qs.get("mode", ["new"])[0]
        doc_id = qs.get("doc_id", [""])[0]
        self._send_html(
            200,
            render_upload_page(
                session,
                nav,
                uploadable_projects,
                updatable_docs,
                selected_mode=mode,
                selected_doc_id=doc_id,
                message=msg,
                error=err,
            ),
        )

    def _handle_upload_new_post(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        body = self._read_body_bounded()
        fields, files = parse_multipart_form_data(self.headers.get("Content-Type", ""), body)
        csrf = fields.get("csrf_token", [""])[0]
        if not verify_csrf(session, csrf):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        try:
            project_id = int(fields.get("project_id", [""])[0])
        except ValueError:
            self._send_error_page(400, "Bad Request", "案件の指定が不正です。", session, nav)
            return

        role = get_user_project_role(conn, session.user_id, project_id)
        if role not in ("manager", "uploader"):
            self._send_error_page(403, "Forbidden", "この案件に文書を登録する権限がありません。", session, nav)
            return

        uploadable_projects, updatable_docs = self._get_upload_context(conn, session.user_id)
        try:
            title = validate_non_empty(fields.get("title", [""])[0], "文書タイトル")
            creator = validate_non_empty(fields.get("creator", [""])[0], "作成者", max_len=120)
            file_list = files.get("file", [])
            if not file_list:
                raise ValueError("ファイルを選択してください。")
            up_file = file_list[0]
            orig_name, ext, mime_type = validate_uploaded_file(up_file.filename, up_file.content)
        except ValueError as exc:
            self._send_html(
                400,
                render_upload_page(session, nav, uploadable_projects, updatable_docs, error=str(exc)),
            )
            return

        now = utc_now_iso()
        sha = hashlib.sha256(up_file.content).hexdigest()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            if get_user_project_role(conn, session.user_id, project_id) not in ("manager", "uploader"):
                self._send_error_page(403, "Forbidden", "操作する権限がありません。", session, nav)
                return
            proj = conn.execute(
                "SELECT project_code, next_doc_seq FROM projects WHERE id = ?",
                (project_id,),
            ).fetchone()
            if proj is None:
                self._send_error_page(404, "Not Found", "案件が見つかりません。", session, nav)
                return
            seq = int(proj["next_doc_seq"])
            doc_code = f"{proj['project_code']}_{seq:04d}"
            conn.execute(
                "UPDATE projects SET next_doc_seq = next_doc_seq + 1 WHERE id = ?",
                (project_id,),
            )
            cur = conn.execute(
                """
                INSERT INTO documents (
                    project_id, doc_code, title, creator, owner_user_id,
                    created_at, current_version_id, is_withdrawn, next_version_number
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 2)
                """,
                (project_id, doc_code, title, creator, session.user_id, now),
            )
            doc_id = int(cur.lastrowid)
            gen_name = f"{doc_code}_v01.{ext}"
            cur_v = conn.execute(
                """
                INSERT INTO document_versions (
                    document_id, version_number, generated_filename, original_filename,
                    file_ext, mime_type, file_size, sha256, content,
                    uploaded_by_user_id, uploaded_at, is_current
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    doc_id,
                    gen_name,
                    orig_name,
                    ext,
                    mime_type,
                    len(up_file.content),
                    sha,
                    up_file.content,
                    session.user_id,
                    now,
                ),
            )
            ver_id = int(cur_v.lastrowid)
            conn.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (ver_id, doc_id))
            record_audit(
                conn,
                session.user_id,
                "DOC_CREATE",
                project_id=project_id,
                document_id=doc_id,
                version_id=ver_id,
                details={"doc_code": doc_code, "generated_filename": gen_name},
                created_at=now,
            )

        self._redirect(f"/documents/{doc_id}?msg=" + urllib.parse.quote(f"文書 {doc_code} を登録しました。"))

    def _handle_upload_version_post(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        body = self._read_body_bounded()
        fields, files = parse_multipart_form_data(self.headers.get("Content-Type", ""), body)
        csrf = fields.get("csrf_token", [""])[0]
        if not verify_csrf(session, csrf):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        try:
            doc_id = int(fields.get("document_id", [""])[0])
        except ValueError:
            self._send_error_page(400, "Bad Request", "文書の指定が不正です。", session, nav)
            return

        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            self._send_error_page(404, "Not Found", "文書が見つかりません。", session, nav)
            return

        role = get_user_project_role(conn, session.user_id, int(doc["project_id"]))
        if role is None or (doc["is_withdrawn"] and role != "manager"
                            and not (role == "uploader" and int(doc["owner_user_id"]) == session.user_id)):
            self._send_error_page(404, "Not Found", "文書が見つかりません。", session, nav)
            return
        is_owner = int(doc["owner_user_id"]) == session.user_id
        if not (role == "manager" or (role == "uploader" and is_owner)):
            self._send_error_page(403, "Forbidden", "この文書に新版を追加する権限がありません。", session, nav)
            return

        uploadable_projects, updatable_docs = self._get_upload_context(conn, session.user_id)
        try:
            file_list = files.get("file", [])
            if not file_list:
                raise ValueError("ファイルを選択してください。")
            up_file = file_list[0]
            orig_name, ext, mime_type = validate_uploaded_file(up_file.filename, up_file.content)
        except ValueError as exc:
            self._send_html(
                400,
                render_upload_page(
                    session,
                    nav,
                    uploadable_projects,
                    updatable_docs,
                    selected_mode="update",
                    selected_doc_id=str(doc_id),
                    error=str(exc),
                ),
            )
            return

        now = utc_now_iso()
        sha = hashlib.sha256(up_file.content).hexdigest()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            role = get_user_project_role(conn, session.user_id, int(doc["project_id"]))
            if not (role == "manager" or (role == "uploader" and is_owner)):
                self._send_error_page(403, "Forbidden", "操作する権限がありません。", session, nav)
                return
            fresh_doc = conn.execute(
                "SELECT project_id, doc_code, next_version_number FROM documents WHERE id = ?",
                (doc_id,),
            ).fetchone()
            ver_num = int(fresh_doc["next_version_number"])
            gen_name = f"{fresh_doc['doc_code']}_v{ver_num:02d}.{ext}"
            conn.execute("UPDATE document_versions SET is_current = 0 WHERE document_id = ?", (doc_id,))
            cur_v = conn.execute(
                """
                INSERT INTO document_versions (
                    document_id, version_number, generated_filename, original_filename,
                    file_ext, mime_type, file_size, sha256, content,
                    uploaded_by_user_id, uploaded_at, is_current
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    doc_id,
                    ver_num,
                    gen_name,
                    orig_name,
                    ext,
                    mime_type,
                    len(up_file.content),
                    sha,
                    up_file.content,
                    session.user_id,
                    now,
                ),
            )
            ver_id = int(cur_v.lastrowid)
            conn.execute(
                """
                UPDATE documents
                SET current_version_id = ?, is_withdrawn = 0, next_version_number = next_version_number + 1
                WHERE id = ?
                """,
                (ver_id, doc_id),
            )
            record_audit(
                conn,
                session.user_id,
                "VERSION_UPLOAD",
                project_id=int(fresh_doc["project_id"]),
                document_id=doc_id,
                version_id=ver_id,
                details={"version_number": ver_num, "generated_filename": gen_name},
                created_at=now,
            )

        self._redirect(f"/documents/{doc_id}?msg=" + urllib.parse.quote(f"新版 {gen_name} を登録しました。"))

    def _handle_withdraw_post(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool], doc_id: int
    ) -> None:
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            self._send_error_page(404, "Not Found", "文書が見つかりません。", session, nav)
            return

        role = get_user_project_role(conn, session.user_id, int(doc["project_id"]))
        if role is None or (doc["is_withdrawn"] and role != "manager"
                            and not (role == "uploader" and int(doc["owner_user_id"]) == session.user_id)):
            self._send_error_page(404, "Not Found", "文書が見つかりません。", session, nav)
            return
        is_owner = int(doc["owner_user_id"]) == session.user_id
        if not (role == "manager" or (role == "uploader" and is_owner)):
            self._send_error_page(403, "Forbidden", "この文書を取り下げる権限がありません。", session, nav)
            return

        now = utc_now_iso()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            role = get_user_project_role(conn, session.user_id, int(doc["project_id"]))
            if not (role == "manager" or (role == "uploader" and is_owner)):
                self._send_error_page(403, "Forbidden", "操作する権限がありません。", session, nav)
                return
            conn.execute("UPDATE document_versions SET is_current = 0 WHERE document_id = ?", (doc_id,))
            conn.execute(
                "UPDATE documents SET current_version_id = NULL, is_withdrawn = 1 WHERE id = ?",
                (doc_id,),
            )
            record_audit(
                conn,
                session.user_id,
                "DOC_WITHDRAW",
                project_id=int(doc["project_id"]),
                document_id=doc_id,
                details={"doc_code": doc["doc_code"]},
                created_at=now,
            )

        self._redirect(f"/documents/{doc_id}?msg=" + urllib.parse.quote("文書を取り下げました（現行版なし）。"))

    def _handle_metadata_post(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool], doc_id: int
    ) -> None:
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            self._send_error_page(404, "Not Found", "文書が見つかりません。", session, nav)
            return

        role = get_user_project_role(conn, session.user_id, int(doc["project_id"]))
        if role is None or (doc["is_withdrawn"] and role != "manager"
                            and not (role == "uploader" and int(doc["owner_user_id"]) == session.user_id)):
            self._send_error_page(404, "Not Found", "文書が見つかりません。", session, nav)
            return
        if role != "manager":
            self._send_error_page(403, "Forbidden", "メタデータ修正は案件管理者のみ許可されています。", session, nav)
            return

        try:
            title = validate_non_empty(form.get("title", ""), "文書タイトル")
            creator = validate_non_empty(form.get("creator", ""), "作成者", max_len=120)
        except ValueError as exc:
            self._redirect(f"/documents/{doc_id}?err=" + urllib.parse.quote(str(exc)))
            return

        now = utc_now_iso()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            if get_user_project_role(conn, session.user_id, int(doc["project_id"])) != "manager":
                self._send_error_page(403, "Forbidden", "操作する権限がありません。", session, nav)
                return
            conn.execute(
                "UPDATE documents SET title = ?, creator = ? WHERE id = ?",
                (title, creator, doc_id),
            )
            record_audit(
                conn,
                session.user_id,
                "METADATA_UPDATE",
                project_id=int(doc["project_id"]),
                document_id=doc_id,
                details={"title": title, "creator": creator},
                created_at=now,
            )

        self._redirect(f"/documents/{doc_id}?msg=" + urllib.parse.quote("メタデータを更新しました。"))

    def _handle_manage_get(
        self,
        conn: sqlite3.Connection,
        session: SessionContext,
        nav: dict[str, bool],
        *,
        msg: str | None = None,
        err: str | None = None,
    ) -> None:
        managed_projects = [
            dict(r)
            for r in conn.execute(
                """
                SELECT p.*
                FROM projects p
                JOIN project_members pm ON pm.project_id = p.id
                WHERE pm.user_id = ? AND pm.role = 'manager'
                ORDER BY p.project_code
                """,
                (session.user_id,),
            ).fetchall()
        ]
        if not managed_projects:
            self._send_error_page(403, "Forbidden", "案件管理者として管理している案件がありません。", session, nav)
            return

        all_users = [
            dict(r)
            for r in conn.execute("""SELECT u.id, u.username, u.display_name FROM users u
                WHERE u.is_global_admin = 0 AND NOT EXISTS (SELECT 1 FROM pending_enrollment p WHERE p.user_id=u.id)
                ORDER BY u.id""").fetchall()
        ]
        members_by_project: dict[int, list[dict[str, Any]]] = {}
        for p in managed_projects:
            pid = int(p["id"])
            members_by_project[pid] = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT pm.user_id, pm.role, pm.granted_at, u.username, u.display_name
                    FROM project_members pm
                    JOIN users u ON u.id = pm.user_id
                    WHERE pm.project_id = ?
                    ORDER BY pm.role, u.id
                    """,
                    (pid,),
                ).fetchall()
            ]
        self._send_html(
            200,
            render_manage_page(
                session,
                nav,
                managed_projects,
                all_users,
                members_by_project,
                message=msg,
                error=err,
            ),
        )

    def _handle_member_grant_post(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        try:
            project_id = int(form.get("project_id", ""))
            target_user_id = int(form.get("user_id", ""))
        except ValueError:
            self._send_error_page(400, "Bad Request", "入力値が不正です。", session, nav)
            return

        role = form.get("role", "")
        if role not in ("uploader", "viewer"):
            self._send_error_page(400, "Bad Request", "指定されたロールが不正です。", session, nav)
            return

        caller_role = get_user_project_role(conn, session.user_id, project_id)
        if caller_role != "manager":
            self._send_error_page(403, "Forbidden", "この案件のメンバーを管理する権限がありません。", session, nav)
            return

        existing_target_role = get_user_project_role(conn, target_user_id, project_id)
        if existing_target_role == "manager":
            self._redirect("/manage?err=" + urllib.parse.quote("案件管理者の変更は全体管理画面から行ってください。"))
            return

        user_exists = conn.execute(
            "SELECT 1 FROM users u WHERE u.id=? AND u.is_global_admin=0 "
            "AND NOT EXISTS (SELECT 1 FROM pending_enrollment p WHERE p.user_id=u.id)", (target_user_id,)
        ).fetchone()
        if user_exists is None:
            self._send_error_page(404, "Not Found", "対象ユーザーが見つかりません。", session, nav)
            return

        now = utc_now_iso()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            if get_user_project_role(conn, session.user_id, project_id) != "manager":
                self._send_error_page(403, "Forbidden", "操作する権限がありません。", session, nav)
                return
            if get_user_project_role(conn, target_user_id, project_id) == "manager":
                self._redirect("/manage?err=" + urllib.parse.quote("案件管理者は全体管理から変更してください。"))
                return
            conn.execute(
                """
                INSERT INTO project_members (project_id, user_id, role, granted_by_user_id, granted_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id, user_id) DO UPDATE SET
                    role = excluded.role,
                    granted_by_user_id = excluded.granted_by_user_id,
                    granted_at = excluded.granted_at
                """,
                (project_id, target_user_id, role, session.user_id, now),
            )
            record_audit(
                conn,
                session.user_id,
                "MEMBER_GRANT",
                project_id=project_id,
                target_user_id=target_user_id,
                details={"role": role},
                created_at=now,
            )

        self._redirect("/manage?msg=" + urllib.parse.quote("メンバー権限を更新しました。"))

    def _handle_member_revoke_post(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        try:
            project_id = int(form.get("project_id", ""))
            target_user_id = int(form.get("user_id", ""))
        except ValueError:
            self._send_error_page(400, "Bad Request", "入力値が不正です。", session, nav)
            return

        caller_role = get_user_project_role(conn, session.user_id, project_id)
        if caller_role != "manager":
            self._send_error_page(403, "Forbidden", "この案件のメンバーを管理する権限がありません。", session, nav)
            return

        target_role = get_user_project_role(conn, target_user_id, project_id)
        if target_role == "manager":
            self._redirect("/manage?err=" + urllib.parse.quote("案件管理者はここから削除できません。"))
            return

        now = utc_now_iso()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            if get_user_project_role(conn, session.user_id, project_id) != "manager":
                self._send_error_page(403, "Forbidden", "操作する権限がありません。", session, nav)
                return
            if get_user_project_role(conn, target_user_id, project_id) == "manager":
                self._redirect("/manage?err=" + urllib.parse.quote("案件管理者は全体管理から変更してください。"))
                return
            conn.execute(
                "DELETE FROM project_members WHERE project_id = ? AND user_id = ?",
                (project_id, target_user_id),
            )
            record_audit(
                conn,
                session.user_id,
                "MEMBER_REVOKE",
                project_id=project_id,
                target_user_id=target_user_id,
                details={"previous_role": target_role},
                created_at=now,
            )

        self._redirect("/manage?msg=" + urllib.parse.quote("メンバー権限を剥奪しました。"))

    def _handle_admin_get(
        self,
        conn: sqlite3.Connection,
        session: SessionContext,
        nav: dict[str, bool],
        *,
        msg: str | None = None,
        err: str | None = None,
    ) -> None:
        if not session.is_global_admin:
            self._send_error_page(403, "Forbidden", "全体管理者権限が必要です。", session, nav)
            return

        projects = [
            dict(r)
            for r in conn.execute(
                """
                SELECT p.*,
                       (
                           SELECT u.display_name || ' (' || u.username || ')'
                           FROM project_members pm
                           JOIN users u ON u.id = pm.user_id
                           WHERE pm.project_id = p.id AND pm.role = 'manager'
                           LIMIT 1
                       ) AS manager_display
                FROM projects p
                ORDER BY p.project_code
                """
            ).fetchall()
        ]
        all_users = [
            dict(r)
            for r in conn.execute(
                "SELECT u.id, u.username, u.display_name, u.is_global_admin, "
                "EXISTS (SELECT 1 FROM disabled_users d WHERE d.user_id = u.id) AS disabled, "
                "EXISTS (SELECT 1 FROM pending_enrollment p WHERE p.user_id = u.id) AS pending "
                "FROM users u ORDER BY u.id"
            ).fetchall()
        ]
        self._send_html(
            200,
            render_admin_page(session, nav, projects, all_users, message=msg, error=err),
        )

    def _handle_audit(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool], scope: str
    ) -> None:
        if scope == "global" and session.is_global_admin:
            clause = """
                a.action IN ('ADMIN_BOOTSTRAP', 'USER_CREATE', 'USER_DISABLE', 'USER_ENABLE',
                             'PASSWORD_RESET', 'HOST_PASSWORD_ISSUED', 'INITIAL_PASSWORD_CHANGED', 'PROJECT_CREATE', 'MANAGER_APPOINT')
            """
            params: tuple[Any, ...] = ()
        elif scope == "project" and nav["is_manager"]:
            clause = """
                EXISTS (SELECT 1 FROM project_members pm
                        WHERE pm.project_id = a.project_id AND pm.user_id = ? AND pm.role = 'manager')
            """
            params = (session.user_id,)
        else:
            self._send_error_page(403, "Forbidden", "この操作履歴を閲覧する権限がありません。", session, nav)
            return
        rows = conn.execute(
            """
            SELECT a.action, a.created_at, CASE WHEN a.action = 'HOST_PASSWORD_ISSUED' THEN 'ホスト運用担当' ELSE actor.username END AS actor, target.username AS target,
                   p.project_code, d.doc_code, v.generated_filename
            FROM audit_logs a
            JOIN users actor ON actor.id = a.actor_user_id
            LEFT JOIN users target ON target.id = a.target_user_id
            LEFT JOIN projects p ON p.id = a.project_id
            LEFT JOIN documents d ON d.id = a.document_id
            LEFT JOIN document_versions v ON v.id = a.version_id
            WHERE """ + clause + " ORDER BY a.id DESC LIMIT 200", params
        ).fetchall()
        self._send_html(200, render_audit_page(session, nav, scope, [dict(row) for row in rows]))

    def _handle_admin_manage_user(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        if not session.is_global_admin:
            self._send_error_page(403, "Forbidden", "全体管理者権限が必要です。", session, nav)
            return
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return
        try:
            target = int(form.get("user_id", ""))
            if not 1 <= target <= 2**63 - 1:
                raise ValueError("利用者の指定が不正です。")
            manage_account(conn, session.user_id, target, form.get("action", ""))
        except ValueError as exc:
            self._redirect("/admin?err=" + urllib.parse.quote(str(exc)))
            return
        self._redirect("/admin?msg=" + urllib.parse.quote("利用者の状態を更新しました。"))

    def _handle_admin_create_user(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        if not session.is_global_admin:
            self._send_error_page(403, "Forbidden", "全体管理者権限が必要です。", session, nav)
            return
        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return
        try:
            create_account(conn, form.get("username", ""), form.get("display_name", ""),
                           actor=session.user_id)
        except ValueError as exc:
            self._redirect("/admin?err=" + urllib.parse.quote(str(exc)))
            return
        self._redirect("/admin?msg=" + urllib.parse.quote("利用者を登録しました。初期認証はホスト運用担当に依頼してください。"))

    def _handle_admin_create_project(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        if not session.is_global_admin:
            self._send_error_page(403, "Forbidden", "全体管理者権限が必要です。", session, nav)
            return

        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        try:
            project_code = validate_project_code(form.get("project_code", ""))
            client = validate_non_empty(form.get("client", ""), "発注元", max_len=150)
            department = validate_non_empty(form.get("department", ""), "部署", max_len=150)
            request_date = validate_optional_date(form.get("request_date", ""))
        except ValueError as exc:
            self._redirect("/admin?err=" + urllib.parse.quote(str(exc)))
            return

        now = utc_now_iso()
        try:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO projects (
                        project_code, client, department, request_date,
                        next_doc_seq, created_by_user_id, created_at
                    ) VALUES (?, ?, ?, ?, 1, ?, ?)
                    """,
                    (project_code, client, department, request_date, session.user_id, now),
                )
                pid = int(cur.lastrowid)
                record_audit(
                    conn,
                    session.user_id,
                    "PROJECT_CREATE",
                    project_id=pid,
                    details={"project_code": project_code, "client": client, "department": department},
                    created_at=now,
                )
        except sqlite3.IntegrityError:
            self._redirect("/admin?err=" + urllib.parse.quote(f"案件コード {project_code} は既に存在します。"))
            return

        self._redirect("/admin?msg=" + urllib.parse.quote(f"案件 {project_code} を作成しました。"))

    def _handle_admin_appoint_manager(
        self, conn: sqlite3.Connection, session: SessionContext, nav: dict[str, bool]
    ) -> None:
        if not session.is_global_admin:
            self._send_error_page(403, "Forbidden", "全体管理者権限が必要です。", session, nav)
            return

        form = self._parse_urlencoded()
        if not verify_csrf(session, form.get("csrf_token")):
            self._send_error_page(403, "Forbidden", "CSRFトークンが不正です。", session, nav)
            return

        try:
            project_id = int(form.get("project_id", ""))
            target_user_id = int(form.get("user_id", ""))
        except ValueError:
            self._send_error_page(400, "Bad Request", "入力値が不正です。", session, nav)
            return

        proj = conn.execute("SELECT id FROM projects WHERE id = ?", (project_id,)).fetchone()
        usr = conn.execute(
            "SELECT id FROM users u WHERE id=? AND u.is_global_admin=0 "
            "AND NOT EXISTS (SELECT 1 FROM pending_enrollment p WHERE p.user_id=u.id)", (target_user_id,)
        ).fetchone()
        if proj is None or usr is None:
            self._send_error_page(404, "Not Found", "案件またはユーザーが見つかりません。", session, nav)
            return

        now = utc_now_iso()
        with conn:
            # Remove any previous manager(s) for this project when appointing/replacing
            conn.execute(
                "DELETE FROM project_members WHERE project_id = ? AND role = 'manager'",
                (project_id,),
            )
            conn.execute(
                """
                INSERT INTO project_members (project_id, user_id, role, granted_by_user_id, granted_at)
                VALUES (?, ?, 'manager', ?, ?)
                ON CONFLICT(project_id, user_id) DO UPDATE SET
                    role = 'manager',
                    granted_by_user_id = excluded.granted_by_user_id,
                    granted_at = excluded.granted_at
                """,
                (project_id, target_user_id, session.user_id, now),
            )
            record_audit(
                conn,
                session.user_id,
                "MANAGER_APPOINT",
                project_id=project_id,
                target_user_id=target_user_id,
                details={"role": "manager"},
                created_at=now,
            )

        self._redirect("/admin?msg=" + urllib.parse.quote("案件管理者を任命・交代しました。"))
