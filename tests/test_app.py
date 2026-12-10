"""End-to-end HTTP integration tests against the real ThreadingHTTPServer."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from html import unescape
import http.client
import os
import re
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse

from app.db import get_connection, make_sample_pdf_bytes, make_sample_xlsx_bytes
from app.server import create_server, main


def search_results(html: str) -> str:
    return re.search(r"<h2>検索結果（.*?</main>", html, re.S).group(0)


class HttpClient:
    """Minimal cookie-aware HTTP client using stdlib http.client."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.cookies: dict[str, str] = {}

    def _cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def _store_cookies(self, headers: http.client.HTTPMessage) -> None:
        for val in headers.get_all("Set-Cookie", []):
            first = val.split(";", 1)[0].strip()
            if "=" in first:
                k, v = first.split("=", 1)
                if v == "":
                    self.cookies.pop(k, None)
                else:
                    self.cookies[k] = v

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        req_headers = dict(headers or {})
        if self.cookies:
            req_headers["Cookie"] = self._cookie_header()
        try:
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            self._store_cookies(resp.headers)
            if follow_redirects and resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "/")
                return self.request("GET", loc, follow_redirects=False)
            return resp.status, resp.headers, data
        finally:
            conn.close()

    def get(self, path: str, follow_redirects: bool = False) -> tuple[int, http.client.HTTPMessage, str]:
        status, hdrs, data = self.request("GET", path, follow_redirects=follow_redirects)
        return status, hdrs, data.decode("utf-8", errors="replace")

    def post_form(
        self, path: str, fields: dict[str, str], follow_redirects: bool = False
    ) -> tuple[int, http.client.HTTPMessage, str]:
        if path == "/login" and "login_token" not in fields:
            code, _, page = self.get("/login")
            if code != 200:
                raise AssertionError(f"Could not open anonymous login form: {code}")
            token = re.search(r'name="login_token" value="([^"]+)"', page).group(1)
            fields = {**fields, "login_token": token}
        encoded = urllib.parse.urlencode(fields).encode("utf-8")
        status, hdrs, data = self.request(
            "POST",
            path,
            body=encoded,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            follow_redirects=follow_redirects,
        )
        return status, hdrs, data.decode("utf-8", errors="replace")

    def post_multipart(
        self,
        path: str,
        fields: dict[str, str],
        file_field: str,
        filename: str,
        file_bytes: bytes,
        follow_redirects: bool = False,
    ) -> tuple[int, http.client.HTTPMessage, str]:
        boundary = "----TestBoundary72f6093f"
        parts: list[bytes] = []
        for k, v in fields.items():
            parts.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n".encode("utf-8")
            )
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            + file_bytes
            + b"\r\n"
        )
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)
        status, hdrs, data = self.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            follow_redirects=follow_redirects,
        )
        return status, hdrs, data.decode("utf-8", errors="replace")

    def extract_csrf(self, html_text: str) -> str:
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
        if not m:
            raise AssertionError("CSRF token not found in HTML response")
        return m.group(1)

    def login(self, username: str, password: str) -> str:
        status, _, body = self.post_form(
            "/login", {"username": username, "password": password}, follow_redirects=True
        )
        if status != 200 or "ログアウト" not in body:
            raise AssertionError(f"Login failed for {username}: status={status}")
        return self.extract_csrf(body)


class DocSearchIntegrationTests(unittest.TestCase):
    """Full integration test suite for the document search MVP."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.server = create_server(self.db_path, "127.0.0.1", 0, seed=True)
        self.host, self.port = self.server.server_address[:2]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmpdir.cleanup()

    def new_client(self) -> HttpClient:
        return HttpClient(self.host, self.port)

    def test_opt_in_seed_is_explicit(self) -> None:
        empty_db = os.path.join(self.tmpdir.name, "empty.db")
        srv = create_server(empty_db, "127.0.0.1", 0, seed=False)
        try:
            conn = get_connection(empty_db)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                self.assertEqual(cnt, 0)
            finally:
                conn.close()
        finally:
            srv.server_close()

    def test_search_paging_and_detail_back_link_preserve_filters(self) -> None:
        uploader = self.new_client()
        csrf = uploader.login("uploader", "UploaderPass!2026")
        for i in range(21, 0, -1):
            status, _, _ = uploader.post_multipart(
                "/upload/new", {"csrf_token": csrf, "project_id": "1",
                                "title": f"ページ確認 {i:02}", "creator": "検証用"},
                "file", "piece.csv", b"a,b\n1,2\n")
            self.assertEqual(status, 303)
        viewer = self.new_client()
        viewer.login("viewer", "ViewerPass!2026")
        query = urllib.parse.urlencode({"title": "ページ確認", "sort": "title"})
        _, _, page1 = viewer.get("/?" + query)
        self.assertIn("検索結果（21件）", page1)
        results = search_results(page1)
        self.assertLess(results.index("ページ確認 01"), results.index("ページ確認 20"))
        self.assertNotIn("ページ確認 21", results)
        page2_link = unescape(re.search(r'href="([^"]+)">次のページ', results).group(1))
        _, _, page2 = viewer.get(page2_link)
        self.assertIn("ページ確認 21", search_results(page2))
        self.assertNotIn("ページ確認 20", search_results(page2))
        detail_link = unescape(re.search(r'href="(/documents/[^"]+)"', search_results(page2)).group(1))
        _, _, detail = viewer.get(detail_link)
        back = unescape(re.search(r'href="([^"]+)">検索結果に戻る', detail).group(1))
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlparse(back).query),
                         urllib.parse.parse_qs(urllib.parse.urlparse(page2_link).query))

    def test_user_disable_reset_and_audit_scope(self) -> None:
        admin, manager, viewer = self.new_client(), self.new_client(), self.new_client()
        admin_csrf = admin.login("admin", "AdminPass!2026")
        manager_csrf = manager.login("manager", "ManagerPass!2026")
        viewer.login("viewer", "ViewerPass!2026")
        viewer_cookie = viewer.cookies.copy()
        self.assertEqual(viewer.request("GET", "/versions/2/download")[0], 200)

        def manage(client, csrf, action, password=""):
            return client.post_form("/admin/users/manage", {
                "csrf_token": csrf, "user_id": "4", "action": action, "password": password,
            })

        self.assertEqual(manage(manager, manager_csrf, "disable")[0], 403)
        self.assertEqual(manage(admin, admin_csrf, "disable")[0], 303)
        self.assertEqual(viewer.request("GET", "/versions/2/download")[0], 303)
        self.assertEqual(viewer.post_form("/login", {"username": "viewer", "password": "ViewerPass!2026"})[0], 401)
        self.assertEqual(manage(admin, admin_csrf, "enable")[0], 303)
        viewer.cookies = viewer_cookie
        self.assertEqual(viewer.get("/")[0], 303)
        viewer.login("viewer", "ViewerPass!2026")
        self.assertEqual(viewer.request("GET", "/versions/2/download")[0], 200)
        self.assertEqual(viewer.get("/audit?scope=project")[0], 403)
        initial = "ResetViewer!2026"
        _, _, result = admin.post_form("/admin/users/manage", {
            "csrf_token": admin_csrf, "user_id": "4", "action": "reset",
        }, follow_redirects=True)
        self.assertIn("操作が不正です", result)
        self.assertEqual(viewer.get("/")[0], 200)
        with patch("getpass.getpass", side_effect=[initial] * 2):
            self.assertEqual(main(["--db", self.db_path, "--issue-initial-password", "viewer"]), 0)
        self.assertEqual(viewer.get("/")[0], 303)
        self.assertEqual(viewer.post_form("/login", {"username": "viewer", "password": "ViewerPass!2026"})[0], 401)
        status, headers, _ = viewer.post_form("/login", {"username": "viewer", "password": initial})
        self.assertEqual((status, headers["Location"]), (303, "/account/initial-password"))

        status, _, body = admin.get("/audit?scope=global")
        self.assertEqual(status, 200)
        self.assertIn("ホストで初期パスワード発行", body)
        self.assertNotIn(initial, body)
        self.assertNotIn("PRJ042_0001_v02.pdf", body)
        self.assertEqual(admin.get("/audit?scope=project")[0], 403)
        status, _, body = manager.get("/audit?scope=project")
        self.assertEqual(status, 200)
        self.assertIn("PRJ042_0001_v02.pdf", body)
        self.assertNotIn("PRJ099_0001_v01.xlsx", body)
        self.assertNotIn("ホストで初期パスワード発行", body)
        self.assertEqual(manager.get("/audit?scope=global")[0], 403)

    def test_backup_restore_preserves_versions_permissions_and_audit_without_sessions(self) -> None:
        manager = self.new_client()
        manager.login("manager", "ManagerPass!2026")
        active_cookie = manager.cookies.copy()
        _, _, prior_pdf = manager.request("GET", "/versions/1/download")
        backup = os.path.join(self.tmpdir.name, "backup.db")
        restored = os.path.join(self.tmpdir.name, "restored.db")
        self.assertEqual(main(["--db", self.db_path, "--backup-to", backup]), 0)
        self.assertEqual(main(["--db", restored, "--restore-from", backup]), 0)
        with patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                main(["--db", restored, "--restore-from", backup])
        conn = get_connection(restored)
        try:
            self.assertGreater(conn.execute("SELECT count(*) FROM audit_logs").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT count(*) FROM sessions").fetchone()[0], 0)
        finally:
            conn.close()
        self.assertEqual(manager.get("/")[0], 200)

        server = create_server(restored, "127.0.0.1", 0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address[:2]
        mgr, viewer = HttpClient(host, port), HttpClient(host, port)
        mgr.cookies = active_cookie
        self.assertEqual(mgr.get("/")[0], 303)
        mgr.login("manager", "ManagerPass!2026")
        viewer.login("viewer", "ViewerPass!2026")
        status, _, restored_pdf = mgr.request("GET", "/versions/1/download")
        self.assertEqual((status, restored_pdf), (200, prior_pdf))
        self.assertEqual(viewer.request("GET", "/versions/1/download")[0], 404)
        self.assertEqual(viewer.request("GET", "/versions/2/download")[0], 200)
        self.assertEqual(viewer.request("GET", "/versions/4/download")[0], 404)

    def test_empty_database_onboarding_to_search_and_download(self) -> None:
        db = os.path.join(self.tmpdir.name, "onboarding.db")
        args = ["--db", db, "--init-admin", "firstadmin", "--display-name", "最初の管理者"]
        with patch("getpass.getpass", side_effect=["MyBootstrap!2026"] * 2):
            self.assertEqual(main(args), 0)
        with patch("getpass.getpass", side_effect=["MyBootstrap!2026"] * 2), patch("sys.stderr"):
            with self.assertRaises(SystemExit) as exc:
                main(["--db", db, "--init-admin", "anotheradmin"])
            self.assertEqual(exc.exception.code, 2)

        server = create_server(db, "127.0.0.1", 0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address[:2]
        admin, manager, viewer = (HttpClient(host, port) for _ in range(3))
        admin_csrf = admin.login("firstadmin", "MyBootstrap!2026")
        initial = "InitialPass!2026"

        for username, name in (("caseowner", "案件担当"), ("newreader", "閲覧担当")):
            _, _, body = admin.post_form("/admin/users/create", {
                "csrf_token": admin_csrf, "username": username, "display_name": name,
                "is_global_admin": "1",
            }, follow_redirects=True)
            self.assertIn("利用者を登録しました", body)
            self.assertNotIn(initial, body)
        _, _, body = admin.post_form("/admin/users/create", {
            "csrf_token": admin_csrf, "username": "NEWREADER", "display_name": "転記",
            "password": initial,
        }, follow_redirects=True)
        self.assertIn("既に登録されています", body)
        status, _, _ = admin.post_form("/admin/projects/create", {
            "csrf_token": admin_csrf, "project_code": "PRJ300", "client": "架空発注元", "department": "制作部",
        })
        self.assertEqual(status, 303)

        conn = get_connection(db)
        try:
            pid = str(conn.execute("SELECT id FROM projects WHERE project_code = ?", ("PRJ300",)).fetchone()[0])
            user_ids = {r["username"]: str(r["id"]) for r in conn.execute("SELECT id, username FROM users")}
            self.assertEqual(len(user_ids), 3)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM users WHERE is_global_admin=1").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM project_members").fetchone()[0], 0)
        finally:
            conn.close()

        # Provisioning and recovery use a separate, host-only command.
        self.assertEqual(manager.post_form("/login", {"username": "caseowner", "password": initial})[0], 401)
        status, _, _ = admin.post_form("/admin/projects/appoint", {
            "csrf_token": admin_csrf, "project_id": pid, "user_id": user_ids["caseowner"],
        })
        self.assertEqual(status, 404)
        for username in ("caseowner", "newreader"):
            with patch("getpass.getpass", side_effect=[initial] * 2):
                self.assertEqual(main(["--db", db, "--issue-initial-password", username]), 0)

        status, _, _ = admin.post_form("/admin/projects/appoint", {
            "csrf_token": admin_csrf, "project_id": pid, "user_id": user_ids["caseowner"],
        })
        self.assertEqual(status, 303)

        for client, username in ((manager, "caseowner"), (viewer, "newreader")):
            credentials = {"username": username, "password": initial}
            status, headers, _ = client.post_form("/login", credentials)
            self.assertEqual((status, headers["Location"]), (303, "/account/initial-password"))
            initial_session = client.cookies.copy()
            status, headers, _ = client.get("/")
            self.assertEqual((status, headers["Location"]), (303, "/account/initial-password"))
            status, headers, _ = client.get("/versions/1/download")
            self.assertEqual((status, headers["Location"]), (303, "/account/initial-password"))
            _, _, page = client.get("/account/initial-password")
            token = client.extract_csrf(page)
            status, _, _ = client.post_form("/account/initial-password", {
                "csrf_token": token, "initial_password": initial,
                "new_password": "DifferentPass!2026", "confirm_password": "DifferentPass!2026",
            })
            self.assertEqual(status, 303)
            client.cookies = initial_session
            status, headers, _ = client.get("/")
            self.assertEqual((status, headers["Location"]), (303, "/login"))
            status, _, _ = client.post_form("/login", credentials)
            self.assertEqual(status, 401)

        manager_csrf = manager.login("caseowner", "DifferentPass!2026")
        viewer_csrf = viewer.login("newreader", "DifferentPass!2026")
        status, _, _ = viewer.post_form("/admin/users/create", {
            "csrf_token": viewer_csrf, "username": "extrauser", "display_name": "追加",
            "password": initial,
        })
        self.assertEqual(status, 403)
        status, _, _ = manager.post_multipart(
            "/upload/new", {"csrf_token": manager_csrf, "project_id": pid,
                            "title": "初回案件の資料", "creator": "架空の作成者"},
            "file", "first.csv", b"code,count\nA,1\n")
        self.assertEqual(status, 303)
        search = "/?" + urllib.parse.urlencode({"title": "初回案件の資料"})
        _, _, body = viewer.get(search)
        self.assertNotIn("PRJ300_0001_v01.csv", search_results(body))
        status, _, _ = manager.post_form("/manage/members/grant", {
            "csrf_token": manager_csrf, "project_id": pid, "user_id": user_ids["newreader"], "role": "viewer",
        })
        self.assertEqual(status, 303)
        _, _, body = viewer.get(search)
        self.assertIn("PRJ300_0001_v01.csv", search_results(body))
        dl = re.search(r'href="(/versions/\d+/download)"', search_results(body)).group(1)
        status, _, data = viewer.request("GET", dl)
        self.assertEqual((status, data), (200, b"code,count\nA,1\n"))
        _, _, body = admin.get(search)
        self.assertNotIn("PRJ300_0001_v01.csv", search_results(body))

    def test_login_logout_and_session_revocation(self) -> None:
        c = self.new_client()
        status, hdrs, _ = c.get("/")
        self.assertEqual(status, 303)
        self.assertEqual(hdrs.get("Location"), "/login")

        status, _, body = c.post_form("/login", {"username": "viewer", "password": "wrong"})
        self.assertEqual(status, 401)
        self.assertIn("正しくありません", body)

        csrf = c.login("viewer", "ViewerPass!2026")
        saved_cookies = dict(c.cookies)

        status, _, _ = c.post_form("/logout", {"csrf_token": csrf}, follow_redirects=False)
        self.assertEqual(status, 303)

        # Replaying revoked session cookie must redirect to /login
        c.cookies = saved_cookies
        status, hdrs, _ = c.get("/")
        self.assertEqual(status, 303)
        self.assertEqual(hdrs.get("Location"), "/login")

    def test_global_admin_has_no_document_access_but_can_create_and_appoint(self) -> None:
        admin = self.new_client()
        csrf = admin.login("admin", "AdminPass!2026")

        status, _, body = admin.get("/")
        self.assertEqual(status, 200)
        self.assertIn("閲覧可能な案件がありません", body)
        self.assertNotIn("PRJ042_0001", search_results(body))

        # Direct links denied for global admin without project membership
        status, _, _ = admin.get("/documents/1")
        self.assertEqual(status, 404)
        status, _, _ = admin.request("GET", "/versions/2/download")
        self.assertEqual(status, 404)

        # Global admin creates a project and appoints manager
        status, _, body = admin.post_form(
            "/admin/projects/create",
            {
                "csrf_token": csrf,
                "project_code": "PRJ200",
                "client": "株式会社ガンマ",
                "department": "総務部",
                "request_date": "2026-12-01",
            },
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("PRJ200", body)

        conn = get_connection(self.db_path)
        try:
            prj = conn.execute("SELECT id FROM projects WHERE project_code = 'PRJ200'").fetchone()
            mgr = conn.execute("SELECT id FROM users WHERE username = 'manager'").fetchone()
            self.assertIsNotNone(prj)
            self.assertIsNotNone(mgr)
        finally:
            conn.close()

        status, _, body = admin.post_form(
            "/admin/projects/appoint",
            {"csrf_token": csrf, "project_id": str(prj["id"]), "user_id": str(mgr["id"])},
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("任命・交代しました", body)

    def test_global_admin_cannot_be_granted_project_membership(self) -> None:
        admin, manager = self.new_client(), self.new_client()
        admin_csrf = admin.login("admin", "AdminPass!2026")
        manager_csrf = manager.login("manager", "ManagerPass!2026")
        self.assertEqual(admin.post_form("/admin/projects/appoint", {
            "csrf_token": admin_csrf, "project_id": "1", "user_id": "1",
        })[0], 404)
        self.assertEqual(manager.post_form("/manage/members/grant", {
            "csrf_token": manager_csrf, "project_id": "1", "user_id": "1", "role": "viewer",
        })[0], 404)
        self.assertNotIn("PRJ042_0001", search_results(admin.get("/")[2]))
        self.assertEqual(manager.request("GET", "/versions/1/download")[0], 200)

    def test_login_form_uses_a_scoped_cookie_and_a_fresh_token(self) -> None:
        client = self.new_client()
        status, headers, page = client.get("/login")
        self.assertEqual(status, 200)
        token = re.search(r'name="login_token" value="([^"]+)"', page).group(1)
        self.assertEqual(client.cookies["docsearch_login"], token)
        header = headers["Set-Cookie"]
        self.assertIn("Path=/login", header)
        self.assertIn("SameSite=Strict", header)
        client.login("viewer", "ViewerPass!2026")
        self.assertNotIn("docsearch_login", client.cookies)

    def test_document_updates_hide_documents_outside_the_case(self) -> None:
        viewer = self.new_client()
        csrf = viewer.login("viewer", "ViewerPass!2026")
        for suffix in ("withdraw", "metadata"):
            hidden = viewer.post_form(f"/documents/3/{suffix}", {"csrf_token": csrf})
            missing = viewer.post_form(f"/documents/999/{suffix}", {"csrf_token": csrf})
            self.assertEqual((hidden[0], hidden[2]), (404, missing[2]))
        denied = viewer.post_multipart("/upload/version", {"csrf_token": csrf, "document_id": "3"},
                                       "file", "sample.pdf", make_sample_pdf_bytes("sample"))
        self.assertEqual(denied[0], 404)
        uploader = self.new_client()
        uploader.login("uploader", "UploaderPass!2026")
        self.assertEqual(uploader.request("GET", "/versions/4/download")[0], 200)

    def test_independent_title_and_filename_search_and_version_scope(self) -> None:
        mgr = self.new_client()
        mgr.login("manager", "ManagerPass!2026")

        # Title search matches title only, not generated filename
        _, _, body = mgr.get("/?title=" + urllib.parse.quote("システム基本設計書"))
        self.assertIn("PRJ042_0001_v02.pdf", search_results(body))
        _, _, body = mgr.get("/?title=PRJ042_0001_v02.pdf")
        self.assertNotIn("システム基本設計書", search_results(body))

        # Filename search matches generated filename only, not title
        _, _, body = mgr.get("/?filename=PRJ042_0001_v02")
        self.assertIn("システム基本設計書", search_results(body))
        _, _, body = mgr.get("/?filename=" + urllib.parse.quote("システム基本設計書"))
        self.assertNotIn("PRJ042_0001_v02.pdf", search_results(body))

        # AND filters (creator + client + department + code + date range)
        q = urllib.parse.urlencode(
            {
                "title": "基本設計書",
                "creator": "山田",
                "client": "テックアルファ",
                "department": "開発推進部",
                "code": "PRJ042",
                "date_from": "2026-10-01",
                "date_to": "2026-10-31",
            }
        )
        _, _, body = mgr.get(f"/?{q}")
        self.assertIn("PRJ042_0001_v02.pdf", search_results(body))
        self.assertNotIn("PRJ042_0002_v01.csv", search_results(body))

        # Manager sees old version in managed PRJ042, NOT in PRJ099 (where manager is viewer)
        _, _, body = mgr.get("/?version_scope=old")
        self.assertIn("PRJ042_0001_v01.pdf", search_results(body))
        self.assertNotIn("PRJ042_0001_v02.pdf", search_results(body))

        # Viewer requesting version_scope=old never sees old versions
        vw = self.new_client()
        vw.login("viewer", "ViewerPass!2026")
        _, _, body = vw.get("/?version_scope=old")
        self.assertNotIn("PRJ042_0001_v01.pdf", search_results(body))
        self.assertNotIn("PRJ042_0001_v02.pdf", search_results(body))

    def test_search_date_ranges_group_pairs_and_preserve_inputs(self) -> None:
        client = self.new_client()
        client.login("viewer", "ViewerPass!2026")
        params = {f"{prefix}_{bound}": value
                  for prefix in ("date", "first", "version")
                  for bound, value in (("from", "2026-10-01"), ("to", "2026-10-31"))}
        status, _, body = client.get("/?" + urllib.parse.urlencode(params))
        self.assertEqual(status, 200)
        groups = re.findall(r'<fieldset class="date-range">(.*?)</fieldset>', body, re.S)
        self.assertEqual(len(groups), 3)
        for prefix, legend, group in zip(
            ("date", "first", "version"), ("依頼日", "資料初回追加日（UTC）", "版の追加日（UTC）"), groups
        ):
            self.assertIn(f"<legend>{legend}</legend>", group)
            self.assertIn(f'name="{prefix}_from" value="2026-10-01"', group)
            self.assertIn(f'name="{prefix}_to" value="2026-10-31"', group)
        self.assertIn("PRJ042_0001_v02.pdf", search_results(body))

    def test_request_first_upload_and_version_dates_are_independent(self) -> None:
        mgr = self.new_client()
        mgr.login("manager", "ManagerPass!2026")
        _, _, body = mgr.get("/?code=PRJ042_0001&first_to=2026-10-16&version_scope=both")
        self.assertIn("PRJ042_0001_v01.pdf", search_results(body))
        self.assertIn("PRJ042_0001_v02.pdf", search_results(body))
        _, _, body = mgr.get("/?code=PRJ042_0001&version_to=2026-10-16&version_scope=both")
        self.assertIn("PRJ042_0001_v01.pdf", search_results(body))
        self.assertNotIn("PRJ042_0001_v02.pdf", search_results(body))
        _, _, body = mgr.get("/?code=PRJ042_0001&date_from=2026-10-16")
        self.assertNotIn("PRJ042_0001_v02.pdf", search_results(body))

    def test_denied_direct_links_and_download_headers(self) -> None:
        vw = self.new_client()
        vw.login("viewer", "ViewerPass!2026")

        # PRJ099_0001 is doc_id=3, version_id=4 (viewer is NOT a member of PRJ099)
        status, _, denied = vw.get("/documents/3")
        self.assertEqual(status, 404)
        self.assertEqual(denied, vw.get("/documents/999")[2])
        status, _, denied = vw.request("GET", "/versions/4/download")
        self.assertEqual(status, 404)
        self.assertEqual(denied, vw.request("GET", "/versions/999/download")[2])

        # Old version (version_id=1 = PRJ042_0001_v01.pdf) denied for viewer and uploader
        status, _, _ = vw.request("GET", "/versions/1/download")
        self.assertEqual(status, 404)

        up = self.new_client()
        up.login("uploader", "UploaderPass!2026")
        status, _, _ = up.request("GET", "/versions/1/download")
        self.assertEqual(status, 404)

        # Current version (version_id=2) allowed for viewer with attachment + no-cache headers
        status, hdrs, data = vw.request("GET", "/versions/2/download")
        self.assertEqual(status, 200)
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertIn("attachment;", hdrs.get("Content-Disposition", ""))
        self.assertIn("PRJ042_0001_v02.pdf", hdrs.get("Content-Disposition", ""))
        self.assertIn("no-store", hdrs.get("Cache-Control", ""))

    def test_grant_and_revoke_membership_immediately_revokes_saved_urls(self) -> None:
        vw = self.new_client()
        vw.login("viewer", "ViewerPass!2026")
        status, _, _ = vw.get("/documents/1")
        self.assertEqual(status, 200)

        mgr = self.new_client()
        mgr_csrf = mgr.login("manager", "ManagerPass!2026")

        conn = get_connection(self.db_path)
        try:
            prj = conn.execute("SELECT id FROM projects WHERE project_code = 'PRJ042'").fetchone()
            vw_user = conn.execute("SELECT id FROM users WHERE username = 'viewer'").fetchone()
        finally:
            conn.close()

        # Revoke viewer from PRJ042
        status, _, body = mgr.post_form(
            "/manage/members/revoke",
            {"csrf_token": mgr_csrf, "project_id": str(prj["id"]), "user_id": str(vw_user["id"])},
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("剥奪しました", body)

        # Viewer immediately loses search, detail, and download on saved URLs
        _, _, sbody = vw.get("/")
        self.assertNotIn("PRJ042_0001", search_results(sbody))
        status, _, _ = vw.get("/documents/1")
        self.assertEqual(status, 404)
        status, _, _ = vw.request("GET", "/versions/2/download")
        self.assertEqual(status, 404)

        # Re-grant viewer
        status, _, _ = mgr.post_form(
            "/manage/members/grant",
            {
                "csrf_token": mgr_csrf,
                "project_id": str(prj["id"]),
                "user_id": str(vw_user["id"]),
                "role": "viewer",
            },
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        status, _, _ = vw.get("/documents/1")
        self.assertEqual(status, 200)

    def test_ownership_and_metadata_permissions(self) -> None:
        mgr = self.new_client()
        mgr_csrf = mgr.login("manager", "ManagerPass!2026")

        conn = get_connection(self.db_path)
        try:
            prj_id = conn.execute("SELECT id FROM projects WHERE project_code = 'PRJ042'").fetchone()["id"]
        finally:
            conn.close()

        # Manager creates a doc owned by manager
        status, _, body = mgr.post_multipart(
            "/upload/new",
            {"csrf_token": mgr_csrf, "project_id": str(prj_id), "title": "責任者作成文書", "creator": "鈴木 一郎"},
            "file",
            "mgr_doc.pdf",
            make_sample_pdf_bytes("mgr"),
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("PRJ042_0003_v01.pdf", body)

        conn = get_connection(self.db_path)
        try:
            mgr_doc_id = conn.execute("SELECT id FROM documents WHERE doc_code = 'PRJ042_0003'").fetchone()["id"]
        finally:
            conn.close()

        # Uploader cannot update or withdraw manager's doc, and cannot edit metadata on any doc
        up = self.new_client()
        up_csrf = up.login("uploader", "UploaderPass!2026")

        status, _, _ = up.post_multipart(
            "/upload/version",
            {"csrf_token": up_csrf, "document_id": str(mgr_doc_id)},
            "file",
            "hijack.pdf",
            make_sample_pdf_bytes("hijack"),
        )
        self.assertEqual(status, 403)

        status, _, _ = up.post_form(f"/documents/{mgr_doc_id}/withdraw", {"csrf_token": up_csrf})
        self.assertEqual(status, 403)

        status, _, _ = up.post_form(
            "/documents/1/metadata",
            {"csrf_token": up_csrf, "title": "改ざんタイトル", "creator": "別人"},
        )
        self.assertEqual(status, 403)

        # Manager CAN edit metadata
        status, _, body = mgr.post_form(
            "/documents/1/metadata",
            {"csrf_token": mgr_csrf, "title": "システム基本設計書（改訂）", "creator": "山田 健太（修正）"},
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("システム基本設計書（改訂）", body)

    def test_withdrawal_and_fresh_reupload(self) -> None:
        up = self.new_client()
        up_csrf = up.login("uploader", "UploaderPass!2026")

        # Uploader withdraws own doc_id=1 (PRJ042_0001, currently v02)
        status, _, body = up.post_form(
            "/documents/1/withdraw", {"csrf_token": up_csrf}, follow_redirects=True
        )
        self.assertEqual(status, 200)
        self.assertIn("取り下げ済み", body)
        # Uploader must NOT see prior versions v01 or v02
        self.assertNotIn("PRJ042_0001_v01.pdf", body)
        self.assertNotIn("PRJ042_0001_v02.pdf", body)

        # Search current returns nothing for PRJ042_0001 (v01 is NOT restored)
        _, _, sbody = up.get("/?code=PRJ042_0001")
        self.assertNotIn("PRJ042_0001_v01.pdf", sbody)
        self.assertNotIn("PRJ042_0001_v02.pdf", search_results(sbody))

        # Viewer gets the usual not-found response for a withdrawn document
        vw = self.new_client()
        vw.login("viewer", "ViewerPass!2026")
        status, _, _ = vw.get("/documents/1")
        self.assertEqual(status, 404)

        # Uploader picker shows minimal withdrawn doc for re-upload
        _, _, up_page = up.get("/upload?mode=update")
        self.assertIn("PRJ042_0001", up_page)
        self.assertIn("取り下げ済み", up_page)

        # Fresh re-upload gets next version number v03
        status, _, body = up.post_multipart(
            "/upload/version",
            {"csrf_token": up_csrf, "document_id": "1"},
            "file",
            "fresh_reupload.pdf",
            make_sample_pdf_bytes("v03"),
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("PRJ042_0001_v03.pdf", body)

    def test_concurrent_version_uploads_get_distinct_names_and_one_current(self) -> None:
        left, right = self.new_client(), self.new_client()
        left_csrf = left.login("uploader", "UploaderPass!2026")
        right_csrf = right.login("uploader", "UploaderPass!2026")
        start = threading.Barrier(2)

        def upload(client, token, label):
            start.wait(timeout=5)
            status, _, _ = client.post_multipart(
                "/upload/version", {"csrf_token": token, "document_id": "1"},
                "file", "same_name.pdf", make_sample_pdf_bytes(label),
            )
            return status

        with ThreadPoolExecutor(max_workers=2) as pool:
            l = pool.submit(upload, left, left_csrf, "left")
            r = pool.submit(upload, right, right_csrf, "right")
            self.assertEqual((l.result(timeout=8), r.result(timeout=8)), (303, 303))
        conn = get_connection(self.db_path)
        try:
            rows = conn.execute(
                "SELECT generated_filename, is_current FROM document_versions "
                "WHERE document_id = ? ORDER BY version_number", (1,)
            ).fetchall()
            self.assertEqual([tuple(r) for r in rows][-2:], [
                ("PRJ042_0001_v03.pdf", 0), ("PRJ042_0001_v04.pdf", 1)
            ])
            self.assertEqual(sum(r["is_current"] for r in rows), 1)
        finally:
            conn.close()

    def test_file_validation_and_csrf_protection(self) -> None:
        up = self.new_client()
        up_csrf = up.login("uploader", "UploaderPass!2026")

        # Invalid CSRF rejected
        status, _, _ = up.post_form("/documents/1/withdraw", {"csrf_token": "bad-token"})
        self.assertEqual(status, 403)

        # Invalid extension rejected
        status, _, body = up.post_multipart(
            "/upload/new",
            {"csrf_token": up_csrf, "project_id": "1", "title": "不正拡張子", "creator": "佐藤"},
            "file",
            "script.exe",
            b"MZ\x90\x00",
        )
        self.assertEqual(status, 400)
        self.assertIn("許可されていないファイル形式", body)

        # Fake PDF rejected
        status, _, body = up.post_multipart(
            "/upload/new",
            {"csrf_token": up_csrf, "project_id": "1", "title": "偽装PDF", "creator": "佐藤"},
            "file",
            "fake.pdf",
            b"NOT A PDF",
        )
        self.assertEqual(status, 400)
        self.assertIn("PDFファイルとして認識できません", body)

        # Valid XLSX accepted
        status, _, body = up.post_multipart(
            "/upload/new",
            {"csrf_token": up_csrf, "project_id": "1", "title": "正常XLSX", "creator": "佐藤"},
            "file",
            "valid.xlsx",
            make_sample_xlsx_bytes(),
            follow_redirects=True,
        )
        self.assertEqual(status, 200)
        self.assertIn("PRJ042_0003_v01.xlsx", body)

        # Verify audit logs recorded key events
        conn = get_connection(self.db_path)
        try:
            actions = {
                r["action"]
                for r in conn.execute("SELECT DISTINCT action FROM audit_logs").fetchall()
            }
            self.assertIn("DOC_CREATE", actions)
            self.assertIn("VERSION_UPLOAD", actions)
            self.assertIn("MANAGER_APPOINT", actions)
            self.assertIn("MEMBER_GRANT", actions)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
