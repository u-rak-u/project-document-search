"""Server-rendered HTML views with strict output escaping and PC/mobile CSS."""

from __future__ import annotations

import html
from urllib.parse import urlencode
from typing import Any

from app.auth import SessionContext


def esc(val: Any) -> str:
    """Escape any value for safe HTML output."""
    if val is None:
        return ""
    return html.escape(str(val), quote=True)


CSS = """
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --border: #d8dee6;
  --text: #1f2937;
  --muted: #6b7280;
  --primary: #1d4ed8;
  --primary-hover: #1e40af;
  --danger: #b91c1c;
  --danger-bg: #fef2f2;
  --ok: #047857;
  --ok-bg: #ecfdf5;
  --warn: #b45309;
  --warn-bg: #fffbeb;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Hiragino Kaku Gothic ProN", "Yu Gothic", Meiryo, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
header {
  background: #0f172a;
  color: #fff;
  padding: 0.75rem 0;
}
.header-inner {
  width: 90%;
  margin: 0 auto;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
}
.brand {
  font-weight: 700;
  font-size: 1.05rem;
  color: #fff;
  text-decoration: none;
}
nav {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.75rem;
}
nav a {
  color: #e2e8f0;
  text-decoration: none;
  font-size: 0.9rem;
  padding: 0.25rem 0.5rem;
  border-radius: 4px;
}
nav a:hover { background: rgba(255,255,255,0.12); color: #fff; }
.user-bar {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.85rem;
  color: #cbd5e1;
}
main {
  width: 90%;
  margin: 1rem auto;
  padding: 0 0 2rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem;
  margin-bottom: 1rem;
}
h1 { font-size: 1.35rem; margin: 0 0 0.75rem; }
h2 { font-size: 1.1rem; margin: 0 0 0.75rem; }
.alert {
  padding: 0.75rem 1rem;
  border-radius: 6px;
  margin-bottom: 1rem;
  font-size: 0.92rem;
}
.alert-ok { background: var(--ok-bg); color: var(--ok); border: 1px solid #a7f3d0; }
.alert-err { background: var(--danger-bg); color: var(--danger); border: 1px solid #fecaca; }
.alert-warn { background: var(--warn-bg); color: var(--warn); border: 1px solid #fde68a; }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.75rem;
}
label {
  display: block;
  font-size: 0.85rem;
  font-weight: 600;
  margin-bottom: 0.25rem;
  color: #374151;
}
input[type="text"], input[type="password"], input[type="date"], input[type="file"], select {
  width: 100%;
  padding: 0.5rem 0.6rem;
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 0.95rem;
  background: #fff;
}
.date-ranges {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 275px), 1fr));
  gap: 0.75rem;
  margin-top: 0.85rem;
}
.date-range {
  min-width: 0;
  margin: 0;
  padding: 0.25rem 0.5rem 0.45rem;
  border: 1px solid var(--border);
  border-radius: 6px;
}
.date-range legend {
  padding: 0 0.25rem;
  color: #374151;
  font-size: 0.85rem;
  font-weight: 600;
}
.date-range-inputs {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);
  align-items: end;
  gap: 0.25rem;
}
.date-range-inputs > div { min-width: 0; }
.date-range-inputs label {
  margin: 0 0 0.15rem;
  color: var(--muted);
  font-size: 0.75rem;
}
.date-range-inputs input[type="date"] {
  display: block;
  min-width: 0;
  padding: 0.35rem 0.2rem;
  font-size: 0.875rem;
}
.date-range-separator { color: var(--muted); align-self: end; padding-bottom: 0.4rem; }
.search-actions { align-items: end; }
.search-actions .search-scope { margin-inline-end: 0.4rem; }
@media (max-width: 640px) {
  main, .header-inner { width: 94%; }
  .search-actions .search-scope { width: 100%; margin-inline-end: 0; }
}
.btn {
  display: inline-block;
  padding: 0.5rem 0.95rem;
  border-radius: 6px;
  border: 1px solid transparent;
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  text-align: center;
}
.btn-primary { background: var(--primary); color: #fff; }
.btn-primary:hover { background: var(--primary-hover); }
.btn-secondary { background: #fff; color: var(--text); border-color: var(--border); }
.btn-secondary:hover { background: #f9fafb; }
.btn-danger { background: var(--danger); color: #fff; }
.btn-sm { padding: 0.3rem 0.6rem; font-size: 0.82rem; }
.actions-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-top: 0.75rem;
  align-items: center;
}
.table-wrap { overflow-x: auto; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.88rem;
}
th, td {
  padding: 0.55rem 0.6rem;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
th { background: #f8fafc; font-weight: 600; white-space: nowrap; }
.badge {
  display: inline-block;
  padding: 0.15rem 0.45rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 600;
  white-space: nowrap;
}
.badge-cur { background: #dbeafe; color: #1e40af; }
.badge-old { background: #f3f4f6; color: #4b5563; }
.badge-wd { background: #fee2e2; color: #991b1b; }
.meta-list {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 0.6rem;
}
.meta-item { background: #f8fafc; padding: 0.55rem 0.75rem; border-radius: 6px; border: 1px solid #e5e7eb; }
.meta-label { font-size: 0.78rem; color: var(--muted); }
.meta-val { font-size: 0.95rem; font-weight: 600; word-break: break-word; }
.inline-form { display: inline; }
@media (max-width: 640px) {
  .header-inner { flex-direction: column; align-items: flex-start; }
  .btn { width: 100%; }
  .inline-form .btn, td .btn { width: auto; }
}
"""


def render_layout(
    title: str,
    body_html: str,
    *,
    session: SessionContext | None = None,
    nav_flags: dict[str, bool] | None = None,
    message: str | None = None,
    error: str | None = None,
) -> str:
    """Wrap page content in the responsive HTML shell."""
    flags = nav_flags or {}
    nav_html = ""
    user_html = ""
    if session is not None:
        links = ['<a href="/">文書検索</a>']
        if flags.get("can_upload"):
            links.append('<a href="/upload">文書登録・新版追加</a>')
        if flags.get("is_manager"):
            links.append('<a href="/manage">案件メンバー管理</a>')
            links.append('<a href="/audit?scope=project">案件の操作履歴</a>')
        if session.is_global_admin:
            links.append('<a href="/admin">全体管理</a>')
            links.append('<a href="/audit?scope=global">全体の管理履歴</a>')
        nav_html = f"<nav>{''.join(links)}</nav>"
        user_html = (
            f'<div class="user-bar">'
            f'<span>{esc(session.display_name)} ({esc(session.username)})</span>'
            f'<form method="post" action="/logout" class="inline-form">'
            f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
            f'<button type="submit" class="btn btn-secondary btn-sm">ログアウト</button>'
            f"</form></div>"
        )

    alerts = []
    if message:
        alerts.append(f'<div class="alert alert-ok">{esc(message)}</div>')
    if error:
        alerts.append(f'<div class="alert alert-err">{esc(error)}</div>')

    return (
        "<!DOCTYPE html>\n"
        '<html lang="ja">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(title)} | 社内文書検索</title>\n"
        f"<style>{CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        "<header><div class=\"header-inner\">"
        '<a href="/" class="brand">社内文書検索 MVP</a>'
        f"{nav_html}{user_html}"
        "</div></header>\n"
        f"<main>{''.join(alerts)}{body_html}</main>\n"
        "</body>\n</html>\n"
    )


def render_login_page(error: str | None = None, username: str = "", login_token: str = "") -> str:
    """Render the login page."""
    body = (
        '<div class="card" style="max-width:440px;margin:2rem auto;">'
        "<h1>ログイン</h1>"
        '<form method="post" action="/login">'
        f'<input type="hidden" name="login_token" value="{esc(login_token)}">'
        '<div style="margin-bottom:0.75rem;">'
        '<label for="username">ユーザーID</label>'
        f'<input id="username" type="text" name="username" value="{esc(username)}" required autocomplete="username">'
        "</div>"
        '<div style="margin-bottom:1rem;">'
        '<label for="password">パスワード</label>'
        '<input id="password" type="password" name="password" required autocomplete="current-password">'
        "</div>"
        '<button type="submit" class="btn btn-primary" style="width:100%;">ログイン</button>'
        "</form>"
        "</div>"
    )
    return render_layout("ログイン", body, error=error)


def render_initial_password_page(session: SessionContext, error: str | None = None) -> str:
    body = (
        '<div class="card">'
        '<h1>初回パスワードの変更</h1>'
        '<p>本人だけが知るパスワードを設定してください。変更後は新しいパスワードでログインします。</p>'
        '<form method="post" action="/account/initial-password">'
        f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
        '<div class="grid">'
        '<div><label for="initial_password">初期パスワード</label>'
        '<input id="initial_password" name="initial_password" type="password" autocomplete="current-password" maxlength="128" required></div>'
        '<div><label for="new_password">新しいパスワード（12文字以上）</label>'
        '<input id="new_password" name="new_password" type="password" autocomplete="new-password" minlength="12" maxlength="128" required></div>'
        '<div><label for="confirm_password">新しいパスワード（確認）</label>'
        '<input id="confirm_password" name="confirm_password" type="password" autocomplete="new-password" minlength="12" maxlength="128" required></div>'
        '</div><div class="actions-row"><button type="submit" class="btn btn-primary">変更する</button></div>'
        '</form></div>'
    )
    return render_layout("初回パスワードの変更", body, session=session, nav_flags={}, error=error)


def render_date_range(label: str, prefix: str, filters: dict[str, str]) -> str:
    """Render one labelled date interval without changing the query parameters."""
    return (
        '<fieldset class="date-range">'
        f'<legend>{esc(label)}</legend>'
        '<div class="date-range-inputs">'
        f'<div><label for="f_{prefix}_from">開始</label>'
        f'<input id="f_{prefix}_from" type="date" name="{prefix}_from" value="{esc(filters.get(f"{prefix}_from"))}"></div>'
        '<span class="date-range-separator" aria-hidden="true">〜</span>'
        f'<div><label for="f_{prefix}_to">終了</label>'
        f'<input id="f_{prefix}_to" type="date" name="{prefix}_to" value="{esc(filters.get(f"{prefix}_to"))}"></div>'
        '</div></fieldset>'
    )


def render_search_page(
    session: SessionContext,
    nav_flags: dict[str, bool],
    filters: dict[str, str],
    rows: list[dict[str, Any]],
    has_any_membership: bool,
    is_any_manager: bool,
    message: str | None = None,
    error: str | None = None,
    total: int | None = None,
    page: int = 1,
    pages: int = 1,
) -> str:
    """Render the main document search page."""
    parts: list[str] = []
    criteria = {key: value for key, value in filters.items() if value and key != "page"}
    back_suffix = "?" + urlencode({"back": urlencode({**criteria, "page": page})})
    options = "".join(
        f'<option value="{key}"{" selected" if filters.get("sort", "newest") == key else ""}>{label}</option>'
        for key, label in (("newest", "版の追加が新しい順"), ("oldest", "版の追加が古い順"), ("title", "資料タイトル順"))
    )

    if not has_any_membership:
        note = "閲覧可能な案件がありません。案件管理者（Case Manager）にメンバー登録を依頼してください。"
        if session.is_global_admin:
            note += "（※全体管理者権限のみでは文書の検索・閲覧はできません。上部の「全体管理」から案件作成や案件管理者の任命を行えます。）"
        parts.append(f'<div class="alert alert-warn">{esc(note)}</div>')

    scope_options = '<option value="current"' + (
        " selected" if filters.get("version_scope", "current") == "current" else ""
    ) + ">現行版のみ（既定）</option>"
    if is_any_manager:
        scope_options += '<option value="old"' + (
            " selected" if filters.get("version_scope") == "old" else ""
        ) + ">旧版のみ（管理案件）</option>"
        scope_options += '<option value="both"' + (
            " selected" if filters.get("version_scope") == "both" else ""
        ) + ">現行版＋旧版（管理案件）</option>"

    parts.append(
        '<div class="card">'
        "<h1>文書検索</h1>"
        '<form method="get" action="/">'
        '<div class="grid">'
        '<div><label for="f_title">文書タイトル</label>'
        f'<input id="f_title" type="text" name="title" value="{esc(filters.get("title", ""))}" placeholder="例: 基本設計書"></div>'
        '<div><label for="f_filename">生成ファイル名</label>'
        f'<input id="f_filename" type="text" name="filename" value="{esc(filters.get("filename", ""))}" placeholder="例: PRJ100_0003_v02.pdf"></div>'
        '<div><label for="f_creator">作成者</label>'
        f'<input id="f_creator" type="text" name="creator" value="{esc(filters.get("creator", ""))}" placeholder="例: 山田"></div>'
        '<div><label for="f_client">発注元</label>'
        f'<input id="f_client" type="text" name="client" value="{esc(filters.get("client", ""))}" placeholder="例: テックアルファ"></div>'
        '<div><label for="f_dept">部署</label>'
        f'<input id="f_dept" type="text" name="department" value="{esc(filters.get("department", ""))}" placeholder="例: 開発推進部"></div>'
        '<div><label for="f_code">案件コード / 文書ID</label>'
        f'<input id="f_code" type="text" name="code" value="{esc(filters.get("code", ""))}" placeholder="例: PRJ042"></div>'
        '</div><div class="date-ranges">'
        + render_date_range("依頼日", "date", filters)
        + render_date_range("資料初回追加日（UTC）", "first", filters)
        + render_date_range("版の追加日（UTC）", "version", filters)
        + '</div>'
        '<div class="actions-row search-actions">'
        '<div class="search-scope"><label for="f_scope">対象バージョン</label>'
        f'<select id="f_scope" name="version_scope">{scope_options}</select></div>'
        '<div class="search-scope"><label for="f_sort">並び順</label>'
        f'<select id="f_sort" name="sort">{options}</select></div>'
        '<button type="submit" class="btn btn-primary">検索</button>'
        '<a href="/" class="btn btn-secondary">条件クリア</a>'
        "</div>"
        "</form>"
        "</div>"
    )

    if rows:
        trs = []
        for r in rows:
            badge = (
                '<span class="badge badge-cur">現行</span>'
                if r["is_current"]
                else '<span class="badge badge-old">旧版</span>'
            )
            trs.append(
                "<tr>"
                f'<td><a href="/documents/{esc(r["document_id"])}{esc(back_suffix)}">{esc(r["doc_code"])}</a></td>'
                f'<td><a href="/documents/{esc(r["document_id"])}{esc(back_suffix)}">{esc(r["title"])}</a></td>'
                f'<td><code>{esc(r["generated_filename"])}</code></td>'
                f'<td>v{int(r["version_number"]):02d} {badge}</td>'
                f'<td>{esc(r["creator"])}</td>'
                f'<td>{esc(r["project_code"])}<br><small>{esc(r["client"])} / {esc(r["department"])}</small></td>'
                f'<td>{esc(r["request_date"] or "-")}</td>'
                f'<td>{esc(r["uploaded_at"])}</td>'
                f'<td><a href="/versions/{esc(r["version_id"])}/download" class="btn btn-secondary btn-sm">DL</a></td>'
                "</tr>"
            )
        table_html = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>文書ID</th><th>タイトル</th><th>生成ファイル名</th><th>版</th>"
            "<th>作成者</th><th>案件 / 発注元・部署</th><th>依頼日</th><th>版登録日時</th><th>操作</th>"
            f"</tr></thead><tbody>{''.join(trs)}</tbody></table></div>"
        )
    else:
        table_html = '<p style="color:var(--muted);">該当する文書はありません。</p>'

    controls = []
    for label, target in (("前のページ", page - 1), ("次のページ", page + 1)):
        if 1 <= target <= pages:
            url = "/?" + urlencode({**criteria, "page": target})
            controls.append(f'<a class="btn btn-secondary" href="{esc(url)}">{label}</a>')
    if controls:
        table_html += f'<nav class="actions-row" aria-label="結果ページ">{page} / {pages} {"".join(controls)}</nav>'
    parts.append(f'<div class="card"><h2>検索結果（{total if total is not None else len(rows)}件）</h2>{table_html}</div>')
    return render_layout(
        "文書検索",
        "".join(parts),
        session=session,
        nav_flags=nav_flags,
        message=message,
        error=error,
    )


def render_document_detail_page(
    session: SessionContext,
    nav_flags: dict[str, bool],
    doc: dict[str, Any],
    role: str,
    current_version: dict[str, Any] | None,
    all_versions: list[dict[str, Any]] | None,
    can_update_or_withdraw: bool,
    is_owner_withdrawn_minimal: bool = False,
    message: str | None = None,
    error: str | None = None,
    back_query: str = "",
) -> str:
    """Render document detail page with strict role/ownership/withdrawn visibility."""
    parts: list[str] = []
    if back_query:
        parts.append(f'<p><a class="btn btn-secondary" href="/?{esc(back_query)}">検索結果に戻る</a></p>')

    if is_owner_withdrawn_minimal:
        parts.append(
            '<div class="card">'
            f'<h1>{esc(doc["doc_code"])} — {esc(doc["title"])}</h1>'
            '<div class="alert alert-warn">この文書は現在「取り下げ済み」です。過去の版は閲覧・復元できませんが、新しい版を再登録できます。</div>'
            '<div class="actions-row">'
            f'<a href="/upload?mode=update&doc_id={esc(doc["id"])}" class="btn btn-primary">新版を再登録する</a>'
            '<a href="/" class="btn btn-secondary">検索へ戻る</a>'
            "</div>"
            "</div>"
        )
        return render_layout(
            f'{doc["doc_code"]} 詳細',
            "".join(parts),
            session=session,
            nav_flags=nav_flags,
            message=message,
            error=error,
        )

    status_badge = (
        '<span class="badge badge-wd">取り下げ済み（現行版なし）</span>'
        if doc["is_withdrawn"]
        else '<span class="badge badge-cur">現行版あり</span>'
    )

    parts.append(
        '<div class="card">'
        f'<h1>{esc(doc["doc_code"])} — {esc(doc["title"])} {status_badge}</h1>'
        '<div class="meta-list">'
        f'<div class="meta-item"><div class="meta-label">案件コード</div><div class="meta-val">{esc(doc["project_code"])}</div></div>'
        f'<div class="meta-item"><div class="meta-label">発注元</div><div class="meta-val">{esc(doc["client"])}</div></div>'
        f'<div class="meta-item"><div class="meta-label">部署</div><div class="meta-val">{esc(doc["department"])}</div></div>'
        f'<div class="meta-item"><div class="meta-label">依頼日</div><div class="meta-val">{esc(doc["request_date"] or "-")}</div></div>'
        f'<div class="meta-item"><div class="meta-label">作成者</div><div class="meta-val">{esc(doc["creator"])}</div></div>'
        f'<div class="meta-item"><div class="meta-label">登録ユーザー</div><div class="meta-val">{esc(doc["owner_display_name"])} ({esc(doc["owner_username"])})</div></div>'
        f'<div class="meta-item"><div class="meta-label">初回登録日時</div><div class="meta-val">{esc(doc["created_at"])}</div></div>'
        f'<div class="meta-item"><div class="meta-label">あなたの案件ロール</div><div class="meta-val">{esc(role)}</div></div>'
        "</div>"
    )

    if current_version is not None:
        parts.append(
            '<h2 style="margin-top:1rem;">現行バージョン</h2>'
            '<div class="meta-list">'
            f'<div class="meta-item"><div class="meta-label">生成ファイル名</div><div class="meta-val"><code>{esc(current_version["generated_filename"])}</code></div></div>'
            f'<div class="meta-item"><div class="meta-label">版数 / 形式</div><div class="meta-val">v{int(current_version["version_number"]):02d} ({esc(current_version["file_ext"]).upper()})</div></div>'
            f'<div class="meta-item"><div class="meta-label">サイズ</div><div class="meta-val">{int(current_version["file_size"]):,} bytes</div></div>'
            f'<div class="meta-item"><div class="meta-label">版登録ユーザー / 日時</div><div class="meta-val">{esc(current_version["uploaded_by_name"])} / {esc(current_version["uploaded_at"])}</div></div>'
            "</div>"
            '<div class="actions-row">'
            f'<a href="/versions/{esc(current_version["id"])}/download" class="btn btn-primary">ダウンロード</a>'
        )
        if can_update_or_withdraw:
            parts.append(
                f'<a href="/upload?mode=update&doc_id={esc(doc["id"])}" class="btn btn-secondary">新版を追加</a>'
                '<details><summary>取り下げの確認</summary>'
                f'<p>{esc(doc["doc_code"])}（{esc(doc["title"])}）の現行版を検索対象から外します。旧版は自動で戻りません。</p>'
                f'<form method="post" action="/documents/{esc(doc["id"])}/withdraw" class="inline-form">'
                f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                '<button type="submit" class="btn btn-danger">文書を取り下げる</button>'
                "</form></details>"
            )
        parts.append("</div>")
    else:
        parts.append('<div class="alert alert-warn" style="margin-top:1rem;">現在公開中のバージョンはありません（取り下げ済み）。</div>')
        if can_update_or_withdraw:
            parts.append(
                '<div class="actions-row">'
                f'<a href="/upload?mode=update&doc_id={esc(doc["id"])}" class="btn btn-primary">新版を再登録する</a>'
                "</div>"
            )

    parts.append("</div>")

    # Manager-only metadata correction
    if role == "manager":
        parts.append(
            '<div class="card">'
            "<h2>メタデータ修正（案件管理者のみ）</h2>"
            f'<form method="post" action="/documents/{esc(doc["id"])}/metadata">'
            f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
            '<div class="grid">'
            '<div><label for="m_title">文書タイトル</label>'
            f'<input id="m_title" type="text" name="title" value="{esc(doc["title"])}" required></div>'
            '<div><label for="m_creator">作成者</label>'
            f'<input id="m_creator" type="text" name="creator" value="{esc(doc["creator"])}" required></div>'
            "</div>"
            '<div class="actions-row"><button type="submit" class="btn btn-primary">メタデータを更新</button></div>'
            "</form></div>"
        )

    # Manager-only version history
    if role == "manager" and all_versions is not None:
        vrows = []
        for v in all_versions:
            vbadge = (
                '<span class="badge badge-cur">現行</span>'
                if v["is_current"]
                else '<span class="badge badge-old">旧版</span>'
            )
            vrows.append(
                "<tr>"
                f'<td>v{int(v["version_number"]):02d} {vbadge}</td>'
                f'<td><code>{esc(v["generated_filename"])}</code></td>'
                f'<td>{esc(v["uploaded_by_name"])}</td>'
                f'<td>{esc(v["uploaded_at"])}</td>'
                f'<td>{int(v["file_size"]):,} B</td>'
                f'<td><a href="/versions/{esc(v["id"])}/download" class="btn btn-secondary btn-sm">DL</a></td>'
                "</tr>"
            )
        parts.append(
            '<div class="card">'
            "<h2>全バージョン履歴（案件管理者のみ閲覧可能）</h2>"
            '<div class="table-wrap"><table><thead><tr>'
            "<th>版</th><th>生成ファイル名</th><th>登録者</th><th>登録日時</th><th>サイズ</th><th>操作</th>"
            f"</tr></thead><tbody>{''.join(vrows)}</tbody></table></div>"
            "</div>"
        )

    return render_layout(
        f'{doc["doc_code"]} 詳細',
        "".join(parts),
        session=session,
        nav_flags=nav_flags,
        message=message,
        error=error,
    )


def render_upload_page(
    session: SessionContext,
    nav_flags: dict[str, bool],
    uploadable_projects: list[dict[str, Any]],
    updatable_docs: list[dict[str, Any]],
    selected_mode: str = "new",
    selected_doc_id: str = "",
    message: str | None = None,
    error: str | None = None,
) -> str:
    """Render upload page with New Document and Update Existing Document forms."""
    proj_opts = "".join(
        f'<option value="{esc(p["id"])}">{esc(p["project_code"])} — {esc(p["client"])} ({esc(p["department"])})</option>'
        for p in uploadable_projects
    )

    doc_opts_list = []
    for d in updatable_docs:
        sel = " selected" if str(d["id"]) == str(selected_doc_id) else ""
        status_label = "[取り下げ済み]" if d["is_withdrawn"] else "[現行]"
        doc_opts_list.append(
            f'<option value="{esc(d["id"])}"{sel}>{esc(d["doc_code"])} — {esc(d["title"])} {status_label}</option>'
        )
    doc_opts = "".join(doc_opts_list)

    new_card = (
        '<div class="card">'
        "<h2>新規文書登録</h2>"
        '<form method="post" action="/upload/new" enctype="multipart/form-data">'
        f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
        '<div class="grid">'
        '<div><label for="n_proj">案件</label>'
        f'<select id="n_proj" name="project_id" required>{proj_opts}</select></div>'
        '<div><label for="n_title">文書タイトル</label>'
        '<input id="n_title" type="text" name="title" required placeholder="例: 詳細設計書"></div>'
        '<div><label for="n_creator">作成者（登録ユーザーとは別指定可）</label>'
        '<input id="n_creator" type="text" name="creator" required placeholder="例: 山田 健太"></div>'
        '<div><label for="n_file">ファイル（PDF / CSV / XLSX, 最大10MB）</label>'
        '<input id="n_file" type="file" name="file" required accept=".pdf,.csv,.xlsx"></div>'
        "</div>"
        '<div class="actions-row"><button type="submit" class="btn btn-primary">新規登録する</button></div>'
        "</form></div>"
    )

    if updatable_docs:
        update_inner = (
            '<form method="post" action="/upload/version" enctype="multipart/form-data">'
            f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
            '<div class="grid">'
            '<div><label for="u_doc">対象文書（権限のある文書・取り下げ済み自文書のみ）</label>'
            f'<select id="u_doc" name="document_id" required>{doc_opts}</select></div>'
            '<div><label for="u_file">新バージョンファイル（PDF / CSV / XLSX, 最大10MB）</label>'
            '<input id="u_file" type="file" name="file" required accept=".pdf,.csv,.xlsx"></div>'
            "</div>"
            '<div class="actions-row"><button type="submit" class="btn btn-primary">新版を追加する</button></div>'
            "</form>"
        )
    else:
        update_inner = '<p style="color:var(--muted);">新版を追加できる文書がありません。</p>'

    update_card = f'<div class="card"><h2>既存文書への新版追加</h2>{update_inner}</div>'

    if selected_mode == "update":
        body = f"<h1>文書登録・新版追加</h1>{update_card}{new_card}"
    else:
        body = f"<h1>文書登録・新版追加</h1>{new_card}{update_card}"

    return render_layout(
        "文書登録・新版追加",
        body,
        session=session,
        nav_flags=nav_flags,
        message=message,
        error=error,
    )


def render_manage_page(
    session: SessionContext,
    nav_flags: dict[str, bool],
    managed_projects: list[dict[str, Any]],
    all_users: list[dict[str, Any]],
    members_by_project: dict[int, list[dict[str, Any]]],
    message: str | None = None,
    error: str | None = None,
) -> str:
    """Render Case Manager member management page."""
    user_opts = "".join(
        f'<option value="{esc(u["id"])}">{esc(u["display_name"])} ({esc(u["username"])})</option>'
        for u in all_users
    )

    cards = ["<h1>案件メンバー管理（案件管理者）</h1>"]
    for p in managed_projects:
        pid = int(p["id"])
        members = members_by_project.get(pid, [])
        mrows = []
        for m in members:
            revoke_btn = ""
            if m["role"] != "manager":
                revoke_btn = (
                    f'<form method="post" action="/manage/members/revoke" class="inline-form">'
                    f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                    f'<input type="hidden" name="project_id" value="{esc(pid)}">'
                    f'<input type="hidden" name="user_id" value="{esc(m["user_id"])}">'
                    '<button type="submit" class="btn btn-danger btn-sm">権限剥奪</button>'
                    "</form>"
                )
            else:
                revoke_btn = '<span style="color:var(--muted);font-size:0.8rem;">責任者（全体管理で変更）</span>'
            mrows.append(
                "<tr>"
                f'<td>{esc(m["display_name"])} ({esc(m["username"])})</td>'
                f'<td>{esc(m["role"])}</td>'
                f'<td>{esc(m["granted_at"])}</td>'
                f"<td>{revoke_btn}</td>"
                "</tr>"
            )

        cards.append(
            '<div class="card">'
            f'<h2>{esc(p["project_code"])} — {esc(p["client"])} ({esc(p["department"])})</h2>'
            '<div class="table-wrap"><table><thead><tr>'
            "<th>ユーザー</th><th>ロール</th><th>付与日時</th><th>操作</th>"
            f'</tr></thead><tbody>{"".join(mrows)}</tbody></table></div>'
            '<h3 style="font-size:0.95rem;margin:1rem 0 0.5rem;">メンバー追加・ロール変更</h3>'
            '<form method="post" action="/manage/members/grant">'
            f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
            f'<input type="hidden" name="project_id" value="{esc(pid)}">'
            '<div class="grid">'
            f'<div><label>ユーザー</label><select name="user_id" required>{user_opts}</select></div>'
            '<div><label>ロール</label><select name="role" required>'
            '<option value="uploader">uploader（登録・自文書更新/取り下げ）</option>'
            '<option value="viewer">viewer（現行版閲覧のみ）</option>'
            "</select></div>"
            "</div>"
            '<div class="actions-row"><button type="submit" class="btn btn-primary">権限を付与・更新</button></div>'
            "</form></div>"
        )

    return render_layout(
        "案件メンバー管理",
        "".join(cards),
        session=session,
        nav_flags=nav_flags,
        message=message,
        error=error,
    )


def render_admin_page(
    session: SessionContext,
    nav_flags: dict[str, bool],
    projects: list[dict[str, Any]],
    all_users: list[dict[str, Any]],
    message: str | None = None,
    error: str | None = None,
) -> str:
    """Render Global Admin page (project creation and case manager appointment)."""
    user_opts = "".join(
        f'<option value="{esc(u["id"])}">{esc(u["display_name"])} ({esc(u["username"])})</option>'
        for u in all_users if not u["is_global_admin"] and not u["pending"]
    )

    user_card = (
        '<div class="card"><h2>利用者を登録</h2>'
        '<p>登録直後はログインできません。ホスト運用担当が本人確認し、初期パスワードを発行します。</p>'
        '<form method="post" action="/admin/users/create">'
        f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
        '<div class="grid">'
        '<div><label for="u_id">ユーザーID</label>'
        '<input id="u_id" name="username" type="text" autocomplete="off" pattern="[A-Za-z][A-Za-z0-9_.\\-]{2,39}" maxlength="40" required></div>'
        '<div><label for="u_name">表示名</label>'
        '<input id="u_name" name="display_name" type="text" maxlength="80" required></div>'
        '</div><div class="actions-row"><button type="submit" class="btn btn-primary">利用者を登録</button></div>'
        '</form></div>'
    )

    user_rows = []
    for u in all_users:
        if u["is_global_admin"]:
            actions = "全体管理者"
            state = "有効"
        else:
            disabled = u["disabled"]
            state = "停止中" if disabled else ("初期認証待ち" if u["pending"] else "有効")
            hidden = (
                f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                f'<input type="hidden" name="user_id" value="{esc(u["id"])}">'
            )
            action = "enable" if disabled else "disable"
            button = "再開（既存の案件権限に戻す）" if disabled else "利用停止"
            actions = (
                '<form method="post" action="/admin/users/manage" class="actions-row">'
                f'{hidden}<button name="action" value="{action}" class="btn btn-secondary btn-sm">{button}</button>'
                '</form>'
            )
        user_rows.append(f'<tr><td>{esc(u["display_name"])} ({esc(u["username"])})</td><td>{state}</td><td>{actions}</td></tr>')
    users_card = (
        '<div class="card"><h2>利用者一覧</h2><div class="table-wrap"><table>'
        '<thead><tr><th>利用者</th><th>状態</th><th>操作</th></tr></thead><tbody>'
        + "".join(user_rows) + '</tbody></table></div></div>'
    )

    create_card = (
        '<div class="card">'
        "<h2>新規案件作成</h2>"
        '<form method="post" action="/admin/projects/create">'
        f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
        '<div class="grid">'
        '<div><label for="p_code">案件コード（作成後変更不可・一意）</label>'
        '<input id="p_code" type="text" name="project_code" required placeholder="例: PRJ100"></div>'
        '<div><label for="p_client">発注元</label>'
        '<input id="p_client" type="text" name="client" required placeholder="例: 株式会社〇〇"></div>'
        '<div><label for="p_dept">部署</label>'
        '<input id="p_dept" type="text" name="department" required placeholder="例: 情報システム部"></div>'
        '<div><label for="p_rdate">依頼日（任意）</label>'
        '<input id="p_rdate" type="date" name="request_date"></div>'
        "</div>"
        '<div class="actions-row"><button type="submit" class="btn btn-primary">案件を作成</button></div>'
        "</form></div>"
    )

    prows = []
    for p in projects:
        mgr_text = esc(p["manager_display"]) if p["manager_display"] else "未任命"
        prows.append(
            "<tr>"
            f'<td><code>{esc(p["project_code"])}</code></td>'
            f'<td>{esc(p["client"])}</td>'
            f'<td>{esc(p["department"])}</td>'
            f'<td>{esc(p["request_date"] or "-")}</td>'
            f"<td>{mgr_text}</td>"
            "<td>"
            '<form method="post" action="/admin/projects/appoint" class="actions-row" style="margin:0;">'
            f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
            f'<input type="hidden" name="project_id" value="{esc(p["id"])}">'
            f'<select name="user_id" required style="width:auto;min-width:170px;">{user_opts}</select>'
            '<button type="submit" class="btn btn-secondary btn-sm">責任者を任命・交代</button>'
            "</form>"
            "</td>"
            "</tr>"
        )

    list_card = (
        '<div class="card">'
        "<h2>案件一覧と案件管理者（Case Manager）任命</h2>"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>案件コード</th><th>発注元</th><th>部署</th><th>依頼日</th><th>現在の責任者</th><th>任命・交代</th>"
        f'</tr></thead><tbody>{"".join(prows)}</tbody></table></div>'
        "</div>"
    )

    return render_layout(
        "全体管理",
        f"<h1>全体管理</h1>{user_card}{users_card}{create_card}{list_card}",
        session=session,
        nav_flags=nav_flags,
        message=message,
        error=error,
    )


AUDIT_LABELS = {
    "ADMIN_BOOTSTRAP": "全体管理者の初期登録", "USER_CREATE": "利用者を登録",
    "USER_DISABLE": "利用停止", "USER_ENABLE": "利用再開", "PASSWORD_RESET": "初期パスワード再発行",
    "HOST_PASSWORD_ISSUED": "ホストで初期パスワード発行", "INITIAL_PASSWORD_CHANGED": "初期パスワード変更", "PROJECT_CREATE": "案件作成",
    "MANAGER_APPOINT": "案件管理者の任命・交代", "MEMBER_GRANT": "案件権限の付与・変更",
    "MEMBER_REVOKE": "案件権限の剥奪", "DOC_CREATE": "資料登録", "VERSION_UPLOAD": "新版追加",
    "DOC_WITHDRAW": "資料取り下げ", "DOC_METADATA_UPDATE": "資料情報の訂正",
}


def render_audit_page(session: SessionContext, nav: dict[str, bool], scope: str, rows: list[dict[str, Any]]) -> str:
    heading = "全体の管理履歴" if scope == "global" else "案件の操作履歴"
    entries = []
    for row in rows:
        subject = " / ".join(row[key] for key in ("project_code", "doc_code", "generated_filename", "target") if row[key])
        entries.append(
            f'<tr><td>{esc(row["created_at"])}</td><td>{esc(row["actor"])}</td>'
            f'<td>{esc(AUDIT_LABELS.get(row["action"], row["action"]))}</td><td>{esc(subject) or "—"}</td></tr>'
        )
    if not entries:
        entries.append('<tr><td colspan="4">表示できる履歴はありません。</td></tr>')
    body = (
        f'<div class="card"><h1>{heading}</h1><p>最新200件まで表示します。日時はUTCです。</p>'
        '<div class="table-wrap"><table><thead><tr><th>日時</th><th>操作した人</th>'
        '<th>操作</th><th>対象</th></tr></thead><tbody>'
        + "".join(entries) + '</tbody></table></div></div>'
    )
    return render_layout(heading, body, session=session, nav_flags=nav)


def render_error_page(
    status_code: int,
    title: str,
    message: str,
    session: SessionContext | None = None,
    nav_flags: dict[str, bool] | None = None,
) -> str:
    """Render an error page."""
    body = (
        '<div class="card">'
        f"<h1>{int(status_code)} {esc(title)}</h1>"
        f'<div class="alert alert-err">{esc(message)}</div>'
        '<a href="/" class="btn btn-secondary">トップへ戻る</a>'
        "</div>"
    )
    return render_layout(title, body, session=session, nav_flags=nav_flags)
