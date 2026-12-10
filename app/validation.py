"""Input, multipart/form-data, and file-content validation helpers."""

from __future__ import annotations

import csv
import datetime
import io
import os
import re
import zipfile
from dataclasses import dataclass

from app.config import ALLOWED_EXTENSIONS, MAX_FILE_BYTES

PROJECT_CODE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,19}$")


@dataclass
class UploadedFile:
    """Represents an uploaded file from a multipart/form-data request."""

    field_name: str
    filename: str
    content: bytes


def escape_like(value: str) -> str:
    """Escape SQLite LIKE wildcards using backslash as escape char."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def validate_project_code(raw: str) -> str:
    """Validate and normalize project code (uppercase alphanumeric, _, -)."""
    code = raw.strip().upper()
    if not PROJECT_CODE_RE.match(code):
        raise ValueError("案件コードは2〜20文字の半角英数字・ハイフン・アンダースコアで入力してください。")
    return code


def validate_optional_date(raw: str) -> str | None:
    """Validate optional YYYY-MM-DD date string."""
    val = raw.strip()
    if not val:
        return None
    try:
        datetime.date.fromisoformat(val)
    except ValueError as exc:
        raise ValueError("日付は YYYY-MM-DD 形式で入力してください。") from exc
    return val


def validate_non_empty(raw: str, label: str, max_len: int = 200) -> str:
    """Validate required text input."""
    val = raw.strip()
    if not val:
        raise ValueError(f"{label}を入力してください。")
    if len(val) > max_len:
        raise ValueError(f"{label}は{max_len}文字以内で入力してください。")
    return val


def sanitize_filename(raw_name: str) -> str:
    """Extract base filename without directory traversal components."""
    # Handle both POSIX and Windows separators regardless of server OS
    cleaned = raw_name.replace("\\", "/").split("/")[-1].strip()
    cleaned = os.path.basename(cleaned)
    return cleaned or "upload"


def validate_uploaded_file(filename: str, data: bytes) -> tuple[str, str, str]:
    """Validate extension, size, and magic/structure for PDF, CSV, XLSX.

    Returns (safe_original_filename, ext, mime_type).
    Raises ValueError with a Japanese message on validation failure.
    """
    safe_name = sanitize_filename(filename)
    if "." not in safe_name:
        raise ValueError("拡張子のないファイルはアップロードできません（PDF / CSV / XLSX のみ）。")

    ext = safe_name.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("許可されていないファイル形式です。PDF / CSV / XLSX のみアップロード可能です。")

    if not data:
        raise ValueError("空のファイルはアップロードできません。")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"ファイルサイズが上限（{MAX_FILE_BYTES // (1024 * 1024)}MB）を超えています。")

    if ext == "pdf":
        if not data.startswith(b"%PDF-"):
            raise ValueError("PDFファイルとして認識できません（ヘッダ不正）。")
    elif ext == "xlsx":
        if not data.startswith(b"PK\x03\x04"):
            raise ValueError("XLSXファイルとして認識できません（ZIPヘッダ不正）。")
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = set(zf.namelist())
                if "[Content_Types].xml" not in names:
                    raise ValueError("XLSXファイルとして認識できません（必須XML欠落）。")
        except zipfile.BadZipFile as exc:
            raise ValueError("破損したXLSXファイルです。") from exc
    elif ext == "csv":
        if b"\x00" in data:
            raise ValueError("CSVファイルに不正なバイナリデータが含まれています。")
        decoded: str | None = None
        for enc in ("utf-8-sig", "utf-8", "cp932"):
            try:
                decoded = data.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if decoded is None:
            raise ValueError("CSVファイルの文字コードを判別できません（UTF-8 / Shift_JIS のみ対応）。")
        if not decoded.strip():
            raise ValueError("CSVファイルの内容が空です。")
        try:
            rows = list(csv.reader(io.StringIO(decoded)))
        except csv.Error as exc:
            raise ValueError("CSVの構文が不正です。") from exc
        if not rows:
            raise ValueError("CSVに行データがありません。")

    return safe_name, ext, ALLOWED_EXTENSIONS[ext]


def _extract_boundary(content_type: str) -> bytes | None:
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("boundary="):
            val = part[9:].strip()
            if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                val = val[1:-1]
            if val:
                return val.encode("latin-1")
    return None


def _parse_content_disposition(header_val: str) -> tuple[str | None, str | None]:
    name: str | None = None
    filename: str | None = None
    for item in header_val.split(";"):
        item = item.strip()
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            v = v[1:-1]
        if k == "name":
            name = v
        elif k == "filename":
            filename = v
    return name, filename


def parse_multipart_form_data(
    content_type: str, body: bytes
) -> tuple[dict[str, list[str]], dict[str, list[UploadedFile]]]:
    """Parse multipart/form-data body without deprecated stdlib cgi module."""
    boundary = _extract_boundary(content_type)
    if boundary is None:
        raise ValueError("multipart boundary が不正です。")

    delimiter = b"--" + boundary
    chunks = body.split(delimiter)
    if len(chunks) < 2:
        raise ValueError("multipart データが不正です。")

    fields: dict[str, list[str]] = {}
    files: dict[str, list[UploadedFile]] = {}

    for chunk in chunks[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]

        sep_idx = chunk.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = chunk.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue

        raw_headers = chunk[:sep_idx].decode("utf-8", errors="replace")
        payload = chunk[sep_idx + sep_len :]

        disp_val = None
        for line in raw_headers.splitlines():
            if ":" in line:
                hk, hv = line.split(":", 1)
                if hk.strip().lower() == "content-disposition":
                    disp_val = hv.strip()
                    break
        if disp_val is None:
            continue

        field_name, filename = _parse_content_disposition(disp_val)
        if not field_name:
            continue

        if filename is not None:
            files.setdefault(field_name, []).append(
                UploadedFile(
                    field_name=field_name,
                    filename=sanitize_filename(filename) if filename else "",
                    content=payload,
                )
            )
        else:
            fields.setdefault(field_name, []).append(payload.decode("utf-8", errors="replace"))

    return fields, files
