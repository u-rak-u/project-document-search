"""Configuration constants for the document search MVP."""

import os

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docsearch.db",
)

# 10 MiB max upload size (including multipart overhead: 11 MiB)
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_REQUEST_BYTES = 11 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    "pdf": "application/pdf",
    "csv": "text/csv; charset=utf-8",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

SESSION_COOKIE_NAME = "docsearch_sid"
SESSION_TTL_SECONDS = 8 * 60 * 60  # 8 hours

PASSWORD_ITERATIONS = 200_000
