"""HTTP server entrypoint and CLI."""

from __future__ import annotations

import argparse
import getpass
import sqlite3

from app.accounts import create_account, issue_initial_password

from app.config import DEFAULT_DB_PATH, DEFAULT_HOST, DEFAULT_PORT
from app.db import get_connection, init_db, seed_demo
from app.recovery import copy_snapshot
from app.handlers import DocSearchHTTPServer, DocSearchHandler


def create_server(
    db_path: str = DEFAULT_DB_PATH,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    seed: bool = False,
) -> DocSearchHTTPServer:
    """Initialize SQLite schema (optionally seeding demo data) and create HTTP server."""
    conn = get_connection(db_path)
    try:
        init_db(conn)
        if seed:
            seed_demo(conn)
    finally:
        conn.close()
    return DocSearchHTTPServer((host, port), DocSearchHandler, db_path)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="社内文書検索 MVP サーバー")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default: 8000)")
    parser.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite database file path")
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="Explicitly seed synthetic demo accounts, projects, and sample documents",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init-admin", metavar="USER_ID", help="Create the first global admin, then exit")
    mode.add_argument("--issue-initial-password", metavar="USER_ID", help="Host-only enrollment or recovery for an ordinary account")
    mode.add_argument("--backup-to", metavar="NEW_DB", help="Back up --db to a new file; sessions are excluded")
    mode.add_argument("--restore-from", metavar="BACKUP_DB", help="Restore to --db; destination must not exist")
    parser.add_argument("--display-name", help="Display name for --init-admin")
    args = parser.parse_args(argv)
    if args.backup_to or args.restore_from:
        if args.seed_demo or args.display_name is not None:
            parser.error("Backup/restore cannot be used with --seed-demo or --display-name")
        source, target = (args.db, args.backup_to) if args.backup_to else (args.restore_from, args.db)
        try:
            copy_snapshot(source, target)
        except (ValueError, OSError, sqlite3.Error) as exc:
            parser.error(str(exc))
        print(f"Verified snapshot written: {target}")
        return 0
    if args.display_name is not None and not args.init_admin:
        parser.error("--display-name requires --init-admin")
    if args.init_admin or args.issue_initial_password:
        if args.seed_demo:
            parser.error("Account operations and --seed-demo cannot be used together")
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            parser.error("Passwords do not match")
        conn = get_connection(args.db)
        try:
            init_db(conn)
            if args.init_admin:
                create_account(conn, args.init_admin, args.display_name or args.init_admin, password)
            else:
                issue_initial_password(conn, args.issue_initial_password, password)
        except ValueError as exc:
            parser.error(str(exc))
        finally:
            conn.close()
        print("Global administrator created." if args.init_admin else "Initial password issued.")
        return 0


    server = create_server(args.db, args.host, args.port, seed=args.seed_demo)
    actual_host, actual_port = server.server_address[:2]
    print(f"Listening on http://{actual_host}:{actual_port} (db={args.db}, seed_demo={args.seed_demo})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
