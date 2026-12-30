"""Independently versioned, explicit auth schema; never imported by core migrations."""

from __future__ import annotations

import os
import secrets
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

from .auth_connections import AuthConnections, Identity
from .auth_models import AuthError
from .auth_session_policy import SessionTimeouts

VERSION = "2"
POLICY_DDL = """CREATE TABLE auth_session_policy (
    id INTEGER PRIMARY KEY CHECK (id=1), revision BIGINT NOT NULL CHECK (revision>=1),
    idle_timeout_seconds INTEGER NOT NULL CHECK (idle_timeout_seconds BETWEEN 900 AND 28800),
    absolute_timeout_seconds INTEGER NOT NULL
        CHECK (absolute_timeout_seconds BETWEEN 3600 AND 172800),
    source TEXT NOT NULL CHECK (source IN ('bootstrap','saved')),
    CHECK (idle_timeout_seconds<=absolute_timeout_seconds))"""
DDL = (
    "CREATE TABLE IF NOT EXISTS auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS auth_users (
        id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
        active INTEGER NOT NULL, must_change_password INTEGER NOT NULL,
        password_hash TEXT NOT NULL, generation INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS auth_audit (
        id TEXT PRIMARY KEY, timestamp DOUBLE PRECISION NOT NULL, actor_id TEXT,
        actor_name TEXT, actor_role TEXT, auth_kind TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT NOT NULL, outcome TEXT NOT NULL, request_id TEXT, source_ip TEXT,
        status INTEGER, job_id TEXT, details TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS auth_audit_order ON auth_audit(timestamp DESC,id DESC)",
    """CREATE TABLE IF NOT EXISTS auth_sessions (
        id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, user_id TEXT NOT NULL,
        generation INTEGER NOT NULL, created_at DOUBLE PRECISION NOT NULL,
        last_seen_at DOUBLE PRECISION NOT NULL, expires_at DOUBLE PRECISION NOT NULL,
        idle_timeout_seconds INTEGER NOT NULL CHECK (idle_timeout_seconds BETWEEN 900 AND 28800),
        FOREIGN KEY(user_id) REFERENCES auth_users(id))""",
    "CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions(user_id)",
    """CREATE TABLE IF NOT EXISTS auth_job_links (
        id TEXT PRIMARY KEY, family TEXT NOT NULL, resource_id TEXT NOT NULL,
        actor_id TEXT, actor_name TEXT, actor_role TEXT, auth_kind TEXT NOT NULL,
        request_id TEXT NOT NULL, intent_id TEXT NOT NULL, terminal_status TEXT, event_id TEXT,
        UNIQUE(family,resource_id), FOREIGN KEY(event_id) REFERENCES auth_audit(id))""",
    "CREATE INDEX IF NOT EXISTS auth_job_pending ON auth_job_links(event_id,id)",
    "CREATE INDEX IF NOT EXISTS auth_job_intent ON auth_job_links(intent_id)",
    """CREATE INDEX IF NOT EXISTS auth_audit_http_terminal
        ON auth_audit(request_id,action,target,timestamp)""",
    """CREATE TABLE IF NOT EXISTS auth_throttle (
        key TEXT PRIMARY KEY, entries TEXT NOT NULL, updated_at DOUBLE PRECISION NOT NULL)""",
    POLICY_DDL.replace("CREATE TABLE", "CREATE TABLE IF NOT EXISTS", 1),
)


READINESS_QUERIES = (
    "SELECT id,username,role,active,must_change_password,password_hash,generation "
    "FROM auth_users LIMIT 0",
    """SELECT id,timestamp,actor_id,actor_name,actor_role,auth_kind,action,target,outcome,
        request_id,source_ip,status,job_id,details FROM auth_audit LIMIT 0""",
    """SELECT id,digest,user_id,generation,created_at,last_seen_at,expires_at,idle_timeout_seconds
        FROM auth_sessions LIMIT 0""",
    "SELECT key,entries,updated_at FROM auth_throttle LIMIT 0",
    """SELECT id,family,resource_id,actor_id,actor_name,actor_role,auth_kind,request_id,
        intent_id,terminal_status,event_id FROM auth_job_links LIMIT 0""",
)


# Runtime DML only: initialization is explicit and needs separate DDL/meta rights.
# SELECT/schema access is already exercised by transaction's shape/key queries.
# One bounded catalog observation; each privilege is conjunctive (a comma-list
# passed to has_table_privilege would instead mean ANY listed privilege).
# Column grants are sufficient when they cover the actual INSERT/UPDATE targets.
POSTGRES_WRITE_READINESS = """
    SELECT current_setting('transaction_read_only') = 'off' AND bool_and(
        has_table_privilege(relation, privilege) OR (
            columns IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM unnest(string_to_array(columns, ',')) AS required(column_name)
                WHERE NOT has_column_privilege(relation, column_name, privilege)
            )
        )
    ) AS ready
    FROM (VALUES
        ('auth_users', 'INSERT',
         'id,username,role,active,must_change_password,password_hash,generation'),
        ('auth_users', 'UPDATE', 'role,active,must_change_password,password_hash,generation'),
        ('auth_sessions', 'INSERT',
         'id,digest,user_id,generation,created_at,last_seen_at,expires_at,idle_timeout_seconds'),
        ('auth_sessions', 'UPDATE', 'last_seen_at'),
        ('auth_sessions', 'DELETE', NULL),
        ('auth_audit', 'INSERT',
         'id,timestamp,actor_id,actor_name,actor_role,auth_kind,action,target,outcome,'
         'request_id,source_ip,status,job_id,details'),
        ('auth_throttle', 'INSERT', 'key,entries,updated_at'),
        ('auth_throttle', 'UPDATE', 'entries,updated_at'),
        ('auth_throttle', 'DELETE', NULL),
        ('auth_job_links', 'INSERT',
         'id,family,resource_id,actor_id,actor_name,actor_role,auth_kind,request_id,intent_id'),
        ('auth_job_links', 'UPDATE', 'terminal_status,event_id'),
        ('auth_session_policy', 'UPDATE',
         'revision,idle_timeout_seconds,absolute_timeout_seconds,source')
    ) AS required(relation, privilege, columns)
"""


class SQL:
    def __init__(self, connection: Any, postgres: bool) -> None:
        self.connection = connection
        self.postgres = postgres

    def execute(self, statement: str, parameters: tuple[Any, ...] = ()) -> Any:
        return self.connection.execute(
            statement.replace("?", "%s") if self.postgres else statement, parameters
        )

    def session_policy(self, *, allow_empty: bool = False) -> dict[str, Any]:
        rows = self.execute(
            """SELECT revision,idle_timeout_seconds,absolute_timeout_seconds,source,id
            FROM auth_session_policy LIMIT 2"""
        ).fetchall()
        if not rows and allow_empty:
            return {}
        if len(rows) != 1:
            raise AuthError("ACCOUNT_SETUP_REQUIRED")
        policy = dict(rows[0])
        if (
            policy.pop("id") != 1
            or type(policy["revision"]) is not int
            or not 1 <= policy["revision"] < 2**63
            or policy["source"] not in ("bootstrap", "saved")
        ):
            raise AuthError("ACCOUNT_SETUP_REQUIRED")
        try:
            SessionTimeouts(policy["idle_timeout_seconds"], policy["absolute_timeout_seconds"])
        except (TypeError, ValueError):
            raise AuthError("ACCOUNT_SETUP_REQUIRED") from None
        return policy


class Database:
    def __init__(
        self, *, sqlite_path: Path | str | None = None, database_url: str | None = None
    ) -> None:
        if (sqlite_path is None) == (database_url is None):
            raise ValueError("Choose exactly one persistent auth backend")
        if database_url is not None and not database_url.startswith(
            ("postgresql://", "postgres://")
        ):
            raise ValueError("Auth database URL must be PostgreSQL")
        self.path = Path(sqlite_path).absolute() if sqlite_path is not None else None
        self.dsn = database_url
        self.pool = AuthConnections()

    def _private_path(self, create: bool) -> Path:
        path = self.path
        if path is None:
            raise AuthError("ACCOUNT_SETUP_REQUIRED")
        for part in [path, *path.parents]:
            if part.is_symlink():
                raise AuthError("ACCOUNT_SETUP_REQUIRED")
        if create and not path.parent.exists():
            path.parent.mkdir(mode=0o700, parents=True)
        parent = path.parent.stat()
        if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise AuthError("ACCOUNT_SETUP_REQUIRED")
        if create:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise AuthError("ACCOUNT_SETUP_REQUIRED")
        return path

    def identity(self, initialize: bool = False) -> Identity:
        if self.path is None:
            return None
        try:
            path = self._private_path(initialize)
            if any(
                path.with_name(path.name + ext).is_symlink() for ext in ("-journal", "-wal", "-shm")
            ):
                raise AuthError("ACCOUNT_SETUP_REQUIRED")
            info = path.lstat()
            return info.st_dev, info.st_ino
        except FileNotFoundError:
            raise AuthError("ACCOUNT_SETUP_REQUIRED") from None
        except OSError:
            raise AuthError("SECURITY_UNAVAILABLE") from None

    def _connect(self) -> Any:
        if self.dsn is not None:
            return psycopg.connect(self.dsn, connect_timeout=5, row_factory=dict_row)
        path = self._private_path(False)
        connection = sqlite3.connect(
            path.as_uri() + "?mode=rw", uri=True, timeout=5, check_same_thread=False
        )
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def _begin(sql: SQL, *, read: bool, probe: bool) -> None:
        if sql.postgres:
            setup = "SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '10s'"
            if read:
                setup += "; SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
            sql.connection.execute(setup, prepare=False)
            if not read and not probe:
                sql.connection.execute("SELECT pg_advisory_xact_lock(1127375189, 1)")
        else:
            sql.connection.execute("PRAGMA foreign_keys=ON")
            sql.connection.execute("PRAGMA query_only=ON" if read else "PRAGMA query_only=OFF")
            sql.connection.execute("BEGIN" if read or probe else "BEGIN IMMEDIATE")

    def _verify_identity(self, identity: Identity) -> None:
        if identity is not None and identity != self.identity():
            self.pool.close()
            raise AuthError("ACCOUNT_SETUP_REQUIRED")

    @contextmanager
    def transaction(
        self, *, initialize: bool = False, read: bool = False, probe: bool = False
    ) -> Iterator[SQL]:
        """Readers never queue behind the writer fence. Probes observe real write privileges."""
        if sum((initialize, read, probe)) > 1:
            raise ValueError("incompatible auth transaction modes")
        try:
            identity = self.identity(initialize)
            with self.pool.lease(identity, self._connect) as connection:
                self._verify_identity(identity)
                sql = SQL(connection, self.dsn is not None)
                self._begin(sql, read=read, probe=probe)
                if not initialize and not read:
                    self._check_schema(sql)
                yield sql
        except (FileNotFoundError, psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn):
            raise AuthError("ACCOUNT_SETUP_REQUIRED") from None
        except (OSError, sqlite3.Error, psycopg.Error) as exc:
            if read and getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_ERROR:
                raise AuthError("ACCOUNT_SETUP_REQUIRED") from None
            raise AuthError("SECURITY_UNAVAILABLE") from None

    @staticmethod
    def _check_schema(
        sql: SQL, *, migrating: bool = False, allow_empty_policy: bool = False
    ) -> str:
        """Read-only shape/key/policy validation, before any initializer DDL."""
        try:
            meta = {
                row["key"]: row["value"]
                for row in sql.execute(
                    "SELECT key,value FROM auth_meta WHERE key IN ('version','hmac_key')"
                ).fetchall()
            }
            version = meta.get("version")
            if version not in (("1", VERSION) if migrating else (VERSION,)):
                raise AuthError("ACCOUNT_SETUP_REQUIRED")
            key = meta.get("hmac_key")
            if not isinstance(key, str) or len(key) != 64 or len(bytes.fromhex(key)) != 32:
                raise ValueError
            for query in READINESS_QUERIES:
                sql.execute(query.replace(",idle_timeout_seconds", "") if version == "1" else query)
            if version == VERSION:
                sql.session_policy(allow_empty=allow_empty_policy)
            return str(version)
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode != sqlite3.SQLITE_ERROR:
                raise
            raise AuthError("ACCOUNT_SETUP_REQUIRED") from None
        except (
            ValueError,
            TypeError,
            psycopg.errors.UndefinedTable,
            psycopg.errors.UndefinedColumn,
        ):
            raise AuthError("ACCOUNT_SETUP_REQUIRED") from None

    def initialize(self, sql: SQL) -> bool:
        if sql.postgres:
            existing = sql.execute(
                """SELECT table_name AS name FROM information_schema.tables
                WHERE table_schema=current_schema() AND left(table_name,5)='auth_'"""
            ).fetchall()
        else:
            existing = sql.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'auth_*'"
            ).fetchall()
        if existing:
            version = self._check_schema(sql, migrating=True, allow_empty_policy=True)
            # Explicit init also provisions maintenance indexes on valid existing
            # schemas. Runtime readiness must remain read-only, as before v2.
            for statement in DDL:
                if statement.startswith("CREATE INDEX"):
                    sql.execute(statement)
            if version == VERSION:
                return False
            # Only this explicit initializer upgrades v1. ALTER/backfill, singleton
            # seeding, version and the caller's audit all share the enclosing transaction.
            if any(row["name"] == "auth_session_policy" for row in existing):
                raise AuthError("ACCOUNT_SETUP_REQUIRED")
            sql.execute(
                """ALTER TABLE auth_sessions ADD COLUMN idle_timeout_seconds
                INTEGER NOT NULL DEFAULT 1800 CHECK (idle_timeout_seconds BETWEEN 900 AND 28800)"""
            )
            sql.execute(POLICY_DDL)
            sql.execute("UPDATE auth_meta SET value=? WHERE key='version'", (VERSION,))
        else:
            for statement in DDL:
                sql.execute(statement)
            sql.execute("INSERT INTO auth_meta(key,value) VALUES (?,?)", ("version", VERSION))
            sql.execute(
                "INSERT INTO auth_meta(key,value) VALUES (?,?)", ("hmac_key", secrets.token_hex(32))
            )
        return True
