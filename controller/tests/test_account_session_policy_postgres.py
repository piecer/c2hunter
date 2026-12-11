"""Real PostgreSQL policy contracts; only an explicitly owned disposable DSN."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import psycopg
import pytest
import test_account_auth_readiness as readiness
from psycopg import sql
from test_account_auth_store import PASSWORD
from test_account_session_policy import (
    test_new_login_snapshots_policy_and_touch_metadata_uses_one_clock as check_snapshots,
)

from c2hunter_controller.auth_models import AuthError
from c2hunter_controller.auth_session_policy import SessionTimeouts
from c2hunter_controller.auth_store import AuthStore

pg = readiness.pg
POLICY_COLUMNS = ("revision", "idle_timeout_seconds", "absolute_timeout_seconds", "source")


@pytest.fixture
def store(pg):
    return AuthStore(database_url=pg.dsn, clock=lambda: 100000.0)


@pytest.fixture
def admin(store):
    store.bootstrap("admin", PASSWORD)
    return store.login("admin", PASSWORD)


def save(store, token, **overrides):
    values = dict(expected_revision=1, idle_timeout_seconds=7200, absolute_timeout_seconds=86400)
    values.update(overrides)
    return store.update_session_policy(token, **values)


def snapshot(pg):
    with psycopg.connect(pg.dsn) as db:
        return {
            table: db.execute(
                sql.SQL("SELECT * FROM {} ORDER BY 1").format(sql.Identifier(table))
            ).fetchall()
            for table in (
                "auth_meta",
                "auth_users",
                "auth_sessions",
                "auth_audit",
                "auth_job_links",
                "auth_throttle",
            )
        }


def legacy(pg, store, admin):
    store.reserve_job("analysis", "a" * 32, admin.actor, str(uuid4()), "b" * 32)
    pg.execute("ALTER TABLE auth_sessions DROP COLUMN idle_timeout_seconds")
    pg.execute("DROP TABLE auth_session_policy")
    pg.execute("UPDATE auth_meta SET value='1' WHERE key='version'")
    return snapshot(pg)


def deny_audit(pg, action):
    pg.execute(
        "CREATE FUNCTION deny_policy_audit() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'owned test audit failure'; END $$"
    )
    pg.execute(
        sql.SQL(
            "CREATE TRIGGER deny_policy_audit BEFORE INSERT ON auth_audit "
            "FOR EACH ROW WHEN (NEW.action={}) EXECUTE FUNCTION deny_policy_audit()"
        ).format(sql.Literal(action))
    )


def test_v1_migration_preserves_authority_deadlines_and_bootstrap_policy(pg, store, admin):
    before = legacy(pg, store, admin)
    upgrader = AuthStore(
        database_url=pg.dsn,
        clock=store.clock,
        session_policy_defaults=SessionTimeouts(7200, 86400),
    )
    assert not upgrader.ready()
    with pytest.raises(AuthError, match="^ACCOUNT_SETUP_REQUIRED$"):
        upgrader.authenticate(admin.token)
    assert snapshot(pg) == before
    upgrader.initialize()
    assert upgrader.ready()
    after = snapshot(pg)
    for table in ("auth_users", "auth_job_links", "auth_throttle"):
        assert after[table] == before[table]
    assert after["auth_sessions"] == [(*before["auth_sessions"][0], 1800)]
    assert set(before["auth_audit"]) < set(after["auth_audit"])
    assert dict(after["auth_meta"])["version"] == "2"
    assert bool(dict(after["auth_meta"])["hmac_key"] == dict(before["auth_meta"])["hmac_key"])
    expected = dict(
        revision=1,
        idle_timeout_seconds=7200,
        absolute_timeout_seconds=86400,
        source="bootstrap",
        applies_to="new_sessions",
    )
    assert upgrader.get_session_policy(admin.token) == expected
    original = upgrader.authenticate(admin.token)
    assert (original.expires_at, original.idle_timeout_seconds) == (admin.expires_at, 1800)
    restarted = AuthStore(database_url=pg.dsn, clock=store.clock)
    restarted.initialize()
    assert restarted.get_session_policy(admin.token) == expected
    assert snapshot(pg) == after
    fresh = restarted.login("admin", PASSWORD)
    assert (fresh.idle_timeout_seconds, fresh.expires_at) == (7200, 186400.0)


def test_v1_migration_audit_failure_rolls_back_ddl_and_data(pg, store, admin):
    before = legacy(pg, store, admin)
    deny_audit(pg, "schema.init")
    with pytest.raises(AuthError, match="^SECURITY_UNAVAILABLE$"):
        store.initialize()
    assert snapshot(pg) == before
    with psycopg.connect(pg.dsn) as db:
        assert db.execute("SELECT to_regclass('auth_session_policy')").fetchone() == (None,)
    pg.execute("DROP TRIGGER deny_policy_audit ON auth_audit")
    store.initialize()
    assert store.ready()


def test_saved_policy_survives_new_store_and_initializer(pg, store, admin):
    saved = save(store, admin.token)
    assert saved == dict(
        revision=2,
        idle_timeout_seconds=7200,
        absolute_timeout_seconds=86400,
        source="saved",
        applies_to="new_sessions",
    )
    restarted = AuthStore(
        database_url=pg.dsn, clock=store.clock, session_policy_defaults=SessionTimeouts(900, 3600)
    )
    restarted.initialize()
    assert restarted.get_session_policy(admin.token) == saved
    assert restarted.list_audit(admin.token, action="session.policy.update")["total"] == 1


def test_concurrent_connections_have_one_cas_winner(pg, store, admin):
    barrier = Barrier(2)

    def update(idle):
        writer = AuthStore(database_url=pg.dsn, clock=store.clock)
        barrier.wait(timeout=10)
        try:
            return save(writer, admin.token, idle_timeout_seconds=idle)
        except AuthError as error:
            return error.code, error.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(update, [3600, 7200]))
    winners = [result for result in results if isinstance(result, dict)]
    assert len(winners) == 1
    assert results.count(("SESSION_POLICY_CONFLICT", 409)) == 1
    assert winners[0]["revision"] == 2
    assert store.get_session_policy(admin.token) == winners[0]
    events = store.list_audit(admin.token, action="session.policy.update")["items"]
    assert len(events) == 1
    assert events[0]["details"]["idle_timeout_seconds"] == winners[0]["idle_timeout_seconds"]


def test_policy_audit_failure_rolls_back_revision_and_values(pg, store, admin):
    before = store.get_session_policy(admin.token)
    rows = snapshot(pg)
    deny_audit(pg, "session.policy.update")
    with pytest.raises(AuthError, match="^SECURITY_UNAVAILABLE$"):
        save(store, admin.token)
    assert store.get_session_policy(admin.token) == before
    assert snapshot(pg) == rows
    pg.execute("DROP TRIGGER deny_policy_audit ON auth_audit")
    assert save(store, admin.token)["revision"] == 2


def test_session_snapshot_touch_listing_and_absolute_expiry(store):
    check_snapshots(store)


def test_policy_widen_and_restart_cannot_resurrect_idle_session(pg, store, admin):
    now = [100000.0]
    store.clock = lambda: now[0]
    current = store.login("admin", PASSWORD)
    now[0] += 1799
    store.authenticate(current.token)
    now[0] += 1
    with pytest.raises(AuthError, match="^AUTH_REQUIRED$"):
        store.authenticate(admin.token)
    save(store, current.token)
    restarted = AuthStore(
        database_url=pg.dsn,
        clock=store.clock,
        session_policy_defaults=SessionTimeouts(28800, 172800),
    )
    restarted.initialize()
    with pytest.raises(AuthError, match="^AUTH_REQUIRED$"):
        restarted.authenticate(admin.token)
    assert restarted.list_sessions(current.token)["total"] == 1
    fresh = restarted.login("admin", PASSWORD)
    assert (fresh.idle_timeout_seconds, fresh.expires_at) == (7200, now[0] + 86400)
    with psycopg.connect(pg.dsn) as db:
        assert (
            db.execute("SELECT id FROM auth_sessions WHERE id=%s", (admin.session_id,)).fetchone()
            is None
        )
    now[0] += 1800
    with pytest.raises(AuthError, match="^AUTH_REQUIRED$"):
        restarted.authenticate(current.token)
    assert restarted.authenticate(fresh.token).idle_timeout_seconds == 7200


def grant_policy_runtime(pg):
    pg.grant_runtime(columns=True)
    pg.execute(sql.SQL("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
    pg.execute(
        sql.SQL("GRANT INSERT (idle_timeout_seconds) ON auth_sessions TO {}").format(
            sql.Identifier(pg.role)
        )
    )
    pg.execute(
        sql.SQL("GRANT UPDATE ({}) ON auth_session_policy TO {}").format(
            sql.SQL(",").join(map(sql.Identifier, POLICY_COLUMNS)), sql.Identifier(pg.role)
        )
    )


def test_column_only_runtime_can_issue_and_update_without_migration_rights(pg, store, admin):
    grant_policy_runtime(pg)
    runtime = AuthStore(database_url=pg.role_dsn(), clock=store.clock)
    with psycopg.connect(pg.role_dsn()) as db:
        assert db.execute(
            "SELECT has_table_privilege('auth_meta','UPDATE'), "
            "has_table_privilege('auth_audit','DELETE'), "
            "has_table_privilege('auth_session_policy','INSERT'), "
            "has_table_privilege('auth_session_policy','DELETE'), "
            "has_schema_privilege('public','CREATE')"
        ).fetchone() == (False, False, False, False, False)
    assert runtime.ready()
    assert save(runtime, admin.token)["revision"] == 2
    login = runtime.login("admin", PASSWORD)
    assert runtime.authenticate(login.token).idle_timeout_seconds == 7200


@pytest.mark.parametrize(
    "table,privilege,column",
    [
        ("auth_sessions", "INSERT", "idle_timeout_seconds"),
        *(("auth_session_policy", "UPDATE", column) for column in POLICY_COLUMNS),
    ],
)
def test_new_runtime_column_privileges_are_readiness_requirements(
    pg, store, admin, table, privilege, column
):
    grant_policy_runtime(pg)
    runtime = AuthStore(database_url=pg.role_dsn(), clock=store.clock)
    assert runtime.ready()
    pg.execute(
        sql.SQL("REVOKE {} ({}) ON {} FROM {}").format(
            sql.SQL(privilege),
            sql.Identifier(column),
            sql.Identifier(table),
            sql.Identifier(pg.role),
        )
    )
    with psycopg.connect(pg.role_dsn()) as db:
        assert db.execute(
            "SELECT has_column_privilege(%s,%s,%s)", (table, column, privilege)
        ).fetchone() == (False,)
    ready = runtime.ready()
    with pytest.raises(AuthError, match="^SECURITY_UNAVAILABLE$"):
        if table == "auth_sessions":
            runtime.login("admin", PASSWORD)
        else:
            save(runtime, admin.token)
    assert store.get_session_policy(admin.token)["revision"] == 1
    assert ready is False


def test_policy_read_permission_is_required_without_repair(pg, store):
    grant_policy_runtime(pg)
    before = snapshot(pg)
    pg.execute(
        sql.SQL("REVOKE SELECT ON auth_session_policy FROM {}").format(sql.Identifier(pg.role))
    )
    runtime = AuthStore(database_url=pg.role_dsn(), clock=store.clock)
    assert runtime.ready() is False
    assert snapshot(pg) == before
