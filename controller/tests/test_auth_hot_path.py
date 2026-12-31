"""Exercise the authentication request budget with real transactional stores."""

import asyncio
import sqlite3
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from types import SimpleNamespace

import psycopg
import pytest
import test_account_auth_readiness as readiness
from fastapi.testclient import TestClient
from test_account_auth_http import ORIGIN, configured_app, login
from test_account_auth_store import PASSWORD

from c2hunter_controller.app import create_app
from c2hunter_controller.auth_http_audit import HttpAuditWorker
from c2hunter_controller.auth_models import AuthError
from c2hunter_controller.auth_schema import SQL
from c2hunter_controller.auth_store import AuthStore
from c2hunter_controller.config import Settings

pg = readiness.pg


@pytest.fixture(params=["sqlite", "pg"])
def authority(request, tmp_path):
    if request.param == "pg":
        store = AuthStore(database_url=request.getfixturevalue("pg").dsn)
    else:
        store = AuthStore(sqlite_path=tmp_path / "private" / "auth.sqlite3")
        store.initialize()
    store.clock = lambda: 100000.0
    store.bootstrap("admin", PASSWORD)
    admin = store.login("admin", PASSWORD)
    try:
        yield store, admin
    finally:
        store.close()


def test_readers_are_independent_of_auth_writer_and_see_committed_authority(authority, monkeypatch):
    store, admin = authority
    checks = []
    original = store.db._check_schema

    def check(*args, **kwargs):
        checks.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(store.db, "_check_schema", check)
    with ThreadPoolExecutor(2) as executor, store.db.transaction() as writer:
        writer.execute("UPDATE auth_users SET active=0 WHERE id=?", (admin.user.id,))
        checks.clear()
        for read in (
            lambda: store.authenticate(admin.token).user.active,
            lambda: len(store.hmac_key()) == 32,
            lambda: store.list_users(admin.token)["items"][0]["active"],
            lambda: store.get_session_policy(admin.token)["revision"] == 1,
            lambda: store.list_audit(admin.token)["total"] > 0,
            lambda: store.list_sessions(admin.token)["total"] == 1,
            lambda: store.pending_job_links()["items"] == [],
            lambda: store.job_audit_status("analysis", "a" * 32) == "unknown",
        ):
            assert executor.submit(read).result(timeout=2)
        assert not checks
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(admin.token)


def test_dashboard_burst_does_not_repeat_schema_or_key_reads(tmp_path, monkeypatch):
    app, store = configured_app(tmp_path)
    store.clock = lambda: 100000.0
    with TestClient(app, base_url=ORIGIN) as client:
        login(client)
        assert client.get("/api/v1/auth/me").status_code == 200
        statements = []
        execute = SQL.execute

        def counted(sql, statement, parameters=()):
            statements.append(statement)
            return execute(sql, statement, parameters)

        monkeypatch.setattr(SQL, "execute", counted)
        for route in ("analysis-jobs", "auth/me", "analysis-jobs"):
            assert client.get("/api/v1/" + route).status_code == 200
        assert len(statements) == 3
        assert all("FROM auth_sessions" in stmt for stmt in statements)
        assert store.ready()
        assert any("FROM auth_meta" in stmt for stmt in statements)


def test_reuses_connection_but_rolls_back_exception_and_releases_on_close(authority):
    store, admin = authority
    with pytest.raises(RuntimeError, match="abort"):
        with store.db.transaction() as sql:
            conn = sql.connection
            sql.execute("DELETE FROM auth_sessions")
            raise RuntimeError("abort")
    with store.db.transaction() as sql:
        assert sql.connection is conn
    assert store.authenticate(admin.token).user.id == admin.user.id
    store.close()
    with pytest.raises((sqlite3.ProgrammingError, psycopg.OperationalError)):
        conn.execute("SELECT 1")


def test_sqlite_replacement_cannot_reuse_old_session(tmp_path):
    path = tmp_path / "p" / "auth.sqlite3"
    store = AuthStore(sqlite_path=path)
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    admin = store.login("admin", PASSWORD)
    assert store.authenticate(admin.token)
    old_key = store.hmac_key()
    path.rename(path.with_suffix(".old"))
    with closing(sqlite3.connect(path)) as replacement:
        path.chmod(0o600)
        replacement.execute("PRAGMA user_version=1")
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        store.authenticate(admin.token)
    store.initialize()
    assert bool(store.hmac_key() != old_key)
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(admin.token)


def test_metadata_cached_only_after_authorization_and_never_for_issuance(authority, monkeypatch):
    store, admin = authority
    calls = Counter()
    execute = SQL.execute

    def counted(sql, statement, parameters=()):
        if "SELECT value FROM auth_meta" in statement:
            calls["key"] += 1
        if "SELECT revision,idle_timeout_seconds" in statement:
            calls["policy"] += 1
        return execute(sql, statement, parameters)

    monkeypatch.setattr(SQL, "execute", counted)
    store.close()
    for _ in range(3):
        assert len(store.hmac_key()) == 32
        policy = store.get_session_policy(admin.token)
        assert policy["revision"] == 1
        policy["revision"] = 999
    assert calls == {"key": 1, "policy": 1}
    other = AuthStore(sqlite_path=store.sqlite_path, database_url=store.db.dsn, clock=store.clock)
    try:
        other.update_session_policy(
            admin.token,
            expected_revision=1,
            idle_timeout_seconds=900,
            absolute_timeout_seconds=3600,
        )
        assert store.login("admin", PASSWORD).idle_timeout_seconds == 900
        other.logout(admin.token)
        with pytest.raises(AuthError, match="AUTH_REQUIRED"):
            store.get_session_policy(admin.token)
    finally:
        other.close()


@pytest.mark.parametrize("borrowed", [False, True])
def test_lifespan_drains_audit_thread_and_only_its_own_pool(tmp_path, monkeypatch, borrowed):
    path = tmp_path / "p" / "auth.sqlite3"
    config = Settings(
        environment="test",
        account_auth_enabled=True,
        api_auth_required=True,
        auth_database_path=str(path),
        auth_public_origin=ORIGIN,
        ai_analysis_enabled=False,
    )
    app = create_app(config, auth_store=AuthStore(sqlite_path=path) if borrowed else None)
    store = app.state.auth_store
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    original = store.record_event
    writes = []

    def capture(actor, action, target, outcome, **kwargs):
        writes.append((threading.current_thread(), outcome))
        return original(actor, action, target, outcome, **kwargs)

    monkeypatch.setattr(store, "record_event", capture)
    with TestClient(app, base_url=ORIGIN) as client:
        login(client, password=PASSWORD)
        response = client.post(
            "/api/v1/allowlist",
            json={"type": "IP", "value": "192.0.2.8", "description": "fixture"},
        )
        assert response.is_success
        assert [outcome for _, outcome in writes] == ["started", "succeeded"]
        with store.db.transaction(read=True) as sql:
            conn = sql.connection
            count = sql.execute(
                "SELECT count(*) FROM auth_audit WHERE request_id=?",
                (response.headers["x-request-id"],),
            ).fetchone()[0]
            assert count == 2
    if borrowed:
        assert conn.execute("SELECT 1").fetchone()[0] == 1
        store.close()
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    assert len({thread for thread, _ in writes}) == 1
    assert writes[0][0].name.startswith("auth-audit")
    assert not writes[0][0].is_alive()


def test_expired_metadata_is_not_served_on_failure(authority, monkeypatch):
    from c2hunter_controller import auth_cache

    store, admin = authority
    stamp = [0.0]
    monkeypatch.setattr(auth_cache, "monotonic", lambda: stamp[0])
    store.close()
    assert store.request_ready()
    assert len(store.hmac_key()) == 32
    assert store.get_session_policy(admin.token)["revision"] == 1
    with store.db.transaction() as sql:
        sql.execute("DELETE FROM auth_meta WHERE key='hmac_key'")
        sql.execute("DELETE FROM auth_session_policy")
    stamp[0] = 5.0
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        store.hmac_key()
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        store.get_session_policy(admin.token)
    assert not store.request_ready()


def test_audit_saturation_is_closed_and_cancelled_waiter_does_not_lose_event():
    worker = HttpAuditWorker(capacity=1)
    started = threading.Event()
    release = threading.Event()
    committed = []

    def write(label):
        started.set()
        assert release.wait(5)
        committed.append(label)
        return label

    async def exercise():
        worker.activate()
        first = asyncio.create_task(worker.submit(lambda: write("first")))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            second = asyncio.create_task(worker.submit(lambda: write("second")))
            await asyncio.sleep(0)
            second.cancel()
            with pytest.raises(asyncio.CancelledError):
                await second
            with pytest.raises(AuthError, match="SECURITY_UNAVAILABLE"):
                await worker.submit(lambda: write("overflow"))
        finally:
            release.set()
            await asyncio.to_thread(worker.stop)
        assert await first == "first"
        assert committed == ["first", "second"]

    asyncio.run(exercise())


def test_readonly_handles_and_retirement_during_a_lease(authority):
    store, admin = authority
    with pytest.raises(AuthError, match="SECURITY_UNAVAILABLE"):
        with store.db.transaction(read=True) as sql:
            sql.execute("DELETE FROM auth_sessions")
    with store.db.transaction(read=True) as sql:
        first = sql.connection
        store.close()
        assert sql.execute("SELECT id FROM auth_sessions").fetchone()["id"] == admin.session_id
        with store.db.transaction(read=True) as second:
            assert second.connection is not first
    with pytest.raises((sqlite3.ProgrammingError, psycopg.OperationalError)):
        first.execute("SELECT 1")
    assert store.authenticate(admin.token)


def test_audit_combined_filters_keep_zero_boundaries_and_tie_order(authority):
    store, admin = authority
    with store.db.transaction() as sql:
        for index, stamp in enumerate((-1, 0, 0, 1, 2)):
            sql.execute(
                """INSERT INTO auth_audit
                (id,timestamp,actor_id,auth_kind,action,target,outcome,details)
                VALUES(?,?,?,'session','http.operation','auth','succeeded','{}')""",
                (f"{index:032x}", stamp, admin.user.id),
            )
    filters = dict(
        user_id=admin.user.id, action="http.operation", target="auth", outcome="succeeded"
    )
    first = store.list_audit(admin.token, **filters, since=0, until=0, limit=1)
    assert first["total"] == 2 and first["items"][0]["id"] == f"{2:032x}"
    second = store.list_audit(admin.token, **filters, since=0, until=0, limit=1, offset=1)
    assert second["total"] == 2 and second["items"][0]["id"] == f"{1:032x}"
    assert store.list_audit(admin.token, **filters, until=0)["total"] == 3
    assert store.list_audit(admin.token, **filters, since=0)["total"] == 4
    assert store.list_audit(admin.token, **filters, since=1, until=0)["total"] == 0
    for field, mismatch in (
        ("user_id", "0" * 32),
        ("action", "auth.login"),
        ("target", "account"),
        ("outcome", "failed"),
    ):
        page = store.list_audit(admin.token, **{**filters, field: mismatch}, since=0, until=0)
        assert page == {"items": [], "total": 0}


def test_simultaneous_due_touches_share_one_writer_and_recheck_each_session(authority, monkeypatch):
    store, admin = authority
    now = admin.last_seen_at + 5
    store.clock = lambda: now
    readers = threading.Barrier(8)
    original = store.db.transaction
    calls = Counter()
    seen = threading.local()
    lock = threading.Lock()

    @contextmanager
    def observed(**kwargs):
        with original(**kwargs) as sql:
            yield sql
        read = kwargs.get("read", False)
        with lock:
            calls["read" if read else "write"] += 1
        # All callers saw the same due row. Never hold a pool slot at the barrier.
        if read and not getattr(seen, "first", False):
            seen.first = True
            readers.wait(timeout=5)

    monkeypatch.setattr(store.db, "transaction", observed)
    with ThreadPoolExecutor(8) as pool:
        sessions = list(pool.map(store.authenticate, [admin.token] * 8))
    assert all(s.last_seen_at == now and s.session_id == admin.session_id for s in sessions)
    assert calls == {"write": 1, "read": 15}


@pytest.mark.parametrize("outcome", ["revoked", "rollback", "timeout"])
def test_touch_waiters_do_not_reuse_authority_or_pin_connections(authority, monkeypatch, outcome):
    store, admin = authority
    store.clock = lambda: admin.last_seen_at + 6
    entered, waiting, release = threading.Event(), threading.Event(), threading.Event()
    original = store._write_touch

    def hold(*args):
        if entered.is_set():
            return original(*args)
        entered.set()
        assert release.wait(5)
        if outcome == "rollback":
            raise AuthError("SECURITY_UNAVAILABLE")
        return original(*args)

    monkeypatch.setattr(store, "_write_touch", hold)
    with ThreadPoolExecutor(2) as pool:
        leader = pool.submit(store.authenticate, admin.token)
        try:
            assert entered.wait(2)
            event = store._touches[admin.session_id]
            wait = event.wait

            def observe(timeout):
                waiting.set()
                return False if outcome == "timeout" else wait(timeout)

            monkeypatch.setattr(event, "wait", observe)
            follower = pool.submit(store.authenticate, admin.token)
            assert waiting.wait(2)
            with ExitStack() as stack:
                for _ in range(8):
                    stack.enter_context(store.db.transaction(read=True))
            if outcome == "revoked":
                store.logout(admin.token)
        finally:
            release.set()
        if outcome == "revoked":
            for task in (leader, follower):
                with pytest.raises(AuthError, match="AUTH_REQUIRED"):
                    task.result(timeout=2)
        else:
            failed, succeeded = (leader, follower) if outcome == "rollback" else (follower, leader)
            with pytest.raises(AuthError, match="SECURITY_UNAVAILABLE"):
                failed.result(timeout=2)
            assert succeeded.result(timeout=2).last_seen_at == store.clock()
    assert not store._touches


@pytest.mark.parametrize("revoke", [False, True])
def test_parallel_touch_rechecks_authority_and_preserves_newer_time(authority, monkeypatch, revoke):
    store, admin = authority
    original = store.db.transaction
    read = threading.Event()
    resume = threading.Event()
    now = [100010.0]
    store.clock = lambda: now[0]

    @contextmanager
    def pause(**kwargs):
        with original(**kwargs) as sql:
            yield sql
        if kwargs.get("read") and not read.is_set():
            read.set()
            assert resume.wait(5)

    monkeypatch.setattr(store.db, "transaction", pause)
    with ThreadPoolExecutor(1) as executor:
        delayed = executor.submit(store.authenticate, admin.token)
        try:
            assert read.wait(2)
            now[0] += 10
            if revoke:
                store.logout(admin.token)
            else:
                assert store.authenticate(admin.token).last_seen_at == now[0]
        finally:
            resume.set()
        if revoke:
            with pytest.raises(AuthError, match="AUTH_REQUIRED"):
                delayed.result(timeout=2)
        else:
            assert delayed.result(timeout=2).last_seen_at == now[0]


def test_cold_policy_read_rejects_malformed_policy_without_full_schema_probe(tmp_path):
    store = AuthStore(sqlite_path=tmp_path / "p" / "auth.sqlite3")
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    admin = store.login("admin", PASSWORD)
    assert store.sqlite_path is not None
    with closing(sqlite3.connect(store.sqlite_path)) as conn, conn:
        conn.execute("PRAGMA ignore_check_constraints=ON")
        conn.execute("UPDATE auth_session_policy SET idle_timeout_seconds=0")
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        store.get_session_policy(admin.token)


def test_parallel_cold_checks_share_a_single_probe(authority, monkeypatch):
    store, _ = authority
    entered, release = threading.Event(), threading.Event()
    checks = []
    original = store.ready

    def held():
        checks.append(True)
        entered.set()
        assert release.wait(5)
        return original()

    monkeypatch.setattr(store, "ready", held)
    with ThreadPoolExecutor(4) as executor:
        first = executor.submit(store.request_ready)
        try:
            assert entered.wait(2)
            others = [executor.submit(store.request_ready) for _ in range(3)]
        finally:
            release.set()
        assert first.result() and all(task.result() for task in others)
        assert len(checks) == 1


def test_delayed_touch_does_not_resurrect_expired_session(authority, monkeypatch):
    store, admin = authority
    elapsed = [0.0]
    store.clock = lambda: admin.last_seen_at + admin.idle_timeout_seconds - 1 + elapsed[0]
    clock = SimpleNamespace(monotonic=lambda: elapsed[0])
    monkeypatch.setattr("c2hunter_controller.auth_store.time", clock)
    original = store.db.transaction

    @contextmanager
    def pause(**kwargs):
        with original(**kwargs) as sql:
            if not kwargs.get("read"):
                elapsed[0] = 1.0
            yield sql

    monkeypatch.setattr(store.db, "transaction", pause)
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(admin.token)
    assert elapsed[0] == 1
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(admin.token)


@pytest.mark.parametrize("delay", [4.0, 5.0, 8.0])
def test_policy_cache_deadline_includes_database_snapshot_age(pg, monkeypatch, delay):
    from c2hunter_controller import auth_cache

    stamp = [0.0]
    monkeypatch.setattr(auth_cache, "monotonic", lambda: stamp[0])
    reader = AuthStore(database_url=pg.dsn)
    writer = AuthStore(database_url=pg.dsn)
    writer.bootstrap("admin", PASSWORD)
    admin = writer.login("admin", PASSWORD)
    original = reader._session
    observed = []

    def after_snapshot(sql, token, **kwargs):
        session = original(sql, token, **kwargs)
        if not observed:
            saved = writer.update_session_policy(
                admin.token,
                expected_revision=1,
                idle_timeout_seconds=900,
                absolute_timeout_seconds=3600,
            )
            observed.append(saved["revision"])
            stamp[0] = delay
        return session

    monkeypatch.setattr(reader, "_session", after_snapshot)
    # The active read sees its own snapshot. A subsequent request must not
    # inherit a new five-second TTL starting when that old read resumed.
    assert reader.get_session_policy(admin.token)["revision"] == 1
    assert observed == [2]
    stamp[0] = max(delay, 5.0)
    assert reader.get_session_policy(admin.token)["revision"] == 2


@pytest.mark.parametrize("first_exit", [0, 1])
def test_overlapping_lifespans_share_audit_until_final_exit(tmp_path, monkeypatch, first_exit):
    config = Settings(
        environment="test",
        account_auth_enabled=True,
        api_auth_required=True,
        auth_database_path=str(tmp_path / "p" / "auth.sqlite3"),
        auth_public_origin=ORIGIN,
        ai_analysis_enabled=False,
    )
    app = create_app(config)
    store = app.state.auth_store
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    original = store.record_event
    writes = []

    def capture(actor, action, target, outcome, **kwargs):
        writes.append((threading.current_thread(), outcome))
        return original(actor, action, target, outcome, **kwargs)

    monkeypatch.setattr(store, "record_event", capture)
    with ExitStack() as cleanup:
        scopes = [cleanup.enter_context(ExitStack()) for _ in range(2)]
        clients = [scope.enter_context(TestClient(app, base_url=ORIGIN)) for scope in scopes]
        client = clients[1 - first_exit]
        login(client, password=PASSWORD)
        assert client.post("/api/v1/allowlist", json={}).status_code == 422
        thread = writes[0][0]
        with store.db.transaction(read=True) as sql:
            conn = sql.connection
        scopes[first_exit].close()
        assert client.post("/api/v1/allowlist", json={}).status_code == 422
        assert [outcome for _, outcome in writes] == ["started", "failed"] * 2
        assert all(writer is thread for writer, _ in writes)
        assert thread.is_alive() and thread.name.startswith("auth-audit")
        assert conn.execute("SELECT 1").fetchone()[0] == 1
    assert not thread.is_alive()
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
