"""Persistent policy, issuance and explicit migration contracts."""

import importlib
import importlib.util
import sqlite3
from dataclasses import FrozenInstanceError

import pytest
import test_account_auth_store as support

PASSWORD = support.PASSWORD
store = support.store
admin = support.admin


def timeouts(**kwargs):
    assert importlib.util.find_spec("c2hunter_controller.auth_session_policy") is not None
    cls = importlib.import_module("c2hunter_controller.auth_session_policy").SessionTimeouts
    return cls(**kwargs)


def test_timeout_value_defaults_bounds_and_immutability():
    policy = timeouts()
    assert (policy.idle_timeout_seconds, policy.absolute_timeout_seconds) == (1800, 43200)
    with pytest.raises(FrozenInstanceError):
        policy.idle_timeout_seconds = 3600
    assert timeouts(idle_timeout_seconds=900, absolute_timeout_seconds=3600)
    assert timeouts(idle_timeout_seconds=28800, absolute_timeout_seconds=172800)
    assert timeouts(idle_timeout_seconds=3600, absolute_timeout_seconds=3600)


@pytest.mark.parametrize(
    "kwargs",
    [{"idle_timeout_seconds": value} for value in (True, False, 899, 28801, 1800.0, "1800", None)]
    + [
        {"absolute_timeout_seconds": value}
        for value in (True, 3599, 172801, 43200.0, "43200", None)
    ]
    + [{"idle_timeout_seconds": 7200, "absolute_timeout_seconds": 3600}],
)
def test_timeout_value_rejects_invalid_values(kwargs):
    with pytest.raises(ValueError):
        timeouts(**kwargs)


def test_bootstrap_policy_is_persistent_and_closed(store):
    from c2hunter_controller.auth_store import AuthStore

    defaults = timeouts(idle_timeout_seconds=7200, absolute_timeout_seconds=86400)
    configured = AuthStore(sqlite_path=store.sqlite_path, session_policy_defaults=defaults)
    assert not configured.ready()
    assert not configured.sqlite_path.exists()
    configured.initialize()
    configured.bootstrap("admin", PASSWORD)
    admin = configured.login("admin", PASSWORD)
    expected = dict(
        revision=1,
        idle_timeout_seconds=7200,
        absolute_timeout_seconds=86400,
        source="bootstrap",
        applies_to="new_sessions",
    )
    assert configured.get_session_policy(admin.token) == expected
    restarted = AuthStore(sqlite_path=store.sqlite_path)
    restarted.initialize()
    assert restarted.get_session_policy(admin.token) == expected
    with sqlite3.connect(store.sqlite_path) as db:
        assert db.execute("SELECT value FROM auth_meta WHERE key='version'").fetchone() == ("2",)


def save(store, token, **overrides):
    args = dict(expected_revision=1, idle_timeout_seconds=7200, absolute_timeout_seconds=86400)
    args.update(overrides)
    return store.update_session_policy(token, **args)


def test_policy_save_is_cas_audited_and_survives_reinit(store, admin):
    from c2hunter_controller.auth_models import AuthError
    from c2hunter_controller.auth_store import AuthStore

    before = store.get_session_policy(admin.token)
    request_id = "12345678-1234-1234-1234-123456789abc"
    saved = save(store, admin.token, request_id=request_id)
    assert saved == dict(
        revision=2,
        idle_timeout_seconds=7200,
        absolute_timeout_seconds=86400,
        source="saved",
        applies_to="new_sessions",
    )
    events = store.list_audit(admin.token, action="session.policy.update")["items"]
    assert len(events) == 1
    assert events[0]["actor_id"] == admin.user.id
    assert events[0]["request_id"] == request_id
    assert events[0]["details"] == {
        "old_revision": 1,
        "revision": 2,
        "old_idle_timeout_seconds": before["idle_timeout_seconds"],
        "old_absolute_timeout_seconds": before["absolute_timeout_seconds"],
        "idle_timeout_seconds": 7200,
        "absolute_timeout_seconds": 86400,
    }
    with pytest.raises(AuthError, match="SESSION_POLICY_CONFLICT") as error:
        save(store, admin.token)
    assert error.value.status == 409
    restarted = AuthStore(sqlite_path=store.sqlite_path)
    restarted.initialize()
    assert restarted.get_session_policy(admin.token) == saved
    assert restarted.list_audit(admin.token, action="session.policy.update")["total"] == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"expected_revision": True},
        {"expected_revision": 0},
        {"expected_revision": 1.0},
        {"expected_revision": "1"},
        {"expected_revision": 2**63},
        {"idle_timeout_seconds": True},
        {"idle_timeout_seconds": 899},
        {"idle_timeout_seconds": 7200.0},
        {"absolute_timeout_seconds": 172801},
        {"idle_timeout_seconds": 7200, "absolute_timeout_seconds": 3600},
    ],
)
def test_invalid_save_leaves_policy_and_audit_unchanged(store, admin, overrides):
    from c2hunter_controller.auth_models import AuthError

    before = store.get_session_policy(admin.token)
    with pytest.raises(AuthError, match="VALIDATION_ERROR") as error:
        save(store, admin.token, **overrides)
    assert error.value.status == 422
    assert store.get_session_policy(admin.token) == before
    assert store.list_audit(admin.token, action="session.policy.update")["total"] == 0


def test_policy_update_audit_failure_rolls_back(store, admin):
    from c2hunter_controller.auth_models import AuthError

    before = store.get_session_policy(admin.token)
    with sqlite3.connect(store.sqlite_path) as db:
        db.execute(
            "CREATE TRIGGER deny_audit BEFORE INSERT ON auth_audit BEGIN "
            "SELECT RAISE(ABORT,'denied'); END"
        )
    with pytest.raises(AuthError, match="SECURITY_UNAVAILABLE"):
        save(store, admin.token)
    assert store.get_session_policy(admin.token) == before


@pytest.mark.parametrize("fault", ["missing", "extra", "bool", "order", "revision"])
def test_policy_audit_details_are_closed_and_consistent(store, admin, fault):
    from c2hunter_controller.auth_models import AuthError

    details = dict(
        old_revision=1,
        revision=2,
        old_idle_timeout_seconds=1800,
        old_absolute_timeout_seconds=43200,
        idle_timeout_seconds=7200,
        absolute_timeout_seconds=86400,
    )
    if fault == "missing":
        details.pop("old_revision")
    elif fault == "extra":
        details["unexpected"] = 10
    elif fault == "bool":
        details["revision"] = True
    elif fault == "order":
        details["absolute_timeout_seconds"] = 3600
    else:
        details["revision"] = 1
    with pytest.raises(AuthError, match="INVALID_AUDIT"):
        store.record_event(
            admin.actor,
            "session.policy.update",
            "/admin/session-policy",
            "succeeded",
            details=details,
        )


@pytest.mark.parametrize("role", ["VIEWER", "ANALYST", "ADMIN"])
def test_policy_methods_require_live_named_admin_without_forced_password(store, admin, role):
    from c2hunter_controller.auth_models import AuthError
    from c2hunter_controller.security import Role

    user = store.create_user(admin.token, "member", PASSWORD, Role[role])
    member = store.login("member", PASSWORD)
    for operation in (store.get_session_policy, save):
        args = (member.token,) if operation == store.get_session_policy else (store, member.token)
        with pytest.raises(AuthError, match="PASSWORD_CHANGE_REQUIRED"):
            operation(*args)
    store.change_password(member.token, PASSWORD, PASSWORD + " new")
    member = store.login("member", PASSWORD + " new")
    if role != "ADMIN":
        with pytest.raises(AuthError, match="INSUFFICIENT_ROLE"):
            store.get_session_policy(member.token)
        with pytest.raises(AuthError, match="INSUFFICIENT_ROLE"):
            save(store, member.token)
    store.revoke_user_sessions(admin.token, user.id)
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        save(store, member.token)


def test_concurrent_policy_cas_has_one_winner(store, admin):
    from concurrent.futures import ThreadPoolExecutor

    from c2hunter_controller.auth_models import AuthError

    def update(idle):
        try:
            return save(store, admin.token, idle_timeout_seconds=idle)["revision"]
        except AuthError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(update, [3600, 7200]))
    assert results.count(2) == 1
    assert results.count("SESSION_POLICY_CONFLICT") == 1
    assert store.list_audit(admin.token, action="session.policy.update")["total"] == 1


def test_new_login_snapshots_policy_and_touch_metadata_uses_one_clock(store):
    from c2hunter_controller.auth_models import AuthError

    now = [100000.0]
    store.clock = lambda: now[0]
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    old = store.login("admin", PASSWORD)
    save(store, old.token, idle_timeout_seconds=900, absolute_timeout_seconds=3600)
    login = store.login("admin", PASSWORD)
    assert login.timeout_metadata() == dict(
        idle_timeout_seconds=900,
        absolute_timeout_seconds=3600,
        idle_expires_at=100900.0,
        expires_at=103600.0,
    )
    assert old.timeout_metadata()["idle_timeout_seconds"] == 1800
    now[0] += 899
    calls = []

    def clock():
        calls.append(True)
        return now[0]

    store.clock = clock
    touched = store.authenticate(login.token)
    assert len(calls) == 1
    assert touched.last_seen_at == now[0]
    assert touched.timeout_metadata()["idle_expires_at"] == now[0] + 900
    calls.clear()
    listed = store.list_sessions(login.token)
    assert len(calls) == 1
    row = next(item for item in listed["items"] if item["current"])
    assert row == dict(
        id=login.session_id,
        created_at=100000.0,
        last_seen_at=now[0],
        expires_at=103600.0,
        idle_timeout_seconds=900,
        absolute_timeout_seconds=3600,
        idle_expires_at=now[0] + 900,
        current=True,
    )
    for _ in range(3):
        now[0] += 899
        store.authenticate(login.token)
    assert store.authenticate(login.token).timeout_metadata()["idle_expires_at"] > login.expires_at
    now[0] = login.expires_at
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(login.token)


def test_policy_widen_restart_cannot_revive_idle_session_listing_or_cleanup(store):
    from c2hunter_controller.auth_models import AuthError
    from c2hunter_controller.auth_store import AuthStore

    now = [100000.0]
    store.clock = lambda: now[0]
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    expired = store.login("admin", PASSWORD)
    current = store.login("admin", PASSWORD)
    now[0] += 1799
    store.authenticate(current.token)
    now[0] += 1
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(expired.token)
    save(store, current.token)
    restarted = AuthStore(
        sqlite_path=store.sqlite_path,
        clock=store.clock,
        session_policy_defaults=timeouts(idle_timeout_seconds=28800),
    )
    restarted.initialize()
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        restarted.authenticate(expired.token)
    assert restarted.list_sessions(current.token)["total"] == 1
    fresh = restarted.login("admin", PASSWORD)
    assert fresh.expires_at == now[0] + 86400
    assert fresh.idle_timeout_seconds == 7200
    with sqlite3.connect(store.sqlite_path) as db:
        assert (
            db.execute("SELECT id FROM auth_sessions WHERE id=?", (expired.session_id,)).fetchone()
            is None
        )
    now[0] += 1800
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        restarted.authenticate(current.token)
    assert restarted.authenticate(fresh.token).idle_timeout_seconds == 7200


def test_shorter_policy_does_not_expire_or_cleanup_existing_wide_sessions(store):
    from c2hunter_controller.auth_models import AuthError

    now = [100000.0]
    store.clock = lambda: now[0]
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    admin = store.login("admin", PASSWORD)
    save(store, admin.token)
    wide = store.login("admin", PASSWORD)
    save(
        store,
        wide.token,
        expected_revision=2,
        idle_timeout_seconds=900,
        absolute_timeout_seconds=3600,
    )
    now[0] += 2000
    narrow = store.login("admin", PASSWORD)
    listed = store.list_sessions(wide.token)
    assert {row["id"] for row in listed["items"]} == {wide.session_id, narrow.session_id}
    assert store.authenticate(wide.token).expires_at == wide.expires_at
    now[0] += 900
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        store.authenticate(narrow.token)
    with sqlite3.connect(store.sqlite_path) as db:
        assert db.execute(
            "SELECT last_seen_at FROM auth_sessions WHERE id=?", (narrow.session_id,)
        ).fetchone() == (narrow.last_seen_at,)
    assert store.list_sessions(wide.token)["total"] == 1


def test_login_result_positional_compatibility_and_default_metadata():
    from c2hunter_controller.auth_models import LoginResult, SafeUser
    from c2hunter_controller.security import Role

    result = LoginResult(
        SafeUser("id", "name", Role.ADMIN, True, False), "session", 100, 200, 43300, "token"
    )
    assert result.token == "token"
    assert result.timeout_metadata() == dict(
        idle_timeout_seconds=1800,
        absolute_timeout_seconds=43200,
        idle_expires_at=2000,
        expires_at=43300,
    )


def legacy_fixture(store):
    """Create a disposable v1 database with representative persistent authority."""
    from uuid import uuid4

    now = [100000.0]
    store.clock = lambda: now[0]
    store.initialize()
    store.bootstrap("admin", PASSWORD)
    login = store.login("admin", PASSWORD)
    store.reserve_job("analysis", "a" * 32, login.actor, str(uuid4()), "b" * 32)
    with sqlite3.connect(store.sqlite_path) as db:
        db.execute("ALTER TABLE auth_sessions DROP COLUMN idle_timeout_seconds")
        db.execute("DROP TABLE auth_session_policy")
        db.execute("UPDATE auth_meta SET value='1' WHERE key='version'")
        snapshot = {
            table: db.execute(f"SELECT * FROM {table}").fetchall()
            for table in (
                "auth_users",
                "auth_sessions",
                "auth_job_links",
                "auth_audit",
                "auth_throttle",
                "auth_meta",
            )
        }
    return login, now, snapshot


def test_explicit_v1_migration_preserves_authority_and_session_deadlines(store):
    from c2hunter_controller.auth_models import AuthError
    from c2hunter_controller.auth_store import AuthStore

    login, now, before = legacy_fixture(store)
    upgrader = AuthStore(
        sqlite_path=store.sqlite_path,
        clock=store.clock,
        session_policy_defaults=timeouts(idle_timeout_seconds=7200, absolute_timeout_seconds=86400),
    )
    assert not upgrader.ready()
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        upgrader.authenticate(login.token)
    with sqlite3.connect(store.sqlite_path) as db:
        assert db.execute("SELECT value FROM auth_meta WHERE key='version'").fetchone() == ("1",)
    upgrader.initialize()
    assert upgrader.ready()
    with sqlite3.connect(store.sqlite_path) as db:
        for table in ("auth_users", "auth_job_links", "auth_throttle"):
            assert db.execute(f"SELECT * FROM {table}").fetchall() == before[table]
        assert db.execute("SELECT * FROM auth_sessions").fetchall() == [
            (*before["auth_sessions"][0], 1800)
        ]
        assert set(before["auth_audit"]) < set(db.execute("SELECT * FROM auth_audit").fetchall())
        assert (
            db.execute("SELECT value FROM auth_meta WHERE key='hmac_key'").fetchone()[0]
            == dict(before["auth_meta"])["hmac_key"]
        )
    assert upgrader.get_session_policy(login.token)["idle_timeout_seconds"] == 7200
    original = upgrader.authenticate(login.token)
    assert original.expires_at == login.expires_at
    assert original.idle_timeout_seconds == 1800
    upgrader.initialize()
    now[0] += 1800
    with pytest.raises(AuthError, match="AUTH_REQUIRED"):
        upgrader.authenticate(login.token)
    fresh = upgrader.login("admin", PASSWORD)
    assert fresh.idle_timeout_seconds == 7200
    assert fresh.expires_at == now[0] + 86400


def test_v1_migration_audit_failure_rolls_back_ddl_version_and_backfill(store):
    from c2hunter_controller.auth_models import AuthError

    _, _, before = legacy_fixture(store)
    with sqlite3.connect(store.sqlite_path) as db:
        db.execute(
            "CREATE TRIGGER deny_audit BEFORE INSERT ON auth_audit BEGIN "
            "SELECT RAISE(ABORT,'denied'); END"
        )
    with pytest.raises(AuthError, match="SECURITY_UNAVAILABLE"):
        store.initialize()
    with sqlite3.connect(store.sqlite_path) as db:
        for table, rows in before.items():
            assert db.execute(f"SELECT * FROM {table}").fetchall() == rows
        assert (
            db.execute("SELECT name FROM sqlite_master WHERE name='auth_session_policy'").fetchone()
            is None
        )
        db.execute("DROP TRIGGER deny_audit")
    store.initialize()
    assert store.ready()


@pytest.mark.parametrize("version", ["1", "2"])
@pytest.mark.parametrize(
    "fault", ["missing-version", "key", "users", "session-column", "audit-column"]
)
def test_initialize_rejects_malformed_existing_schema_without_repair(store, version, fault):
    from c2hunter_controller.auth_models import AuthError

    if version == "1":
        legacy_fixture(store)
    else:
        store.initialize()
    with sqlite3.connect(store.sqlite_path) as db:
        db.execute(
            {
                "missing-version": "DELETE FROM auth_meta WHERE key='version'",
                "key": "UPDATE auth_meta SET value='broken' WHERE key='hmac_key'",
                "users": "DROP TABLE auth_users",
                "session-column": "ALTER TABLE auth_sessions RENAME COLUMN expires_at TO missing",
                "audit-column": "ALTER TABLE auth_audit RENAME COLUMN details TO missing",
            }[fault]
        )
        before = list(db.iterdump())
    assert not store.ready()
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        store.initialize()
    with sqlite3.connect(store.sqlite_path) as db:
        assert list(db.iterdump()) == before


@pytest.mark.parametrize(
    "fault",
    ["missing-table", "missing-row", "bad-source", "bad-idle", "float-revision", "extra-row"],
)
def test_runtime_rejects_corrupt_policy_without_repair(store, fault):
    from c2hunter_controller.auth_models import AuthError

    store.initialize()
    with sqlite3.connect(store.sqlite_path) as db:
        db.execute("PRAGMA ignore_check_constraints=ON")
        db.execute(
            {
                "missing-table": "DROP TABLE auth_session_policy",
                "missing-row": "DELETE FROM auth_session_policy",
                "bad-source": "UPDATE auth_session_policy SET source='other'",
                "bad-idle": "UPDATE auth_session_policy SET idle_timeout_seconds=0",
                "float-revision": "UPDATE auth_session_policy SET revision=1.5",
                "extra-row": "INSERT INTO auth_session_policy VALUES (2,1,1800,43200,'bootstrap')",
            }[fault]
        )
        before = list(db.iterdump())
    assert not store.ready()
    with pytest.raises(AuthError, match="ACCOUNT_SETUP_REQUIRED"):
        store.bootstrap("admin", PASSWORD)
    with sqlite3.connect(store.sqlite_path) as db:
        assert list(db.iterdump()) == before
