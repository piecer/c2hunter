"""Shared behavior and intentional differences across the three repository backends."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import SQLiteRepository


def signature():
    return {"id": "shared", "name": "test", "created_at": "2026-01-01", "enabled": True}


def test_signature_round_trip(adapter):
    item = signature()
    assert adapter.save_payload_signature(item) == item
    adapter.save_allowlist({"id": "shared"})
    adapter.save_job({"id": "job", "payload_signatures": [item]})
    assert adapter.get_payload_signature("shared") == item
    assert adapter.list_payload_signatures() == [item]
    assert adapter.delete_payload_signature("shared") is True
    assert adapter.get_payload_signature("shared") is None
    assert adapter.delete_payload_signature("shared") is False
    assert adapter.list_payload_signatures() == []
    assert adapter.list_allowlist() == [{"id": "shared"}]
    assert adapter.get_job("job")["payload_signatures"] == [item]


def test_signature_delete_http(adapter):
    adapter.save_payload_signature(signature())
    client = TestClient(create_app(Settings(environment="test"), adapter))
    deleted = client.delete("/api/v1/payload-signatures/shared")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "signature_id": "shared"}
    missing = client.delete("/api/v1/payload-signatures/shared")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SIGNATURE_NOT_FOUND"


def test_sensor_replacement_and_group_isolation(adapter):
    assert adapter.get_sensor("shared") is None
    assert adapter.list_sensors() == adapter.list_groups() == []
    group = {"id": "shared", "name": "group"}
    assert adapter.create_group(group) == group
    original = {"sensor_id": "shared", "name": "first", "tags": ["old"]}
    assert adapter.upsert_sensor(original) == original
    original["tags"].clear()
    assert adapter.get_sensor("shared")["tags"] == ["old"]
    replacement = {"sensor_id": "shared", "name": "second"}
    assert adapter.upsert_sensor(replacement) == replacement
    with pytest.raises(KeyError, match="sensor_id"):
        adapter.upsert_sensor({"id": "shared"})
    assert adapter.get_sensor("shared") == replacement
    assert adapter.list_sensors() == [replacement]
    assert adapter.list_groups() == [group]


def test_integration_settings_conflict_and_reuse(adapter):
    first = {"version": 1, "options": {"enabled": True}}
    second = {"version": 2, "options": {"enabled": False}}
    assert adapter.get_integration_settings() is None
    assert adapter.save_integration_settings(first, expected_version=1) == (None, "CONFLICT")
    assert adapter.get_integration_settings() is None
    assert adapter.save_integration_settings(first, expected_version=0) == (first, "OK")
    current, outcome = adapter.save_integration_settings(second, expected_version=0)
    assert (current, outcome) == (first, "CONFLICT")
    current["options"].clear()
    assert adapter.get_integration_settings() == first
    assert adapter.save_integration_settings(second, expected_version=1) == (second, "OK")
    assert adapter.get_integration_settings() == second


def test_flow_label_order_and_reassignment(adapter):
    assert adapter.list_flow_labels() == []
    late = {"id": "z", "job_id": "one", "created_at": "2026-01-02"}
    tied = {**late, "id": "a"}
    early = {**late, "id": "b", "created_at": "2026-01-01"}
    for label in (late, tied, early):
        assert adapter.save_flow_label(label) == label
    # A stable date sort retains the backend's existing order on ties.
    same_date = [tied, late] if isinstance(adapter, PostgresRepository) else [late, tied]
    assert adapter.list_flow_labels() == [early, *same_date]
    assert adapter.list_flow_labels("one") == [early, *same_date]
    assert adapter.list_flow_labels("two") == []
    moved = {**early, "job_id": "two"}
    assert adapter.save_flow_label(moved) == moved
    with pytest.raises(KeyError, match="id"):
        adapter.save_flow_label({"job_id": "two"})
    assert adapter.list_flow_labels("one") == same_date
    assert adapter.list_flow_labels("two") == [moved]
    assert adapter.list_flow_labels() == [moved, *same_date]


def test_allowlist_replacement_and_delete(adapter):
    assert adapter.list_allowlist() == []
    assert adapter.delete_allowlist("shared") is False
    item = {"id": "shared", "description": "old", "enabled": False}
    replacement = {"id": "shared", "description": "new"}
    assert adapter.save_allowlist(item) == item
    assert adapter.list_allowlist() == [item]
    assert adapter.save_allowlist(replacement) == replacement
    with pytest.raises(KeyError, match="id"):
        adapter.save_allowlist({})
    assert adapter.list_allowlist() == [replacement]
    assert adapter.delete_allowlist("shared") is True
    assert adapter.list_allowlist() == []
    assert adapter.delete_allowlist("shared") is False


def test_sqlite_delete_rollback_and_reuse(tmp_path):
    path = tmp_path / "signature.db"
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(signature())
        repo.connection.execute(
            "CREATE TEMP TRIGGER reject_delete AFTER DELETE ON objects "
            "BEGIN SELECT RAISE(ABORT, 'delete fault'); END"
        )
        with pytest.raises(sqlite3.IntegrityError, match="delete fault"):
            repo.delete_payload_signature("shared")
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as other:
            query = "SELECT id FROM objects WHERE kind='payload_signature'"
            assert other.execute(query).fetchall() == [("shared",)]
            assert not repo.connection.in_transaction
            repo.connection.execute("DROP TRIGGER reject_delete")
            assert repo.delete_payload_signature("shared") is True
            assert other.execute(query).fetchall() == []


@pytest.mark.parametrize("failure", [False, True])
def test_sqlite_delete_borrows_an_active_transaction(tmp_path, failure):
    path = tmp_path / "borrowed.db"
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(signature())
        db = repo.connection
        db.execute("BEGIN")
        db.execute("CREATE TABLE private_work (n INTEGER)")
        if failure:
            db.execute(
                "CREATE TEMP TRIGGER reject_delete BEFORE DELETE ON objects "
                "BEGIN SELECT RAISE(ABORT, 'rejected'); END"
            )
            with pytest.raises(sqlite3.IntegrityError, match="rejected"):
                repo.delete_payload_signature("shared")
        else:
            assert repo.delete_payload_signature("shared") is True
        assert db.in_transaction
        assert db.execute("SELECT COUNT(*) FROM private_work").fetchone()[0] == 0
        db.rollback()
        assert repo.get_payload_signature("shared") == signature()


def _reject_signature_update(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TEMP TRIGGER reject_update AFTER UPDATE ON objects "
        "WHEN NEW.kind='payload_signature' AND NEW.id='a' "
        "BEGIN SELECT RAISE(ABORT, 'update fault'); END"
    )


def _stored_signatures(db: sqlite3.Connection) -> dict[str, dict[str, object]]:
    rows = db.execute("SELECT id,data FROM objects WHERE kind='payload_signature'")
    return {key: json.loads(data) for key, data in rows}


def _fail_signature_patch(
    client: TestClient, db: sqlite3.Connection, reader: sqlite3.Connection, fault: str
) -> None:
    if fault == "update-abort":
        _reject_signature_update(db)
    else:
        db.execute("PRAGMA busy_timeout=0")
        reader.execute("BEGIN")
        assert set(_stored_signatures(reader)) == {"a", "b"}  # Hold a shared lock through COMMIT.

    statements: list[str] = []
    db.set_trace_callback(statements.append)
    try:
        response = client.patch("/api/v1/payload-signatures/a", json={"name": "edited"})
    finally:
        db.set_trace_callback(None)
        reader.rollback()
    assert response.status_code == 500
    assert any(sql.startswith("INSERT INTO objects") for sql in statements)
    assert ("COMMIT" in statements) == (fault == "commit-busy")


@pytest.mark.parametrize("fault", ["update-abort", "commit-busy"])
def test_sqlite_signature_delete_after_failed_patch(tmp_path: Path, fault: str) -> None:
    path = tmp_path / "patch.db"
    original = {"id": "a", "name": "original", "created_at": "2026-01-01"}
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(original)
        repo.save_payload_signature({**original, "id": "b"})
        app = create_app(Settings(environment="test"), repo)
        client = TestClient(app, raise_server_exceptions=False)
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0)) as reader:
            _fail_signature_patch(client, repo.connection, reader, fault)
            active_after_patch = repo.connection.in_transaction
            deleted = client.delete("/api/v1/payload-signatures/b")
            assert deleted.status_code == 200
            assert deleted.json() == {"deleted": True, "signature_id": "b"}
            assert _stored_signatures(reader) == {"a": original}
            assert not active_after_patch
            assert not repo.connection.in_transaction
    with closing(SQLiteRepository(path)) as reopened:
        assert reopened.get_payload_signature("a") == original
        assert reopened.get_payload_signature("b") is None


@pytest.mark.parametrize("failure", [False, True])
def test_sqlite_signature_save_borrows_an_active_transaction(tmp_path: Path, failure: bool) -> None:
    path = tmp_path / "borrowed-save.db"
    original = {"id": "a", "name": "original"}
    updated = {**original, "name": "edited"}
    other = {**original, "id": "b"}
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(original)
        repo.save_payload_signature(other)
        db = repo.connection
        db.execute("BEGIN")
        db.execute("DELETE FROM objects WHERE kind='payload_signature' AND id='b'")
        if failure:
            _reject_signature_update(db)
            with pytest.raises(sqlite3.IntegrityError, match="update fault"):
                repo.save_payload_signature(updated)
        else:
            assert repo.save_payload_signature(updated) == updated
        assert db.in_transaction
        assert _stored_signatures(db) == {"a": original if failure else updated}
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:
            assert _stored_signatures(reader) == {"a": original, "b": other}
        db.rollback()
        assert _stored_signatures(db) == {"a": original, "b": other}
