"""The same signature contract against all three real repository implementations."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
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
