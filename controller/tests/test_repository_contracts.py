"""Shared behavior and intentional differences across the three repository backends."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401

from c2hunter_controller import historical_ai
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.historical_ai_builder import build_historical_target_snapshot
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from tests.historical_ai_fixtures import rule
from tests.test_historical_ai_storage import prepared as prepare_historical_ai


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


def ai_run():
    return {
        "id": "run",
        "analysis_job_id": "job",
        "idempotency_key": "request",
        "created_at": "2026-01-01T00:00:00+00:00",
        "status": "QUEUED",
    }


@pytest.fixture
def ai_reader(adapter):
    worker = adapter.for_background_worker()
    if isinstance(adapter, MemoryRepository):
        assert worker is adapter
        yield adapter
    else:
        with closing(worker):
            assert worker.connection is not adapter.connection
            yield worker


def test_ai_run_replay_and_terminal_winner(adapter, ai_reader):
    # Keep one required ID per backend and reuse the request key across jobs.
    for status in ("COMPLETED", "FAILED", "CANCELLED"):
        job_id = f"job-{status}"
        run_id = f"run-{status}"
        run = {**ai_run(), "id": run_id, "analysis_job_id": job_id}
        adapter.save_job({"id": job_id, "status": "COMPLETED"})
        assert ai_reader.get_ai_run(run_id) is None
        assert ai_reader.get_ai_run_by_request(job_id, "request") is None
        assert ai_reader.list_ai_runs(job_id) == []
        with pytest.raises(ValueError, match="^historical admission requires atomic owner$"):
            adapter.create_ai_run({**run, "baseline_mode": "historical"})
        assert adapter.create_ai_run(run) == (run, True)
        assert ai_reader.get_ai_run(run_id) == run
        assert ai_reader.get_ai_run_by_request("other", "request") is None
        assert ai_reader.get_ai_run_by_request(job_id, "other") is None
        winner = {**run, "status": status}
        assert adapter.save_ai_run(winner) == winner
        assert ai_reader.get_ai_run(run_id) == winner
        replay, created = adapter.create_ai_run({**run, "id": "loser"})
        assert created is False and replay == winner
        replay.clear()
        assert ai_reader.get_ai_run("loser") is None
        late = "FAILED" if status == "COMPLETED" else "COMPLETED"
        assert adapter.save_ai_run({**run, "status": late}) == winner
        assert ai_reader.get_ai_run_by_request(job_id, "request") == winner
        assert ai_reader.list_ai_runs(job_id) == [winner]
        assert ai_reader.list_ai_runs("other") == []


def test_ai_descendant_duplicate_policies(adapter, ai_reader):
    run = ai_run()
    adapter.save_job({"id": "job", "status": "COMPLETED"})
    assert adapter.create_ai_run(run) == (run, True)
    stamp = run["created_at"]
    assessment = {"id": "a", "ai_run_id": "run", "created_at": stamp, "score": 80}
    assert ai_reader.get_ai_assessment("a") is None
    assert ai_reader.list_ai_assessments("run") == []
    assert adapter.save_ai_assessment(assessment) == assessment
    assert ai_reader.get_ai_assessment("a") == assessment
    changed = {**assessment, "score": 10}
    # PostgreSQL returns the proposal even though the first insert wins.
    expected = changed if isinstance(adapter, PostgresRepository) else assessment
    assert adapter.save_ai_assessment(changed) == expected
    assert ai_reader.get_ai_assessment("a") == assessment
    assert ai_reader.list_ai_assessments("run") == [assessment]
    assert ai_reader.list_ai_assessments("other") == []

    child = {"assessment_id": "a", "created_at": stamp}
    artifact = {**child, "id": "report", "artifact_type": "report", "body": "first"}
    assert ai_reader.get_ai_artifact("report") is None
    assert ai_reader.list_ai_artifacts("a") == []
    assert adapter.save_ai_artifact(artifact) == artifact
    assert ai_reader.get_ai_artifact("report") == artifact
    revised = {**artifact, "body": "revised"}
    assert adapter.save_ai_artifact(revised) == revised
    assert ai_reader.get_ai_artifact("report") == revised
    assert ai_reader.list_ai_artifacts("a") == [revised]
    assert ai_reader.list_ai_artifacts("other") == []

    feedback = {**child, "id": "review", "comment": "first"}
    assert ai_reader.list_ai_feedback("a") == []
    assert adapter.save_ai_feedback(feedback) == feedback
    assert ai_reader.list_ai_feedback("a") == [feedback]
    duplicate = {**feedback, "comment": "second"}
    # Both SQL adapters return the ignored proposal; memory returns the stored row.
    expected = feedback if isinstance(adapter, MemoryRepository) else duplicate
    assert adapter.save_ai_feedback(duplicate) == expected
    assert ai_reader.list_ai_feedback("a") == [feedback]
    assert ai_reader.list_ai_feedback("other") == []


def historical_request(adapter):
    template, inputs, _ = prepare_historical_ai(adapter)
    reference = template.payload.baseline_reference
    assert reference is not None
    # Bind the persisted projection: JSONB need not preserve input key order.
    target = adapter.read_historical_source(
        template.analysis_job_id,
        purpose="COMPARISON",
        scope=inputs["scope"].config,
        quality_review=reference.quality_review,
    )
    assert len(target.candidates) == 1
    raw = template.to_mapping()
    raw["payload"]["baseline_reference"]["target_source_binding_sha256"] = (
        target.source_binding_sha256
    )
    payload = historical_ai.FrozenAIAnalysisRunCreate.model_validate(raw["payload"])
    raw["request_fingerprint"] = historical_ai.request_fingerprint(
        template.analysis_job_id, template.actor, payload
    )
    return historical_ai.HistoricalAdmissionRequest.model_validate(raw)


def test_historical_ai_admission_replays_snapshot(adapter):
    request = historical_request(adapter)
    job_id = request.analysis_job_id
    adapter.save_candidates(job_id, [rule(score=79)])
    with pytest.raises(historical_ai.HistoricalAIError, match="^BASELINE_SOURCE_CHANGED$"):
        adapter.admit_historical_ai_run(request, build_historical_target_snapshot)
    assert adapter.get_ai_run(request.run_id) is None
    assert adapter.get_ai_run_by_request(job_id, request.payload.idempotency_key) is None
    adapter.save_candidates(job_id, [rule()])
    run, created = adapter.admit_historical_ai_run(request, build_historical_target_snapshot)
    assert created is True
    assert run["id"] == request.run_id
    assert run["baseline_mode"] == "historical"
    assert run["_historical_admission"]["snapshot_canonical_json"]
    assert adapter.get_ai_run(run["id"]) == run
    adapter.save_candidates(job_id, [rule(score=70)])
    assert adapter.get_candidates(job_id)[0]["score"] == 70
    replay, created = adapter.admit_historical_ai_run(
        request, lambda *_: pytest.fail("rebuilt historical replay")
    )
    assert created is False and replay == run
    replay["_historical_admission"].clear()
    assert adapter.get_ai_run_by_request(job_id, request.payload.idempotency_key) == run
    assert adapter.list_ai_runs(job_id) == [run]


def audit_rows(adapter):
    if isinstance(adapter, MemoryRepository):
        return [(e["kind"], e["object_id"], e["data"]) for e in adapter.audit_events]
    query = "SELECT kind,object_id,data FROM audit_events ORDER BY sequence"
    if isinstance(adapter, SQLiteRepository):
        uri = adapter.local_runtime_database_path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as reader:
            return [(k, oid, json.loads(data)) for k, oid, data in reader.execute(query)]
    import psycopg

    with psycopg.connect(adapter.database_url, autocommit=True) as reader:
        return reader.execute(query).fetchall()


def test_explicit_audit_appends_detached_events(adapter):
    assert audit_rows(adapter) == []
    data = {"changes": ["first"]}
    event = ("review", "item", {"changes": ["first"]})
    assert adapter.append_audit_event("review", "item", data) is None
    data["changes"].clear()
    assert audit_rows(adapter) == [event]
    adapter.append_audit_event("review", "item", {"changes": ["first"]})
    adapter.append_audit_event("publish", "other", {})
    assert audit_rows(adapter) == [event, event, ("publish", "other", {})]


@pytest.mark.parametrize("adapter", ["postgres"], indirect=True)
def test_postgres_pcap_cleanup_claims_only_unreferenced_objects(adapter):
    import psycopg

    now = datetime(2026, 8, 24, tzinfo=UTC)
    cutoff = now - timedelta(seconds=60)
    with psycopg.connect(adapter.database_url, autocommit=True) as control:
        control.execute(
            "INSERT INTO pcap_export_jobs (export_id,principal_scope,request_fingerprint,"
            "coalesce_fingerprint,parent_job_id,source_job_id,source_generation,status,"
            "attempt,lease_token,queued_at,data) VALUES "
            "('live','user','a','a','job','src','v','RUNNING',1,'current',%s,'{}'),"
            "('done','user','b','b','job','src','v','COMPLETED',1,NULL,%s,%s)",
            (cutoff, cutoff, json.dumps({"object_key": "published"})),
        )
        control.execute(
            "INSERT INTO pcap_capture_source_versions (source_kind,source_id,object_key,"
            "source_version_id,source_size_bytes,source_sha256,updated_at) "
            "VALUES ('PCAP_UPLOAD','src','capture','v',1,%s,%s)",
            ("a" * 64, now),
        )
        # Protected rows sort first, so filtering after LIMIT would lose eligible work.
        for key, state, created, lease in [
            ("active", "UPLOADING", cutoff, "current"),
            ("capture", "DELETING", cutoff, None),
            ("fresh", "UPLOADING", now, "old"),
            ("published", "READY", cutoff, None),
            ("ready", "READY", now, None),
            ("stale", "UPLOADING", cutoff, "old"),
        ]:
            data = {
                "object_key": key,
                "state": state,
                "created_at": created.isoformat(),
                "export_id": "live",
                "attempt": 1,
                "lease_token": lease,
            }
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (key, json.dumps(data)),
            )

        states = "SELECT id,data->>'state' FROM controller_objects WHERE kind='pcap_export_cleanup'"
        deleted = []

        def delete(key):
            deleted.append((key, dict(control.execute(states))[key]))

        adapter.blob_store.delete = delete
        removed = adapter.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=2)
        assert removed == ["ready", "stale"]
        assert deleted == [("ready", "DELETING"), ("stale", "DELETING")]
        assert dict(control.execute(states)) == {
            "active": "UPLOADING",
            "capture": "DELETING",
            "fresh": "UPLOADING",
            "published": "READY",
        }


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
