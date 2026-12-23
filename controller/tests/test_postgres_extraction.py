"""PostgreSQL storage boundaries, using only the existing driver models."""

from __future__ import annotations

import inspect
from copy import deepcopy

import pytest
from psycopg.pq import TransactionStatus
from test_pcap_offset_index_postgres import ScriptedConnection, _repository

from c2hunter_controller import production
from c2hunter_controller.production import PostgresRepository
from tests import test_postgres_owner_boundaries as owners

boundary = owners.boundary


@pytest.mark.parametrize("borrowed", [True, False])
@pytest.mark.parametrize("operation", ["heartbeat", "create_job", "save_job_metadata"])
def test_copy_hook_replaced_during_nested_audit_preserves_owner(
    boundary, monkeypatch, borrowed, operation
):
    repo, conn = boundary
    if borrowed:
        with repo._lock, conn.cursor() as cursor:
            cursor.execute("SELECT caller_work")
    audit = repo._audit
    failure = RuntimeError("late copy failure")
    calls = []

    def fail(value):
        assert conn.info.transaction_status == TransactionStatus.INTRANS
        calls.append(value)
        raise failure

    def audited(kind, object_id, value):
        audit(kind, object_id, value)
        patch.setattr(production, "deepcopy", fail)

    job = {"id": "job-review", "idempotency_key": "request-review", "flow_records": []}
    with monkeypatch.context() as patch:
        patch.setattr(repo, "_audit", audited)
        with pytest.raises(RuntimeError) as raised:
            if operation == "heartbeat":
                repo.update_sensor_heartbeat("sensor-review", {"status": "DEGRADED"})
            elif operation == "create_job":
                repo.create_job(job)
            else:
                repo.save_job_metadata(job)
    assert raised.value is failure
    assert len(calls) == 1
    assert not conn.published
    assert conn.events == ([] if borrowed else ["rollback"])
    if borrowed:
        assert conn.info.transaction_status == TransactionStatus.INTRANS
        assert conn.pending[-1][0].startswith("INSERT INTO audit_events")
        with repo._lock:
            conn.rollback()
    assert conn.info.transaction_status == TransactionStatus.IDLE
    assert not conn.pending
    assert repo.get_job_summary("job-review") == {
        "id": "job-review",
        "idempotency_key": "request-review",
    }


@pytest.mark.parametrize("kind", ["PCAP_UPLOAD", "LIVE_SEGMENT"])
@pytest.mark.parametrize("stored", [None, "version_id", "object_version_id"])
def test_export_snapshot_identity_does_not_depend_on_derived_versions(kind, stored):
    digest = "a" * 64
    source_id = "upload" if kind == "PCAP_UPLOAD" else "segment"
    details = {"sha256": digest, "size_bytes": 43, "object_key": "owned.pcap"}
    if stored is not None:
        details[stored] = "s3-version:pinned"
    job = {"id": "upload", "sensor_ids": ["s1"]}
    if kind == "PCAP_UPLOAD":
        job.update(mode=kind, source={**details, "packet_bytes_retained": True})
    else:
        job.update(mode="LIVE")
    segment = {**details, "id": source_id, "sensor_id": "s1"}
    original = deepcopy((job, segment))

    def respond(query, params):
        if query.startswith("SET TRANSACTION"):
            return [], 0
        # Index publication is not part of export admission or its generation.
        assert "pcap_capture_source_versions" not in query
        if "kind='job'" in query:
            return [(job,)], 1
        assert "kind='sensor_pcap'" in query
        return [(segment,)], 1

    conn = ScriptedConnection(respond)
    snapshot = _repository(conn).snapshot_pcap_export_source("upload", {}, {})
    expected = "s3-version:pinned" if stored is not None else f"sha256:{digest}"
    assert snapshot is not None and snapshot["source_manifest"][0]["version_id"] == expected
    assert (job, segment) == original
    assert (conn.commits, conn.rollbacks) == (1, 0)


@pytest.mark.parametrize("field", ["id", "sensor_id"])
def test_upload_snapshot_uses_resolved_owner_not_embedded_metadata(field):
    source = {"packet_bytes_retained": True, "sha256": "a" * 64, "size_bytes": 43}
    job = {"id": "upload", "sensor_ids": ["primary", "secondary"], "source": source}

    def respond(query, params):
        if query.startswith("SET TRANSACTION"):
            return [], 0
        assert "kind='job'" in query
        return [(job,)], 1

    repository = _repository(ScriptedConnection(respond))
    expected = repository.snapshot_pcap_export_source("upload", {}, {})
    assert expected is not None
    assert expected["source_manifest"][0]["id"] == "upload"
    assert expected["source_manifest"][0]["sensor_id"] == "primary"
    source[field] = "secondary"
    assert repository.snapshot_pcap_export_source("upload", {}, {}) == expected
    assert source[field] == "secondary"


def test_export_snapshot_uses_facade_hook_after_transaction_begins(monkeypatch):
    result = {"source_generation": "one", "source_manifest": []}
    calls = []

    def snapshot(view, job_id, request, limits):
        calls.append((view.get_job_summary(job_id), request, limits))
        return result

    def respond(query, params):
        if query.startswith("SET TRANSACTION"):
            monkeypatch.setattr(production, "_pcap_export_snapshot", snapshot)
            return [], 0
        assert params == ("one",)
        return [({"id": "one", "flow_records": [1]},)], 1

    conn = ScriptedConnection(respond)
    repo = _repository(conn)
    assert repo.snapshot_pcap_export_source("one", {"kind": "test"}, {"max": 2}) is result
    assert calls == [({"id": "one"}, {"kind": "test"}, {"max": 2})]
    assert (conn.commits, conn.rollbacks) == (1, 0)


@pytest.mark.parametrize(
    "module,method",
    [
        ("sensor_storage", "update_sensor_heartbeat"),
        ("sensor_storage", "claim_enrollment"),
        ("export_queue", "enqueue_pcap_export_job"),
        ("export_artifacts", "save_export_stream"),
        ("posting_queue", "claim_posting_index"),
        ("posting_storage", "publish_posting_index"),
        ("index_storage", "publish_live_structural_index"),
        ("index_storage", "publish_structural_index"),
        ("job_storage", "create_job"),
        ("job_publication", "complete_job_with_candidates"),
        ("job_deletion", "delete_job"),
        ("job_capture", "publish_job_capture"),
        ("job_preparation", "publish_pcap_preparation"),
    ],
)
def test_storage_implementation_resolves_before_repository_stubs(module, method):
    target = getattr(PostgresRepository, method)
    assert inspect.unwrap(target).__module__ == f"c2hunter_controller._postgres_{module}"
    assert PostgresRepository._shared_cursor.__module__ == production.__name__
    assert PostgresRepository.connection.fget.__module__ == production.__name__
