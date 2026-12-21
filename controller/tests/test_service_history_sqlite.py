"""Publish three normal fixtures; reacquire immutable data under one SQLite read fence."""

from datetime import timedelta
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from typing import Any

import pytest

from c2hunter_controller import _baseline_storage as storage
from c2hunter_controller import historical_ai as dto
from c2hunter_controller import historical_generation as generation
from c2hunter_controller.historical_read import HistoricalReadSnapshot, sqlite_snapshot
from c2hunter_controller.repositories import SQLiteRepository
from tests.historical_ai_fixtures import START, config, job, review, world


def _job(index: int) -> dict[str, Any]:
    raw = job(index, changed=False)
    peer = "192.0.2.21" if index < 3 else "192.0.2.50"
    rows = []
    start = START + timedelta(hours=12 * index)
    for i, row in enumerate(raw["flow_records"][:8]):
        row.update(
            domain="Updates.Example.Test.",
            destination_ip=peer,
            protocol="UDP",
            payload_length=40 + index,
            source_port=42000 + i,
        )
        rows.append(row)
        rows.append(
            dict(
                row,
                domain=None,
                source_ip=peer,
                destination_ip=row["source_ip"],
                source_port=443,
                destination_port=row["source_port"],
                direction="INBOUND",
                timestamp=(start + timedelta(seconds=i, milliseconds=200)).isoformat(),
            )
        )
    return dict(raw, flow_records=rows)


def _seed(path: Path, *, strict_at: int | None = None) -> None:
    repo = SQLiteRepository(path)
    try:
        scope, created = repo.create_baseline_scope(config(), "fixture", START)
        assert created
        for index in range(4):
            raw = _job(index)
            if strict_at is not None:
                raw["analysis"] = {
                    "module": "c2",
                    "c2_policy_version": "service-v1",
                    "tcp_allow_legacy_without_flags": index != strict_at,
                }
                for row in raw["flow_records"]:
                    row.update(protocol="TCP", tcp_flags_observed=False)
            repo.save_job(raw)
            if index == 3:
                break  # Deliberately never approved.
            digest = repo.preview_baseline_source(
                scope.config.scope_id, raw["id"], index, "APPROVAL"
            ).source_binding_sha256
            request = generation.ApprovalRequest(
                expected_revision=index,
                idempotency_key=f"approval-{index}",
                source_job_id=raw["id"],
                source_binding_sha256=digest,
                normality="APPROVED_NORMAL",
                quality_review=review(),
                reason="Isolated synthetic update",
            )
            result = repo.publish_baseline_source(
                scope.config.scope_id,
                request,
                "reviewer",
                START + timedelta(days=3, seconds=index),
            )
            assert result.created
    finally:
        repo.connection.close()


def _acquire(
    repo: SQLiteRepository,
) -> tuple[dto.HistoricalAdmissionInput, tuple[HistoricalReadSnapshot, ...]]:
    with storage.transaction(repo.connection, postgres=False) as conn:
        db = storage._PublicationSQL(conn, False)
        scope = db.get(config().scope_id)
        assert scope is not None and scope.active is not None
        doc = db.document(scope, scope.active.generation_id)
        refs = tuple(
            sqlite_snapshot(conn, r.source_job_id, "APPROVAL", scope.config, r.quality_review)
            for r in doc.sources
        )
        target = sqlite_snapshot(conn, "root-3", "COMPARISON", scope.config, review())
        raw = world(sources=0)["request"]
        raw["payload"]["baseline_reference"].update(
            generation_id=doc.generation_id,
            expected_revision=scope.control_revision,
            target_source_binding_sha256=target.source_binding_sha256,
        )
        raw["request_fingerprint"] = dto.request_fingerprint(
            raw["analysis_job_id"], raw["actor"], dto.FrozenAIAnalysisRunCreate(**raw["payload"])
        )
        value = dto.HistoricalAdmissionInput(
            request=dto.HistoricalAdmissionRequest.model_validate(raw),
            target=target.source,
            candidates=target.candidates,
            scope=scope,
            generation=doc,
            target_source_binding_sha256=target.source_binding_sha256,
        )
    return value, refs


def test_real_approval_readback_and_target_is_not_automatically_approved(tmp_path: Path) -> None:
    from c2hunter_controller import _service_admission as admission

    path = tmp_path / "history.sqlite"
    _seed(path)
    repo = SQLiteRepository(path)
    try:
        value, refs = _acquire(repo)
        assert value.scope.control_revision == len(refs) == 3
        assert not repo.connection.in_transaction
        before = repo.connection.total_changes
        admitted = admission.admit(value, refs, version=admission.VERSION)
        assert admitted.rows == 64 and admitted.windows == 4
        assert admitted.baseline_statuses == (("MISSING", 1),)  # new endpoint
        assert repo.get_baseline_scope(config().scope_id) == value.scope
        assert before == repo.connection.total_changes
        changed = _job(0)
        changed["flow_records"][0]["domain"] = "unapproved.example.test"
        repo.save_job(changed)
        reread, modified = _acquire(repo)
        with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
            admission.admit(reread, modified, version=admission.VERSION)
        assert admission.admit(value, refs, version=admission.VERSION) == admitted
    finally:
        repo.connection.close()


@pytest.mark.parametrize("strict_at", [0, 3])
def test_saved_tcp_gate_is_local_to_each_reopened_source(tmp_path: Path, strict_at: int) -> None:
    from c2hunter_controller.service_history import compare_service_history

    path = tmp_path / "strict.sqlite"
    _seed(path, strict_at=strict_at)
    repo = SQLiteRepository(path)
    try:
        value, refs = _acquire(repo)
        before = repo.connection.total_changes
        result = compare_service_history(value, refs, version="service-history-v1")
        assert result.windows == 4 and result.rows == 64
        if strict_at == 3:
            assert not result.changes
        else:
            (change,) = result.changes
            assert change.status == "INSUFFICIENT" and change.delta is None
            assert value.generation is not None
            assert change.receipts == tuple(
                r.source_receipt_id for r in value.generation.sources[1:]
            )
            assert change.actual.outbound_count == 8
        assert "UNQUALIFIED" in result.warnings
        assert before == repo.connection.total_changes
    finally:
        repo.connection.close()


def test_rotated_endpoint_is_not_a_new_tenant_or_a_baseline_write(tmp_path: Path) -> None:
    path = tmp_path / "observed.sqlite"
    _seed(path)
    repo = SQLiteRepository(path)
    try:
        value, refs = _acquire(repo)
        name = "c2hunter_controller.service_history"
        assert find_spec(name) is not None, "missing explicit service comparison"
        compare = import_module(name).compare_service_history
        before = repo.connection.total_changes
        result = compare(value, refs, version="service-history-v1")
        assert result.diagnostic_only and result.baseline_statuses == (("MISSING", 1),)
        (change,) = result.changes
        assert change.status == "READY" and change.key.domain == "updates.example.test"
        assert change.new_peers == ("192.0.2.50",) and len(change.receipts) == 3
        assert [w.seconds for w in change.windows] == [900, 3600, 86400]
        assert [w.event_count for w in change.windows] == [8, 8, 16]
        assert [w.reply_count for w in change.windows] == [8, 8, 16]
        assert change.windows[-1].receipts == (change.receipts[-1],)
        assert change.delta is not None and change.delta.request_median_bytes == 2
        assert change.delta.outbound_share == 0 and change.delta.observed_span_us == 0
        assert change.first_seen_us == change.reference[0].first_us
        assert "CAPTURE_GAP" in change.warnings and change.windows[-1].cadence is None
        assert compare(value, refs[::-1], version="service-history-v1") == result
        assert before == repo.connection.total_changes
        assert repo.get_baseline_scope(config().scope_id) == value.scope
    finally:
        repo.connection.close()
