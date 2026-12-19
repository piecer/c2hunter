"""Repository ownership of the LIVE dataset and the exact delivery revision."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from threading import Event
from typing import Any
from uuid import uuid4

import pytest
from publication_fixtures import publication_adapter  # noqa: F401
from test_candidate_fencing_races import wait_for_pg_block
from test_capture_delivery_replay import issued_stream, observed_rows
from test_capture_delivery_store import live_job

from c2hunter_controller import capture_publication, memory_repository
from c2hunter_controller._capture_delivery_rows import transaction
from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.capture_publication import publish_capture, transition_capture
from c2hunter_controller.jobs import JobState, StateMachine
from c2hunter_controller.live_capture_policy import attach_live_capture_delivery
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


def uploading(adapter: Any, job: dict[str, Any]) -> dict[str, Any]:
    job = deepcopy(job)
    StateMachine().transition(job, JobState.UPLOADING, "capture ended")
    adapter.save_job_metadata(job)
    return adapter.get_job(job["id"])


def snapshot(before: dict[str, Any], packets: int = 1) -> dict[str, Any]:
    job = deepcopy(before)
    job.update(
        dataset_id=str(uuid4()),
        flow_records=[{"sensor_id": "sensor-a", "packet_count": packets}],
        payload_signatures=[{"name": "snapshot"}],
        flow_count=1,
        packet_count=packets,
    )
    attach_live_capture_delivery(job)
    StateMachine().transition(job, JobState.INGESTING, "snapshot ready")
    StateMachine().transition(job, JobState.ANALYZING, "ready for analysis")
    return job


def test_legacy_publish_detaches_dataset_and_result(adapter: Any) -> None:
    before = uploading(adapter, live_job(adapter))
    prepared = snapshot(before)
    expected = deepcopy(prepared)
    saved = publish_capture(adapter, before, prepared, None)
    assert saved == expected
    saved["flow_records"].clear()
    prepared["payload_signatures"].clear()
    saved["capture_delivery"]["dataset_id"] = "changed"
    with closing(adapter.for_background_worker()) as reader:
        assert reader.get_job(before["id"]) == expected
        summary = reader.get_job_summary(before["id"])
        assert "flow_records" not in summary and "payload_signatures" not in summary
        assert observed_rows(reader, before["id"]) == {}


def test_legacy_publish_rechecks_the_source_including_detached_parts(adapter: Any) -> None:
    before = uploading(adapter, live_job(adapter))
    prepared = snapshot(before)
    changes = {
        "created_at": before["start_time"],
        "dataset_id": "another-dataset",
        "start_time": before["end_time"],
        "end_time": before["start_time"],
        "sensor_ids": ["sensor-b"],
        "internal_networks": ["192.0.2.0/24"],
        "capture": {**before["capture"], "max_packets": 4},
        "analysis": {**before["analysis"], "module": "network_anomaly"},
        "capture_completions": {"sensor-a": {"stop_reason": "MAX_PACKETS"}},
        "flow_records": [{"packet_count": 23}],
        "payload_signatures": [{"name": "new"}],
        "description": "changed during snapshot",
    }
    with closing(adapter.for_background_worker()) as other:
        for key, value in changes.items():
            other.save_job({**before, key: value})
            winner = other.get_job(before["id"])
            assert publish_capture(adapter, before, prepared, None) is None, key
            assert other.get_job(before["id"]) == winner
            other.save_job(before)


def test_publish_requires_live_sensor_source_and_same_capture_target(adapter: Any) -> None:
    before = uploading(adapter, live_job(adapter))
    prepared = snapshot(before)
    update: dict[str, Any]
    for update in (
        {"id": "other"},
        {"mode": "HISTORICAL"},
        {"source_type": "PCAP_UPLOAD"},
        {"dataset_id": before["dataset_id"]},
        {"dataset_id": ""},
        {"status": "INGESTING"},
        {"capture": {}},
        {"sensor_ids": ["other"]},
        {"end_time": before["start_time"]},
        {"flow_records": None},
    ):
        assert publish_capture(adapter, before, {**prepared, **update}, None) is None, update
    for update in ({"mode": "HISTORICAL"}, {"source_type": "PCAP_UPLOAD"}):
        adapter.save_job_metadata({**before, **update})
        current = adapter.get_job(before["id"])
        assert publish_capture(adapter, current, snapshot(current), None) is None
        assert adapter.get_job(before["id"]) == current
    assert adapter.get_job("other") is None


def test_no_head_and_zero_revision_are_distinct_and_immutable(adapter: Any) -> None:
    capturing = live_job(adapter)
    job_id = capturing["id"]
    before = uploading(adapter, capturing)
    prepared = snapshot(before)
    assert publish_capture(adapter, before, prepared, 0) is None
    with closing(adapter.for_background_worker()) as other:
        # A new owner issued a head before returning to exactly the same job image.
        other.save_job_metadata(capturing)
        CaptureDeliveryStore(other, job_id).issue()
        other.save_job_metadata(before)
    head = observed_rows(adapter, job_id)["capture"]
    assert head["revision"] == 0
    for token in (None, False, 1):
        assert publish_capture(adapter, before, prepared, token) is None
    assert observed_rows(adapter, job_id) == {"capture": head}
    assert publish_capture(adapter, before, prepared, 0) == prepared
    frozen = {"capture": {**head, "frozen_revision": 0}}
    assert observed_rows(adapter, job_id) == frozen
    # A stale metadata write alone cannot authorize a second publication.
    adapter.save_job(before)
    assert publish_capture(adapter, before, snapshot(before), 0) is None
    assert observed_rows(adapter, job_id) == frozen
    assert adapter.get_job(job_id) == before


def test_declaration_during_preparation_preserves_active_revision_and_slots(adapter: Any) -> None:
    ledger, stream, _, _ = issued_stream(adapter)
    job_id = ledger.job_id
    before = uploading(adapter, adapter.get_job(job_id))
    revision = ledger.census(stream).revision
    stale = snapshot(before)
    with closing(adapter.for_background_worker()) as other:
        CaptureDeliveryStore(other, job_id).declare_end(stream, 0)
    active = observed_rows(adapter, job_id)
    assert active["capture"]["revision"] > revision
    assert publish_capture(adapter, before, stale, revision) is None
    assert observed_rows(adapter, job_id) == active
    assert adapter.get_job(job_id) == before
    current = ledger.census(stream).revision
    prepared = snapshot(before)
    assert publish_capture(adapter, before, prepared, current) == prepared
    active["capture"]["frozen_revision"] = current
    assert observed_rows(adapter, job_id) == active
    with pytest.raises(ValueError, match="not open"):
        ledger.declare_end(stream, 0)
    with closing(adapter.for_background_worker()) as reopened:
        assert reopened.get_job(job_id) == prepared
        assert observed_rows(reopened, job_id) == active


def test_matching_revision_requires_a_valid_bound_head(adapter: Any) -> None:
    capturing = live_job(adapter)
    job_id = capturing["id"]
    CaptureDeliveryStore(adapter, job_id).issue()
    before = uploading(adapter, capturing)
    head = observed_rows(adapter, job_id)["capture"]
    for patch in ({"binding": "different"}, {"revision": False}, {"capture_id": "invalid"}):
        changed = {**head, **patch}
        with transaction(adapter, job_id) as rows:
            rows.put("capture", changed)
        assert publish_capture(adapter, before, snapshot(before), 0) is None
        assert observed_rows(adapter, job_id)["capture"] == changed
        assert adapter.get_job(job_id) == before


def stop(before: dict[str, Any]) -> dict[str, Any]:
    stopped = deepcopy(before)
    stopped["capture"]["requested_end_time"] = before["end_time"]
    stopped["end_time"] = stopped["capture_stopped_at"] = "2026-12-18T07:00:25+00:00"
    StateMachine().transition(stopped, JobState.UPLOADING, "limit reached")
    return stopped


def test_completion_cas_preserves_other_reports_and_detached_parts(adapter: Any) -> None:
    job = live_job(adapter, sensors=["sensor-a", "sensor-b"], max_packets=20)
    job_id = job["id"]
    job.update(flow_records=[{"packet_count": 2}], payload_signatures=[{"name": "old"}])
    adapter.save_job(job)
    CaptureDeliveryStore(adapter, job_id).issue()
    original = observed_rows(adapter, job_id)
    before = adapter.get_job_summary(job_id)
    report = {"stop_reason": "MAX_PACKETS"}
    first = {**before, "capture_completions": {"sensor-a": report}}
    late = {**before, "capture_completions": {"sensor-b": report}}
    with closing(adapter.for_background_worker()) as other:
        assert transition_capture(other, before, first) == first
        assert transition_capture(adapter, before, late) is None
        assert transition_capture(adapter, before, stop(late)) is None
        assert other.get_job_summary(job_id) == first
    both = stop({**first, "capture_completions": {"sensor-a": report, "sensor-b": report}})
    target = {**both, "flow_records": [], "payload_signatures": []}
    assert transition_capture(adapter, first, target) == both
    assert adapter.get_job(job_id) == {**job, **both}
    assert observed_rows(adapter, job_id) == original
    assert transition_capture(adapter, first, first) is None


def test_early_stop_checks_actual_end_even_with_same_requested_end(adapter: Any) -> None:
    job = live_job(adapter, max_packets=5)
    job_id = job["id"]
    CaptureDeliveryStore(adapter, job_id).issue()
    assert transition_capture(adapter, job, stop(job)) is not None
    before = adapter.get_job(job_id)
    stale = snapshot(before)
    with closing(adapter.for_background_worker()) as other:
        at = "2026-12-18T07:00:28+00:00"
        other.save_job_metadata({**before, "end_time": at, "capture_stopped_at": at})
    assert publish_capture(adapter, before, stale, 0) is None
    fresh = adapter.get_job(job_id)
    prepared = snapshot(fresh)
    assert publish_capture(adapter, fresh, prepared, 0) == prepared
    assert transition_capture(adapter, job, stop(job)) is None
    assert adapter.get_job(job_id) == prepared


def test_transition_rejects_rebinding_and_invalid_states(adapter: Any) -> None:
    before = live_job(adapter)
    job_id = before["id"]
    for change in (
        {"id": "another"},
        {"status": "ANALYZING"},
        {"status": "CANCELLED"},
        {"dataset_id": "other"},
        {"capture": {"max_packets": 8}},
        {"end_time": before["start_time"]},
        {"sensor_ids": ["other"]},
        {"mode": "HISTORICAL"},
    ):
        assert transition_capture(adapter, before, {**before, **change}) is None, change
    assert adapter.get_job(job_id) == before
    assert adapter.get_job("another") is None


def test_deadline_transition_preserves_sparse_legacy_live_metadata() -> None:
    repo = MemoryRepository()
    job = {"id": "old", "mode": "LIVE", "status": "CAPTURING", "transitions": [], "end_time": "t"}
    repo.save_job(job)
    due = deepcopy(job)
    StateMachine().transition(due, JobState.UPLOADING, "deadline")
    assert transition_capture(repo, job, due) == due
    assert repo.get_job_summary("old") == due


@pytest.mark.parametrize("publish", [True, False])
def test_memory_late_result_copy_failure_does_not_publish(
    monkeypatch: pytest.MonkeyPatch, publish: bool
) -> None:
    repo = MemoryRepository()
    job = live_job(repo)
    job_id = job["id"]
    CaptureDeliveryStore(repo, job_id).issue()
    before = uploading(repo, job) if publish else job
    prepared = snapshot(before) if publish else stop(before)
    head = observed_rows(repo, job_id)
    copies = 0

    def fail_return_copy(value: Any) -> Any:
        nonlocal copies
        if isinstance(value, dict) and value.get("status") == prepared["status"]:
            copies += 1
            if copies == 2:
                raise RuntimeError("copy failed")
        return deepcopy(value)

    with monkeypatch.context() as patch:
        patch.setattr(memory_repository, "deepcopy", fail_return_copy)
        with pytest.raises(RuntimeError, match="copy failed"):
            if publish:
                publish_capture(repo, before, prepared, 0)
            else:
                transition_capture(repo, before, prepared)
    assert copies == 2
    assert repo.get_job(job_id) == before
    assert observed_rows(repo, job_id) == head


def sql_snapshot(adapter: Any) -> list[Any]:
    """Read committed storage independently, before writer reuse or schema initialization."""
    if isinstance(adapter, SQLiteRepository):
        uri = adapter.local_runtime_database_path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            return [
                db.execute("SELECT * FROM objects ORDER BY kind,id").fetchall(),
                db.execute("SELECT * FROM job_flow_records ORDER BY job_id").fetchall(),
                db.execute("SELECT * FROM job_payload_signatures ORDER BY job_id").fetchall(),
            ]
    import psycopg

    with psycopg.connect(adapter.database_url, autocommit=True) as reader:
        return [
            reader.execute("SELECT * FROM controller_objects ORDER BY kind,id").fetchall(),
            reader.execute("SELECT * FROM job_flow_records ORDER BY job_id").fetchall(),
            reader.execute(
                "SELECT * FROM job_flow_record_chunks ORDER BY job_id,chunk_no"
            ).fetchall(),
            reader.execute("SELECT * FROM job_payload_signatures ORDER BY job_id").fetchall(),
            reader.execute("SELECT * FROM audit_events ORDER BY occurred_at").fetchall(),
        ]


def install_fault(adapter: Any, point: str) -> tuple[type[Exception], str]:
    db = adapter.connection
    if isinstance(adapter, SQLiteRepository):
        if point == "commit":
            db.executescript(
                "CREATE TEMP TABLE parent(id INTEGER PRIMARY KEY);"
                "CREATE TEMP TABLE child(id INTEGER REFERENCES parent(id) "
                "DEFERRABLE INITIALLY DEFERRED);"
                "CREATE TEMP TRIGGER fault AFTER UPDATE ON job_payload_signatures "
                "BEGIN INSERT INTO child VALUES(1); END;"
            )
            return sqlite3.IntegrityError, "FOREIGN KEY"
        db.execute(
            "CREATE TEMP TRIGGER fault AFTER UPDATE ON job_payload_signatures "
            "BEGIN SELECT RAISE(ABORT, 'capture fault'); END"
        )
        return sqlite3.IntegrityError, "capture fault"
    import psycopg

    db.execute(
        "CREATE FUNCTION capture_fault() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'capture fault'; END $$"
    )
    if point == "commit":
        db.execute(
            "CREATE CONSTRAINT TRIGGER fault AFTER UPDATE ON job_payload_signatures "
            "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION capture_fault()"
        )
    else:
        db.execute(
            "CREATE TRIGGER fault AFTER UPDATE ON job_payload_signatures "
            "FOR EACH ROW EXECUTE FUNCTION capture_fault()"
        )
    db.commit()
    return psycopg.errors.RaiseException, "capture fault"


@pytest.mark.parametrize("point", ["signatures", "commit"])
def test_sql_fault_rolls_back_head_job_parts_and_audit(adapter: Any, point: str) -> None:
    if isinstance(adapter, MemoryRepository):
        pytest.skip("native SQL faults only")
    job = live_job(adapter)
    job.update(flow_records=[{"packet_count": 5}], payload_signatures=[{"name": "prior"}])
    adapter.save_job(job)
    job_id = job["id"]
    CaptureDeliveryStore(adapter, job_id).issue()
    before = uploading(adapter, job)
    prepared = snapshot(before)
    original = sql_snapshot(adapter)
    error, marker = install_fault(adapter, point)
    with pytest.raises(error, match=marker):
        publish_capture(adapter, before, prepared, 0)
    assert sql_snapshot(adapter) == original
    if isinstance(adapter, PostgresRepository):
        from psycopg.pq import TransactionStatus

        assert adapter.connection.info.transaction_status == TransactionStatus.IDLE
        adapter.connection.execute("DROP TRIGGER fault ON job_payload_signatures")
        adapter.connection.commit()
    else:
        assert not adapter.connection.in_transaction
        adapter.connection.execute("DROP TRIGGER fault")
    with closing(adapter.for_background_worker()) as reader:
        assert reader.get_job(job_id) == before
    assert publish_capture(adapter, before, prepared, 0) == prepared
    with closing(adapter.for_background_worker()) as reopened:
        assert reopened.get_job(job_id) == prepared
        assert observed_rows(reopened, job_id)["capture"]["frozen_revision"] == 0


@pytest.mark.parametrize("publish", [False, True])
@pytest.mark.parametrize("event", ["cancel", "delete"])
def test_cross_owner_terminal_or_deleted_job_is_not_resurrected(
    adapter: Any, event: str, publish: bool
) -> None:
    job = live_job(adapter)
    job_id = job["id"]
    CaptureDeliveryStore(adapter, job_id).issue()
    before = uploading(adapter, job) if publish else job
    prepared = snapshot(before) if publish else stop(before)
    with closing(adapter.for_background_worker()) as other:
        if event == "delete":
            assert other.delete_job(job_id)
        else:
            assert other.transition_job_terminal({**before, "status": "CANCELLED"})
        winner = other.get_job(job_id)
        ledger = observed_rows(other, job_id)
    if publish:
        assert publish_capture(adapter, before, prepared, 0) is None
    else:
        assert transition_capture(adapter, before, prepared) is None
    assert adapter.get_job(job_id) == winner
    assert observed_rows(adapter, job_id) == ledger


def test_concurrent_freeze_has_one_winner_and_no_partial_visibility(
    adapter: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = live_job(adapter)
    job_id = job["id"]
    CaptureDeliveryStore(adapter, job_id).issue()
    before = uploading(adapter, job)
    first, second = snapshot(before), snapshot(before, 2)
    staged, release, attempted = Event(), Event(), Event()
    save = capture_publication._save_dataset

    def pause(owner: Any, target: dict[str, Any]) -> dict[str, Any]:
        saved = save(owner, target)
        staged.set()
        if not release.wait(10):
            raise TimeoutError("publication barrier")
        return saved

    def compete() -> dict[str, Any] | None:
        if isinstance(other, MemoryRepository):
            if other._lock.acquire(blocking=False):
                other._lock.release()
                pytest.fail("memory owner released before publication")
            attempted.set()
        return publish_capture(other, before, second, 0)

    def wait_for_contender(future: Any) -> None:
        if isinstance(other, PostgresRepository):
            import psycopg

            with psycopg.connect(other.database_url, autocommit=True) as reader:
                wait_for_pg_block(reader, pid, future)
        else:
            assert attempted.wait(10)
        assert not future.done()

    monkeypatch.setattr(capture_publication, "_save_dataset", pause)
    with closing(adapter.for_background_worker()) as other, ThreadPoolExecutor(2) as workers:
        if isinstance(other, SQLiteRepository):
            other.connection.set_trace_callback(
                lambda sql: attempted.set() if sql == "BEGIN IMMEDIATE" else None
            )
        if isinstance(other, PostgresRepository):
            pid = other.connection.info.backend_pid
        if not isinstance(other, MemoryRepository):
            original = sql_snapshot(adapter)
        winner = workers.submit(publish_capture, adapter, before, first, 0)
        try:
            assert staged.wait(10)
            loser = workers.submit(compete)
            wait_for_contender(loser)
            if not isinstance(other, MemoryRepository):
                assert sql_snapshot(adapter) == original
        finally:
            release.set()
        assert winner.result(10) == first
        assert loser.result(10) is None
    assert publish_capture(adapter, before, second, 0) is None
    assert adapter.get_job(job_id) == first
    assert observed_rows(adapter, job_id)["capture"]["frozen_revision"] == 0


def test_legacy_capture_selection_rejects_type_only_changes(adapter: Any) -> None:
    before = uploading(adapter, live_job(adapter))
    prepared = snapshot(before)
    assert before["capture"]["store_pcap"] is False
    changed = {**before, "capture": {**before["capture"], "store_pcap": 0}}
    adapter.save_job_metadata(changed)
    assert publish_capture(adapter, before, prepared, None) is None
    assert adapter.get_job(before["id"])["dataset_id"] == before["dataset_id"]
