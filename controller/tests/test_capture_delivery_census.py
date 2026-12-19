"""A producer's declared range is not evidence of whole-job capture coverage."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

import pytest
from test_capture_delivery_store import FIXTURE, decoded, opened

from c2hunter_controller import _capture_delivery_rows as rows
from c2hunter_controller import capture_delivery_store as delivery
from c2hunter_controller.capture_census import StreamCensus
from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.flow_batch_delivery import BatchIntegrityError
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.storage import MemoryFlowStore


@pytest.fixture(params=["memory", "sqlite"])
def owner(request):
    repo = MemoryRepository() if request.param == "memory" else SQLiteRepository(":memory:")
    with closing(repo):
        yield repo


def numbered(sequence):
    payload = json.loads(FIXTURE.read_bytes())
    payload["delivery"]["sequence"] = sequence
    return decoded(json.dumps(payload, separators=(",", ":")).encode())


def test_missing_middle_then_late_retry_preserves_earlier_observations(owner):
    job, ledger, stream, _ = opened(owner)
    flows = MemoryFlowStore()
    ledger.deliver(numbered(3), flows)
    ledger.deliver(numbered(1), flows)
    unknown = ledger.census(stream)
    ledger.declare_end(stream, 3)
    missing = ledger.census(stream)
    two = numbered(2)
    with patch.object(flows, "put_delivery", side_effect=OSError("offline")):
        with pytest.raises(OSError, match="offline"):
            ledger.deliver(two, flows)
    pending = ledger.census(stream)
    verified = ledger.deliver(two, flows)
    complete = ledger.census(stream)
    assert unknown.summary == StreamCensus(2, 0, 2, 2, None, None, False)
    assert missing.summary == StreamCensus(2, 0, 2, 2, 1, 2, False)
    assert pending.summary == StreamCensus(3, 1, 2, 2, 0, None, False)
    assert complete.summary == StreamCensus(3, 0, 3, 3, 0, None, True)
    assert complete.revision == verified.revision
    assert unknown.revision < missing.revision < pending.revision < complete.revision
    assert complete.stream == stream and complete.final_sequence == 3 and not complete.conflicted
    assert ledger.deliver(two, flows) == replace(verified, duplicate=True)
    assert ledger.census(stream) == complete
    assert owner.get_job(job["id"]) == job


def test_explicit_zero_survives_reopening_and_does_not_consume_another_stream(tmp_path):
    path = tmp_path / "stream.sqlite"
    with closing(SQLiteRepository(path)) as repo:
        job, ledger, stream, batch = opened(repo)
        other = replace(stream, stream_epoch=stream.boot_id)
        ledger.open_stream(other, interface="eth0", config_version=2)
        ledger.deliver(batch, MemoryFlowStore())
        ledger.declare_end(other, 0)
        empty = ledger.census(other)
        assert empty.summary == StreamCensus(0, 0, 0, 0, 0, None, True)
        assert ledger.census(stream).summary.missing_sequences is None
    with closing(SQLiteRepository(path)) as repo:
        reopened = CaptureDeliveryStore(repo, job["id"])
        reopened.declare_end(other, 0)
        assert reopened.census(other) == empty


@pytest.mark.parametrize("bad", [None, False, True, -1, 1.0, "2", 9_007_199_254_740_992])
def test_invalid_declaration_never_records_a_conflict_or_end(owner, bad):
    _, ledger, stream, _ = opened(owner)
    initial = ledger.census(stream)
    with pytest.raises(ValueError, match="final sequence"):
        ledger.declare_end(stream, bad)
    assert ledger.census(stream) == initial


def test_conflicting_declaration_is_sticky_but_never_changes_the_first_end(owner):
    _, ledger, stream, _ = opened(owner)
    ledger.declare_end(stream, 1)
    ledger.deliver(numbered(1), MemoryFlowStore())
    clean = ledger.census(stream)
    assert clean.summary.declared_range_verified
    for end in (0, 2, 2):
        with pytest.raises(BatchIntegrityError, match="conflict"):
            ledger.declare_end(stream, end)
    ledger.declare_end(stream, 1)
    conflict = ledger.census(stream)
    assert conflict.revision == clean.revision + 1
    assert conflict.final_sequence == 1 and conflict.conflicted
    assert conflict.summary == replace(clean.summary, declared_range_verified=False)


def test_declaration_cannot_exclude_an_already_reserved_batch(owner):
    _, ledger, stream, batch = opened(owner)
    flows = MemoryFlowStore()
    with patch.object(flows, "put_delivery", side_effect=OSError("pending")):
        with pytest.raises(OSError, match="pending"):
            ledger.deliver(batch, flows)
    with pytest.raises(BatchIntegrityError, match="conflict"):
        ledger.declare_end(stream, batch.origin.sequence - 1)
    suspect = ledger.census(stream)
    assert suspect.conflicted and suspect.final_sequence is None
    assert suspect.summary.reserved_slots == 1
    ledger.declare_end(stream, batch.origin.sequence)
    assert not ledger.deliver(batch, flows).duplicate
    assert ledger.census(stream).summary.missing_sequences == batch.origin.sequence - 1


def test_batch_past_declared_zero_is_refused_and_not_written(owner):
    _, ledger, stream, _ = opened(owner)
    flows = MemoryFlowStore()
    ledger.declare_end(stream, 0)
    for _ in range(2):
        with pytest.raises(BatchIntegrityError, match="conflict"):
            ledger.deliver(numbered(1), flows)
    assert flows.record_count == 0
    view = ledger.census(stream)
    assert view.conflicted and view.final_sequence == 0
    assert view.summary == StreamCensus(0, 0, 0, 0, 0, None, False)


def test_other_boot_cannot_read_or_declare_an_end(owner):
    _, ledger, stream, _ = opened(owner)
    other = replace(stream, boot_id=stream.capture_id)
    initial = ledger.census(stream)
    with pytest.raises(ValueError, match="stream"):
        ledger.census(other)
    with pytest.raises(ValueError, match="stream"):
        ledger.declare_end(other, 0)
    assert ledger.census(stream) == initial


def observe_pages(owner, monkeypatch):
    implementation = rows._MemoryRows if isinstance(owner, MemoryRepository) else rows._SQLRows
    original = implementation.page
    sizes = []

    def read(self, after, upper):
        page = original(self, after, upper)
        sizes.append(len(page))
        return page

    monkeypatch.setattr(implementation, "page", read)
    return sizes


def test_sparse_census_across_real_page_boundary(owner, monkeypatch):
    _, ledger, stream, _ = opened(owner)
    flows = MemoryFlowStore()
    for number in reversed([*range(1, 129), 130]):
        ledger.deliver(numbered(number), flows)
    ledger.declare_end(stream, 131)
    sizes = observe_pages(owner, monkeypatch)
    census = ledger.census(stream)
    assert sizes == [128, 1]
    assert census.summary == StreamCensus(129, 0, 129, 129, 2, 129, False)


def test_exact_page_checks_revision_before_fetching_the_empty_tail(owner, monkeypatch):
    _, ledger, stream, _ = opened(owner)
    flows = MemoryFlowStore()
    for number in range(1, 129):
        ledger.deliver(numbered(number), flows)
    ledger.declare_end(stream, 128)
    sizes = observe_pages(owner, monkeypatch)
    stable = ledger.census(stream)
    assert sizes == [128, 0]
    assert stable.summary == StreamCensus(128, 0, 128, 128, 0, None, True)

    load = delivery._load_slot

    def register_sibling(key, value):
        slot = load(key, value)
        if slot.commitment.origin.sequence == 128:
            sibling = replace(stream, stream_epoch=stream.boot_id)
            ledger.open_stream(sibling, interface="eth0", config_version=2)
        return slot

    sizes.clear()
    with patch.object(delivery, "_load_slot", register_sibling):
        with pytest.raises(ValueError, match="stale census"):
            ledger.census(stream)
    assert sizes == [128]
    assert ledger.census(stream) == replace(stable, revision=stable.revision + 1)


def test_actual_stop_time_alone_invalidates_a_finished_summary(owner):
    job, ledger, stream, _ = opened(owner)
    ledger.declare_end(stream, 0)

    def stop(at):
        owner.save_job_metadata(
            {
                **job,
                "status": "UPLOADING",
                "capture": {**job["capture"], "requested_end_time": job["end_time"]},
                "end_time": at,
                "capture_stopped_at": at,
            }
        )

    stop("2026-12-18T07:00:03+00:00")
    stable = ledger.census(stream)
    summarize = delivery.summarize_stream

    def change_after_summary(*args, **kwargs):
        summary = summarize(*args, **kwargs)
        assert summary == stable.summary
        stop("2026-12-18T07:00:04+00:00")
        return summary

    with patch.object(delivery, "summarize_stream", change_after_summary):
        with pytest.raises(ValueError, match="stale census"):
            ledger.census(stream)
    assert owner.get_job(job["id"])["end_time"] == "2026-12-18T07:00:04+00:00"
    assert ledger.census(stream) == stable


@pytest.mark.parametrize("conflict", [False, True], ids=["declaration", "conflict"])
def test_sqlite_rolls_back_stream_change_when_revision_write_fails(tmp_path, conflict):
    path = tmp_path / "declaration.sqlite"
    with closing(SQLiteRepository(path)) as repo:
        job, ledger, stream, _ = opened(repo)
        if conflict:
            ledger.declare_end(stream, 0)
        initial = ledger.census(stream)
        db = repo.connection
        db.execute(
            "CREATE TEMP TRIGGER refuse_revision BEFORE UPDATE ON objects "
            "WHEN NEW.id='capture' BEGIN SELECT RAISE(ABORT, 'revision refused'); END"
        )
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as observer:
            query = "SELECT id,data FROM objects WHERE kind=? ORDER BY id"
            params = (rows.delivery_kind(job["id"]),)
            before = observer.execute(query, params).fetchall()
            assert [key for key, _ in before] == ["capture", "stream/" + stream.stream_epoch]
            with pytest.raises(sqlite3.IntegrityError, match="revision refused"):
                ledger.declare_end(stream, 1)
            assert observer.execute(query, params).fetchall() == before
        assert not db.in_transaction
        assert ledger.census(stream) == initial
        db.execute("DROP TRIGGER refuse_revision")
        if conflict:
            with pytest.raises(BatchIntegrityError, match="conflict"):
                ledger.declare_end(stream, 1)
        else:
            ledger.declare_end(stream, 1)
        accepted = ledger.census(stream)
        assert accepted.revision == initial.revision + 1
        assert accepted.conflicted is conflict
        assert accepted.final_sequence == (0 if conflict else 1)
    with closing(SQLiteRepository(path)) as reopened:
        assert CaptureDeliveryStore(reopened, job["id"]).census(stream) == accepted


@pytest.mark.parametrize("change", ["new-batch", "stop", "cancel", "conflict"])
def test_census_does_not_combine_different_revisions_or_lifecycles(owner, change):
    job, ledger, stream, _ = opened(owner)
    flows = MemoryFlowStore()
    ledger.deliver(numbered(1), flows)
    ledger.declare_end(stream, 2)
    original = delivery._load_slot
    changes = []

    def intervene(key, value):
        slot = original(key, value)
        if changes:
            return slot
        changes.append(change)
        if change == "new-batch":
            ledger.deliver(numbered(2), flows)
        elif change == "stop":
            owner.save_job_metadata({**job, "status": "UPLOADING"})
        elif change == "cancel":
            assert owner.transition_job_terminal({**job, "status": "CANCELLED"})
        else:
            with pytest.raises(BatchIntegrityError):
                ledger.declare_end(stream, 1)
        return slot

    with patch.object(delivery, "_load_slot", side_effect=intervene):
        with pytest.raises(ValueError, match="stale census|capture is not open"):
            ledger.census(stream)
    assert changes == [change]
    if change == "new-batch":
        assert ledger.census(stream).summary.declared_range_verified
    elif change == "conflict":
        assert ledger.census(stream).conflicted
