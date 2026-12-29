"""Cross-session cleanup and publication races with real PostgreSQL and MinIO."""

from __future__ import annotations

import hashlib
import io
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from psycopg.types.json import Jsonb

from c2hunter_controller.pcap_export_store import ExportQueueStorageError
from c2hunter_controller.repositories import ArtifactAlreadyExistsError, ArtifactStorageError

from . import test_storage_integration as storage

pytestmark = [storage.pytestmark, storage._postgres_minio_integration]
initialize_postgres_schema = storage.initialize_postgres_schema
live_export = storage.live_export


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("damage", ["missing", "changed"])
def test_legacy_hold_after_parent_commit_does_not_consume_limit(
    live_export: Any, reverse: bool, damage: str
) -> None:
    repo, blob, control, parent, export_id, key = live_export
    publication = repo._pcap_cleanup_id(f"publication:{export_id}", key)
    legacy = repo._pcap_cleanup_id(f"job-delete:{parent}:{export_id}", key)
    ready, blocker = (legacy, publication) if reverse else (publication, legacy)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(storage._deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None)
        assert repo.delete_job(parent)
    assert storage._cleanup_rows(control, key) == [(publication, "READY")]
    if reverse:
        control.execute(
            "UPDATE controller_objects SET id=%s WHERE kind='pcap_export_cleanup' AND id=%s",
            (legacy, publication),
        )
    other = key + ".other"
    eligible = key + ".expired"
    later = repo._pcap_cleanup_id(f"retention:{export_id}", eligible)
    hold = {"state": "HELD"}
    if damage == "changed":
        hold["object_key"] = other
    insert = "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)"
    control.execute(insert, (blocker, Jsonb(hold)))
    control.execute(insert, (later, Jsonb({"object_key": eligible})))
    try:
        blob.put(other, storage._stage9_capture())
        blob.put(eligible, storage._stage9_capture())
        expected = storage._inventory(blob)
        del expected[eligible]
        assert repo.cleanup_pcap_export_orphans(
            now=datetime.now(UTC), max_age_seconds=60, limit=1
        ) == [eligible]
        storage._restart_export_worker(repo, blob)
        assert storage._inventory(blob) == expected
        assert storage._cleanup_rows(control, key) == [(ready, "READY")]
        assert control.execute(
            "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
            (blocker,),
        ).fetchone() == (hold,)
        assert blob.get(key) == storage._stage12_capture()
        assert blob.get(other) == storage._stage9_capture()
        storage._assert_minio_object_missing(blob, eligible)
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (blocker,)
        )
        blob.delete(other)
        storage._restart_export_worker(repo, blob)
    storage._assert_minio_object_missing(blob, key)
    assert not storage._cleanup_rows(control, key)


@pytest.mark.parametrize("expired", [True, False])
@pytest.mark.parametrize("effect", ["before_error", "after_ack", "held"])
def test_transport_failure_is_not_a_put_completion(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, expired: bool, effect: str
) -> None:
    repo, blob, control, parent, suffix, unrelated = live_export
    export_id = f"timeout-{suffix}"
    body = storage._stage9_capture()
    before = storage._inventory(blob)
    put = blob.client.put_object
    pending = []
    watch = "SELECT data FROM controller_objects WHERE kind='pcap_export_expiry' AND id=%s"
    hold = "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)"
    release = "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s"
    now = datetime.now(UTC) + timedelta(days=1)

    def timeout(bucket: str, key: str, reader: Any, length: int, **options: Any) -> None:
        # Consume the request, but order the actual provider effect independently
        # from the client exception. The reader belongs to the failed call.
        assert bucket == blob.bucket and reader.read(length) == body
        owner = repo._pcap_cleanup_id(f"publication:{export_id}", key)
        assert storage._cleanup_rows(control, key) == [(owner, "UPLOADING")]
        if expired:
            assert other.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1) == [key]
            assert control.execute(watch, (owner,)).fetchone()
        blocker = repo._pcap_cleanup_id(f"retention:{export_id}", key)
        pending.append((key, owner, blocker, options))
        if effect != "after_ack":
            put(bucket, key, io.BytesIO(body), length, **options)
        if effect == "held":
            control.execute(hold, (blocker, Jsonb({"object_key": key, "state": "HELD"})))
        raise TimeoutError("provider outcome uncertain")

    try:
        with closing(repo.for_background_worker()) as other:
            with monkeypatch.context() as patch:
                patch.setattr(blob.client, "put_object", timeout)
                with pytest.raises(ArtifactStorageError, match="upload failed") as error:
                    repo.save_export({"id": export_id, "job_id": parent}, body)
                assert isinstance(error.value.__cause__, TimeoutError)
            [(key, owner, blocker, options)] = pending
            if effect == "held":
                assert not other.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1)
                assert key in storage._inventory(blob) and blob.get(key) == body
                assert (blocker, "HELD") in storage._cleanup_rows(control, key)
                control.execute(release, (blocker,))
            assert storage._cleanup_rows(control, key) == [(owner, "READY")]
            assert other.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1) == [key]
            assert not storage._cleanup_rows(control, key)
            storage._assert_minio_object_missing(blob, key)
            if effect == "after_ack":
                put(blob.bucket, key, io.BytesIO(body), len(body), **options)
                assert blob.get(key) == body
        storage._restart_export_worker(repo, blob)
        assert blob.get(unrelated) == storage._stage12_capture()
        assert not control.execute(
            "SELECT 1 FROM controller_objects WHERE kind='export' AND id=%s", (export_id,)
        ).fetchone()
        assert storage._inventory(blob) == before
        storage._assert_minio_object_missing(blob, key)
        assert not storage._cleanup_rows(control, key)
        assert not control.execute(watch, (owner,)).fetchone()
    finally:
        for key, _, blocker, _ in pending:
            control.execute(release, (blocker,))
            if key not in before and key in storage._inventory(blob):
                blob.delete(key)
            if storage._cleanup_rows(control, key):
                storage._restart_export_worker(repo, blob)


@pytest.mark.parametrize(
    "fault", ["none", "delete", "upload_reply", "db_before_ack", "db_after_ack", "db_lost_reply"]
)
def test_write_between_provider_delete_and_ack_survives_stale_ack(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    repo, blob, control, parent, suffix, _ = live_export
    before = storage._inventory(blob)
    export_id = f"late-{suffix}"
    delete, put = blob.delete, blob.put_stream
    deleted, resume = threading.Event(), threading.Event()
    keys = []
    failed = []

    def fail_rearm(
        cursor: Any, cleanup_id: str, intent: dict[str, Any], *, uncertain: bool = False
    ) -> None:
        assert intent["object_key"] == keys[0]
        assert uncertain == (fault == "db_lost_reply")
        failed.append(cleanup_id)
        cursor.execute("SELECT 1/0")  # real SQL failure before the replacement can commit

    def pause_ack(key: str) -> None:
        if deleted.is_set():
            if fault == "delete":
                raise OSError("second deletion unavailable")
            delete(key)
            return
        delete(key)
        deleted.set()
        assert resume.wait(15)

    def late_write(key: str, *args: Any, **kwargs: Any) -> Any:
        keys.append(key)
        assert storage._cleanup_rows(control, key)[0][1] == "UPLOADING"
        sweeps.append(
            pool.submit(
                worker.cleanup_pcap_export_orphans,
                now=datetime.now(UTC) + timedelta(days=1),
                max_age_seconds=60,
                limit=1,
            )
        )
        assert deleted.wait(10)
        assert storage._cleanup_rows(control, key)[0][1] == "DELETING"
        storage._assert_minio_object_missing(blob, key)
        if fault == "db_after_ack":
            resume.set()
            assert sweeps[0].result(10) == [key]
            assert not storage._cleanup_rows(control, key)
            # The next observation can still precede the delayed PUT.
            assert not worker.cleanup_pcap_export_orphans(
                now=datetime.now(UTC), max_age_seconds=60, limit=1
            )
        result = put(key, *args, **kwargs)
        if fault in {"upload_reply", "db_lost_reply"}:
            raise OSError("lost upload reply")
        return result

    sweeps = []
    with closing(repo.for_background_worker()) as worker, ThreadPoolExecutor(1) as pool:
        assert worker.connection is not repo.connection
        with monkeypatch.context() as patch:
            patch.setattr(blob, "delete", pause_ack)
            patch.setattr(blob, "put_stream", late_write)
            if fault.startswith("db_"):
                patch.setattr(repo, "_ready_failed_upload", fail_rearm)
            try:
                error = (
                    OSError if fault in {"upload_reply", "db_lost_reply"} else ArtifactStorageError
                )
                with pytest.raises(error):
                    repo.save_export({"id": export_id, "job_id": parent}, storage._stage9_capture())
            finally:
                resume.set()
            [key] = keys
            assert sweeps[0].result(10) == [key]
    assert not control.execute(
        "SELECT 1 FROM controller_objects WHERE kind='export' AND id=%s", (export_id,)
    ).fetchone()
    watch = "SELECT data FROM controller_objects WHERE kind='pcap_export_expiry' AND id=%s"
    owner = repo._pcap_cleanup_id(f"publication:{export_id}", key)
    if fault.startswith("db_"):
        assert failed == [owner]
        receipt = control.execute(watch, (owner,)).fetchone()[0]
        assert receipt["object_key"] == key and receipt["export_id"] == export_id
        assert receipt["expired_claim"] and "lease_token" not in receipt
        assert blob.get(key) == storage._stage9_capture()
    elif fault != "none":
        assert blob.get(key) == storage._stage9_capture()
        [(owner, state)] = storage._cleanup_rows(control, key)
        assert owner == repo._pcap_cleanup_id(f"publication:{export_id}", key)
        assert state in {"READY", "DELETING"}
    if fault == "db_before_ack":
        _hold_during_reconciliation(repo, blob, control, parent, export_id, key)
    storage._restart_export_worker(repo, blob)
    assert not control.execute(watch, (owner,)).fetchone()
    assert storage._inventory(blob) == before and not storage._cleanup_rows(control, key)
    storage._assert_minio_object_missing(blob, key)


def _hold_during_reconciliation(
    repo: Any, blob: Any, control: Any, parent: str, export_id: str, key: str
) -> None:
    hold = repo._pcap_cleanup_id(f"job-delete:{parent}:{export_id}", key)
    peer = key + ".peer"
    insert = "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)"
    control.execute(insert, (hold, Jsonb({"state": "HELD"})))
    try:
        blob.put(peer, storage._stage9_capture())
        control.execute(insert, (repo._pcap_cleanup_id("peer", peer), Jsonb({"object_key": peer})))
        assert repo.cleanup_pcap_export_orphans(
            now=datetime.now(UTC), max_age_seconds=60, limit=1
        ) == [peer]
        storage._assert_minio_object_missing(blob, peer)
        storage._restart_export_worker(repo, blob)
        assert blob.get(key) == storage._stage9_capture()
        assert control.execute(
            "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
            (hold,),
        ).fetchone() == ({"state": "HELD"},)
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (hold,)
        )


def test_no_match_terminal_copy_is_not_a_crashed_attempt(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, _, _ = live_export
    worker, export_id = storage._async_live_worker(live_export, match=False)
    assert worker.run_once()
    job = repo.get_pcap_export_job(export_id)
    assert job["status"] == "FAILED" and job["error_code"] == "PCAP_NO_MATCH"
    key = job["object_key"]
    before = storage._inventory(blob)
    body = blob.get(key)
    read = "SELECT data FROM controller_objects WHERE kind='export' AND id=%s"
    metadata = control.execute(read, (export_id,)).fetchone()
    assert metadata[0]["published"] is False and metadata[0]["object_key"] == key
    [(owner, state)] = storage._cleanup_rows(control, key)
    assert state == "STAGED"
    original = control.execute(
        "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (owner,)
    ).fetchone()[0]
    called = []

    def reject_upload(target: str, *_args: Any, **_kwargs: Any) -> None:
        called.append(target)
        raise AssertionError("replacement must be rejected before the new PUT")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(blob, "put_stream", reject_upload)
            with pytest.raises(ArtifactAlreadyExistsError):
                repo.save_export({"id": export_id, "job_id": parent}, storage._stage9_capture())
    finally:
        if called:
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s) "
                "ON CONFLICT DO NOTHING",
                (export_id, Jsonb(metadata[0])),
            )
            control.execute(
                "UPDATE controller_objects SET data=%s WHERE kind='pcap_export_cleanup' AND id=%s",
                (Jsonb(original), owner),
            )
    assert not called
    storage._restart_export_worker(repo, blob)
    assert repo.get_pcap_export_job(export_id) == job
    assert control.execute(read, (export_id,)).fetchone() == metadata
    assert storage._inventory(blob) == before and blob.get(key) == body
    assert storage._cleanup_rows(control, key) == [(owner, "STAGED")]
    assert repo.delete_job(parent)
    storage._assert_minio_object_missing(blob, key)


def test_failed_lifecycle_alone_vetoes_orphan_claim(live_export: Any) -> None:
    repo, blob, control, _, _, _ = live_export
    worker, export_id = storage._async_live_worker(live_export, match=False)
    assert worker.run_once()
    job = repo.get_pcap_export_job(export_id)
    assert job["status"] == "FAILED" and job["error_code"] == "PCAP_NO_MATCH"
    key = job["object_key"]
    before = storage._inventory(blob)
    [(owner, state)] = storage._cleanup_rows(control, key)
    assert state == "STAGED"
    # A previous replacement may have left READY and removed only the metadata.
    update = (
        "UPDATE controller_objects SET data=data||%s WHERE kind='pcap_export_cleanup' AND id=%s"
    )
    with control.transaction():
        metadata = control.execute(
            "DELETE FROM controller_objects WHERE kind='export' AND id=%s RETURNING data",
            (export_id,),
        ).fetchone()[0]
        control.execute(update, (Jsonb({"state": "READY"}), owner))
    try:
        storage._restart_export_worker(repo, blob)
        assert storage._cleanup_rows(control, key) == [(owner, "READY")]
        assert storage._inventory(blob) == before
    finally:
        control.execute(
            "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s)",
            (export_id, Jsonb(metadata)),
        )
        control.execute(update, (Jsonb({"state": "STAGED"}), owner))


@pytest.mark.parametrize("action", ["sweep", "parent"])
@pytest.mark.parametrize("damage", ["attempt", "lease_token", "boolean", "missing"])
def test_staged_copy_requires_its_own_attempt(live_export: Any, action: str, damage: str) -> None:
    repo, blob, control, parent, suffix, unrelated = live_export
    export_id = f"old-{suffix}"
    entry = {
        "job_id": parent,
        "id": export_id,
        "published": False,
        "created_at": "2000-01-01",
        "attempt": 1,
        "lease_token": uuid4().hex,
    }
    artifact = repo.save_export(entry, storage._stage9_capture())
    key = artifact["object_key"]
    [(owner, state)] = storage._cleanup_rows(control, key)
    assert state == "STAGED" and owner == repo._pcap_cleanup_id(f"publication:{export_id}", key)
    later = repo.save_export(
        dict(entry, id=f"later-{suffix}", created_at="2000-01-02"), storage._stage9_capture()
    )["object_key"]
    read = "SELECT data FROM controller_objects WHERE kind=%s AND id=%s"
    write = "UPDATE controller_objects SET data=%s WHERE kind='pcap_export_cleanup' AND id=%s"
    original = control.execute(read, ("pcap_export_cleanup", owner)).fetchone()[0]
    changed = dict(original)
    if damage == "missing":
        del changed["attempt"]
    elif damage == "lease_token":
        changed["lease_token"] = uuid4().hex
    else:
        changed["attempt"] = True if damage == "boolean" else 2
    expected = storage._inventory(blob)
    now = datetime.now(UTC)
    try:
        assert control.execute(write, (Jsonb(changed), owner)).rowcount == 1
        if action == "parent":
            with pytest.raises(ExportQueueStorageError):
                repo.delete_job(parent)
            assert repo.get_job_summary(parent)
            assert not control.execute(
                "SELECT 1 FROM audit_events WHERE kind='job-delete' AND object_id=%s", (parent,)
            ).fetchall()
        else:
            del expected[later]
            for removed in ([later], []):
                assert (
                    repo.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1)
                    == removed
                )
            storage._assert_minio_object_missing(blob, later)
            assert not storage._cleanup_rows(control, later)
        assert storage._inventory(blob) == expected
        assert blob.get(key) == storage._stage9_capture()
        assert blob.get(unrelated) == storage._stage12_capture()
        assert control.execute(read, ("pcap_export_cleanup", owner)).fetchone() == (changed,)
        assert control.execute(read, ("export", export_id)).fetchone() == (artifact,)
    finally:
        control.execute(write, (Jsonb(original), owner))
    if action == "parent":
        assert repo.delete_job(parent)
    else:
        assert repo.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1) == [key]
    storage._assert_minio_object_missing(blob, key)
    assert not storage._cleanup_rows(control, key)


@pytest.mark.parametrize("damage", ["attempt", "lease_token", "export_id"])
def test_completion_cannot_consume_another_staged_owner(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    repo, blob, control, _, _, _ = live_export
    worker, export_id = storage._async_live_worker(live_export)
    complete = repo.complete_pcap_export_job
    attempts = []

    def check(*args: Any, **kwargs: Any) -> bool:
        key = kwargs["artifact"]["object_key"]
        [(owner, state)] = storage._cleanup_rows(control, key)
        assert state == "STAGED"
        read = "SELECT data FROM controller_objects WHERE kind=%s AND id=%s"
        write = "UPDATE controller_objects SET data=%s WHERE kind='pcap_export_cleanup' AND id=%s"
        original = control.execute(read, ("pcap_export_cleanup", owner)).fetchone()[0]
        changed = dict(original)
        changed[damage] = True if damage == "attempt" else uuid4().hex
        try:
            assert control.execute(write, (Jsonb(changed), owner)).rowcount == 1
            won = complete(*args, **kwargs)
            attempts.append(won)
            if won:
                return True
            assert control.execute(read, ("pcap_export_cleanup", owner)).fetchone() == (changed,)
            assert control.execute(read, ("export", export_id)).fetchone()[0]["published"] is False
        finally:
            control.execute(write, (Jsonb(original), owner))
        return complete(*args, **kwargs)

    monkeypatch.setattr(repo, "complete_pcap_export_job", check)
    assert worker.run_once()
    assert attempts == [False]
    job = repo.get_pcap_export_job(export_id)
    assert job["status"] == "COMPLETED" and blob.get(job["object_key"])
    assert not storage._cleanup_rows(control, job["object_key"])


@pytest.mark.parametrize("action", ["parent", "retention", "worker"])
def test_inline_ack_cannot_consume_a_new_worker_claim(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    repo, blob, control, parent, _, key = live_export
    if action == "retention":
        worker, export_id = storage._async_live_worker(live_export)
        assert worker.run_once()
        key = repo.get_pcap_export_job(export_id)["object_key"]
    elif action == "worker":
        with monkeypatch.context() as patch:
            owner = storage._deletion_owner(repo, patch)
            patch.setattr(owner, "_cleanup_deleted_job", lambda _: None)
            assert repo.delete_job(parent)
    delete = blob.delete
    claims = []
    read = (
        "SELECT id,data->>'cleanup_claim' FROM controller_objects WHERE kind='pcap_export_cleanup' "
        "AND data->>'object_key'=%s AND data->>'state'='DELETING'"
    )

    def reclaim(target: str) -> None:
        assert target == key
        if claims:
            raise OSError("worker delete unavailable")
        delete(target)
        [(owner, initial)] = control.execute(read, (key,)).fetchall()
        assert bool(initial) == (action == "worker")
        claims.append(owner)
        assert (
            other.cleanup_pcap_export_orphans(now=datetime.now(UTC), max_age_seconds=60, limit=1)
            == []
        )
        [(same, nonce)] = control.execute(read, (key,)).fetchall()
        assert same == owner and nonce and nonce != initial
        claims.append(nonce)

    with closing(repo.for_background_worker()) as other, monkeypatch.context() as patch:
        patch.setattr(blob, "delete", reclaim)
        if action == "parent":
            assert repo.delete_job(parent)
        elif action == "worker":
            removed = repo.cleanup_pcap_export_orphans(
                now=datetime.now(UTC), max_age_seconds=60, limit=1
            )
            assert removed == [key]
        else:
            assert repo.retain_pcap_export_jobs(
                now=datetime.now(UTC) + timedelta(days=1),
                max_age_seconds=60,
                max_count=100,
                max_artifact_bytes=10**6,
            ) == [export_id]
    assert len(claims) == 2
    assert control.execute(read, (key,)).fetchall() == [tuple(claims)]
    storage._assert_minio_object_missing(blob, key)
    storage._restart_export_worker(repo, blob)
    assert not storage._cleanup_rows(control, key)


@pytest.mark.parametrize("operation", ["publish", "sweep"])
def test_cleanup_cannot_commit_a_callers_transaction(live_export: Any, operation: str) -> None:
    repo, blob, control, parent, suffix, key = live_export
    shared = repo.connection
    before = storage._inventory(blob)
    read = "SELECT data FROM controller_objects WHERE kind='export' AND id=%s"
    original = control.execute(read, (suffix,)).fetchone()
    try:
        shared.execute(
            "UPDATE controller_objects SET data=data||%s WHERE kind='export' AND id=%s",
            (Jsonb({"published": False, "created_at": "2000-01-01"}), suffix),
        )
        if operation == "publish":
            with pytest.raises(ArtifactStorageError):
                repo.save_export({"id": suffix, "job_id": parent}, storage._stage9_capture())
        else:
            with pytest.raises(ExportQueueStorageError):
                repo.cleanup_pcap_export_orphans(now=datetime.now(UTC), max_age_seconds=60, limit=1)
        assert control.execute(read, (suffix,)).fetchone() == original
        assert shared.execute(read, (suffix,)).fetchone()[0]["published"] is False
        assert storage._inventory(blob) == before and blob.get(key) == storage._stage12_capture()
    finally:
        shared.rollback()
    assert control.execute(read, (suffix,)).fetchone() == original


@pytest.mark.parametrize("change", ["sibling", "attempt"])
def test_aged_copy_rechecks_ownership_after_selection(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    repo, blob, control, parent, suffix, _ = live_export
    export_id = f"aged-{suffix}"
    key = repo.save_export(
        {"id": export_id, "job_id": parent, "created_at": "2000-01-01", "published": False},
        storage._stage9_capture(),
    )["object_key"]
    before = storage._inventory(blob)
    cleanup_id = repo._pcap_cleanup_id
    owner = cleanup_id(f"publication:{export_id}", key)
    blocker = cleanup_id(f"job-delete:{parent}:{export_id}", key)
    read = "SELECT data FROM controller_objects WHERE kind=%s AND id=%s"
    original = control.execute(read, ("pcap_export_cleanup", owner)).fetchone()[0]
    artifact = control.execute(read, ("export", export_id)).fetchone()
    update = "UPDATE controller_objects SET data=%s WHERE kind='pcap_export_cleanup' AND id=%s"
    changed = []

    def intervene(scope: str, target: str) -> str:
        assert target == key and not changed
        if change == "sibling":
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (blocker, Jsonb({"state": "HELD"})),
            )
        else:
            control.execute(update, (Jsonb(dict(original, attempt=2)), owner))
        changed.append(target)
        return cleanup_id(scope, target)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(repo, "_pcap_cleanup_id", intervene)
            removed = repo.cleanup_pcap_export_orphans(
                now=datetime.now(UTC), max_age_seconds=60, limit=1
            )
        assert changed == [key] and removed == []
        assert control.execute(read, ("export", export_id)).fetchone() == artifact
        assert storage._cleanup_rows(control, key) == [(owner, "STAGED")]
        assert storage._inventory(blob) == before and blob.get(key) == storage._stage9_capture()
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (blocker,)
        )
        control.execute(update, (Jsonb(original), owner))
    removed = repo.cleanup_pcap_export_orphans(now=datetime.now(UTC), max_age_seconds=60, limit=1)
    assert removed == [key]


def test_sensor_failure_cannot_roll_back_another_exports_compensation(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, suffix, sync_key = live_export
    worker, export_id = storage._async_live_worker(live_export)
    connection = repo.connection
    rollback, lookup = connection.rollback, repo._get
    complete, execute = repo.complete_pcap_export_job, psycopg.Cursor.execute
    failed, transition, finished = threading.Event(), threading.Event(), threading.Event()
    segment_id = f"failing-{suffix}"
    segment = {"id": segment_id, "sensor_id": suffix, "analysis_job_id": parent}
    rollbacks = []
    keys = []

    def rollback_sensor() -> None:
        rollbacks.append(True)
        if len(rollbacks) == 1:
            rollback()
            return
        # A redundant rollback after leaving the lock can split the next transaction.
        failed.set()
        assert transition.wait(10)
        rollback()
        finished.set()

    def readback(kind: str, object_id: str) -> Any:
        if kind == "sensor_pcap" and object_id == segment_id:
            finished.set()
            failed.set()
        return lookup(kind, object_id)

    def interleave(cursor: Any, sql: Any, *args: Any, **kwargs: Any) -> Any:
        if cursor.connection is connection and "VALUES('sensor_pcap'" in str(sql):
            return execute(cursor, "SELECT 1/0")
        result = execute(cursor, sql, *args, **kwargs)
        if (
            cursor.connection is connection
            and "SET data=jsonb_set" in str(sql)
            and '"READY"' in str(sql)
        ):
            transition.set()
            assert finished.wait(10)
        return result

    def cancel(*args: Any, **kwargs: Any) -> bool:
        keys.append(kwargs["artifact"]["object_key"])
        repo.cancel_pcap_export_job(export_id)
        cancelled = complete(*args, **kwargs)
        assert not cancelled
        errors.append(pool.submit(repo.save_sensor_pcap, segment, storage._stage9_capture()))
        assert failed.wait(10)
        return cancelled

    errors = []
    with monkeypatch.context() as patch, ThreadPoolExecutor(1) as pool:
        patch.setattr(psycopg.Cursor, "execute", interleave)
        patch.setattr(connection, "rollback", rollback_sensor)
        patch.setattr(repo, "_get", readback)
        patch.setattr(repo, "complete_pcap_export_job", cancel)
        try:
            assert worker.run_once()
            assert transition.is_set()
            with pytest.raises(psycopg.errors.DivisionByZero):
                errors[0].result(10)
        finally:
            transition.set()
    [key] = keys
    assert repo.get_pcap_export_job(export_id)["status"] == "CANCELLED"
    assert not control.execute(
        "SELECT 1 FROM controller_objects WHERE kind='export' AND id=%s", (export_id,)
    ).fetchone()
    assert blob.get(sync_key) == storage._stage12_capture()
    assert repo.delete_job(parent)
    storage._restart_export_worker(repo, blob)
    assert not storage._cleanup_rows(control, key)
    storage._assert_minio_object_missing(blob, key)
    assert rollbacks == [True]


def test_sensor_commit_and_readback_loss_preserves_linked_copy(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, suffix, _ = live_export
    segment_id = f"lost-{suffix}"
    segment = {"id": segment_id, "sensor_id": suffix, "analysis_job_id": parent}
    commit = repo.connection.commit
    read = "SELECT data->>'object_key' FROM controller_objects WHERE kind='sensor_pcap' AND id=%s"
    attempts = []

    def lose_commit() -> None:
        commit()
        if control.execute(read, (segment_id,)).fetchone():
            raise psycopg.OperationalError("lost sensor commit reply")

    def lose_readback(kind: str, object_id: str) -> None:
        attempts.append((kind, object_id))
        raise psycopg.OperationalError("sensor readback unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(repo.connection, "commit", lose_commit)
        patch.setattr(repo, "_get", lose_readback)
        with pytest.raises(psycopg.OperationalError, match="lost sensor commit reply"):
            repo.save_sensor_pcap(segment, storage._stage9_capture())
    assert attempts == [("sensor_pcap", segment_id)]
    key = control.execute(read, (segment_id,)).fetchone()[0]
    assert key in storage._inventory(blob) and blob.get(key) == storage._stage9_capture()
    assert repo.delete_job(parent)
    storage._assert_minio_object_missing(blob, key)


def test_sensor_commit_reply_loss_after_parent_handoff_respects_hold(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, suffix, _ = live_export
    segment_id = f"handoff-{suffix}"
    segment = {"id": segment_id, "sensor_id": suffix, "analysis_job_id": parent}
    commit = repo.connection.commit
    read = "SELECT data->>'object_key' FROM controller_objects WHERE kind='sensor_pcap' AND id=%s"
    change = (
        "UPDATE controller_objects SET data=data || %s WHERE kind='pcap_export_cleanup' AND id=%s"
    )
    held = []

    def handoff() -> None:
        commit()
        row = control.execute(read, (segment_id,)).fetchone()
        if row is None:
            return
        key = row[0]
        assert repo.delete_job(parent)
        [(owner, state)] = storage._cleanup_rows(control, key)
        assert state == "READY"
        control.execute(change, (Jsonb({"state": "HELD"}), owner))
        held.append((owner, key))
        raise psycopg.OperationalError("lost reply after deletion")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                storage._deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None
            )
            patch.setattr(repo.connection, "commit", handoff)
            with pytest.raises(psycopg.OperationalError, match="lost reply after deletion"):
                repo.save_sensor_pcap(segment, storage._stage9_capture())
        [(owner, key)] = held
        storage._restart_export_worker(repo, blob)
        assert storage._cleanup_rows(control, key) == [(owner, "HELD")]
        assert key in storage._inventory(blob) and blob.get(key) == storage._stage9_capture()
    finally:
        for owner, _ in held:
            control.execute(change, (Jsonb({"state": "READY"}), owner))
        storage._restart_export_worker(repo, blob)
    storage._assert_minio_object_missing(blob, key)


@pytest.fixture
def upload_generation(live_export: Any) -> Iterator[tuple[Any, ...]]:
    repo, blob, control, _, suffix, unrelated = live_export
    job_id = f"upload-{suffix}"
    content = storage._stage9_capture()
    source = {
        "packet_bytes_retained": True,
        "capture_format": "PCAP",
        "size_bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "packet_count": 1,
    }
    _, created = repo.create_job(
        {
            "id": job_id,
            "idempotency_key": job_id,
            "mode": "PCAP_UPLOAD",
            "status": "COMPLETED",
            "source": source,
        }
    )
    assert created
    try:
        repo.save_job_capture(job_id, content)
        old = repo.get_capture_source_version(job_id).object_key
        assert blob.get(old) == content and not storage._cleanup_rows(control, old)
        yield repo, blob, control, job_id, content, old
        assert blob.get(unrelated) == storage._stage12_capture()
    finally:
        repo.delete_job(job_id)
        storage._restart_export_worker(repo, blob)


@pytest.mark.parametrize("handoff", ["winner", "winner_held", "parent", "parent_held"])
def test_capture_reply_loss_does_not_take_back_cleanup(
    upload_generation: Any, monkeypatch: pytest.MonkeyPatch, handoff: str
) -> None:
    repo, blob, control, job_id, body, old = upload_generation
    commit = repo.connection.commit
    published = []
    read = (
        "SELECT object_key FROM pcap_capture_source_versions "
        "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s"
    )
    update = (
        "UPDATE controller_objects SET data=data||%s WHERE kind='pcap_export_cleanup' AND id=%s"
    )

    def lose_reply() -> None:
        commit()
        row = control.execute(read, (job_id,)).fetchone()
        if published or row is None or row[0] == old:
            return
        key = row[0]
        assert blob.get(key) == body
        owner = repo._pcap_cleanup_id(f"job-delete:{job_id}:capture", key)
        if handoff.startswith("parent"):
            with closing(repo.for_background_worker()) as other, monkeypatch.context() as patch:
                session = storage._deletion_owner(other, patch)
                patch.setattr(session, "_cleanup_deleted_job", lambda _: None)
                assert other.delete_job(job_id)
            assert storage._cleanup_rows(control, key) == [(owner, "READY")]
            if handoff == "parent_held":
                control.execute(update, (Jsonb({"state": "HELD"}), owner))
        elif handoff == "winner_held":
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (owner, Jsonb({"object_key": key, "state": "HELD"})),
            )
        published.append((owner, key))
        raise psycopg.OperationalError("lost commit acknowledgement")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(repo.connection, "commit", lose_reply)
            with pytest.raises(ArtifactStorageError, match="version persistence failed") as error:
                repo.save_job_capture(job_id, body)
        assert isinstance(error.value.__cause__, psycopg.OperationalError)
        [(owner, key)] = published
        if handoff == "parent":
            assert storage._cleanup_rows(control, key) == [(owner, "READY")]
            assert blob.get(key) == body
        storage._restart_export_worker(repo, blob)
        storage._assert_minio_object_missing(blob, old)
        assert not storage._cleanup_rows(control, old)
        if handoff == "parent":
            storage._assert_minio_object_missing(blob, key)
            assert not storage._cleanup_rows(control, key)
        else:
            assert key in storage._inventory(blob) and blob.get(key) == body
            expected = [(owner, "HELD")] if handoff.endswith("held") else []
            assert storage._cleanup_rows(control, key) == expected
        if handoff.startswith("winner"):
            assert control.execute(read, (job_id,)).fetchone() == (key,)
            assert repo.get_job_capture(job_id) == body
    finally:
        for owner, _ in published:
            if handoff == "winner_held":
                control.execute(
                    "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                    (owner,),
                )
            elif handoff == "parent_held":
                control.execute(update, (Jsonb({"state": "READY"}), owner))
                storage._restart_export_worker(repo, blob)
    if handoff == "parent_held":
        storage._assert_minio_object_missing(blob, key)
        assert not storage._cleanup_rows(control, key)


@pytest.mark.parametrize("action", ["replace", "parent"])
@pytest.mark.parametrize("damage", ["held", "missing", "changed", "sibling"])
def test_original_hold_survives_capture_replacement_and_parent_delete(
    upload_generation: Any, action: str, damage: str, caplog: pytest.LogCaptureFixture
) -> None:
    repo, blob, control, job_id, body, old = upload_generation
    owner = repo._pcap_cleanup_id(f"capture-replacement:{job_id}", old)
    if damage == "sibling":
        owner = repo._pcap_cleanup_id(f"job-delete:{job_id}:capture", old)
    hold = {"state": "HELD"}
    if damage != "missing":
        hold["object_key"] = old + ".other" if damage == "changed" else old
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
        (owner, Jsonb(hold)),
    )
    before = storage._inventory(blob)
    try:
        if action == "replace":
            with pytest.raises(ArtifactStorageError):
                repo.save_job_capture(job_id, body)
        else:
            with pytest.raises(ExportQueueStorageError):
                repo.delete_job(job_id)
        reason = "conflicting cleanup intent" if action == "parent" else "capture reservation"
        assert any(
            "PCAP cleanup held" in message and job_id in message and reason in message
            for message in caplog.messages
        )
        storage._restart_export_worker(repo, blob)
        assert repo.get_capture_source_version(job_id).object_key == old
        assert repo.get_job_capture(job_id) == body and storage._inventory(blob) == before
        assert control.execute(
            "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
            (owner,),
        ).fetchone() == (hold,)
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (owner,)
        )
    assert repo.delete_job(job_id)
    storage._assert_minio_object_missing(blob, old)


@pytest.mark.parametrize("expired", [False, True])
def test_capture_put_effect_after_timeout_is_recovered(
    upload_generation: Any, monkeypatch: pytest.MonkeyPatch, expired: bool
) -> None:
    repo, blob, control, job_id, body, old = upload_generation
    before = storage._inventory(blob)
    put = blob.put
    delayed = []
    now = datetime.now(UTC) + timedelta(days=1)

    def timeout(key: str, data: bytes) -> None:
        assert data == body and key != old
        delayed.append(key)
        if expired:
            other.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1)
        raise TimeoutError("capture write still pending")

    try:
        with closing(repo.for_background_worker()) as other:
            with monkeypatch.context() as patch:
                patch.setattr(blob, "put", timeout)
                with pytest.raises(ArtifactStorageError) as error:
                    repo.save_job_capture(job_id, body)
            assert isinstance(error.value.__cause__, TimeoutError)
            [key] = delayed
            other.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1)
            assert not storage._cleanup_rows(control, key)
            put(key, body)
            assert blob.get(key) == body
        storage._restart_export_worker(repo, blob)
        assert repo.get_capture_source_version(job_id).object_key == old
        assert storage._inventory(blob) == before
        assert blob.get(old) == body
        storage._assert_minio_object_missing(blob, key)
        assert not storage._cleanup_rows(control, key)
        assert not control.execute(
            "SELECT 1 FROM controller_objects WHERE kind='pcap_export_expiry' "
            "AND data->>'object_key'=%s",
            (key,),
        ).fetchone()
    finally:
        for key in delayed:
            if key not in before and key in storage._inventory(blob):
                blob.delete(key)


@pytest.mark.parametrize("inherited", [False, True])
@pytest.mark.parametrize("protection", ["none", "held", "missing"])
def test_replacing_a_versionless_upload_checks_only_its_own_legacy_key(
    live_export: Any, inherited: bool, protection: str
) -> None:
    repo, blob, control, parent, suffix, unrelated = live_export
    job_id = f"legacy-{suffix}"
    key = repo._capture_key(job_id)
    body = storage._stage9_capture()
    source = {
        "packet_bytes_retained": True,
        "capture_format": "PCAP",
        "size_bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "packet_count": 1,
    }
    _, created = repo.create_job(
        {
            "id": job_id,
            "idempotency_key": job_id,
            "mode": "PCAP_UPLOAD",
            "status": "COMPLETED",
            "source": source,
            "parent_job_id": parent if inherited else None,
        }
    )
    assert created and repo.get_capture_source_version(job_id) is None
    before = storage._inventory(blob)
    assert key not in before
    blob.put(key, body)
    owner = repo._pcap_cleanup_id(f"job-delete:{job_id}:capture", key)
    hold = {"state": "HELD"}
    if protection == "held":
        hold["object_key"] = key
    try:
        if protection != "none":
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (owner, Jsonb(hold)),
            )
        if protection != "none" and not inherited:
            with pytest.raises(ArtifactStorageError):
                repo.save_job_capture(job_id, body)
            assert repo.get_capture_source_version(job_id) is None
        else:
            repo.save_job_capture(job_id, body)
            current = repo.get_capture_source_version(job_id).object_key
            assert current != key and blob.get(current) == body
        storage._restart_export_worker(repo, blob)
        if protection != "none":
            assert control.execute(
                "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                (owner,),
            ).fetchone() == (hold,)
        if inherited or protection != "none":
            assert blob.get(key) == body
        else:
            storage._assert_minio_object_missing(blob, key)
        assert blob.get(unrelated) == storage._stage12_capture()
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
            "AND data=%s::jsonb",
            (owner, Jsonb(hold)),
        )
        repo.delete_job(job_id)
        storage._restart_export_worker(repo, blob)
        if inherited:
            assert blob.get(key) == body
            blob.delete(key)
    assert storage._inventory(blob) == before and not storage._cleanup_rows(control, key)


@pytest.mark.parametrize("missing_key", [False, True])
@pytest.mark.parametrize("path", ["ready", "aged", "retention"])
def test_hold_committed_during_claim_prevents_provider_delete(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, missing_key: bool, path: str
) -> None:
    repo, blob, control, parent, export_id, key = live_export
    if path == "ready":
        with monkeypatch.context() as patch:
            owner = storage._deletion_owner(repo, patch)
            patch.setattr(owner, "_cleanup_deleted_job", lambda _: None)
            assert repo.delete_job(parent)
    elif path == "aged":
        control.execute(
            "UPDATE controller_objects SET data=data||%s WHERE kind='export' AND id=%s",
            (Jsonb({"published": False, "created_at": "2000-01-01T00:00:00Z"}), export_id),
        )
    else:
        worker, export_id = storage._async_live_worker(live_export)
        assert worker.run_once()
        key = repo.get_pcap_export_job(export_id)["object_key"]
    before = storage._inventory(blob)
    body = blob.get(key)
    claim = "retention" if path == "retention" else "publication"
    sibling = "publication" if path == "retention" else "retention"
    claimant = repo._pcap_cleanup_id(f"{claim}:{export_id}", key)
    blocker = repo._pcap_cleanup_id(f"{sibling}:{export_id}", key)
    hold = {"state": "HELD"}
    if not missing_key:
        hold["object_key"] = key
    connection = repo.connection
    commit = connection.commit
    pauses = []
    read = (
        "SELECT data->>'state' FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s"
    )

    def interleave() -> None:
        with connection.cursor() as cursor:
            cursor.execute(read, (claimant,))
            if not pauses and cursor.fetchone() == ("DELETING",):
                assert control.execute(read, (claimant,)).fetchone() != ("DELETING",)
                control.execute(
                    "INSERT INTO controller_objects(kind,id,data) "
                    "VALUES ('pcap_export_cleanup',%s,%s)",
                    (blocker, Jsonb(hold)),
                )
                pauses.append(True)
        commit()

    now = datetime.now(UTC) + timedelta(days=1)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(connection, "commit", interleave)
            if path == "retention":
                assert repo.retain_pcap_export_jobs(
                    now=now, max_age_seconds=60, max_count=100, max_artifact_bytes=10**6
                ) == [export_id]
            else:
                assert not repo.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=1)
        assert pauses == [True]
        storage._restart_export_worker(repo, blob)
        assert control.execute(read, (blocker,)).fetchone() == ("HELD",)
        assert control.execute(read, (claimant,)).fetchone() == ("DELETING",)
        assert storage._inventory(blob) == before and blob.get(key) == body
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (blocker,)
        )
        storage._restart_export_worker(repo, blob)
    storage._assert_minio_object_missing(blob, key)
    assert not storage._cleanup_rows(control, key)


def test_expiry_watch_is_not_starved_by_new_uncertain_uploads(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, suffix, unrelated = live_export
    before = storage._inventory(blob)
    pending: list[tuple[str, str]] = []
    body = storage._stage9_capture()

    def timeout(key: str, *args: Any, **kwargs: Any) -> None:
        owner = repo._pcap_cleanup_id(f"publication:{export_id}", key)
        pending.append((key, owner))
        raise TimeoutError("write pending")

    def sweep() -> None:
        with closing(repo.for_background_worker()) as other:
            other.cleanup_pcap_export_orphans(now=datetime.now(UTC), max_age_seconds=60, limit=4)

    watch = "SELECT data FROM controller_objects WHERE kind='pcap_export_expiry' AND id=%s"
    try:
        for i in range(6):
            export_id = f"pending-{suffix}-{i}"
            with monkeypatch.context() as patch:
                patch.setattr(blob, "put_stream", timeout)
                with pytest.raises(TimeoutError, match="write pending"):
                    repo.save_export({"id": export_id, "job_id": parent}, body)
            sweep()
            key, owner = pending[-1]
            assert control.execute(watch, (owner,)).fetchone()
            if i == 1:
                # The first watch has been checked once while the PUT was absent.
                assert control.execute(watch, (pending[0][1],)).fetchone()
                blob.put(pending[0][0], body)
            if i:
                blob.put(key, body)
        old, owner = pending[0]
        storage._assert_minio_object_missing(blob, old)
        assert not control.execute(watch, (owner,)).fetchone()
        assert blob.get(unrelated) == storage._stage12_capture()
    finally:
        for _ in pending:
            sweep()
    assert storage._inventory(blob) == before
    assert not any(control.execute(watch, (owner,)).fetchone() for _, owner in pending)


@pytest.mark.parametrize("fault", ["readback", "offline", "delete", "late_put", "held"])
def test_sensor_unpublished_copy_remains_recoverable(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    repo, blob, control, parent, suffix, unrelated = live_export
    segment_id = f"unpublished-{suffix}"
    segment = {"id": segment_id, "sensor_id": suffix, "analysis_job_id": parent}
    before = storage._inventory(blob)
    body = storage._stage9_capture()
    put = blob.put
    execute = psycopg.Cursor.execute
    connection = repo.connection
    keys = []
    holds = []

    def upload(key: str, content: bytes) -> None:
        assert not repo._lock._is_owned() and content == body
        keys.append(key)
        if fault == "late_put":
            raise TimeoutError("provider pending")
        put(key, content)
        assert blob.get(key) == content
        if fault == "held":
            blocker = repo._pcap_cleanup_id(f"job-delete:{parent}:sensor-pcap:{segment_id}", key)
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (blocker, Jsonb({"state": "HELD", "object_key": key})),
            )
            holds.append(blocker)

    def interrupt(cursor: Any, sql: Any, *args: Any, **kwargs: Any) -> Any:
        if cursor.connection is connection and keys:
            if fault == "offline":
                raise psycopg.OperationalError("publication database unavailable")
            if "INSERT INTO controller_objects" in str(sql) and "VALUES('sensor_pcap'" in str(sql):
                return execute(cursor, "SELECT 1/0")
        return execute(cursor, sql, *args, **kwargs)

    def unavailable(*args: Any, **kwargs: Any) -> None:
        raise psycopg.OperationalError("readback or provider unavailable")

    def sweep() -> None:
        with closing(repo.for_background_worker()) as other:
            other.cleanup_pcap_export_orphans(
                now=datetime.now(UTC) + timedelta(days=1), max_age_seconds=60, limit=5
            )

    try:
        with monkeypatch.context() as patch:
            patch.setattr(blob, "put", upload)
            patch.setattr(psycopg.Cursor, "execute", interrupt)
            if fault in {"offline", "readback"}:
                patch.setattr(repo, "_get", unavailable)
            if fault in {"offline", "delete"}:
                patch.setattr(blob, "delete", unavailable)
            with pytest.raises((psycopg.Error, TimeoutError, ArtifactStorageError)):
                repo.save_sensor_pcap(segment, body)
        [key] = keys
        assert not control.execute(
            "SELECT 1 FROM controller_objects WHERE kind='sensor_pcap' AND id=%s "
            "UNION ALL SELECT 1 FROM audit_events WHERE kind='sensor_pcap' AND object_id=%s",
            (segment_id, segment_id),
        ).fetchone()
        sweep()
        if fault == "late_put":
            put(key, body)
        if holds:
            assert blob.get(key) == body
            assert (holds[0], "HELD") in storage._cleanup_rows(control, key)
        assert blob.get(unrelated) == storage._stage12_capture()
    finally:
        for blocker in holds:
            control.execute(
                "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                (blocker,),
            )
        sweep()
    assert storage._inventory(blob) == before and not storage._cleanup_rows(control, key)
    storage._assert_minio_object_missing(blob, key)


@pytest.mark.parametrize("phase", ["inline", "worker", "committing", "inherited", "released"])
def test_legacy_owner_restored_before_cleanup(
    live_export: Any, phase: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, suffix, unrelated = live_export
    job_id = f"restored-{suffix}"
    job = {
        "id": job_id,
        "idempotency_key": job_id,
        "mode": "PCAP_UPLOAD",
        "status": "COMPLETED",
        "source": {"packet_bytes_retained": True},
    }
    key = repo._capture_key(job_id)
    owner = repo._pcap_cleanup_id(f"job-delete:{job_id}:capture", key)
    before = storage._inventory(blob)
    assert key not in before and repo.create_job(job)[1]
    body = storage._stage9_capture()
    blob.put(key, body)
    restored = []

    def restore() -> None:
        assert storage._cleanup_rows(control, key) == [(owner, "READY")]
        metadata = dict(job, parent_job_id=parent if phase == "inherited" else None)
        if phase == "released":
            metadata["source"] = {"packet_bytes_retained": False}
        assert writer.get_job_summary(job_id) is None
        writer.save_job_metadata(metadata)
        assert writer.get_capture_source_version(job_id) is None
        restored.append(True)

    def after_delete(work: list[tuple[str, str]]) -> None:
        assert work == [(owner, key)]
        if phase == "inline":
            restore()
            drain(work)

    def commit() -> None:
        state = connection.execute(
            "SELECT data->>'state' FROM controller_objects "
            "WHERE kind='pcap_export_cleanup' AND id=%s",
            (owner,),
        ).fetchone()
        if state == ("DELETING",) and not restored:
            restore()
        original_commit()

    try:
        with closing(repo.for_background_worker()) as writer:
            with monkeypatch.context() as patch:
                session = storage._deletion_owner(repo, patch)
                drain = session._cleanup_deleted_job
                patch.setattr(session, "_cleanup_deleted_job", after_delete)
                assert repo.delete_job(job_id)
            if phase not in {"inline", "committing"}:
                restore()
            with closing(repo.for_background_worker()) as worker, monkeypatch.context() as patch:
                if phase == "committing":
                    connection = worker.connection
                    original_commit = connection.commit
                    patch.setattr(connection, "commit", commit)
                worker.cleanup_pcap_export_orphans(
                    now=datetime.now(UTC), max_age_seconds=60, limit=1
                )
        assert restored == [True]
        assert blob.get(unrelated) == storage._stage12_capture()
        if phase not in {"released", "inherited"}:
            state = "DELETING" if phase == "committing" else "READY"
            assert storage._cleanup_rows(control, key) == [(owner, state)]
            assert blob.get(key) == body
            storage._restart_export_worker(repo, blob)
            assert blob.get(key) == body
        else:
            storage._assert_minio_object_missing(blob, key)
            assert not storage._cleanup_rows(control, key)
    finally:
        repo.save_job_metadata(dict(job, source={"packet_bytes_retained": False}))
        storage._restart_export_worker(repo, blob)
        repo.delete_job(job_id)
    assert storage._inventory(blob) == before and not storage._cleanup_rows(control, key)


@pytest.mark.parametrize("source", ["export", "sensor", "aged"])
@pytest.mark.parametrize("pressure", ["failure", "arrivals"])
def test_cleanup_rotates_one_slot_across_restarts(
    live_export: Any,
    upload_generation: Any,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    pressure: str,
) -> None:
    repo, blob, control, job_id, body, original = upload_generation
    _, _, _, parent, suffix, unrelated = live_export
    before = storage._inventory(blob)
    put, delete = blob.put, blob.delete
    delayed: list[str] = []
    earlier: list[str] = []
    calls: list[str] = []

    def defer(target: str, *args: Any, **kwargs: Any) -> None:
        delayed.append(target)
        raise TimeoutError("pending write")

    def fail_capture(target: str, content: bytes) -> None:
        put(target, content)
        earlier.append(target)
        raise TimeoutError("lost upload reply")

    def remove(target: str) -> None:
        calls.append(target)
        if pressure == "failure" and target in earlier:
            raise OSError("only this key is unavailable")
        delete(target)

    def sweep() -> list[str]:
        with closing(repo.for_background_worker()) as worker, monkeypatch.context() as patch:
            patch.setattr(worker.blob_store, "delete", remove)
            return worker.cleanup_pcap_export_orphans(
                now=datetime.now(UTC), max_age_seconds=60, limit=1
            )

    def compete() -> None:
        with monkeypatch.context() as patch:
            patch.setattr(blob, "put", fail_capture)
            with pytest.raises(ArtifactStorageError) as failed:
                repo.save_job_capture(job_id, body)
            assert isinstance(failed.value.__cause__, TimeoutError)
        [(owner, state)] = storage._cleanup_rows(control, earlier[-1])
        assert state == "READY" and owner.startswith("capture-upload:")

    entry = {"id": f"delayed-{suffix}", "job_id": parent}
    try:
        if source == "aged":
            compete()
            key = repo.save_export(dict(entry, published=False, created_at="2000-01-01"), body)[
                "object_key"
            ]
        else:
            with monkeypatch.context() as patch, pytest.raises(TimeoutError, match="pending write"):
                if source == "sensor":
                    patch.setattr(blob, "put", defer)
                    repo.save_sensor_pcap(
                        {"id": suffix, "sensor_id": suffix, "analysis_job_id": parent}, body
                    )
                else:
                    patch.setattr(blob, "put_stream", defer)
                    repo.save_export(entry, body)
            [key] = delayed
            assert sweep() == [key]
            assert not storage._cleanup_rows(control, key)
            put(key, body)
            compete()
        assert blob.get(key) == body
        calls.clear()
        assert sweep() == ([] if pressure == "failure" else [earlier[0]])
        assert calls == [earlier[0]]
        expected = "STAGED" if source == "aged" else "READY"
        assert storage._cleanup_rows(control, key)[0][1] == expected
        if pressure == "arrivals":
            compete()
        assert sweep() == [key]
        assert calls == [earlier[0], key]
        storage._assert_minio_object_missing(blob, key)
        assert not storage._cleanup_rows(control, key)
        assert blob.get(earlier[-1]) == body
        assert blob.get(unrelated) == storage._stage12_capture()
        assert blob.get(original) == body
    finally:
        storage._restart_export_worker(repo, blob)
    assert storage._inventory(blob) == before
