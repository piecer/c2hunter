"""Both local repositories use the same index domains, not adapter-specific copies."""

import importlib
import importlib.util
import inspect
import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from functools import partial
from io import BytesIO
from pathlib import Path

import pytest
from c2hunter_analysis.pcap_index import scan_structural_packet_index
from test_pcap_offset_index_live import _pcap, _save

from c2hunter_controller import repositories
from c2hunter_controller.pcap_offset_index import CaptureSourceVersion, SourceIndexBinding


@pytest.mark.parametrize(
    ("module", "members"),
    [
        ("_live_index_storage", ["claim_live_segment_index", "get_live_segment_index_metadata"]),
        ("_posting_index_storage", ["request_posting_index", "publish_posting_index"]),
    ],
)
def test_one_owner_for_each_local_index_domain(module: str, members: list[str]) -> None:
    owner = "c2hunter_controller." + module
    assert importlib.util.find_spec(owner) is not None, owner
    for name in members:
        operation = getattr(repositories.MemoryRepository, name)
        assert operation is getattr(repositories.SQLiteRepository, name)
        assert operation.__module__ == owner
    source = inspect.getsource(importlib.import_module(owner))
    assert "from .repositories import" not in source
    assert "from .production import" not in source


def _stage_live_publication(repository: repositories.SQLiteRepository) -> Callable[[], bool]:
    content = _pcap()
    _save(repository, content)
    repository.admit_live_segment_index("segment-1", capacity=1, max_attempts=3)
    task = repository.claim_live_segment_index(now=datetime.now(UTC), lease_seconds=120)
    assert task is not None and task.lease_token is not None
    scan = scan_structural_packet_index(BytesIO(content), max_packets=1, max_interfaces=1)
    assert scan.packet_count == 1
    spec = task.spec
    version = CaptureSourceVersion(
        spec.source_kind,
        spec.source_id,
        spec.object_key,
        f"sha256:{scan.sha256}",
        scan.size_bytes,
        scan.sha256,
    )
    binding = SourceIndexBinding(
        spec.source_kind,
        spec.source_id,
        version.source_version_id,
        scan.size_bytes,
        scan.sha256,
        scan.capture_format,
    )
    repository.begin_structural_index("live-build", binding, datetime.now(UTC))
    repository.stage_structural_index_packets("live-build", scan.packets)
    assert not repository.connection.in_transaction
    return partial(
        repository.publish_live_structural_index,
        "live-build",
        binding,
        scan.interfaces,
        scan.packet_count,
        version,
        attempt=task.attempt,
        lease_token=task.lease_token,
        request_postings=True,
    )


@pytest.mark.parametrize(
    ("operation", "target"),
    [
        (sqlite3.SQLITE_READ, "objects"),
        (sqlite3.SQLITE_READ, "pcap_offset_index_packets"),
        (sqlite3.SQLITE_READ, "pcap_posting_index_intents"),
        (sqlite3.SQLITE_INSERT, "pcap_posting_index_intents"),
        (sqlite3.SQLITE_TRANSACTION, "COMMIT"),
    ],
)
def test_sqlite_live_publication_releases_writer_on_denial(
    tmp_path: Path, operation: int, target: str
) -> None:
    def authorize(action: int, name: str | None, *_: object) -> int:
        if action == operation and name == target:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    path = tmp_path / "live.sqlite"
    with closing(repositories.SQLiteRepository(path)) as repository:
        publish = _stage_live_publication(repository)
        db = repository.connection
        db.set_authorizer(authorize)
        try:
            with pytest.raises(sqlite3.DatabaseError) as raised:
                publish()
        finally:
            db.set_authorizer(None)
        assert raised.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
        with closing(sqlite3.connect(path, timeout=0)) as peer:
            peer.execute("BEGIN IMMEDIATE")
            assert not db.in_transaction
            generation = "SELECT state FROM pcap_offset_index_generations"
            task = "SELECT status FROM pcap_offset_index_jobs"
            intent = "SELECT source_id FROM pcap_posting_index_intents"
            assert peer.execute(generation).fetchall() == [("STAGING",)]
            assert peer.execute(task).fetchall() == [("RUNNING",)]
            assert peer.execute(intent).fetchall() == []
            peer.rollback()

            assert publish()
            assert not db.in_transaction
            assert peer.execute(generation).fetchall() == [("READY",)]
            assert peer.execute(task).fetchall() == [("COMPLETED",)]
            assert peer.execute(intent).fetchall() == [("segment-1",)]


def test_sqlite_live_publication_refuses_to_take_over_caller_transaction(tmp_path: Path) -> None:
    with closing(repositories.SQLiteRepository(tmp_path / "caller.sqlite")) as repository:
        publish = _stage_live_publication(repository)
        db = repository.connection
        db.execute("CREATE TEMP TABLE caller_work(value INTEGER)")
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO caller_work VALUES(1)")
        with pytest.raises(sqlite3.OperationalError, match="within a transaction"):
            publish()
        assert db.in_transaction
        assert db.execute("SELECT value FROM caller_work").fetchall() == [(1,)]
        db.rollback()
        assert db.execute("SELECT value FROM caller_work").fetchall() == []
        assert publish()
