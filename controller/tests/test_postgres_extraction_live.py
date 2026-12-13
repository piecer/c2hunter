"""LIVE publication: lock order, short-circuits and late CAS using the SQL driver model."""

from __future__ import annotations

import json
from dataclasses import astuple, replace
from datetime import UTC, datetime

import pytest
from c2hunter_analysis.pcap_index import StructuralInterfaceEntry
from test_pcap_offset_index_postgres import ScriptedConnection, _live_task_row, _repository

from c2hunter_controller.pcap_offset_index import CaptureSourceVersion, SourceIndexBinding

NOW = datetime(2026, 1, 1, tzinfo=UTC)
BINDING = SourceIndexBinding("LIVE_SEGMENT", "segment-1", "v1", 43, "a" * 64, "PCAP")
VERSION = CaptureSourceVersion(
    "LIVE_SEGMENT", "segment-1", "sensor-pcaps/sensor-1/segment-1.pcap", "v1", 43, "a" * 64
)
INTERFACES = (StructuralInterfaceEntry(0, 0, 0, 1, 65535, 1, 1_000_000, 0),)


class LiveRows:
    def __init__(self):
        segment = {
            "id": BINDING.source_id,
            "sensor_id": "sensor-1",
            "analysis_job_id": "live-1",
            "filename": "segment-1.pcap",
            "size_bytes": 43,
            "sha256": BINDING.source_sha256,
            "index_requested_at": NOW.isoformat(),
        }
        job = {"id": "live-1", "mode": "LIVE", "capture": {"store_pcap": True}}
        self.rows = {
            "WHERE kind='sensor'": [(json.dumps({"sensor_id": "sensor-1"}),)],
            "WHERE kind='job'": [(json.dumps(job),)],
            "WHERE kind='sensor_pcap'": [(json.dumps(segment),)],
            "FROM pcap_offset_index_jobs": [
                _live_task_row(status="RUNNING", attempt=2, lease_token="current")
            ],
            "SELECT source_kind,source_id,object_key,source_version_id": [astuple(VERSION)],
            "FROM pcap_offset_index_generations WHERE build_id": [(*astuple(BINDING), NOW)],
            "SELECT COUNT(*) FROM pcap_offset_index_packets": [(1,)],
            "SELECT packet_index,record_offset": [(0, 24, 40, 3, 3, 19, 0, 0, 0, 1)],
            "SELECT build_id FROM pcap_offset_index_owners": [("old",)],
        }
        self.lost: str | None = None
        self.connection = ScriptedConnection(self.respond)
        self.repo = _repository(self.connection)

    def respond(self, query, params):
        if self.lost is not None and query.startswith(self.lost):
            return [], 0
        for fragment, rows in self.rows.items():
            if fragment in query:
                return rows, len(rows)
        return [], 1

    def publish(self, version=VERSION):
        return self.repo.publish_live_structural_index(
            "new",
            BINDING,
            INTERFACES,
            1,
            version,
            attempt=2,
            lease_token="current",
            request_postings=True,
        )


@pytest.mark.parametrize(
    "fragment,rows,last_query",
    [
        ("WHERE kind='sensor'", [], "WHERE kind='sensor_pcap'"),
        ("FROM pcap_offset_index_jobs", [_live_task_row(status="COMPLETED")], "index_jobs"),
        ("SELECT source_kind,source_id,object_key,source_version_id", [], "source_versions"),
        ("FROM pcap_offset_index_generations WHERE build_id", [], "state='STAGING'"),
        ("SELECT COUNT(*) FROM pcap_offset_index_packets", [(2,)], "ORDER BY packet_index"),
        ("SELECT packet_index,record_offset", [], "ORDER BY packet_index"),
        ("SELECT 1 FROM pcap_posting_index_jobs", [(1,)], "parent_structural_build_id"),
    ],
)
def test_live_invalidated_before_publication(fragment, rows, last_query):
    live = LiveRows()
    live.rows[fragment] = rows
    assert not live.publish()
    conn = live.connection
    assert (conn.commits, conn.rollbacks) == (0, 1)
    assert last_query in conn.calls[-1][0]
    assert not any("INSERT INTO pcap_offset_index_interfaces" in sql for sql, _ in conn.calls)


def test_live_source_version_changes_before_or_after_lock():
    live = LiveRows()
    changed = replace(VERSION, source_version_id="v2")
    assert not live.publish(changed)
    conn = live.connection
    assert "FROM pcap_offset_index_jobs" in conn.calls[-1][0]
    live.rows["SELECT source_kind,source_id,object_key,source_version_id"] = [astuple(changed)]
    assert not live.publish()
    assert "FROM pcap_capture_source_versions" in conn.calls[-1][0]
    assert (conn.commits, conn.rollbacks) == (0, 2)


@pytest.mark.parametrize(
    "lost,last_query",
    [
        ("UPDATE pcap_offset_index_generations", "SET state='READY'"),
        ("INSERT INTO pcap_posting_index_intents", "FROM pcap_posting_index_intents"),
        ("UPDATE pcap_offset_index_jobs", "lease_expires_at>clock_timestamp()"),
    ],
)
def test_live_late_cas_loss_rolls_back_then_writer_can_retry(lost, last_query):
    live = LiveRows()
    live.lost = lost
    assert not live.publish()
    conn = live.connection
    assert (conn.commits, conn.rollbacks) == (0, 1)
    assert last_query in conn.calls[-1][0]
    live.lost = None
    assert live.publish()
    assert (conn.commits, conn.rollbacks) == (1, 1)
    assert conn.calls[-2][1] == ("new", "v1", "segment-1", 2, "current")
    intent = conn.calls[-1][1]
    assert isinstance(intent, tuple)
    assert json.loads(intent[0])["index_intent_state"] == "COMPLETED"


def test_live_duplicate_posting_marker_must_match_requested_identity():
    live = LiveRows()
    live.lost = "INSERT INTO pcap_posting_index_intents"
    assert not live.publish()
    conn = live.connection
    spec = conn.calls[-2][1]
    assert isinstance(spec, tuple)
    assert spec[6] == "new"
    select = "capture_format,parent_structural_build_id,parent_structural_index_sha256"
    live.rows[select] = [(*spec[:6], "old", *spec[7:], "PENDING", NOW, NOW, None, None)]
    assert not live.publish()
    live.rows[select] = [(*spec, "PENDING", NOW, NOW, None, None)]
    assert live.publish()
    assert (conn.commits, conn.rollbacks) == (1, 2)


def test_live_sql_error_after_owner_swap_rolls_back_and_propagates():
    live = LiveRows()
    conn = live.connection
    conn.fail_query_contains = "INSERT INTO pcap_posting_index_intents"
    with pytest.raises(RuntimeError, match="forced transactional deletion failure"):
        live.publish()
    assert (conn.commits, conn.rollbacks) == (0, 1)
    assert conn.calls[-2][1] == ("old",)
    conn.fail_query_contains = None
    assert live.publish()
    assert (conn.commits, conn.rollbacks) == (1, 1)
