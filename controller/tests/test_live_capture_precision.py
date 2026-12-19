"""Retained instants must outlive the datetime validation round trip."""

from copy import deepcopy
from datetime import timedelta

import pytest
import test_live_aggregate_boundaries as aggregates
import test_live_delivery_http as delivery
from test_c2_capture_completeness import finish_analysis

from c2hunter_controller._capture_time import within_window
from c2hunter_controller.capture_census import StreamIdentity
from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.flow_review import filter_flows, flow_id

capture = aggregates.capture
live = delivery.live


def _replay(session, monkeypatch, parent, key, expected, **overrides):
    response = session.client.post(
        f"{delivery.JOBS}/{parent['id']}/reanalyze", json={"idempotency_key": key, **overrides}
    )
    assert response.status_code == 201, response.text
    job_id = response.json()["id"]
    child = session.repo.get_job(job_id)
    queued = session.queue.jobs[-1]["payload"]
    assert queued["id"] == job_id
    assert queued["flow_records"] == child["flow_records"]
    assert [row["timestamp"] for row in child["flow_records"]] == expected
    refresh = overrides.get("refresh_live_delivery", False)
    assert (child["dataset_id"] != parent["dataset_id"]) is refresh
    finish_analysis(session.app, session.client, session.queue, job_id, monkeypatch)
    published = session.client.get(f"{delivery.JOBS}/{job_id}/flows")
    assert published.status_code == 200
    assert [row["timestamp"] for row in published.json()["items"]] == expected
    assert session.repo.get_job(parent["id"]) == parent
    return session.repo.get_job(job_id)


@pytest.mark.parametrize("late", [False, True], ids=["ordinary", "refresh"])
def test_go_rollover_survives_child_and_grandchild(capture, monkeypatch, late):
    capture.create()
    capture.open(1, aggregates.BASE.isoformat())
    if not late:
        capture.send("micro_rollover")
    capture.close_stream()
    capture.freeze()
    capture.finish(capture.job)
    parent = deepcopy(capture.repo.get_job(capture.job))
    if late:
        capture.send("micro_rollover")
    (original,) = aggregates.GO["micro_rollover"]["flows"]
    expected = [original["timestamp"]]
    assert [row["timestamp"] for row in parent["flow_records"]] == ([] if late else expected)
    child = _replay(capture, monkeypatch, parent, "rerun", expected, refresh_live_delivery=late)
    assert child["capture_delivery"]["status"] == "COMPLETE"
    (saved,) = child["flow_records"]
    assert saved["ddos_packet_evidence"] == original["ddos_packet_evidence"]
    assert saved["duration_seconds"] == original["duration_seconds"]
    upper = aggregates.BASE + timedelta(microseconds=1)
    assert not within_window(saved["timestamp"], aggregates.BASE, upper, saved["duration_seconds"])
    _replay(capture, monkeypatch, child, "descendant", expected)


def _freeze(live, monkeypatch, rows):
    live.negotiate()
    assert live.open().status_code == 202
    for sequence, row in enumerate(rows, 1):
        assert live.send(live.body(sequence, **row)).json()["accepted"]
    assert live.end(len(rows)).status_code == 202
    assert live.due(0) and live.due(3)
    finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    return deepcopy(live.repo.get_job(live.job))


def test_mixed_precision_order_is_chronological_before_paging_and_after_replay(live, monkeypatch):
    stamps = [
        "2026-12-18T07:00:01Z",
        "2026-12-18T07:00:01.000000999Z",
        "2026-12-18T07:00:01.123456Z",
        "2026-12-18T07:00:01.123456001Z",
    ]
    parent = _freeze(live, monkeypatch, [{"timestamp": stamp} for stamp in stamps])
    assert [row["timestamp"] for row in parent["flow_records"]] == stamps
    child = _replay(live, monkeypatch, parent, "mixed", stamps)
    for job in (parent, child):
        path = f"{delivery.JOBS}/{job['id']}/flows"
        pages = [
            live.client.get(path, params={"page": i, "page_size": 1}).json()["items"][0]
            for i in range(1, len(stamps) + 1)
        ]
        assert [row["timestamp"] for row in pages] == stamps
        assert [row["flow_id"] for row in pages] == [row["flow_id"] for row in filter_flows(job)]


def test_selection_uses_selected_rows_not_positions_in_parent(live, monkeypatch):
    first = "2026-12-18T07:00:01.123456111Z"
    second = "2026-12-18T07:00:01.123456999Z"
    parent = _freeze(
        live,
        monkeypatch,
        [
            {"timestamp": first, "destination_port": 80},
            {"timestamp": second, "destination_port": 443, "payload_sample_hex": "41"},
        ],
    )
    selection = {"include_filters": [{"destination_port": 443}]}
    child = _replay(live, monkeypatch, parent, "select", [second], traffic_selection=selection)
    (row,) = child["flow_records"]
    assert row["payload_sample_hex"] == "41" and "raw_packet_hex" not in row
    inherited = _replay(live, monkeypatch, child, "inherit", [second])
    reset = _replay(live, monkeypatch, inherited, "reset", [first, second], traffic_selection={})
    assert reset["traffic_selection"]["source_job_id"] == parent["id"]
    assert live.repo.get_job(live.job) == parent


def test_flow_id_preserves_existing_microsecond_keys_and_normalizes_precise_instants():
    def identify(value):
        return flow_id("stable", {"timestamp": value})

    assert identify("2026-12-18T07:00:00Z") == "3f5ae0ed498e5e5a8fad36c5"
    assert identify("2026-12-18T16:00:00.123456+09:00") == "bed409e6503da59bc47aee58"
    micro = identify("2026-12-18T07:00:00.123456Z")
    assert micro == "c86283d2af8d91865dae7ef7"
    assert micro == identify("2026-12-18T07:00:00.123456000+00:00")
    precise = identify("2026-12-18T07:00:00.1234567Z")
    assert precise != micro
    assert precise != identify("2026-12-18T07:00:00.123456701Z")
    assert precise == identify("2026-12-18T07:00:00.12345670+00:00")
    assert precise == identify("2026-12-17T23:00:00.123456700-08:00")
    assert precise != identify("2026-12-18T07:00:00.123456700")


def test_label_and_preview_select_only_the_requested_nanosecond(live, monkeypatch):
    first = "2026-12-18T07:00:01.123456111Z"
    second = "2026-12-18T07:00:01.123456999Z"
    _freeze(
        live,
        monkeypatch,
        [
            {"timestamp": first, "payload_sample_hex": "41", "payload_length": 1},
            {"timestamp": second, "payload_sample_hex": "42", "payload_length": 1},
        ],
    )
    path = f"{delivery.JOBS}/{live.job}"
    a, b = live.client.get(path + "/flows").json()["items"]
    assert [a["timestamp"], b["timestamp"]] == [first, second]
    response = live.client.post(
        path + "/flow-labels",
        json={"flow_id": b["flow_id"], "verdict": "BENIGN", "confidence": "HIGH", "note": "second"},
    )
    assert response.status_code == 201, response.text
    label = response.json()["label"]
    assert label["flow_snapshot"]["timestamp"] == second
    assert a["flow_id"] != b["flow_id"]
    after = live.client.get(path + "/flows").json()["items"]
    assert [item["current_label"] for item in after] == [None, label]
    preview = live.client.get(f"{path}/flows/{b['flow_id']}/payload-preview")
    assert preview.json()["payload_hex"] == "42"


@pytest.mark.parametrize(
    "corrected", ["2026-12-18T07:00:00.0000009+00:00", delivery.END.isoformat()]
)
def test_reversed_nanosecond_end_never_consumes_declaration(live, corrected):
    live.negotiate()
    started = "2026-12-18T07:00:00.000000900Z"
    assert live.open(started_at=started).status_code == 202
    stream = StreamIdentity("s1", live.job, live.origin["boot_id"], live.origin["stream_epoch"])
    ledger = CaptureDeliveryStore(live.repo, live.job)
    before = ledger.census(stream)
    assert before.final_sequence is None and not before.conflicted
    rejected = live.end(0, ended_at="2026-12-18T07:00:00.000000899Z")
    assert rejected.status_code == 409
    assert rejected.json()["error"]["code"] == "DELIVERY_CONFLICT"
    assert ledger.census(stream) == before
    assert live.end(0, ended_at=corrected).status_code == 202
    assert live.due(0) and live.due(13)
    delivery_state = live.repo.get_job(live.job)["capture_delivery"]
    (saved,) = delivery_state["sensors"][0]["streams"]
    assert (saved["started_at"], saved["ended_at"]) == (started, corrected)
    assert saved["conflict"] is False
