"""LIVE selectors at the negotiated assignment, freeze and refresh boundaries."""

import json
from contextlib import closing
from copy import deepcopy
from datetime import timedelta

import pytest
from test_c2_capture_completeness import finish_analysis
from test_durable_pipeline import AGENT_HEADERS, flow
from test_live_delivery_http import BATCH, CONFIG, JOBS, START, VERSION, Session

from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


class ScopedSession(Session):
    def create(self, **updates):
        return super().create(
            **{"capture": {"directions": ["OUTBOUND"], "protocols": ["tcp"]}, **updates}
        )

    def add_peer(self, sensor_id):
        self.repo.upsert_sensor({**self.repo.get_sensor("s1"), "sensor_id": sensor_id})
        self.repo.save_sensor_credential(
            {**self.repo.get_sensor_credential("s1"), "sensor_id": sensor_id}
        )

    def legacy(self, sensor_id, *rows, batch="ambient"):
        response = self.client.post(
            BATCH.replace("s1", sensor_id),
            headers=AGENT_HEADERS,
            json={
                "batch_id": batch,
                "records": [
                    {**flow(), "sensor_id": sensor_id, "timestamp": START.isoformat(), **row}
                    for row in rows
                ],
            },
        )
        assert response.status_code == 202, response.text

    def refresh(self, identity, data):
        original = deepcopy(self.repo.get_job(identity))
        assert self.send(data).json()["accepted"]
        child = self.client.post(
            f"{JOBS}/{identity}/reanalyze",
            json={"idempotency_key": "late", "refresh_live_delivery": True},
        )
        assert child.status_code == 201, child.text
        assert self.repo.get_job(identity) == original
        return child.json()["id"]


@pytest.fixture(params=["memory", "sqlite"])
def scoped(request, tmp_path, monkeypatch):
    repo = MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "scope")
    with closing(repo):
        session = ScopedSession(repo, monkeypatch)
        with closing(session.client):
            yield session


def test_negotiated_scope_is_bounded_and_keyed_by_capture_not_list_position(scoped):
    other = scoped.create(
        idempotency_key="other",
        capture={"directions": ["INBOUND"] * 100, "protocols": ["udp", "UDP", "other"] * 100},
    )
    legacy = scoped.client.get(CONFIG, headers=AGENT_HEADERS).json()
    assert "capture_scopes" not in legacy
    response = scoped.client.get(CONFIG, headers={**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION})
    assert response.status_code == 200, response.text
    negotiated = response.json()
    assert negotiated["capture_jobs"] == [
        {**job, "delivery_version": VERSION, "capture_id": job["job_id"]}
        for job in legacy["capture_jobs"]
    ]
    assert negotiated["capture_scopes"] == {
        scoped.job: {"directions": ["OUTBOUND"], "protocols": ["TCP"]},
        other: {"directions": ["INBOUND"], "protocols": ["UDP"]},
    }


@pytest.mark.parametrize(
    ("direction", "protocol", "count", "status"),
    [
        ("INBOUND", "UDP", 0, "PARTIAL"),
        ("INBOUND", "TCP", 0, "PARTIAL"),
        ("OUTBOUND", "UDP", 0, "PARTIAL"),
        ("UNKNOWN", "TCP", 0, "PARTIAL"),
        ("BIDIRECTIONAL", "TCP", 0, "PARTIAL"),
        ("OUTBOUND", "TCP", 1, "COMPLETE"),
    ],
)
def test_controller_rechecks_verified_rows(scoped, direction, protocol, count, status):
    scoped.negotiate()
    assert scoped.open().status_code == 202
    raw = scoped.body(1, direction=direction, protocol=protocol)
    assert scoped.send(raw).json()["accepted"]
    assert scoped.end(1).status_code == 202
    assert scoped.due(0) and scoped.due(3)
    saved = scoped.repo.get_job(scoped.job)
    assert saved["flow_count"] == saved["packet_count"] == count
    assert saved["capture_delivery"]["status"] == status
    (stream,) = saved["capture_delivery"]["sensors"][0]["streams"]
    assert stream["verified_records"] == 1 and stream["excluded_records"] == 1 - count
    assert stream["status"] == status
    assert scoped.queue.jobs[0]["payload"]["flow_records"] == saved["flow_records"]


@pytest.mark.parametrize("late", [False, True])
def test_mixed_verified_batch_is_scoped_before_limit_and_on_refresh(scoped, monkeypatch, late):
    scoped.job = scoped.create(
        idempotency_key="limited",
        capture={"directions": ["OUTBOUND"], "protocols": ["TCP"], "max_packets": 1},
    )
    scoped.origin["capture_id"] = scoped.job
    scoped.negotiate()
    assert scoped.open().status_code == 202
    raw = json.loads(scoped.body(1, destination_ip="203.0.113.9"))
    (match,) = raw["records"]
    raw["records"] = [
        {**match, "direction": "INBOUND", "protocol": "UDP", "destination_ip": "203.0.113.8"},
        match,
    ]
    data = json.dumps(raw).encode()
    assert scoped.end(1).status_code == 202
    if not late:
        assert scoped.send(data).json()["accepted"]
    assert scoped.due(0) and scoped.due(13)
    identity = scoped.job
    if late:
        finish_analysis(scoped.app, scoped.client, scoped.queue, identity, monkeypatch)
        assert scoped.repo.get_job(identity)["flow_count"] == 0
        identity = scoped.refresh(identity, data)
    saved = scoped.repo.get_job(identity)
    assert [r["destination_ip"] for r in saved["flow_records"]] == ["203.0.113.9"]
    assert "capture_limit" not in saved
    assert saved["capture_delivery"]["status"] == "PARTIAL"
    (stream,) = saved["capture_delivery"]["sensors"][0]["streams"]
    assert (stream["verified_records"], stream["excluded_records"]) == (2, 1)


@pytest.mark.parametrize("offset", [-1, 9], ids=["start", "end"])
@pytest.mark.parametrize(
    "direction,protocol,selected,custom",
    [
        ("BIDIRECTIONAL", "UDP", False, False),
        ("INBOUND", "TCP", False, False),
        ("OUTBOUND", "UDP", False, False),
        ("OUTBOUND", "TcP", True, False),
        ("UNKNOWN", "sCtP", False, True),
    ],
)
def test_legacy_overlap_uses_same_selectors_at_both_edges(
    scoped, offset, direction, protocol, selected, custom
):
    other = scoped.create(idempotency_key="custom", capture={"protocols": ["sctp"]})
    any_job = scoped.create(idempotency_key="any", capture={"directions": [], "protocols": []})
    scoped.legacy(
        "s1",
        {
            "timestamp": (START + timedelta(seconds=offset)).isoformat(),
            "duration_seconds": 2,
            "direction": direction,
            "protocol": protocol,
        },
    )
    assert scoped.due(0) and scoped.due(3)
    for identity, expected in ((scoped.job, selected), (other, custom), (any_job, True)):
        saved = scoped.repo.get_job(identity)
        assert saved["packet_count"] == 0
        (sensor,) = saved["capture_sensor_coverage"]
        assert sensor["legacy_overlap"] is expected


def test_offer_without_open_cannot_fall_back_to_legacy_peer(scoped):
    repo = scoped.repo
    scoped.add_peer("s2")
    identity = scoped.create(idempotency_key="mixed", sensor_ids=["s1", "s2"])
    scoped.negotiate()
    scoped.legacy("s1", {"destination_ip": "203.0.113.9"})
    scoped.legacy("s2", {"direction": "INBOUND"}, {"protocol": "UDP"}, {})
    assert scoped.due(0) and scoped.due(13)
    saved = repo.get_job(identity)
    assert [r["sensor_id"] for r in saved["flow_records"]] == ["s2"]
    first, second = saved["capture_delivery"]["sensors"]
    assert first["missing_interfaces"] == ["eth0"] and first["verified_records"] is None
    assert first["status"] == second["status"] == "UNCONFIRMED"
    historical = scoped.create(
        mode="HISTORICAL", sensor_ids=["s1", "s2"], idempotency_key="history", capture={}
    )
    assert repo.get_job(historical)["flow_count"] == 4


def test_refresh_keeps_only_frozen_legacy_contributions(scoped, monkeypatch):
    scoped.add_peer("s2")
    scoped.add_peer("s3")
    identity = scoped.create(idempotency_key="peers", sensor_ids=["s1", "s2", "s3"])
    scoped.origin["capture_id"] = identity
    scoped.negotiate()
    headers = {**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION}
    assert scoped.client.get(CONFIG.replace("s1", "s3"), headers=headers).status_code == 200
    scoped.legacy("s2", {"destination_ip": "203.0.113.2"}, {"direction": "INBOUND"})
    scoped.legacy("s3", {})
    assert scoped.open().status_code == 202
    assert scoped.end(1).status_code == 202
    assert scoped.due(0) and scoped.due(13)
    finish_analysis(scoped.app, scoped.client, scoped.queue, identity, monkeypatch)
    scoped.legacy("s2", {"destination_ip": "203.0.113.3"}, batch="too-late")
    child = scoped.refresh(identity, scoped.body(1, protocol="UDP"))
    saved = scoped.repo.get_job(child)
    assert [(r["sensor_id"], r["destination_ip"]) for r in saved["flow_records"]] == [
        ("s2", "203.0.113.2")
    ]
    assert [s["status"] for s in saved["capture_delivery"]["sensors"]] == [
        "PARTIAL",
        "UNCONFIRMED",
        "UNCONFIRMED",
    ]


def test_empty_selectors_and_non_go_protocols_are_not_conflated(scoped):
    scoped.add_peer("s2")
    custom = scoped.create(
        idempotency_key="custom",
        capture={"protocols": ["sctp"]},
        sensor_ids=["s1", "s2"],
    )
    any_job = scoped.create(idempotency_key="any", capture={}, sensor_ids=["s1", "s2"])
    headers = {**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION}
    scopes = scoped.client.get(CONFIG, headers=headers).json()["capture_scopes"]
    assert scopes[custom]["protocols"] == []
    assert scopes[any_job]["protocols"] == ["ICMP", "TCP", "UDP", "UNKNOWN"]
    assert scopes[any_job]["directions"] == ["BIDIRECTIONAL", "INBOUND", "OUTBOUND", "UNKNOWN"]
    scoped.legacy("s2", {"protocol": "SCTP", "direction": "UNKNOWN"}, {"protocol": "TCP"})
    assert scoped.due(0) and scoped.due(13)
    assert scoped.repo.get_job(any_job)["flow_count"] == 2
    assert [r["protocol"] for r in scoped.repo.get_job(custom)["flow_records"]] == ["SCTP"]
