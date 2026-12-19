"""Packet accounting follows the dataset, including frozen legacy contributions."""

from copy import deepcopy

import pytest
import test_live_capture_scope
from test_c2_capture_completeness import finish_analysis
from test_live_delivery_http import JOBS

scoped = test_live_capture_scope.scoped
WARNING = "CAPTURE_PACKET_LIMIT_REACHED"


def _freeze(session, monkeypatch, exact, legacy):
    session.add_peer("s2")
    identity = session.create(
        idempotency_key="mixed-quota",
        sensor_ids=["s1", "s2"],
        capture={"max_packets": 3, "protocols": ["TCP"]},
        analysis={"module": "network_anomaly"},
    )
    session.job = session.origin["capture_id"] = identity
    session.negotiate()
    assert session.open().status_code == 202
    if exact:
        first = session.body(1, packet_count=exact, total_bytes=60 * exact)
        assert session.send(first).json()["accepted"]
    excluded = {"protocol": "UDP", "packet_count": 20, "total_bytes": 1200}
    rows = [{"packet_count": legacy, "total_bytes": 60 * legacy}] if legacy else []
    session.legacy("s2", excluded, *rows)
    assert session.end(2 if exact else 1).status_code == 202
    assert session.due(0) and session.due(13)
    finish_analysis(session.app, session.client, session.queue, identity, monkeypatch)
    parent = deepcopy(session.repo.get_job(identity))
    assert parent["packet_count"] == 3
    assert parent["capture_limit"] == _summary(exact + legacy)
    assert parent["network_coverage_context"][WARNING] is True
    # Even matching ambient traffic arriving later is outside the frozen contribution.
    session.legacy("s2", {"packet_count": 7, "total_bytes": 420}, batch="after-freeze")
    monkeypatch.setattr(session.flows, "snapshot", _forbid_ambient)
    monkeypatch.setattr(session.flows, "overlapping_sensors", _forbid_ambient)
    return parent


def _forbid_ambient(*args, **kwargs):
    pytest.fail("refresh must not read ambient storage")


def _summary(observed):
    return {
        "configured_max_packets": 3,
        "observed_packets": observed,
        "retained_packets": 3,
        "discarded_packets": observed - 3,
    }


def _check_generation(session, monkeypatch, identity, observed):
    job = session.repo.get_job(identity)
    queued = session.queue.jobs[-1]["payload"]
    assert queued["id"] == identity
    assert job["network_coverage_context"][WARNING] is True
    assert job["capture_limit"] == queued["capture_limit"] == _summary(observed)
    assert job["capture_incomplete"] is True
    assert job["packet_count"] == sum(r["packet_count"] for r in job["flow_records"]) == 3
    public = finish_analysis(session.app, session.client, session.queue, identity, monkeypatch)
    report = public["network_anomaly"]
    assert report["warnings"].count(WARNING) == 1
    assert report["summary"]["truncated"] is True
    assert report["summary"]["counts_are_lower_bounds"] is True
    assert session.repo.get_job(identity)["capture_limit"] == _summary(observed)
    return job


@pytest.mark.parametrize(
    "exact,legacy,late,observed",
    [
        (0, 5, "UDP", 5),  # no new eligible row: the original loss still matters
        (0, 5, "TCP", 6),  # late replacement trims an already truncated legacy row
        (1, 5, "TCP", 7),  # old verified row is reread, not an additional observation
        (5, 5, "TCP", 11),  # no legacy row survived, and some exact packets were lost too
        (5, 0, "TCP", 6),  # exact-only loss must not be charged twice
    ],
)
def test_refresh_counts_frozen_legacy_loss_once_through_descendants(
    scoped, monkeypatch, exact, legacy, late, observed
):
    parent = _freeze(scoped, monkeypatch, exact, legacy)
    assert parent["capture_delivery"]["legacy_observed_packets"] == legacy
    data = scoped.body(2 if exact else 1, protocol=late)
    child_id = scoped.refresh(parent["id"], data)
    child = _check_generation(scoped, monkeypatch, child_id, observed)
    assert child["dataset_id"] != parent["dataset_id"]
    assert child["capture_delivery"]["legacy_observed_packets"] == legacy
    if late == "UDP":
        assert child["flow_records"][0]["packet_count"] == parent["flow_records"][0]["packet_count"]
    response = scoped.client.post(
        f"{JOBS}/{child_id}/reanalyze", json={"idempotency_key": "descendant"}
    )
    assert response.status_code == 201, response.text
    grandchild = _check_generation(scoped, monkeypatch, response.json()["id"], observed)
    assert grandchild["dataset_id"] == child["dataset_id"]
    assert grandchild["capture_delivery"] == child["capture_delivery"]
    assert scoped.repo.get_job(parent["id"]) == parent


@pytest.mark.parametrize("exact", [1, 5])
def test_older_mixed_snapshot_needs_an_unambiguous_split_of_prior_loss(scoped, monkeypatch, exact):
    parent = _freeze(scoped, monkeypatch, exact, 5)
    # Before the split was stored, a surviving legacy row proved that every
    # exact row fit. With no survivor the lost packets cannot be attributed.
    parent["capture_delivery"].pop("legacy_observed_packets", None)
    scoped.repo.save_job_metadata(parent)
    assert scoped.send(scoped.body(2)).json()["accepted"]
    before = len(scoped.queue.jobs)
    response = scoped.client.post(
        f"{JOBS}/{parent['id']}/reanalyze",
        json={"idempotency_key": "older", "refresh_live_delivery": True},
    )
    if exact == 1:
        assert response.status_code == 201, response.text
        _check_generation(scoped, monkeypatch, response.json()["id"], 7)
    else:
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "LIVE_REFRESH_UNAVAILABLE"
        assert len(scoped.queue.jobs) == before


def test_refresh_rejects_inconsistent_frozen_quota_instead_of_erasing_loss(scoped, monkeypatch):
    parent = _freeze(scoped, monkeypatch, 1, 5)
    assert scoped.send(scoped.body(2)).json()["accepted"]
    before = len(scoped.queue.jobs)
    # Two legacy packets survived. All three discarded packets must be legacy.
    for observed, discarded in [(2, 3), (6, 3), (None, 3), (5, "3")]:
        parent["capture_delivery"]["legacy_observed_packets"] = observed
        parent["capture_limit"]["discarded_packets"] = discarded
        scoped.repo.save_job_metadata(parent)
        response = scoped.client.post(
            f"{JOBS}/{parent['id']}/reanalyze",
            json={"idempotency_key": "inconsistent", "refresh_live_delivery": True},
        )
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "LIVE_REFRESH_UNAVAILABLE"
        assert len(scoped.queue.jobs) == before
