"""LIVE observations are an opt-in, per-capture extension to exact delivery."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_capture_delivery_store import private_rows
from test_durable_pipeline import AGENT_HEADERS, flow, job_payload
from test_live_delivery_http import BATCH, CONFIG, END, JOBS, START, VERSION, Session, preview

from c2hunter_controller.app import create_app
from c2hunter_controller.capture_census import StreamIdentity
from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.capture_limits import limit_flow_records
from c2hunter_controller.config import Settings
from c2hunter_controller.flow_batch_delivery import (
    PROJECTION_VERSION,
    DecodedDeliveryBatch,
    DeliveryOrigin,
    _projection_hash,
)
from c2hunter_controller.repositories import MemoryRepository

OBSERVATION = "c2-observation-v1"
CAPABILITY = "X-C2Hunter-Observation"
BOOT = "X-C2Hunter-Observation-Boot"
DELIVERY = "X-C2Hunter-Delivery"
GRANT = {"version": OBSERVATION, "rows": 4096, "bytes": 1048576}
OBSERVED = (
    '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,'
    '"bursts":[[0,0,1,3]],"parser":"INCOMPLETE","meta":[]}'
)
LIMIT = (
    '{"v":1,"kind":"AGGREGATE","state":"LIMIT","payload_packets":null,'
    '"bursts":[],"parser":"UNSUPPORTED","meta":[]}'
)
MAX_SAFE = 2**53 - 1


@pytest.fixture
def session(monkeypatch):
    with closing(MemoryRepository()) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client):
            yield live


def enable(live, **updates):
    job = live.repo.get_job(live.job)
    job.update(c2_observation_version=OBSERVATION)
    job.update(updates)
    live.repo.save_job_metadata(job)


def capabilities(live):
    return {DELIVERY: VERSION, CAPABILITY: OBSERVATION, BOOT: live.origin["boot_id"]}


def poll(live, headers=None):
    pairs = list(capabilities(live).items()) if headers is None else headers
    response = live.client.get(CONFIG, headers=[*AGENT_HEADERS.items(), *pairs])
    assert response.status_code == 200
    return response.json()


def test_first_capable_boot_receives_stable_grant_only_on_the_selected_job(session):
    enable(session)
    other = session.create(idempotency_key="not-enabled")
    headers = capabilities(session)
    assert session.client.get(CONFIG, headers=headers).status_code == 401
    assert not private_rows(session.repo, session.job)
    legacy = poll(session, [])
    assert "observation_grants" not in legacy and "capture_scopes" not in legacy
    original = poll(session, [(DELIVERY, VERSION)])
    assert set(original["capture_scopes"]) == {session.job, other}
    assert "observation_grants" not in original
    expected = {**original, "observation_grants": {session.job: GRANT}}
    assert poll(session) == expected
    before = deepcopy(private_rows(session.repo, session.job))
    assert poll(session, [(DELIVERY, VERSION)]) == original
    assert poll(session, list({**headers, BOOT: str(uuid4())}.items())) == original
    assert poll(session) == expected
    assert private_rows(session.repo, session.job) == before


def test_missing_unknown_and_ambiguous_headers_do_not_claim_the_boot(session):
    enable(session)
    headers = capabilities(session)
    for name in headers:
        absent = [(k, v) for k, v in headers.items() if k != name]
        assert "observation_grants" not in poll(session, absent)
        assert "observation_grants" not in poll(session, [*absent, (name, "invalid")])
        assert "observation_grants" not in poll(session, [*headers.items(), (name, headers[name])])
    session.origin["boot_id"] = str(uuid4())
    assert poll(session)["observation_grants"] == {session.job: GRANT}


@pytest.mark.parametrize(
    "policy",
    [
        {"analysis": {"module": "ddos_attack"}},
        {"analysis": {"module": "network_anomaly"}},
        {"c2_observation_version": "other"},
    ],
)
def test_ineligible_policies_never_receive_a_grant(session, policy):
    enable(session, **policy)
    assert "observation_grants" not in poll(session)


def test_grant_divides_by_participating_sensors_only(session):
    enable(session, sensor_ids=["s1", "s2", "s3", "s4"], capture={"max_packets": 3})
    assert poll(session)["observation_grants"] == {
        session.job: {"version": OBSERVATION, "rows": 1365, "bytes": 349525}
    }


def test_legacy_rejects_observations_before_model_validation_and_ingestion(session):
    enable(session)
    poll(session)
    assert session.open().status_code == 202
    before = deepcopy(private_rows(session.repo, session.job))
    for value in (OBSERVED, None, "synthetic-private-marker"):
        payload = {"batch_id": "legacy", "records": [flow(), {**flow(), "c2_observation": value}]}
        response = session.client.post(BATCH, headers=AGENT_HEADERS, json=payload)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "INVALID_DELIVERY"
        assert "synthetic-private-marker" not in response.text
    assert session.flows.record_count == 0
    assert private_rows(session.repo, session.job) == before
    legacy = {"batch_id": "legacy", "records": [flow()]}
    assert session.client.post(BATCH, headers=AGENT_HEADERS, json=legacy).json()["accepted"]


def test_only_a_proportionally_cut_flow_loses_the_whole_observation():
    rows = [{**flow(), "packet_count": 2, "c2_observation": OBSERVED} for _ in range(2)]
    original = deepcopy(rows)
    assert limit_flow_records(rows, 4)[0] == original
    retained, accounting = limit_flow_records(rows, 3)
    assert retained[0] == original[0]
    assert retained[1]["packet_count"] == 1 and "c2_observation" not in retained[1]
    assert accounting["discarded_packets"] == 1
    assert rows == original


def projected(live, sequence, *values, sensor="s1", count=1, **fields):
    """Synthetic immutable ledger input; the HTTP tests exercise wire decoding separately."""
    batch = json.loads(
        live.body(
            sequence, sensor_id=sensor, packet_count=count, total_bytes=max(60, count), **fields
        )
    )
    row = batch["records"][0]
    batch["records"] = [{**row, "c2_observation": value} for value in values] or [row]
    lines = tuple(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in batch["records"])
    return DecodedDeliveryBatch(
        sensor_id=sensor,
        batch_id=batch["batch_id"],
        origin=DeliveryOrigin(**batch["delivery"]),
        wire_sha256=hashlib.sha256(json.dumps(batch).encode()).hexdigest(),
        projection_version=PROJECTION_VERSION,
        storage_sha256=_projection_hash(lines, PROJECTION_VERSION),
        projected_records=lines,
        record_count=len(lines),
    )


def deliver(live, batch):
    return CaptureDeliveryStore(live.repo, batch.origin.capture_id).deliver(batch, live.flows)


def rejected(live, batch):
    before = deepcopy(private_rows(live.repo, batch.origin.capture_id))
    count = live.flows.record_count
    with pytest.raises(ValueError, match="observation"):
        deliver(live, batch)
    assert private_rows(live.repo, batch.origin.capture_id) == before
    assert live.flows.record_count == count
    assert live.flows.read_delivery(batch.commitment()) is None


def test_grant_binds_only_new_streams_of_the_negotiating_boot_and_capture(session):
    enable(session)
    other = session.create(idempotency_key="other-capture")
    session.negotiate()
    assert session.open().status_code == 202
    previous = projected(session, 1, OBSERVED)
    rejected(session, previous)
    assert poll(session)["observation_grants"] == {session.job: GRANT}
    assert session.open().status_code == 202
    rejected(session, previous)
    assert not deliver(session, projected(session, 1)).duplicate
    rejected(session, previous)  # No sticky conflict on unauthorized input.
    boot = session.origin["boot_id"]
    session.origin.update(stream_epoch=str(uuid4()), boot_id=str(uuid4()))
    assert session.open().status_code == 202
    rejected(session, projected(session, 1, OBSERVED))
    assert not deliver(session, projected(session, 1)).duplicate
    session.origin.update(stream_epoch=str(uuid4()), boot_id=boot, capture_id=other)
    assert session.open().status_code == 202
    rejected(session, projected(session, 1, OBSERVED))
    session.origin.update(stream_epoch=str(uuid4()), capture_id=session.job)
    assert session.open().status_code == 202
    observed = projected(session, 1, OBSERVED)
    assert not deliver(session, observed).duplicate
    assert deliver(session, observed).duplicate
    rows = preview(session).snapshot.records
    assert [r["c2_observation"] for r in rows if "c2_observation" in r] == [OBSERVED]


def open_granted(live, sensors=("s1",)):
    enable(live, sensor_ids=list(sensors))
    grant = poll(live)["observation_grants"][live.job]
    assert live.open().status_code == 202
    return grant


def test_grant_is_one_row_budget_across_streams_retries_and_reconfiguration(session):
    grant = open_granted(session, ("s1", "s2"))
    assert grant == {"version": OBSERVATION, "rows": 2048, "bytes": 524288}
    first = projected(session, 1, *([OBSERVED] * (grant["rows"] - 1)))
    assert not deliver(session, first).duplicate
    assert deliver(session, first).duplicate
    session.configure("eth1")
    assert poll(session)["observation_grants"][session.job] == grant
    session.origin["stream_epoch"] = str(uuid4())
    assert session.open(interface="eth1").status_code == 202
    rejected(session, projected(session, 1, OBSERVED, LIMIT))
    assert not deliver(session, projected(session, 1, LIMIT)).duplicate
    rejected(session, projected(session, 2, OBSERVED))
    assert not deliver(session, projected(session, 2)).duplicate
    assert deliver(session, first).duplicate
    assert session.flows.record_count == grant["rows"] + 1
    assert poll(session)["observation_grants"][session.job] == grant


def burst_observation(size):
    row = json.loads(OBSERVED)
    row.update(payload_packets=16, bursts=[[i * 100000, i * 100000, 1, 1] for i in range(16)])
    row["bursts"][0][3] = size
    return json.dumps(row, separators=(",", ":"))


def test_charge_at_exact_byte_budget_accepts_once_and_one_more_byte_rejects_atomically(session):
    grant = open_granted(session)
    short, wide = burst_observation(1), burst_observation(10)
    assert len(wide) == len(short) + 1
    n, remainder = divmod(grant["bytes"] - len(LIMIT) - 64, len(short) + 64)
    values = [wide] * remainder + [short] * (n - remainder) + [LIMIT]
    assert len(values) < grant["rows"]
    assert sum(len(value) + 64 for value in values) == grant["bytes"]
    over = values.copy()
    over[remainder] = wide
    rejected(session, projected(session, 1, *over, count=16, duration_seconds=2))
    full = projected(session, 1, *values, count=16, duration_seconds=2)
    assert not deliver(session, full).duplicate
    assert deliver(session, full).duplicate
    rejected(session, projected(session, 2, OBSERVED))
    assert not deliver(session, projected(session, 2)).duplicate


def test_job_packet_budget_shared_between_sensors_and_safe_integer_boundary(session):
    grant = open_granted(session, ("s1", "s2"))
    count = MAX_SAFE - 1
    sampled = json.loads(OBSERVED)
    sampled.update(state="SAMPLED", payload_packets=count, bursts=[])
    first = projected(session, 1, json.dumps(sampled, separators=(",", ":")), count=count)
    assert not deliver(session, first).duplicate
    session.repo.upsert_sensor({**session.repo.get_sensor("s1"), "sensor_id": "s2"})
    ledger = CaptureDeliveryStore(session.repo, session.job)
    session.origin.update(boot_id=str(uuid4()), stream_epoch=str(uuid4()))
    stream = StreamIdentity(
        "s2", session.job, session.origin["boot_id"], session.origin["stream_epoch"]
    )
    assert ledger.offer_assignment("s2", session.version, stream.boot_id) == (session.job, grant)
    ledger.open_stream(
        stream, interface="eth0", config_version=session.version, started_at=START.isoformat()
    )
    rejected(session, projected(session, 1, OBSERVED, OBSERVED, sensor="s2"))
    assert not deliver(session, projected(session, 1, OBSERVED, sensor="s2")).duplicate
    rejected(session, projected(session, 2, OBSERVED, sensor="s2"))
    assert not deliver(session, projected(session, 2, LIMIT, sensor="s2")).duplicate


def test_concurrent_streams_cannot_spend_the_same_last_credit(session):
    grant = open_granted(session)
    first = projected(session, 1, *([OBSERVED] * (grant["rows"] - 1)))
    assert not deliver(session, first).duplicate
    one = projected(session, 2, LIMIT)
    session.origin["stream_epoch"] = str(uuid4())
    assert session.open().status_code == 202
    two = projected(session, 1, LIMIT)
    gate = Barrier(2)

    def compete(batch):
        gate.wait(timeout=5)
        try:
            return deliver(session, batch)
        except ValueError as exc:
            assert "observation" in str(exc)
            return None

    with ThreadPoolExecutor(2) as executor:
        results = list(executor.map(compete, [one, two]))
    assert results.count(None) == 1
    assert session.flows.record_count == grant["rows"]
    assert sum(k.startswith("slot/") for k in private_rows(session.repo, session.job)) == 2


def test_invalid_meter_inputs_are_not_silently_treated_as_absent_or_zero(session):
    open_granted(session)
    for value in (
        None,
        "[]",
        "not-json",
        OBSERVED.replace("AGGREGATE", "PACKET"),
        OBSERVED.replace('"payload_packets":1', '"payload_packets":false'),
        OBSERVED.replace('"payload_packets":1', '"payload_packets":null'),
        OBSERVED.replace('"payload_packets":1', '"payload_packets":-1'),
        OBSERVED.replace('"payload_packets":1', '"payload_packets":1.0'),
        LIMIT.replace('"payload_packets":null', '"payload_packets":0'),
    ):
        rejected(session, projected(session, 1, OBSERVED, value))


def test_overbudget_input_cannot_mark_a_clean_ended_stream_conflicted(session):
    grant = open_granted(session, ("s1", "s2"))
    assert session.end(0).status_code == 202
    rejected(session, projected(session, 1, *([OBSERVED] * (grant["rows"] + 1))))


def test_earlier_reserve_callers_work_but_cannot_bypass_charging(session):
    open_granted(session)
    ledger = CaptureDeliveryStore(session.repo, session.job)
    ordinary = projected(session, 1)
    ledger._reserve(ordinary.commitment())
    assert not deliver(session, ordinary).duplicate
    observed = projected(session, 2, OBSERVED)
    ledger._reserve(observed.commitment())
    rejected(session, observed)


def test_pending_reservation_owns_credits_until_exact_retry_and_never_stores_rows(session):
    grant = open_granted(session, [f"s{i}" for i in range(1, 2049)])
    assert grant == {"version": OBSERVATION, "rows": 2, "bytes": 512}
    ledger = CaptureDeliveryStore(session.repo, session.job)
    batch = projected(session, 1, OBSERVED, LIMIT)
    ledger._reserve(batch.commitment(), records=batch.projected_records)
    before = deepcopy(private_rows(session.repo, session.job))
    assert "bursts" not in json.dumps(before)
    rejected(session, projected(session, 2, OBSERVED))
    assert poll(session)["observation_grants"][session.job] == grant
    assert private_rows(session.repo, session.job) == before
    assert not deliver(session, batch).duplicate
    assert deliver(session, batch).duplicate
    assert session.flows.record_count == 2


def test_too_many_participants_preserves_ordinary_custody_without_a_grant(session):
    enable(session, sensor_ids=[f"s{i}" for i in range(1, 2050)])
    assert "observation_grants" not in poll(session)
    assert session.open().status_code == 202
    rejected(session, projected(session, 1, OBSERVED))
    assert session.send(session.body(1)).json()["accepted"]


def test_noninteger_saved_slot_charge_cannot_be_replayed_as_one(session):
    open_granted(session)
    batch = projected(session, 1, OBSERVED)
    ledger = CaptureDeliveryStore(session.repo, session.job)
    ledger._reserve(batch.commitment(), records=batch.projected_records)
    rows = private_rows(session.repo, session.job)
    (slot,) = [v for key, v in rows.items() if key.startswith("slot/")]
    slot["observation_usage"]["rows"] = True
    rejected(session, batch)


def test_mutated_job_cannot_reuse_an_observation_grant(session):
    open_granted(session)
    job = session.repo.get_job(session.job)
    for changes in ({"analysis": {"module": "ddos_attack"}}, {"c2_observation_version": "other"}):
        session.repo.save_job_metadata({**job, **changes})
        with pytest.raises(ValueError, match="changed capture"):
            deliver(session, projected(session, 1, OBSERVED))
        assert session.flows.record_count == 0
    session.repo.save_job_metadata(job)
    assert not deliver(session, projected(session, 1, OBSERVED)).duplicate


def test_http_integrated_reloaded_policy_and_post_quota_snapshot(session):
    # Create through the enabled instance, then poll and deliver to the original
    # disabled instance. Only the job's immutable opt-in can authorize the grant.
    settings = Settings(
        environment="test",
        _env_file=None,
        inline_flow_records_enabled=False,
        c2_observations_enabled=True,
    )
    app = create_app(settings, session.repo, queue=session.queue, flow_store=session.flows)
    request = job_payload()
    request.update(
        mode="LIVE",
        idempotency_key="enabled-sensor",
        start_time=START.isoformat(),
        end_time=END.isoformat(),
        capture={"directions": ["OUTBOUND"], "max_packets": 3},
    )
    with closing(TestClient(app)) as client:
        response = client.post(JOBS, json=request)
        assert response.status_code == 201
        assert "c2_observation_version" not in response.json()
        enabled = response.json()["id"]
        config = client.get(CONFIG, headers={**AGENT_HEADERS, **capabilities(session)})
        assert config.json().get("observation_grants") == {enabled: GRANT}
    assert poll(session)["observation_grants"] == {enabled: GRANT}
    session.job = session.origin["capture_id"] = enabled
    assert session.open().status_code == 202
    stamp = "2026-12-18T07:00:01.123456789Z"
    body = session.body(1, c2_observation=OBSERVED, packet_count=2, timestamp=stamp)
    assert session.send(body).json()["accepted"]
    assert session.send(body).json()["duplicate"]
    assert session.send(session.body(2, c2_observation=OBSERVED, packet_count=2)).json()["accepted"]
    assert session.end(2).status_code == 202
    assert session.due(0) and session.due(13)
    saved = session.repo.get_job(enabled)
    first, cut = saved["flow_records"]
    assert first["timestamp"] == stamp and first["c2_observation"] == OBSERVED
    assert cut["packet_count"] == 1 and "c2_observation" not in cut
    assert saved["capture_limit"]["discarded_packets"] == 1
    summary = saved["expected_c2_observations"]
    assert (summary["rows"], summary["aggregate"], summary["legacy"]) == (2, 1, 1)


def test_http_integrated_ungranted_boot_rejection_and_malformed_wire(session):
    enable(session)
    session.negotiate()
    assert session.open(observation=GRANT).status_code == 422
    assert session.open().status_code == 202
    raw = session.body(1, c2_observation=OBSERVED)
    before = deepcopy(private_rows(session.repo, session.job))
    response = session.send(raw, **capabilities(session))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "DELIVERY_CONFLICT"
    assert private_rows(session.repo, session.job) == before
    assert poll(session)["observation_grants"] == {session.job: GRANT}
    assert session.send(raw).status_code == 409
    session.origin["stream_epoch"] = str(uuid4())
    assert session.open().status_code == 202
    before = deepcopy(private_rows(session.repo, session.job))
    for value in (None, OBSERVED.replace("AGGREGATE", "PACKET"), "synthetic-private-marker"):
        error = session.send(session.body(1, c2_observation=value))
        assert error.status_code == 422
        assert error.json()["error"]["code"] == "INVALID_DELIVERY"
        assert "synthetic-private-marker" not in error.text
    assert session.flows.record_count == 0
    assert private_rows(session.repo, session.job) == before
    observed = session.body(1, c2_observation=OBSERVED)
    assert session.send(observed).json()["accepted"]
    assert session.send(observed + b" ").status_code == 409
    assert session.send(observed).json()["duplicate"]
    assert session.flows.record_count == 1
