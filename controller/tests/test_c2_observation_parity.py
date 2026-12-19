"""One benign capture, two actual producers, one immutable C2 worker contract."""

import hashlib
import json
from collections import Counter
from contextlib import closing

from c2_observation_witness import corpus, go_body, overlapping_ports, padded_ipv6
from c2hunter_analysis.pcap import parse_pcap
from c2hunter_worker import analysis as worker
from test_durable_pipeline import AGENT_HEADERS
from test_live_delivery_http import CONFIG, JOBS, VERSION, Session

from c2hunter_controller.flow_batch_delivery import decode_delivery_batch
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


class _Session(Session):
    def create(self):
        return super().create(capture={"directions": ["OUTBOUND", "INBOUND"]})


def _negotiate(live, enabled):
    config = live.client.get(
        CONFIG,
        headers={
            **AGENT_HEADERS,
            "X-C2Hunter-Delivery": VERSION,
            "X-C2Hunter-Observation": "c2-observation-v1",
            "X-C2Hunter-Observation-Boot": live.origin["boot_id"],
        },
    )
    assert config.status_code == 200
    if enabled:
        assert config.json()["observation_grants"] == {
            live.job: {"version": "c2-observation-v1", "rows": 4096, "bytes": 1 << 20}
        }
    else:
        assert "observation_grants" not in config.json()
    assert live.open().status_code == 202


def _aggregate(live, data, enabled):
    _negotiate(live, enabled)
    raw = go_body(data, live.origin, "enabled" if enabled else "disabled")
    assert b"private-sentinel" not in raw
    for duplicate in (False, True):
        response = live.send(raw)
        assert response.status_code == 202, response.text
        assert response.json()["duplicate"] is duplicate
        assert response.json()["custody"]["wire_sha256"] == hashlib.sha256(raw).hexdigest()
    assert live.end(1).status_code == 202
    assert live.due(0) and live.due(3)
    job = live.repo.get_job(live.job)
    assert job["capture_delivery"]["status"] == "COMPLETE"
    assert job["flow_count"] == 11 and job["packet_count"] == 17
    rows = job["flow_records"]
    assert rows[0]["timestamp"].endswith(".123456789Z")
    assert rows[-1]["packet_sizes"] == [54, 108] and rows[-1]["packet_count"] == 7
    original = json.loads(raw)["records"]
    assert [r.get("c2_observation") for r in rows] == [r.get("c2_observation") for r in original]
    return job


def _uploaded(live, data):
    endpoint = "/api/v1/pcap-analysis-jobs"
    init = live.client.post(
        f"{endpoint}/initiate",
        json={
            "name": "same packet bytes",
            "filename": "observations.pcap",
            "idempotency_key": "observation-pcap",
            "analysis_module": "c2",
            "internal_networks": ["10.0.0.0/8"],
            "analysis": {"module": "c2"},
        },
    )
    identity = init.json()["id"]
    upload = live.client.put(
        f"{endpoint}/{identity}/capture",
        content=data,
        headers={"Content-Type": "application/vnd.tcpdump.pcap"},
    )
    assert upload.status_code == 202, upload.text
    assert live.app.state.process_pcap_preparations_once()
    assert live.repo.get_job_capture(identity) == data
    job = live.repo.get_job(identity)
    assert job["flow_count"] == job["packet_count"] == 17
    return job


def _publish(live, job, monkeypatch):
    identity = job["id"]
    records = job["flow_records"]
    assert [item["id"] for item in live.queue.jobs] == [identity]
    live.queue.jobs.pop(0)
    seen = []
    detect = worker.run_detectors

    def observe(context, *args, **kwargs):
        seen.append([getattr(row, "c2_observation", None) for row in context.flows])
        return detect(context, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(worker, "run_detectors", observe)
        result = worker.execute_analysis(job)
    assert seen == [[row.get("c2_observation") for row in records]]
    encoded = json.dumps(result, allow_nan=False, separators=(",", ":")).encode()
    live.queue.results.append(
        {
            "receipt": identity,
            "job_id": identity,
            "status": "COMPLETED",
            "result": json.loads(encoded),
        }
    )
    assert live.app.state.process_results_once()
    response = live.client.get(f"{JOBS}/{identity}")
    assert response.status_code == 200 and response.json()["status"] == "COMPLETED"
    assert response.json().get("c2_observations") == result.get("c2_observations")
    assert live.repo.get_job(identity)["flow_records"] == records
    assert b"private-sentinel" not in response.content
    assert b"expected_c2_observations" not in response.content
    assert b"c2_observation_version" not in response.content
    return encoded, response.content


def _run(repo, monkeypatch, *, enabled):
    monkeypatch.setenv("C2HUNTER_C2_OBSERVATIONS_ENABLED", str(enabled).lower())
    live = _Session(repo, monkeypatch)
    with closing(live.client):
        data = corpus()
        assert hashlib.sha256(data).hexdigest() == (
            "5af7ad9033651dc40ba88c10b9f1d06a0f176413dea1c450b1cd1e98287f8586"
        )
        aggregate = _aggregate(live, data, enabled)
        aggregate_json = _publish(live, aggregate, monkeypatch)
        packets = _uploaded(live, data)
        packet_json = _publish(live, packets, monkeypatch)
        listing = live.client.get(JOBS)
        assert listing.status_code == 200 and b"c2_observation" not in listing.content
        return aggregate, packets, (*aggregate_json, *packet_json)


def test_both_producers_omit_disabled_observations(monkeypatch):
    with closing(MemoryRepository()) as repo:
        aggregate, packets, serialized = _run(repo, monkeypatch, enabled=False)
    for job in (aggregate, packets):
        assert "expected_c2_observations" not in job and "c2_observation_version" not in job
        assert all("c2_observation" not in row for row in job["flow_records"])
    assert all(b"c2_observation" not in value for value in serialized)


ORIGIN = {
    "capture_id": "01234567-89ab-1cde-8123-456789abcdef",
    "boot_id": "12345678-9abc-2def-9234-56789abcdef0",
    "stream_epoch": "23456789-abcd-3ef0-a345-6789abcdef01",
}


def _padded_observations(data):
    raw = go_body(data, ORIGIN, "enabled")
    batch = decode_delivery_batch(
        raw,
        hashlib.sha256(raw).hexdigest(),
        expected_sensor_id="s1",
        max_body_bytes=len(raw),
        preserve_capture_time=True,
    )
    flows = [json.loads(record) for record in batch.projected_records]
    packets = parse_pcap(
        data,
        sensor_id="s1",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
        retain_c2_observations=True,
    ).records
    assert len(flows) == len(packets) == 3
    return flows, packets


def test_link_padding_is_not_tcp_payload_after_ipv6_extensions():
    # S02 counted link padding as TCP data for Hop-by-Hop only. Keep its exact
    # disabled wire, but compare active records to the same TCP bytes under
    # Destination Options, where the decoder already respects the IP length.
    control = padded_ipv6(60)
    reference = go_body(control, ORIGIN, "disabled")
    assert hashlib.sha256(reference).hexdigest() == (
        "a8bead04393f305c721c9d5a054a33b6917b7e4b505b61293e56ba7d0a53a3c7"
    )
    hop = padded_ipv6(0)
    assert hashlib.sha256(go_body(hop, ORIGIN, "disabled")).hexdigest() == (
        "b849a3d4006019a5e32b31f24c634effcd721d4a5f9a45fcbed7faecdfa0508f"
    )
    for data in (control, hop):
        flows, packets = _padded_observations(data)
        for flow, packet in zip(flows, packets, strict=True):
            observed = json.loads(flow["c2_observation"])
            direct = json.loads(packet["c2_observation"])
            assert observed.pop("kind") == "AGGREGATE" and direct.pop("kind") == "PACKET"
            assert direct["state"] == "COMPLETE"
            assert observed == direct
            assert flow["transport_payload_packet_count"] == observed["payload_packets"]
        assert [json.loads(row["c2_observation"])["meta"] for row in flows] == [
            ["HTTP_REQUEST", 1, 0],
            ["TLS_CLIENT_HELLO", 3, 0],
            [],
        ]
        assert json.loads(flows[0]["c2_observation"])["bursts"] == [[0, 0, 1, 16]]
        assert json.loads(flows[-1]["c2_observation"])["parser"] == "NONE"
        assert flows[-1]["transport_payload_packet_count"] == 0
        for flow, original in zip(flows, json.loads(reference)["records"], strict=True):
            assert flow.get("payload_length") == original.get("payload_length")
            assert flow.get("payload_hash") == original.get("payload_hash")


def test_overlapping_service_ports_use_first_payload_framing_in_both_directions():
    data = overlapping_ports()
    packet = parse_pcap(
        data,
        sensor_id="s1",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
        retain_c2_observations=True,
    )
    wire = json.loads(go_body(data, ORIGIN, "enabled"))
    for records in (packet.records, wire["records"]):
        assert [json.loads(row["c2_observation"])["meta"] for row in records] == [
            ["TLS_CLIENT_HELLO", 3, 0],
            ["TLS_SERVER_HELLO", 3, 0],
            ["HTTP_REQUEST", 1, 0],
            ["HTTP_RESPONSE", 200, 0],
        ]


def test_go_producer_exposes_only_complete_prefix_and_first_header():
    data = corpus()
    legacy = go_body(data, ORIGIN, "disabled")
    assert hashlib.sha256(legacy).hexdigest() == (
        "a525e745cdc5aae588d25e2fa38b7dbe37d6efdb7950c82fd0a70a0366395046"
    )
    raw = go_body(data, ORIGIN, "enabled")
    rows = json.loads(raw)["records"]
    assert all("c2_observation" in row for row in rows)
    last = json.loads(rows[-1]["c2_observation"])
    assert last == {
        "v": 1,
        "kind": "AGGREGATE",
        "state": "SAMPLED",
        "payload_packets": 5,
        "bursts": [[1000, 51000, 2, 108], [101001, 101001, 1, 3]],
        "parser": "HEADER",
        "meta": ["HTTP_REQUEST", 1, 0],
    }
    charge = 0
    for row in rows:
        value = row.pop("c2_observation")
        assert value.isascii() and len(value) <= 4000
        charge += len(value) + 64
    assert 0 < len(raw) - len(legacy) <= charge <= (1 << 20)
    assert rows == json.loads(legacy)["records"]


def _same_facts(aggregate, packets):
    flows = aggregate["flow_records"]
    rows = packets["flow_records"]
    from_capture = parse_pcap(
        corpus(),
        sensor_id="s1",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
        retain_c2_observations=True,
    )
    assert [r["c2_observation"] for r in rows] == [
        r["c2_observation"] for r in from_capture.records
    ]
    for flow, row in zip(flows[:10], rows[:10], strict=True):
        for key in ("protocol", "direction", "source_port", "destination_port"):
            assert flow[key] == row[key]
        observed = json.loads(flow["c2_observation"])
        packet = json.loads(row["c2_observation"])
        assert observed.pop("kind") == "AGGREGATE" and packet.pop("kind") == "PACKET"
        assert observed == packet
    items = [json.loads(row["c2_observation"]) for row in rows]
    assert [o["meta"] for o in items[:6]] == [
        ["DNS_QUERY", 28, 0],
        ["DNS_RESPONSE", 28, 3],
        ["HTTP_REQUEST", 1, 0],
        ["HTTP_RESPONSE", 204, 0],
        ["TLS_CLIENT_HELLO", 3, 0],
        ["TLS_SERVER_HELLO", 3, 0],
    ]
    assert [o["parser"] for o in items[6:10]] == [
        "NONE",
        "INCOMPLETE",
        "UNSUPPORTED",
        "UNSUPPORTED",
    ]
    assert items[9]["state"] == "UNSUPPORTED" and items[9]["payload_packets"] is None
    assert Counter(o["state"] for o in items) == {"COMPLETE": 16, "UNSUPPORTED": 1}


def serialized_results(repo, monkeypatch):
    aggregate, packets, result = _run(repo, monkeypatch, enabled=True)
    _same_facts(aggregate, packets)
    for job, encoded in ((aggregate, result[0]), (packets, result[2])):
        summary = json.loads(encoded)["c2_observations"]
        assert summary == job["expected_c2_observations"]
        assert summary["payload_packets"] == 13 and summary["unsupported"] == 1
        assert summary["rows"] == job["flow_count"] and summary["legacy"] == 0
    return result


def test_actual_observation_bytes_reach_both_worker_and_publication(tmp_path, monkeypatch):
    with closing(SQLiteRepository(tmp_path / "parity.db")) as repo:
        serialized_results(repo, monkeypatch)
