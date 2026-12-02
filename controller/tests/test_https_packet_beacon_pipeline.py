"""Actual PCAP bytes must retain beacon evidence through ingestion/publication."""

from __future__ import annotations

import struct
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest
from c2hunter_analysis.pcap import parse_pcap
from fastapi.encoders import jsonable_encoder
from fastapi.testclient import TestClient
from test_https_beacon_pipeline import PEER, START, both_paths, request

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository


@pytest.fixture
def worker(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def capture(
    port: int = 443,
    *,
    persistent: bool = False,
    times: tuple[int, ...] = (0, 30, 60, 90, 120, 150),
) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    client_sequence, server_sequence = 1000, 2000
    for index, second in enumerate(times):
        source_port = 50000 if persistent else 50000 + index
        events: list[tuple[float, bool, int, bytes, int, int]] = []
        if not persistent or index == 0:
            events.extend(
                [
                    (0, False, 2, b"", client_sequence, 0),
                    (0.1, True, 18, b"", server_sequence, client_sequence + 1),
                    (0.2, False, 16, b"", client_sequence + 1, server_sequence + 1),
                ]
            )
            client_sequence += 1
            server_sequence += 1
        # Distinct TLS-like data records and control ACKs within each request burst.
        first = b"\x17\x03\x03\x00\x18" + bytes([index + 65]) * 24
        second_payload = b"\x17\x03\x03\x00\x20" + bytes([index + 97]) * 32
        response = b"\x17\x03\x03\x00\x10" + bytes([index + 48]) * 16
        events.extend(
            [
                (0.3, False, 24, first, client_sequence, server_sequence),
                (0.4, False, 24, second_payload, client_sequence + len(first), server_sequence),
                (
                    1.3,
                    True,
                    24,
                    response,
                    server_sequence,
                    client_sequence + len(first) + len(second_payload),
                ),
                (
                    1.4,
                    False,
                    16,
                    b"",
                    client_sequence + len(first) + len(second_payload),
                    server_sequence + len(response),
                ),
            ]
        )
        client_sequence += len(first) + len(second_payload)
        server_sequence += len(response)
        for offset, inbound, flags, payload, sequence, acknowledgment in events:
            source, destination = (PEER, "10.0.0.1") if inbound else ("10.0.0.1", PEER)
            source_ip, destination_ip = ip_address(source).packed, ip_address(destination).packed
            sport, dport = (port, source_port) if inbound else (source_port, port)
            tcp = (
                struct.pack(
                    "!HHIIHHHH",
                    sport,
                    dport,
                    sequence,
                    acknowledgment,
                    (5 << 12) | flags,
                    65535,
                    0,
                    0,
                )
                + payload
            )
            pseudo = source_ip + destination_ip + struct.pack("!BBH", 0, 6, len(tcp))
            tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
            ipv4 = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                20 + len(tcp),
                index,
                0,
                64,
                6,
                0,
                source_ip,
                destination_ip,
            )
            ipv4 = ipv4[:10] + struct.pack("!H", checksum(ipv4)) + ipv4[12:]
            packet = bytes.fromhex("0200000000020200000000010800") + ipv4 + tcp
            micros = round(offset * 1_000_000)
            output.extend(
                struct.pack(
                    "<IIII",
                    int(START.timestamp()) + second + micros // 1_000_000,
                    micros % 1_000_000,
                    len(packet),
                    len(packet),
                )
            )
            output.extend(packet)
    return bytes(output)


@pytest.mark.parametrize("port", [443, 8443])
@pytest.mark.parametrize("persistent", [False, True])
def test_pcap_handshake_and_ack_bursts_keep_nonzero_beacon_score(
    worker: Any,
    port: int,
    persistent: bool,
) -> None:
    parsed = parse_pcap(
        capture(port, persistent=persistent),
        sensor_id="s1",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
    )
    assert parsed.skipped_packet_count == 0
    payload = request(port, minimum_candidate_score=50)
    payload["flow_records"] = jsonable_encoder(parsed.records)
    rows, result = both_paths(payload, worker)
    assert len(rows) == 1
    assert rows[0]["score"] >= 50
    types = {item["type"] for item in rows[0]["evidence"]}
    assert {"PERIODIC_BEACON", "SINGLE_HOST_BEACON", "TCP_SESSION_QUALITY"} <= types
    assert result["candidate_selection"]["eligible_count"] == 1


def test_irregular_pcap_bursts_are_not_forced_into_a_beacon(worker: Any) -> None:
    parsed = parse_pcap(
        capture(times=(0, 4, 49, 52, 130, 190)),
        sensor_id="s1",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
    )
    payload = request()
    payload["flow_records"] = jsonable_encoder(parsed.records)
    rows, _ = both_paths(payload, worker)
    assert rows == []


def test_pcap_upload_and_reanalysis_publish_https_score_without_changing_capture() -> None:
    repository = MemoryRepository()
    original = capture()
    parsed = parse_pcap(original, sensor_id="s1", internal_networks=["10.0.0.0/8"])
    with TestClient(create_app(Settings(environment="test"), repository)) as client:
        uploaded = client.post(
            "/api/v1/pcap-analysis-jobs",
            params={
                "name": "HTTPS packet beacons",
                "filename": "https.pcap",
                "internal_networks": "10.0.0.0/8",
                "minimum_candidate_score": 50,
            },
            content=original,
            headers={"content-type": "application/vnd.tcpdump.pcap"},
        )
        assert uploaded.status_code == 201
        job = uploaded.json()
        assert job["status"] == "COMPLETED"
        assert job["candidate_count"] == 1
        assert job["flow_count"] == parsed.parsed_packet_count
        candidates = client.get(f"/api/v1/analysis-jobs/{job['id']}/candidates")
        assert candidates.status_code == 200
        score = candidates.json()["items"][0]["score"]
        assert score >= 50
        assert repository.get_job_capture(job["id"]) == original
        stored = repository.get_job(job["id"])
        assert stored is not None
        retained = stored["flow_records"]
        rerun = client.post(
            f"/api/v1/analysis-jobs/{job['id']}/reanalyze",
            json={"idempotency_key": "https-packet-rerun"},
        )
        assert rerun.status_code == 201
        child = rerun.json()
        assert child["candidate_count"] == 1
        assert child["source"]["sha256"] == job["source"]["sha256"]
        rerun_candidates = client.get(f"/api/v1/analysis-jobs/{child['id']}/candidates")
        assert rerun_candidates.status_code == 200
        assert rerun_candidates.json()["items"][0]["score"] == score
        saved = repository.get_job(job["id"])
        assert saved is not None
        assert saved["flow_records"] == retained
