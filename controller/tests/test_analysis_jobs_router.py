"""HTTP characterization of the two analysis job registration groups, without app assembly."""

from __future__ import annotations

import hashlib
import struct
from datetime import UTC, datetime
from typing import Any
from unittest.mock import Mock

import pytest
from c2hunter_analysis.pcap import parse_pcap
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from c2hunter_controller.analysis_jobs_api import analysis_jobs_routers
from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import StateMachine, build_job
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate

JOBS = "/api/v1/analysis-jobs"
PCAPS = "/api/v1/pcap-analysis-jobs"


class Harness:
    def __init__(self, *, durable: bool = False) -> None:
        self.repo = MemoryRepository()
        self.repo.upsert_sensor({"sensor_id": "s"})
        self.config = Settings.model_construct(
            inline_flow_records_enabled=True,
            pcap_upload_max_bytes=512,
            pcap_upload_max_packets=10,
            pcap_offset_index_max_packets=10,
        )
        self.calls = Mock()
        self.calls.reserve.side_effect = self.repo.create_job
        self.calls.build.side_effect = build_job
        self.calls.parse.side_effect = parse_pcap
        self.calls.public.side_effect = lambda job: {"public": job["id"]}
        self.calls.default.return_value = {"periodic_beacon": 1.25}
        self.calls.signatures.return_value = [{"id": "sig"}]
        self.calls.allowlist.return_value = [{"id": "allow"}]
        self.calls.actor.return_value = "operator"
        self.calls.execute.side_effect = self.repo.save_job
        self.calls.live.side_effect = self.repo.save_job
        self.calls.queue.side_effect = self.repo.save_job
        self.app = FastAPI()
        self.app.add_exception_handler(ApiError, self.failure)
        self.creation, self.reanalysis = analysis_jobs_routers(
            allowlist_snapshot=self.calls.allowlist,
            begin_live_capture=self.calls.live,
            config=self.config,
            default_detector_weights=self.calls.default,
            enqueue_analysis=self.calls.queue,
            enqueue_worker_job=self.calls.worker,
            ensure_live_capture_bpf_compatible=self.calls.bpf,
            execute_analysis=self.calls.execute,
            machine=StateMachine(),
            payload_signature_snapshot=self.calls.signatures,
            repo=self.repo,
            reserve_analysis=self.calls.reserve,
            work_queue=Mock() if durable else MemoryControllerQueue(),
            job_projector=lambda: self.calls.public,
            clock=lambda: datetime.now(UTC),
            request_actor=self.calls.actor,
            build_job=self.calls.build,
            parse_pcap=self.calls.parse,
        )
        self.app.include_router(self.creation)
        self.app.include_router(self.reanalysis)
        self.client = TestClient(self.app)

    @staticmethod
    def failure(request: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, ApiError)
        return JSONResponse(
            {"code": exc.code, "message": exc.message, "details": exc.details},
            status_code=exc.status,
        )

    def events(self) -> list[str]:
        return [call[0] for call in self.calls.mock_calls]


@pytest.fixture
def h() -> Harness:
    return Harness()


def test_list_projects_only_the_requested_page_and_detail_uses_summary() -> None:
    h = Harness()
    for name in ("beta", "alpha", "gamma"):
        h.repo.save_job(
            {
                "id": name,
                "name": name,
                "status": "CREATED",
                "source_type": "PCAP_UPLOAD",
                "description": "Sí" if name != "gamma" else "other",
                "flow_records": [{}],
                "transitions": [{}],
                "volatile_capture": {},
                "ddos_attack": {},
            }
        )
    result = h.client.get(
        JOBS,
        params={
            "page_size": 1,
            "sort": "name",
            "search": "SÍ",
            "status": "CREATED",
            "source_type": "PCAP_UPLOAD",
        },
    )
    assert result.json() == {"items": [{"public": "alpha"}], "page": 1, "page_size": 1, "total": 2}
    assert h.events() == ["public"]
    assert h.calls.public.call_args_list[0].args[0] == {
        "id": "alpha",
        "name": "alpha",
        "status": "CREATED",
        "source_type": "PCAP_UPLOAD",
        "description": "Sí",
        "candidate_count": 0,
    }
    assert h.client.get(f"{JOBS}/beta").json() == {"public": "beta"}
    assert "flow_records" not in h.calls.public.call_args.args[0]
    assert h.client.get(f"{JOBS}/missing").json()["code"] == "JOB_NOT_FOUND"
    assert h.client.get(JOBS, params={"sort": "id"}).json()["code"] == "INVALID_SORT"


def test_history_limits_candidate_lookups_and_projection_to_visible_rows(h, monkeypatch):
    for name, count in (("z", None), ("a", 0), ("b", None)):
        h.repo.save_job({"id": name, "name": name, "candidate_count": count})
    lookup = Mock(return_value=[{"id": "candidate"}])
    monkeypatch.setattr(h.repo, "get_candidates", lookup)
    params = {"sort": "name", "page_size": 2}
    first = h.client.get(JOBS, params=params)
    assert first.json() == {
        "items": [{"public": "a"}, {"public": "b"}],
        "page": 1,
        "page_size": 2,
        "total": 3,
    }
    lookup.assert_called_once_with("b")
    assert [c.args[0]["candidate_count"] for c in h.calls.public.call_args_list] == [0, 1]

    lookup.reset_mock()
    h.calls.reset_mock()
    lookup.side_effect = RuntimeError("candidate data unavailable")
    empty = h.client.get(JOBS, params={**params, "page": 3})
    assert empty.json() == {"items": [], "page": 3, "page_size": 2, "total": 3}
    lookup.assert_not_called()
    h.calls.public.assert_not_called()
    with pytest.raises(RuntimeError, match="candidate data unavailable"):
        h.client.get(JOBS, params={**params, "page": 2})
    lookup.assert_called_once_with("z")
    lookup.side_effect = None
    last = h.client.get(JOBS, params={**params, "page": 2})
    assert last.json() == {"items": [{"public": "z"}], "page": 2, "page_size": 2, "total": 3}
    h.calls.public.assert_called_once()


def ordinary(key: str, module: str = "c2", **analysis: Any) -> dict[str, Any]:
    return {
        "name": "job",
        "idempotency_key": key,
        "sensor_ids": ["s"],
        "mode": "LIVE",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T00:00:10Z",
        "capture": {},
        "analysis": {"module": module, **analysis},
        "internal_networks": ["10.0.0.0/8"],
    }


def test_target_replay_and_reservation_loss_are_checked_before_dispatch(
    h: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    h.config.inline_flow_records_enabled = False
    body = ordinary("target", target_ip="2001:db8::1")
    first = h.client.post(JOBS, json=body)
    assert first.status_code == 201
    assert h.events() == [
        "default",
        "bpf",
        "build",
        "signatures",
        "allowlist",
        "reserve",
        "live",
        "public",
    ]
    job = h.repo.get_job(first.json()["public"])
    assert (
        job
        and job["allowlist"] == [{"id": "allow"}]
        and job["payload_signatures"] == [{"id": "sig"}]
    )
    h.calls.reset_mock()
    assert h.client.post(JOBS, json=body).json() == first.json()
    assert h.events() == ["public"]
    monkeypatch.setattr(h.repo, "get_job_by_idempotency", lambda key: None)
    losing = h.client.post(JOBS, json=ordinary("target"))
    assert losing.status_code == 409 and losing.json()["code"] == "C2_TARGET_IDEMPOTENCY_CONFLICT"
    assert h.events()[-1] == "reserve" and not h.calls.live.called


def test_ordinary_ddos_replay_preserves_omission_and_checks_reference_before_binding(
    h: Harness,
) -> None:
    body = ordinary("ddos", "ddos_attack")
    first = h.client.post(JOBS, json=body)
    assert first.status_code == 201
    h.calls.reset_mock()
    assert h.client.post(JOBS, json=body).json() == first.json()
    changed = h.client.post(JOBS, json=ordinary("ddos", "ddos_attack", detector_weights={}))
    assert (
        changed.status_code == 409 and changed.json()["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
    )
    selection = {"job_id": "gone", "dataset_id": "old"}
    body["ddos_normal_reference"] = selection
    other = h.client.post(JOBS, json=body)
    assert other.json()["code"] == "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT"
    assert h.events() == ["public"]
    body["idempotency_key"] = "new"
    assert h.client.post(JOBS, json=body).json()["code"] == "DDOS_REFERENCE_NOT_FOUND"
    assert h.events() == ["public", "default", "bpf"]


def test_sensor_admission_precedes_allocation_and_historical_dispatch(h: Harness) -> None:
    h.config.inline_flow_records_enabled = False
    body = {**ordinary("stored", detector_weights={}), "mode": "HISTORICAL"}
    missing = h.client.post(JOBS, json={**body, "sensor_ids": ["s", "gone"]})
    assert missing.status_code == 404 and missing.json()["details"] == {"sensor_ids": ["gone"]}
    assert h.events() == []
    assert h.client.post(JOBS, json=body).status_code == 201
    assert h.events() == ["bpf", "build", "signatures", "allowlist", "reserve", "queue", "public"]


BINARY = {"content-type": "application/octet-stream; v=1"}


def initiate(h: Harness, module: str = "c2") -> str:
    result = h.client.post(
        f"{PCAPS}/initiate",
        json={
            "idempotency_key": "upload",
            "name": "upload",
            "filename": "wire.pcap",
            "analysis_module": module,
            "analysis": {"module": module},
            "internal_networks": ["10.1.2.3/8"],
        },
    )
    assert result.status_code == 201, result.text
    return str(result.json()["public"])


def test_initiation_uses_the_default_preset_and_reuses_existing_slot(h: Harness) -> None:
    job_id = initiate(h)
    job = h.repo.get_job(job_id)
    assert job and job["analysis"]["detector_weights"]["periodic_beacon"] == 1.25
    assert job["processing"]["phase"] == "UPLOAD_PENDING"
    assert h.calls.build.call_args.kwargs == {}
    assert initiate(h) == job_id


def test_staged_capture_is_immutable_and_retries_do_not_republish(h: Harness) -> None:
    job_id = initiate(h)
    path = f"{PCAPS}/{job_id}/capture"
    h.calls.reset_mock()
    first = h.client.put(path, content=b"abcd", headers=BINARY)
    assert first.status_code == 202 and first.json() == {"public": job_id}
    saved = h.repo.get_job(job_id)
    assert saved and saved["processing"]["phase"] == "UPLOAD_STORED"
    assert [step["to_status"] for step in saved["transitions"]] == [
        "CREATED",
        "WAITING_FOR_SENSOR",
        "CAPTURING",
        "UPLOADING",
        "INGESTING",
    ]
    assert h.client.put(path, content=b"abcd", headers=BINARY).status_code == 202
    conflict = h.client.put(path, content=b"abce", headers=BINARY)
    assert conflict.status_code == 409 and conflict.json()["code"] == "PCAP_UPLOAD_CONFLICT"
    assert h.repo.get_job(job_id) == saved and h.repo.get_job_capture(job_id) == b"abcd"
    assert h.events() == ["public", "public"]


@pytest.mark.parametrize(
    ("headers", "content", "code"),
    [
        ({}, b"abcdef", "UNSUPPORTED_PCAP_MEDIA_TYPE"),
        ({**BINARY, "content-length": ""}, b"abcd", "INVALID_CONTENT_LENGTH"),
        ({**BINARY, "content-length": "5"}, b"abcd", "PCAP_TOO_LARGE"),
        ({**BINARY, "content-length": "1"}, b"abcde", "PCAP_TOO_LARGE"),
        (BINARY, b"", "EMPTY_PCAP"),
    ],
)
def test_capture_size_and_media_guards_before_storage(
    h: Harness,
    headers: dict[str, str],
    content: bytes,
    code: str,
) -> None:
    h.config.pcap_upload_max_bytes = 4
    job_id = initiate(h, "ddos_attack")
    assert initiate(h, "ddos_attack") == job_id
    h.calls.build.assert_called_once()
    h.calls.default.assert_not_called()
    original = h.repo.get_job(job_id)
    result = h.client.put(f"{PCAPS}/{job_id}/capture", content=content, headers=headers)
    assert result.json()["code"] == code
    assert h.repo.get_job(job_id) == original and h.repo.get_job_capture(job_id) is None


@pytest.mark.parametrize(
    ("outcome", "status", "code"),
    [
        ("same", 202, None),
        ("different", 409, "PCAP_UPLOAD_CONFLICT"),
        ("deleted", 404, "JOB_NOT_FOUND"),
        ("stale", 409, "INVALID_JOB_STATE"),
        ("error", 503, "PCAP_STORAGE_UNAVAILABLE"),
    ],
)
def test_capture_cas_outcome_is_decided_by_fresh_state(
    h: Harness,
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
    status: int,
    code: str | None,
) -> None:
    job_id = initiate(h)
    publish = h.repo.publish_job_capture

    def lose(job: dict[str, Any], content: bytes) -> None:
        if outcome == "error":
            raise OSError
        if outcome == "deleted":
            h.repo.delete_job(job_id)
        if outcome in {"same", "different"}:
            if outcome == "different":
                content = b"xyz"
                job["source"]["sha256"] = hashlib.sha256(content).hexdigest()
            assert publish(job, content)

    monkeypatch.setattr(h.repo, "publish_job_capture", lose)
    result = h.client.put(f"{PCAPS}/{job_id}/capture", content=b"abc", headers=BINARY)
    assert result.status_code == status and result.json().get("code") == code


PARAMS = {"name": " sample ", "filename": "path/file.pcap", "idempotency_key": "binary"}


def capture(epoch: int = 1_700_000_000) -> bytes:
    # One Ethernet/IPv4/UDP frame, for the real parser and structural index.
    packet = bytes.fromhex(
        "0200000000020200000000010800 4500001c00010000401100000a000001cb00714d c35101bb00080000"
    )
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + struct.pack("<IIII", epoch, 0, len(packet), len(packet)) + packet


def test_binary_replay_binds_normalized_options_and_bytes_before_parsing(h: Harness) -> None:
    content = capture()
    h.config.pcap_upload_max_bytes = len(content)
    digest = hashlib.sha256(content).hexdigest()
    params = {**PARAMS, "analysis_module": "ddos_attack", "internal_networks": "10.0.1.2/8"}
    first = h.client.post(PCAPS, params=params, content=content, headers=BINARY)
    assert first.status_code == 201, first.text
    job_id = first.json()["public"]
    job = h.repo.get_job(job_id)
    assert (
        job and job["dataset_id"] == f"pcap:{digest}" and job["source"]["filename"] == "file.pcap"
    )
    assert (
        job["name"] == "sample" and job["ddos_coverage_context"]["parser_skipped_packet_count"] == 0
    )
    assert h.repo.get_job_capture(job_id) == content
    version = h.repo.get_capture_source_version(job_id)
    assert version and h.repo.get_structural_index_identity(version).identity is not None
    assert h.events() == [
        "default",
        "parse",
        "build",
        "signatures",
        "allowlist",
        "reserve",
        "execute",
        "public",
    ]
    h.calls.parse.assert_called_once_with(
        content,
        sensor_id=f"pcap-upload:{digest[:12]}",
        internal_networks=["10.0.0.0/8"],
        max_packets=10,
        retain_packet_bytes=False,
        retain_network_evidence=True,
    )
    assert h.calls.build.call_args.kwargs == {"dataset_id": f"pcap:{digest}"}
    h.calls.reset_mock()
    params["internal_networks"] = "10.0.0.0/8"
    assert (
        h.client.post(PCAPS, params=params, content=content, headers=BINARY).json() == first.json()
    )
    conflict = h.client.post(PCAPS, params=params, content=capture(100), headers=BINARY)
    assert conflict.json()["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
    assert h.events() == ["public"]


def test_binary_only_winner_enqueues_after_metadata_save(monkeypatch: pytest.MonkeyPatch) -> None:
    h = Harness(durable=True)
    params = {**PARAMS, "detector_weights": "{}"}
    first = h.client.post(PCAPS, params=params, content=capture(), headers=BINARY)
    assert first.status_code == 201
    job_id = first.json()["public"]
    job = h.repo.get_job(job_id)
    assert job and job["status"] == "ANALYZING" and job["flow_count"] == 1
    assert not h.calls.parse.call_args.kwargs["retain_network_evidence"]
    assert h.events()[-2:] == ["worker", "public"]
    assert (
        h.client.post(PCAPS, params=params, content=capture(), headers=BINARY).json()
        == first.json()
    )
    assert h.calls.parse.call_count == 2 and h.calls.worker.call_count == 1
    assert h.calls.reserve.call_count == 1
    # Only a preflight miss still competes for the reservation and can lose it.
    monkeypatch.setattr(h.repo, "get_job_by_idempotency", lambda key: None)
    assert (
        h.client.post(PCAPS, params=params, content=capture(), headers=BINARY).json()
        == first.json()
    )
    assert h.calls.reserve.call_count == 2 and h.calls.worker.call_count == 1
    h.calls.default.assert_not_called()
    h.calls.execute.assert_not_called()


@pytest.mark.parametrize(
    ("options", "code"),
    [
        ({"target_ip": "not-an-ip", "detector_weights": "x"}, "INVALID_PCAP_ANALYSIS_PARAMETER"),
        (
            {"ddos_normal_reference_job_id": "x", "detector_weights": "x"},
            "INVALID_DDOS_REFERENCE_SELECTION",
        ),
        ({"detector_weights": "x"}, "INVALID_DETECTOR_WEIGHTS"),
        ({"name": " "}, "INVALID_ANALYSIS_NAME"),
        ({"filename": "/"}, "INVALID_FILENAME"),
        (
            {"analysis_module": "ddos_attack", "internal_networks": "wrong"},
            "INVALID_PCAP_ANALYSIS_PARAMETER",
        ),
    ],
)
def test_binary_rejects_invalid_parameters_before_parser(
    h: Harness,
    options: dict[str, str],
    code: str,
) -> None:
    result = h.client.post(PCAPS, params={**PARAMS, **options}, content=b"123", headers=BINARY)
    assert result.status_code == 422 and result.json()["code"] == code
    assert h.events() == []


def test_binary_size_and_parse_errors_and_storage_compensation(
    h: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    h.config.pcap_upload_max_bytes = 3
    result = h.client.post(PCAPS, params=PARAMS, content=b"1234", headers=BINARY)
    assert result.status_code == 413 and "3 bytes" in result.json()["message"]
    h.config.pcap_upload_max_bytes = 512
    bad = h.client.post(
        PCAPS, params=PARAMS, content=b"oops", headers={**BINARY, "content-length": ""}
    )
    assert bad.status_code == 422 and bad.json()["code"] == "INVALID_PCAP"
    h.config.pcap_upload_max_packets = 1
    large = h.client.post(PCAPS, params=PARAMS, content=capture() + capture()[24:], headers=BINARY)
    assert large.status_code == 413 and large.json()["code"] == "PCAP_PACKET_LIMIT_EXCEEDED"
    h.calls.build.assert_not_called()
    monkeypatch.setattr(h.repo, "save_job_capture", Mock(side_effect=OSError))
    failed = h.client.post(PCAPS, params=PARAMS, content=capture(), headers=BINARY)
    assert failed.status_code == 503 and failed.json()["code"] == "PCAP_STORAGE_UNAVAILABLE"
    assert not h.repo.list_jobs() and h.repo.get_job_by_idempotency("binary") is None
    h.calls.execute.assert_not_called()


REANALYZE = f"{JOBS}/root/reanalyze"


def parent(h: Harness, module: str = "c2", *, job_id: str = "root") -> dict[str, Any]:
    body = ordinary(job_id, module)
    if module == "c2":
        body["analysis"]["target_ip"] = "10.0.0.1"
    body["flow_records"] = list(
        parse_pcap(
            capture(), sensor_id="s", internal_networks=["10.0.0.0/8"], retain_packet_bytes=False
        ).records
    )
    source = build_job(AnalysisJobCreate.model_validate(body), dataset_id=f"dataset:{job_id}")
    source.update(id=job_id, status="COMPLETED", source={"filename": "fixture"})
    source["capture"]["runtime_only"] = True
    return h.repo.create_job(source)[0]


def test_reanalysis_normalizes_selection_and_checks_retries_without_parent(h: Harness) -> None:
    root = parent(h)
    body = {
        "idempotency_key": "child",
        "target_ip": None,
        "single_host_detection_enabled": False,
        "traffic_selection": {"include_filters": [{"protocol": "udp"}]},
    }
    first = h.client.post(REANALYZE, json=body)
    assert first.status_code == 201, first.text
    assert h.events() == ["build", "signatures", "allowlist", "reserve", "execute", "public"]
    assert h.calls.build.call_args.kwargs == {"parent_job_id": "root", "dataset_id": "dataset:root"}
    job = h.repo.get_job(first.json()["public"])
    assert job and job["traffic_selection"]["selected_flow_count"] == 1
    assert ("target_ip" in job["analysis"], "runtime_only" in job["capture"]) == (False, False)
    assert job["flow_records"] == root["flow_records"]
    assert job["reanalysis_request_binding"] == (
        "4432ba0095bd208caba2b69fda8414d196d5ed93e8813508d240a064b74a429e"
    )
    assert h.repo.get_job("root") == root
    h.repo.delete_job("root")
    h.calls.reset_mock()
    body["traffic_selection"] = {"include_filters": [{"protocol": " UDP "}]}
    assert h.client.post(REANALYZE, json=body).json() == first.json()
    del body["target_ip"]
    conflict = h.client.post(REANALYZE, json=body)
    assert (
        conflict.status_code == 409
        and conflict.json()["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    )
    assert h.events() == ["public"]


def test_reanalysis_durable_winner_only_and_reservation_loser_conflict(
    h: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    h.config.inline_flow_records_enabled = False
    root = parent(h)
    root.update(
        error_code="LIVE_CAPTURE_RESTART_INCOMPLETE", capture_limit={"discarded_packets": 5}
    )
    h.repo.save_job(root)
    body = {"idempotency_key": "child"}
    first = h.client.post(REANALYZE, json=body)
    assert first.status_code == 201
    job = h.repo.get_job(first.json()["public"])
    assert job and job["status"] == "ANALYZING"
    assert job["analysis"]["target_ip"] == "10.0.0.1" and job["capture_incomplete"] is True
    assert job["capture_limit"] == root["capture_limit"] and job["source"] == root["source"]
    assert job["reanalysis_request_binding"] == (
        "65ebbeb6b938aa176ba428ebc416a5c62cd43e4763e0ebf61de3347c560b7e86"
    )
    monkeypatch.setattr(h.repo, "get_job_by_idempotency", lambda key: None)
    assert h.client.post(REANALYZE, json=body).json() == first.json()
    loser = h.client.post(REANALYZE, json={**body, "traffic_selection": {}})
    assert (
        loser.status_code == 409
        and loser.json()["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    )
    assert h.calls.worker.call_count == 1 and h.calls.reserve.call_count == 3
    h.calls.execute.assert_not_called()


def test_reanalysis_legacy_cannot_adopt_explicit_null_target(h: Harness) -> None:
    parent(h)
    result = h.client.post(REANALYZE, json={"idempotency_key": "root", "target_ip": None})
    assert (
        result.status_code == 409
        and result.json()["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    )
    assert h.events() == []


@pytest.mark.parametrize(
    ("module", "options", "code"),
    [
        ("ddos_attack", {"minimum_candidate_score": 0}, "INVALID_DDOS_REANALYSIS_PARAMETER"),
        (
            "ddos_attack",
            {"target_ip": None, "traffic_selection": {}},
            "INVALID_DDOS_REANALYSIS_PARAMETER",
        ),
        (
            "ddos_attack",
            {"single_host_detection_enabled": False},
            "INVALID_DDOS_REANALYSIS_PARAMETER",
        ),
        ("network_anomaly", {"traffic_selection": {}}, "INVALID_REANALYSIS_TRAFFIC_SELECTION"),
        ("c2", {"ddos_min_packet_count": 1}, "INVALID_C2_REANALYSIS_PARAMETER"),
        ("c2", {"ddos_normal_reference": None}, "INVALID_C2_REANALYSIS_PARAMETER"),
        (
            "c2",
            {"traffic_selection": {"include_filters": [{"port": 1}]}},
            "REANALYSIS_NO_MATCHING_TRAFFIC",
        ),
        (
            "ddos_attack",
            {"ddos_normal_reference": {"job_id": "root", "dataset_id": "other"}},
            "DDOS_REFERENCE_SAME_DATASET",
        ),
    ],
)
def test_reanalysis_source_and_parameter_guards_precede_allocation(
    h: Harness,
    module: str,
    options: dict[str, Any],
    code: str,
) -> None:
    root = parent(h, module)
    body = {"idempotency_key": "child", **options}
    invalid = h.client.post(REANALYZE, json=body)
    assert invalid.status_code == 422 and invalid.json()["code"] == code
    for bad_capture in (None, {"max_packets": -1}):
        h.repo.save_job({**root, "capture": bad_capture})
        conflict = h.client.post(REANALYZE, json=body)
        assert (
            conflict.status_code == 409 and conflict.json()["code"] == "REANALYSIS_SOURCE_INVALID"
        )
    assert h.events() == []


@pytest.mark.parametrize("module", ["ddos_attack", "network_anomaly"])
def test_reanalysis_preserves_module_coverage_and_legacy_binding(h: Harness, module: str) -> None:
    root = parent(h, module)
    h.repo.save_job({**root, "capture_quality": {"dropped_packet_count": 3}})
    body = {"idempotency_key": "child"}
    response = h.client.post(REANALYZE, json=body)
    assert response.status_code == 201
    job = h.repo.get_job(response.json()["public"])
    assert job and "reanalysis_request_binding" not in job
    if module == "ddos_attack":
        assert job["ddos_request_binding"] == (
            "92bc57bf381a8b8611f1b43bdf1c90aba2862101d8cc2f505748adb33ef14319"
        )
        assert job["ddos_coverage_context"]["sensor_dropped_packet_count"] == 3
        assert h.repo.delete_job("root")
        assert h.client.post(REANALYZE, json=body).json() == response.json()
    else:
        assert "network_coverage_context" in job and "ddos_request_binding" not in job


def test_reanalysis_reference_is_snapshotted_with_actor_and_inheritable(h: Harness) -> None:
    parent(h, "ddos_attack")
    parent(h, "ddos_attack", job_id="normal")
    selection = {"job_id": "normal", "dataset_id": "dataset:normal"}
    body = {
        "idempotency_key": "child",
        "ddos_normal_reference": selection,
        "ddos_min_packet_count": 5,
    }
    response = h.client.post(REANALYZE, json=body)
    assert response.status_code == 201, response.text
    child = h.repo.get_job(response.json()["public"])
    assert child and child["analysis"]["ddos_min_packet_count"] == 5
    assert child["ddos_reference_snapshot"]["reference"]["selected_by"] == "operator"
    assert h.repo.delete_job("normal")
    retry = h.client.post(REANALYZE, json=body)
    assert retry.json() == response.json()
    path = f"{JOBS}/{child['id']}/reanalyze"
    inherited = h.client.post(path, json={"idempotency_key": "grandchild"})
    saved = h.repo.get_job(inherited.json()["public"])
    assert saved and saved["ddos_reference_binding"] == child["ddos_reference_binding"]
    h.calls.actor.assert_called_once()


def test_registration_groups_keep_names_and_order(h: Harness) -> None:
    assert [getattr(r, "name", None) for r in h.creation.routes] == [
        "create_analysis_job",
        "initiate_pcap_analysis_job",
        "upload_pcap_analysis_capture",
        "create_pcap_analysis_job",
        "list_analysis_jobs",
        "get_analysis_job",
    ]
    assert [getattr(r, "name", None) for r in h.reanalysis.routes] == ["reanalyze"]


def test_inline_policy_and_unbound_legacy_replay(h: Harness) -> None:
    h.config.inline_flow_records_enabled = False
    body = ordinary("inline")
    body["flow_records"] = parent(h)["flow_records"]
    denied = h.client.post(JOBS, json=body)
    assert denied.status_code == 409 and denied.json()["code"] == "INLINE_FLOWS_DISABLED"
    assert h.events() == []
    h.config.inline_flow_records_enabled = True
    h.calls.default.return_value = None
    created = h.client.post(JOBS, json=body)
    assert h.client.post(JOBS, json=body).json() == created.json()
    assert h.calls.reserve.call_count == 2 and h.calls.execute.call_count == 1
    assert h.client.get(JOBS).json()["total"] == 2


def test_capture_rechecks_state_and_reference_after_transfer(
    h: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert h.client.put(f"{PCAPS}/none/capture").status_code == 404
    job_id = initiate(h)
    path = f"{PCAPS}/{job_id}/capture"
    job = h.repo.get_job(job_id)
    assert job
    for phase in ("UPLOADING", "IGNORED"):
        h.repo.save_job({**job, "processing": {"phase": phase}})
        result = h.client.put(path, content=b"abc", headers=BINARY)
        assert result.json()["code"] == "INVALID_JOB_STATE"
    h.repo.save_job({**job, "ddos_reference_snapshot": {}})
    assert (
        h.client.put(path, content=b"x", headers=BINARY).json()["code"] == "DDOS_REFERENCE_INVALID"
    )
    monkeypatch.setattr(h.repo, "get_job", Mock(side_effect=[job, None]))
    gone = h.client.put(path, content=b"x", headers=BINARY)
    assert gone.status_code == 404 and h.repo.get_job_capture(job_id) is None


def test_binary_reference_forbids_same_dataset_even_without_idempotency_key(h: Harness) -> None:
    params = {"name": "file", "filename": "a.pcap", "analysis_module": "ddos_attack"}
    content = capture() + capture(1_700_000_001)[24:]
    first = h.client.post(PCAPS, params=params, content=content, headers=BINARY)
    source = h.repo.get_job(first.json()["public"])
    assert source
    h.repo.save_job({**source, "status": "COMPLETED"})
    params.update(
        ddos_normal_reference_job_id=source["id"],
        ddos_normal_reference_dataset_id=source["dataset_id"],
    )
    h.calls.reset_mock()
    denied = h.client.post(PCAPS, params=params, content=content, headers=BINARY)
    assert denied.status_code == 422 and denied.json()["code"] == "DDOS_REFERENCE_SAME_DATASET"
    assert h.events() == ["default", "actor", "parse"]


def test_reanalysis_missing_source_and_empty_inline_job_with_overrides(h: Harness) -> None:
    body = {"idempotency_key": "child", "detector_weights": {"periodic_beacon": 1.8}}
    assert h.client.post(REANALYZE, json=body).status_code == 404
    root = parent(h)
    del root["source"]
    h.repo.save_job({**root, "flow_records": [], "flow_count": 0, "packet_count": 0})
    child = h.client.post(REANALYZE, json=body)
    saved = h.repo.get_job(child.json()["public"])
    assert saved and saved["analysis"]["detector_weights"]["periodic_beacon"] == 1.8
    assert "source" not in saved and saved["status"] == "CREATED"
    h.calls.execute.assert_not_called()


def test_reanalysis_checks_inherited_reference_on_reservation_loss(
    h: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = parent(h, "ddos_attack")
    parent(h, "ddos_attack", job_id="normal")
    body = {"idempotency_key": "child"}
    assert h.client.post(REANALYZE, json=body).status_code == 201
    selected = h.client.post(
        REANALYZE,
        json={
            "idempotency_key": "other",
            "ddos_normal_reference": {"job_id": "normal", "dataset_id": "dataset:normal"},
        },
    )
    other = h.repo.get_job(selected.json()["public"])
    assert other
    for key in ("ddos_reference_snapshot", "ddos_reference_binding"):
        root[key] = other[key]
    h.repo.save_job(root)
    monkeypatch.setattr(h.repo, "get_job_by_idempotency", lambda key: None)
    loser = h.client.post(REANALYZE, json=body)
    assert (
        loser.status_code == 409 and loser.json()["code"] == "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT"
    )
    assert h.calls.execute.call_count == 2


def test_existing_upload_in_progress_resumes_at_ingestion(h: Harness) -> None:
    job_id = initiate(h)
    job = h.repo.get_job(job_id)
    assert job
    job.update(status="UPLOADING", processing={"phase": "UPLOADING"})
    h.repo.save_job(job)
    response = h.client.put(f"{PCAPS}/{job_id}/capture", content=b"raw", headers=BINARY)
    assert response.status_code == 202
    saved = h.repo.get_job(job_id)
    assert saved and saved["status"] == "INGESTING"
    assert saved["transitions"][-1]["from_status"] == "UPLOADING"


def test_nondefault_single_host_flag_is_not_stripped_from_ddos_identity(h: Harness) -> None:
    body = ordinary("option", "ddos_attack", single_host_detection_enabled=True)
    assert h.client.post(JOBS, json=body).status_code == 201
    other = h.client.post(JOBS, json=ordinary("option", "ddos_attack"))
    assert other.status_code == 409 and other.json()["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
    h.calls.reserve.assert_called_once()
