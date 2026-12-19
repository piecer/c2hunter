"""Sensor credentials, heartbeat, flow ingestion, and stored segment transfer."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol

from fastapi import APIRouter, Header, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from . import capture_ingress
from . import repository_domain_ports as domain
from . import repository_ports as ports
from .api_errors import ApiError
from .api_pagination import _page
from .capture_limits import allocate_sensor_limit
from .config import Settings
from .jobs import TERMINAL, JobState
from .live_capture_scope import CaptureScope
from .pcap_offset_index_metrics import PcapOffsetIndexMetrics
from .schemas import (
    Heartbeat,
    SensorConfigurationResponse,
    SensorConfigurationUpdate,
    SensorPcapListResponse,
    SensorPcapUploadResponse,
    SensorRegistration,
)
from .sensor_identity import _token_hash
from .sensor_pcap_api import public_sensor_pcap_metadata
from .storage import FlowStore

logger = logging.getLogger("c2hunter_controller.app")


class SensorOperations(
    ports.SensorStore, ports.JobReader, ports.ActiveCaptures, domain.SensorCaptures, Protocol
): ...


def sensors_router(
    repo: SensorOperations,
    config: Settings,
    flows: FlowStore,
    pcap_offset_index_metrics: PcapOffsetIndexMetrics,
    record_capture_completions: Callable[[str, Heartbeat, datetime], None],
    *,
    clock: Callable[[], datetime],
) -> APIRouter:
    app = APIRouter()

    def require_sensor_token(sensor_id: str, token: str | None) -> dict[str, Any]:
        if not token:
            raise ApiError(401, "SENSOR_TOKEN_REQUIRED", "X-Sensor-Token 헤더가 필요합니다")
        credential = repo.get_sensor_credential(sensor_id)
        if credential is None or not hmac.compare_digest(
            str(credential["token_hash"]), _token_hash(token)
        ):
            raise ApiError(401, "INVALID_SENSOR_TOKEN", "센서 토큰이 유효하지 않습니다")
        if credential.get("revoked_at") is not None:
            raise ApiError(403, "SENSOR_REVOKED", "폐기된 센서입니다")
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return sensor

    def active_capture_jobs(sensor_id: str, *, delivery: str | None = None) -> list[dict[str, Any]]:
        active: list[dict[str, Any]] = []
        for job in repo.list_active_live_jobs():
            if job.get("status") != JobState.CAPTURING or sensor_id not in job.get(
                "sensor_ids", []
            ):
                continue
            capture = job.get("capture", {})
            sensor_ids = [str(value) for value in job.get("sensor_ids", [])]
            max_packets = allocate_sensor_limit(capture.get("max_packets"), sensor_ids, sensor_id)
            max_bytes = allocate_sensor_limit(capture.get("max_bytes"), sensor_ids, sensor_id)
            # A zero quota means the analysis-wide limit is smaller than the
            # number of selected sensors. Do not send the job to this sensor;
            # zero has historically meant "unlimited" in the agent protocol.
            if 0 in (max_packets, max_bytes):
                continue
            active.append(
                {
                    "job_id": str(job["id"]),
                    "start_time": job["start_time"],
                    "end_time": job["end_time"],
                    "store_pcap": bool(capture.get("store_pcap")),
                    "max_packets": max_packets,
                    "max_bytes": max_bytes,
                    "bpf_filter": str(capture.get("bpf_filter", "")),
                }
            )
            if delivery == capture_ingress.VERSION:
                active[-1]["scope"] = CaptureScope.from_capture(capture).assignment()
        return active

    @app.get(
        "/api/v1/sensors/{sensor_id}/configuration",
        response_model=SensorConfigurationResponse,
    )
    def get_sensor_configuration(sensor_id: str) -> dict[str, Any]:
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return {
            "config_version": sensor["config_version"],
            "capture_sources": sensor["capture_sources"],
            "capture_jobs": active_capture_jobs(sensor_id),
            "internal_networks": sensor["internal_networks"],
        }

    @app.put(
        "/api/v1/sensors/{sensor_id}/configuration",
        response_model=SensorConfigurationResponse,
    )
    def update_sensor_configuration(
        sensor_id: str, payload: SensorConfigurationUpdate
    ) -> dict[str, Any]:
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        observed = {item["name"] for item in sensor.get("observed_interfaces", [])}
        missing = [
            source.interface
            for source in payload.capture_sources
            if source.enabled and source.interface not in observed
        ]
        if missing:
            raise ApiError(
                422,
                "DESIRED_INTERFACE_NOT_FOUND",
                "설정된 캡처 인터페이스가 센서에서 발견되지 않았습니다",
                {"interfaces": missing},
            )
        configuration = payload.model_dump(mode="json", exclude={"config_version"})
        configuration["capture_sources"] = [
            {**source, "validation_status": "VALID"} for source in configuration["capture_sources"]
        ]
        updated, status = repo.update_sensor_configuration(
            sensor_id, payload.config_version, configuration
        )
        if status == "CONFLICT":
            raise ApiError(
                409,
                "CONFIG_VERSION_CONFLICT",
                "설정 버전이 최신 버전과 일치하지 않습니다",
                {"current_version": updated["config_version"] if updated else None},
            )
        if updated is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return {
            "config_version": updated["config_version"],
            "capture_sources": updated["capture_sources"],
            "capture_jobs": active_capture_jobs(sensor_id),
            "internal_networks": updated["internal_networks"],
        }

    @app.get("/api/v1/sensors/{sensor_id}/agent-config")
    def get_agent_configuration(
        sensor_id: str,
        request: Request,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
        delivery: str | None = Header(None, alias="X-C2Hunter-Delivery"),
    ) -> dict[str, Any]:
        sensor = require_sensor_token(sensor_id, sensor_token)
        jobs = active_capture_jobs(sensor_id, delivery=delivery)
        assignment = capture_ingress.negotiate(
            repo, sensor, jobs, delivery, observation_boot=capture_ingress.observation_boot(request)
        )
        return {
            "sensor_id": sensor_id,
            "config_version": sensor["config_version"],
            "capture_sources": sensor["capture_sources"],
            "capture_jobs": jobs,
            **assignment,
            "internal_networks": sensor["internal_networks"],
            "heartbeat_interval_seconds": 15,
            "config_poll_interval_seconds": 1,
        }

    @app.post("/api/v1/sensors/{sensor_id}/credentials/rotate")
    def rotate_sensor_credential(sensor_id: str) -> dict[str, Any]:
        credential = repo.get_sensor_credential(sensor_id)
        if credential is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        now = clock()
        token = secrets.token_urlsafe(48)
        credential.update(
            {"token_hash": _token_hash(token), "rotated_at": now.isoformat(), "revoked_at": None}
        )
        repo.save_sensor_credential(credential)
        return {"sensor_id": sensor_id, "agent_token": token, "rotated_at": now.isoformat()}

    @app.post("/api/v1/sensors/{sensor_id}/revoke")
    def revoke_sensor_credential(sensor_id: str) -> dict[str, Any]:
        credential = repo.get_sensor_credential(sensor_id)
        if credential is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        credential["revoked_at"] = credential.get("revoked_at") or clock().isoformat()
        repo.save_sensor_credential(credential)
        return {"sensor_id": sensor_id, "revoked_at": credential["revoked_at"]}

    @app.post("/api/v1/sensors/register", status_code=201)
    def register_sensor(
        payload: SensorRegistration,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        existing = require_sensor_token(payload.sensor_id, sensor_token)
        now = clock()
        sensor = payload.model_dump(mode="json")
        offset = (now - payload.current_time).total_seconds() * 1000
        sensor.update(
            {
                "reported_status": "ONLINE",
                "derived_status": "DEGRADED"
                if abs(offset) > config.clock_skew_threshold_seconds * 1000
                else "ONLINE",
                "clock_offset_ms": offset,
                "last_heartbeat_at": now.isoformat(),
                "enabled": True,
                "tags": {},
            }
        )
        for field in (
            "config_version",
            "capture_sources",
            "internal_networks",
            "enrollment_id",
        ):
            if field in existing:
                sensor[field] = existing[field]
        sensor["observed_interfaces"] = sensor["interfaces"]
        return repo.upsert_sensor(sensor)

    @app.post("/api/v1/sensors/{sensor_id}/heartbeat")
    def heartbeat(
        sensor_id: str,
        payload: Heartbeat,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        require_sensor_token(sensor_id, sensor_token)
        now = clock()
        offset = (now - payload.reported_at).total_seconds() * 1000
        fields = payload.model_dump(mode="json", exclude={"discovered_interfaces"})
        if payload.discovered_interfaces is not None:
            fields["observed_interfaces"] = [
                item.model_dump(mode="json") for item in payload.discovered_interfaces
            ]
        fields.update(
            {
                "reported_status": payload.status.value,
                "derived_status": "DEGRADED"
                if abs(offset) > config.clock_skew_threshold_seconds * 1000
                else payload.status.value,
                "clock_offset_ms": offset,
                "last_heartbeat_at": now.isoformat(),
            }
        )
        sensor = repo.update_sensor_heartbeat(
            sensor_id,
            fields,
            clock_skew_threshold_seconds=config.clock_skew_threshold_seconds,
            heartbeat_timeout_seconds=config.heartbeat_timeout_seconds,
        )
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        record_capture_completions(sensor_id, payload, now)
        return sensor

    @app.post(
        "/api/v1/sensors/{sensor_id}/flow-batches",
        status_code=202,
        openapi_extra=capture_ingress.batch_schema(),
    )
    async def ingest_flow_batch(
        sensor_id: str,
        request: Request,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
        control: str | None = Header(None, alias=capture_ingress.CONTROL),
        wire: str | None = Header(None, alias=capture_ingress.WIRE),
    ) -> dict[str, Any]:
        await run_in_threadpool(require_sensor_token, sensor_id, sensor_token)
        body = await capture_ingress.read_batch(request)
        return await run_in_threadpool(
            capture_ingress.ingest, repo, flows, sensor_id, body, control, wire
        )

    def segment_budget(
        sensor_id: str, segment_id: str, analysis_job_id: str | None
    ) -> tuple[dict[str, Any] | None, int | None, int]:
        analysis_job: dict[str, Any] | None = None
        analysis_pcap_limit: int | None = None
        stored_analysis_bytes = 0
        if analysis_job_id is not None:
            analysis_job = repo.get_job(analysis_job_id)
            if (
                analysis_job is None
                or analysis_job.get("mode") != "LIVE"
                or sensor_id not in analysis_job.get("sensor_ids", [])
                or not bool(analysis_job.get("capture", {}).get("store_pcap"))
            ):
                raise ApiError(
                    422,
                    "INVALID_PCAP_ANALYSIS_JOB",
                    "PCAP 분석 작업이 sensor 할당과 일치하지 않습니다",
                )
            if analysis_job.get("status") in TERMINAL:
                raise ApiError(
                    409,
                    "PCAP_JOB_CLOSED",
                    "완료되거나 종료된 분석 작업에는 PCAP segment를 추가할 수 없습니다",
                )
            configured_limit = analysis_job.get("capture", {}).get("max_bytes")
            if isinstance(configured_limit, int) and configured_limit > 0:
                analysis_pcap_limit = configured_limit
                stored_analysis_bytes = sum(
                    int(segment.get("size_bytes", 0) or 0)
                    for segment in repo.list_sensor_pcaps()
                    if segment.get("analysis_job_id") == analysis_job_id
                    and segment.get("id") != segment_id
                )
        return analysis_job, analysis_pcap_limit, stored_analysis_bytes

    def validate_segment_id(sensor_id: str, segment_id: str, filename: str) -> None:
        safe_characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        if not filename.endswith(".pcap") or any(
            character not in safe_characters for character in filename
        ):
            raise ApiError(422, "INVALID_PCAP_FILENAME", "PCAP 파일명이 유효하지 않습니다")
        expected_id = hashlib.sha256(f"{sensor_id}\0{filename}".encode()).hexdigest()
        if not hmac.compare_digest(segment_id, expected_id):
            raise ApiError(
                422,
                "INVALID_PCAP_SEGMENT_ID",
                "PCAP segment ID가 파일명과 일치하지 않습니다",
            )

    async def read_segment(
        request: Request, analysis_pcap_limit: int | None, stored_analysis_bytes: int
    ) -> bytes:
        content_type = request.headers.get("content-type", "").split(";", 1)[0]
        if content_type != "application/vnd.tcpdump.pcap":
            raise ApiError(
                415,
                "UNSUPPORTED_PCAP_MEDIA_TYPE",
                "classic PCAP content type이 필요합니다",
            )
        announced = request.headers.get("content-length")
        announced_size: int | None = None
        if announced is not None:
            try:
                announced_size = int(announced)
            except ValueError as exc:
                raise ApiError(
                    400, "INVALID_CONTENT_LENGTH", "Content-Length가 유효하지 않습니다"
                ) from exc
            if announced_size > config.pcap_upload_max_bytes:
                raise ApiError(413, "PCAP_TOO_LARGE", "PCAP segment가 허용 크기를 초과합니다")
            if (
                analysis_pcap_limit is not None
                and stored_analysis_bytes + announced_size > analysis_pcap_limit
            ):
                raise ApiError(
                    413,
                    "PCAP_ANALYSIS_LIMIT_REACHED",
                    "분석 작업의 PCAP 저장 크기 제한에 도달했습니다",
                    {"limit_bytes": analysis_pcap_limit, "stored_bytes": stored_analysis_bytes},
                )
        uploaded = bytearray()
        async for chunk in request.stream():
            if len(uploaded) + len(chunk) > config.pcap_upload_max_bytes:
                raise ApiError(413, "PCAP_TOO_LARGE", "PCAP segment가 허용 크기를 초과합니다")
            uploaded.extend(chunk)
        content = bytes(uploaded)
        if announced_size is not None and announced_size != len(content):
            raise ApiError(400, "CONTENT_LENGTH_MISMATCH", "Content-Length와 실제 크기가 다릅니다")
        if len(content) < 24 or content[:4] not in {
            b"\xd4\xc3\xb2\xa1",
            b"\xa1\xb2\xc3\xd4",
            b"\x4d\x3c\xb2\xa1",
            b"\xa1\xb2\x3c\x4d",
        }:
            raise ApiError(422, "INVALID_PCAP", "유효한 classic PCAP header가 필요합니다")
        return content

    @app.put(
        "/api/v1/sensors/{sensor_id}/pcap-segments/{segment_id}",
        status_code=201,
        response_model=SensorPcapUploadResponse,
    )
    async def upload_sensor_pcap(
        sensor_id: str,
        segment_id: str,
        request: Request,
        filename: str = Query(min_length=6, max_length=200),
        analysis_job_id: str | None = Query(default=None, min_length=1, max_length=128),
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        sensor = require_sensor_token(sensor_id, sensor_token)
        analysis_job, analysis_pcap_limit, stored_analysis_bytes = segment_budget(
            sensor_id, segment_id, analysis_job_id
        )
        validate_segment_id(sensor_id, segment_id, filename)
        content = await read_segment(request, analysis_pcap_limit, stored_analysis_bytes)
        digest = hashlib.sha256(content).hexdigest()

        def admit_index_best_effort() -> None:
            if not config.pcap_offset_index_live_enabled or analysis_job is None:
                return
            try:
                decision = repo.admit_live_segment_index(
                    segment_id,
                    capacity=config.pcap_offset_index_queue_capacity,
                    max_attempts=config.pcap_offset_index_max_attempts,
                )
                try:
                    pcap_offset_index_metrics.admission("LIVE_SEGMENT", str(decision.value).lower())
                except Exception:
                    logger.debug(
                        "LIVE PCAP offset index admission metric unavailable", exc_info=True
                    )
            except Exception:
                try:
                    pcap_offset_index_metrics.admission("LIVE_SEGMENT", "error")
                except Exception:
                    logger.debug(
                        "LIVE PCAP offset index admission metric unavailable", exc_info=True
                    )
                logger.warning(
                    "LIVE PCAP offset index admission unavailable segment_id=%s",
                    segment_id,
                    exc_info=True,
                )

        existing = repo.get_sensor_pcap(segment_id)
        if existing is not None:
            metadata, _ = existing
            if (
                metadata["sensor_id"] != sensor_id
                or metadata["sha256"] != digest
                or metadata.get("analysis_job_id") != analysis_job_id
            ):
                raise ApiError(
                    409,
                    "PCAP_SEGMENT_CONFLICT",
                    "동일 segment ID에 다른 PCAP이 저장되어 있습니다",
                )
            admit_index_best_effort()
            return public_sensor_pcap_metadata(metadata, segment_id=segment_id)
        if (
            analysis_pcap_limit is not None
            and stored_analysis_bytes + len(content) > analysis_pcap_limit
        ):
            raise ApiError(
                413,
                "PCAP_ANALYSIS_LIMIT_REACHED",
                "분석 작업의 PCAP 저장 크기 제한에 도달했습니다",
                {"limit_bytes": analysis_pcap_limit, "stored_bytes": stored_analysis_bytes},
            )
        metadata = {
            "id": segment_id,
            "sensor_id": sensor_id,
            "sensor_name": sensor.get("name", sensor_id),
            "analysis_job_id": analysis_job_id,
            "filename": filename,
            "size_bytes": len(content),
            "sha256": digest,
            "uploaded_at": clock().isoformat(),
        }
        stored, save_status = repo.save_sensor_pcap_limited(
            metadata,
            content,
            analysis_pcap_limit,
            require_open_job=analysis_job_id is not None,
        )
        if save_status == "LIMIT":
            raise ApiError(
                413,
                "PCAP_ANALYSIS_LIMIT_REACHED",
                "분석 작업의 PCAP 저장 크기 제한에 도달했습니다",
                {"limit_bytes": analysis_pcap_limit},
            )
        if save_status == "JOB_CLOSED":
            raise ApiError(
                409,
                "PCAP_JOB_CLOSED",
                "완료되거나 종료된 분석 작업에는 PCAP segment를 추가할 수 없습니다",
            )
        if save_status == "CONFLICT":
            raise ApiError(
                409,
                "PCAP_SEGMENT_CONFLICT",
                "동일 segment ID에 다른 PCAP이 저장되어 있습니다",
            )
        if stored is None:
            raise RuntimeError(f"unexpected sensor PCAP save status: {save_status}")
        if save_status in {"OK", "EXISTS"}:
            admit_index_best_effort()
        return public_sensor_pcap_metadata(stored, segment_id=segment_id)

    @app.get("/api/v1/sensor-pcaps", response_model=SensorPcapListResponse)
    def list_sensor_pcaps(
        sensor_id: str | None = None,
        analysis_job_id: str | None = None,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        segments = repo.list_sensor_pcaps()
        if sensor_id is not None:
            segments = [segment for segment in segments if segment["sensor_id"] == sensor_id]
        if analysis_job_id is not None:
            segments = [
                segment for segment in segments if segment.get("analysis_job_id") == analysis_job_id
            ]
        segments.sort(key=lambda segment: str(segment["uploaded_at"]), reverse=True)
        public = [public_sensor_pcap_metadata(segment) for segment in segments]
        return _page(public, page, page_size)

    @app.get("/api/v1/sensor-pcaps/{segment_id}/download")
    def download_sensor_pcap(segment_id: str) -> Response:
        stored = repo.get_sensor_pcap(segment_id)
        if stored is None:
            raise ApiError(404, "SENSOR_PCAP_NOT_FOUND", "sensor PCAP을 찾을 수 없습니다")
        metadata, content = stored
        public = public_sensor_pcap_metadata(metadata)
        return Response(
            content,
            media_type="application/vnd.tcpdump.pcap",
            headers={
                "Content-Disposition": f'attachment; filename="{public["filename"]}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    return app


def sensor_inventory_router(repo: ports.SensorStore) -> APIRouter:
    app = APIRouter()

    @app.get("/api/v1/sensors")
    def list_sensors(
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        status: str | None = None,
        enabled: bool | None = None,
        sort: str = "sensor_id",
    ) -> dict[str, Any]:
        items = repo.list_sensors()
        if status:
            items = [item for item in items if item.get("derived_status") == status]
        if enabled is not None:
            items = [item for item in items if item.get("enabled") is enabled]
        descending = sort.startswith("-")
        field = sort.removeprefix("-")
        if field not in {"sensor_id", "name", "last_heartbeat_at", "derived_status"}:
            raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
        items.sort(key=lambda item: str(item.get(field, "")), reverse=descending)
        return _page(items, page, page_size)

    @app.get("/api/v1/sensors/{sensor_id}")
    def get_sensor(sensor_id: str) -> dict[str, Any]:
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return sensor

    return app
