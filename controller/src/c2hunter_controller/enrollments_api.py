"""Sensor enrollment issuance, lookup, revocation and claim."""

from __future__ import annotations

import hmac
import secrets
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Query

from . import repository_ports as ports
from .api_errors import ApiError
from .api_pagination import _page
from .schemas import (
    EnrollmentClaim,
    EnrollmentClaimResponse,
    EnrollmentCreate,
    EnrollmentCreateResponse,
)
from .sensor_identity import _token_hash


def _public_enrollment(
    enrollment: dict[str, Any], now: datetime, iso_parser: Callable[[], Callable[[str], datetime]]
) -> dict[str, Any]:
    public = {key: value for key, value in enrollment.items() if key != "token_hash"}
    if enrollment.get("revoked_at"):
        status = "REVOKED"
    elif enrollment.get("claimed_at"):
        status = "CLAIMED"
    elif iso_parser()(enrollment["expires_at"]) <= now:
        status = "EXPIRED"
    else:
        status = "PENDING"
    return {**public, "status": status}


def enrollments_router(
    repo: ports.SensorStore,
    *,
    clock: Callable[[], datetime],
    iso_parser: Callable[[], Callable[[str], datetime]],
) -> APIRouter:
    app = APIRouter()

    def enrollment_for_token(token: str) -> dict[str, Any] | None:
        candidate = _token_hash(token)
        for enrollment in repo.list_enrollments():
            if hmac.compare_digest(str(enrollment["token_hash"]), candidate):
                return enrollment
        return None

    @app.post(
        "/api/v1/sensor-enrollments",
        status_code=201,
        response_model=EnrollmentCreateResponse,
    )
    def create_sensor_enrollment(payload: EnrollmentCreate) -> dict[str, Any]:
        now = clock()
        token = secrets.token_urlsafe(32)
        enrollment_id = str(uuid.uuid4())
        enrollment = {
            "enrollment_id": enrollment_id,
            "name": payload.name,
            "token_hash": _token_hash(token),
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=payload.expires_in_seconds)).isoformat(),
            "claimed_at": None,
            "revoked_at": None,
            "sensor_id": None,
            "capture_sources": [
                source.model_dump(mode="json") for source in payload.capture_sources
            ],
            "internal_networks": payload.internal_networks,
        }
        repo.create_enrollment(enrollment)
        return {
            "enrollment_id": enrollment_id,
            "enrollment_token": token,
            "install_command": (
                "sudo ./install-sensor.sh --controller-url <CONTROLLER_URL> "
                f"--enrollment-token {token}"
            ),
            "expires_at": enrollment["expires_at"],
        }

    @app.get("/api/v1/sensor-enrollments")
    def list_sensor_enrollments(
        page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200)
    ) -> dict[str, Any]:
        now = clock()
        items = [_public_enrollment(item, now, iso_parser) for item in repo.list_enrollments()]
        items.sort(key=lambda item: item["created_at"], reverse=True)
        return _page(items, page, page_size)

    @app.get("/api/v1/sensor-enrollments/{enrollment_id}")
    def get_sensor_enrollment(enrollment_id: str) -> dict[str, Any]:
        enrollment = repo.get_enrollment(enrollment_id)
        if enrollment is None:
            raise ApiError(404, "ENROLLMENT_NOT_FOUND", "등록 요청을 찾을 수 없습니다")
        return _public_enrollment(enrollment, clock(), iso_parser)

    @app.delete("/api/v1/sensor-enrollments/{enrollment_id}")
    def revoke_sensor_enrollment(enrollment_id: str) -> dict[str, Any]:
        enrollment = repo.get_enrollment(enrollment_id)
        if enrollment is None:
            raise ApiError(404, "ENROLLMENT_NOT_FOUND", "등록 요청을 찾을 수 없습니다")
        enrollment["revoked_at"] = enrollment.get("revoked_at") or clock().isoformat()
        return _public_enrollment(repo.save_enrollment(enrollment), clock(), iso_parser)

    @app.post(
        "/api/v1/sensor-enrollments/{token}/claim",
        status_code=201,
        response_model=EnrollmentClaimResponse,
    )
    def claim_sensor_enrollment(token: str, payload: EnrollmentClaim) -> dict[str, Any]:
        preview = enrollment_for_token(token)
        if preview is None:
            raise ApiError(404, "ENROLLMENT_NOT_FOUND", "등록 토큰이 유효하지 않습니다")
        discovered = {item.name for item in payload.discovered_interfaces}
        missing = [
            source["interface"]
            for source in preview["capture_sources"]
            if source["enabled"] and source["interface"] not in discovered
        ]
        if missing:
            raise ApiError(
                422,
                "DESIRED_INTERFACE_NOT_FOUND",
                "설정된 캡처 인터페이스가 센서에서 발견되지 않았습니다",
                {"interfaces": missing},
            )
        now = clock()
        enrollment, status = repo.claim_enrollment(_token_hash(token), now)
        errors = {
            "NOT_FOUND": (404, "ENROLLMENT_NOT_FOUND", "등록 토큰이 유효하지 않습니다"),
            "REVOKED": (410, "ENROLLMENT_REVOKED", "등록 토큰이 폐기되었습니다"),
            "EXPIRED": (410, "ENROLLMENT_EXPIRED", "등록 토큰이 만료되었습니다"),
            "CLAIMED": (409, "ENROLLMENT_ALREADY_CLAIMED", "이미 사용된 등록 토큰입니다"),
        }
        if status != "OK" or enrollment is None:
            http_status, code, message = errors[status]
            raise ApiError(http_status, code, message)
        sensor_id = enrollment.get("sensor_id") or str(uuid.uuid4())
        agent_token = secrets.token_urlsafe(48)
        capture_sources = [
            {**source, "validation_status": "VALID"} for source in enrollment["capture_sources"]
        ]
        sensor = {
            "sensor_id": sensor_id,
            "name": enrollment["name"],
            **payload.model_dump(mode="json", exclude={"discovered_interfaces"}),
            "observed_interfaces": [
                item.model_dump(mode="json") for item in payload.discovered_interfaces
            ],
            "interfaces": [],
            "capture_sources": capture_sources,
            "internal_networks": enrollment["internal_networks"],
            "config_version": 1,
            "reported_status": "OFFLINE",
            "derived_status": "OFFLINE",
            "enabled": True,
            "tags": {},
            "enrollment_id": enrollment["enrollment_id"],
        }
        repo.upsert_sensor(sensor)
        repo.save_sensor_credential(
            {
                "sensor_id": sensor_id,
                "token_hash": _token_hash(agent_token),
                "created_at": now.isoformat(),
                "rotated_at": None,
                "revoked_at": None,
            }
        )
        enrollment["sensor_id"] = sensor_id
        repo.save_enrollment(enrollment)
        return {
            "sensor_id": sensor_id,
            "agent_token": agent_token,
            "config_version": 1,
            "capture_sources": capture_sources,
            "internal_networks": enrollment["internal_networks"],
            "heartbeat_interval_seconds": 15,
            "config_poll_interval_seconds": 1,
        }

    return app
