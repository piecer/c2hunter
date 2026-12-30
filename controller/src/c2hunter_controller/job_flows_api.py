"""Analysis flow listing, payload preview, labels and derived signatures."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from typing import Annotated, Any, Protocol

from c2hunter_analysis.c2_input import select_target_records
from c2hunter_analysis.pcap import PcapParseError, find_pcap_record
from c2hunter_analysis.scoring import DEFAULT_SIGNATURE_WEIGHTS
from fastapi import APIRouter, Depends, Query

from . import repository_domain_ports as domain
from . import repository_ports as ports
from .api_errors import ApiError
from .config import Settings
from .development_feedback import Reviewer, review_author, review_page, reviewed_label
from .flow_review import filter_flows, flow_id, flow_page, label_snapshot, payload_ascii
from .schemas import FlowLabelCreate

_UNATTRIBUTED = Reviewer()


class FlowOperations(
    ports.JobReader,
    ports.JobSummary,
    ports.FlowLabelStore,
    ports.SignatureStore,
    domain.StoredCaptureReader,
    Protocol,
): ...


def _latest_signature_decisions(repo: ports.FlowLabelStore) -> list[dict[str, Any]]:
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for stored_label in repo.list_flow_labels():
        # An abstention retires detection guidance but cannot reverse a benign hold.
        if stored_label.get("verdict") == "UNKNOWN":
            continue
        key = (
            str(stored_label["job_id"]),
            str(stored_label["flow_id"]),
        )
        if str(stored_label.get("created_at", "")) >= str(
            latest.get(key, {}).get("created_at", "")
        ):
            latest[key] = stored_label
    return list(latest.values())


def _check_signature_conflict(repo: ports.FlowLabelStore, selected: dict[str, Any]) -> None:
    conflict = next(
        (
            label
            for label in _latest_signature_decisions(repo)
            if label.get("verdict") == "BENIGN"
            and label.get("flow_snapshot", {}).get("payload_hash") == selected.get("payload_hash")
        ),
        None,
    )
    if conflict is not None:
        raise ApiError(
            409,
            "BENIGN_SIGNATURE_CONFLICT",
            "동일 Payload hash에 대한 최신 BENIGN 라벨이 있습니다",
            {
                "job_id": conflict["job_id"],
                "flow_id": conflict["flow_id"],
            },
        )


def job_flows_router(
    repo: FlowOperations, config: Settings, *, timestamp: Callable[[], str]
) -> APIRouter:
    app = APIRouter()

    @app.get("/api/v1/analysis-jobs/{job_id}/flows")
    def list_analysis_flows(
        job_id: str,
        analysis_scope: bool = Query(default=False),
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        candidate_ip: str | None = Query(default=None, max_length=49),
        direction: str | None = Query(
            default=None, pattern=r"^(INBOUND|OUTBOUND|BIDIRECTIONAL|UNKNOWN)$"
        ),
        protocol: str | None = Query(default=None, min_length=1, max_length=32),
        port: int | None = Query(default=None, ge=0, le=65535),
        source_port: int | None = Query(default=None, ge=0, le=65535),
        destination_port: int | None = Query(default=None, ge=0, le=65535),
        has_payload: bool | None = None,
        exclude_matches: bool = False,
        include_filter: Annotated[list[str] | None, Query(max_length=512)] = None,
        exclude_filter: Annotated[list[str] | None, Query(max_length=512)] = None,
    ) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        try:
            if analysis_scope:
                # Candidate drilldown is opt-in; ordinary browsing stays the retained source.
                job = {
                    **job,
                    "flow_records": select_target_records(
                        job.get("flow_records", []), job.get("analysis", {})
                    ),
                }
            return flow_page(
                job,
                page=page,
                page_size=page_size,
                labels=repo.list_flow_labels(job_id),
                candidate_ip=candidate_ip,
                direction=direction,
                protocol=protocol,
                port=port,
                source_port=source_port,
                destination_port=destination_port,
                has_payload=has_payload,
                exclude_matches=exclude_matches,
                include_filters=[json.loads(value) for value in include_filter or []],
                exclude_filters=[json.loads(value) for value in exclude_filter or []],
            )
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            if exclude_matches and "exclusion condition" in str(exc):
                raise ApiError(
                    422,
                    "INVALID_FLOW_EXCLUSION",
                    "제외 모드에는 하나 이상의 flow 조건이 필요합니다",
                ) from exc
            raise ApiError(
                422,
                "INVALID_ENDPOINT_FILTER",
                "Endpoint IP 또는 CIDR 형식이 올바르지 않습니다",
            ) from exc

    @app.get("/api/v1/analysis-jobs/{job_id}/flows/{requested_flow_id}/payload-preview")
    def get_flow_payload_preview(job_id: str, requested_flow_id: str) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        record = next(
            (
                dict(item)
                for item in job.get("flow_records", [])
                if flow_id(job_id, dict(item)) == requested_flow_id
            ),
            None,
        )
        if record is None:
            raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다")

        sample = str(record.get("payload_sample_hex") or "")
        if not sample:
            retained_capture = repo.get_job_capture(job_id)
            if retained_capture is None:
                raise ApiError(
                    409,
                    "PAYLOAD_PREVIEW_UNAVAILABLE",
                    (
                        "보존된 source PCAP 또는 Sensor payload sample이 없습니다. "
                        "Sensor capture.payload_preview_bytes를 1~256으로 설정한 뒤 "
                        "새 트래픽을 수집해야 합니다"
                    ),
                )
            try:
                decoded = find_pcap_record(
                    retained_capture,
                    sensor_id=str(job["sensor_ids"][0]),
                    internal_networks=list(job["internal_networks"]),
                    max_packets=config.pcap_upload_max_packets,
                    retain_payload_sample_bytes=256,
                    predicate=lambda item: flow_id(job_id, item) == requested_flow_id,
                )
            except PcapParseError as exc:
                raise ApiError(422, exc.code, str(exc)) from exc
            if decoded is None:
                raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다")
            record = decoded
            sample = str(record.get("payload_sample_hex") or "")
        if not sample:
            raise ApiError(
                409,
                "PAYLOAD_PREVIEW_UNAVAILABLE",
                "선택한 Flow에 미리볼 Payload가 없습니다",
            )
        try:
            sample_bytes = bytes.fromhex(sample)
        except ValueError as exc:
            raise ApiError(
                409,
                "PAYLOAD_PREVIEW_CORRUPT",
                "저장된 Payload sample 형식이 올바르지 않습니다",
            ) from exc
        return {
            "flow_id": requested_flow_id,
            "payload_hex": sample,
            "payload_ascii": payload_ascii(sample),
            "sample_bytes": len(sample_bytes),
            "payload_length": record.get("payload_length"),
            "truncated": int(record.get("payload_length", 0)) > len(sample_bytes),
            "payload_hash": record.get("payload_hash"),
        }

    @app.get("/api/v1/analysis-jobs/{job_id}/flow-labels")
    def list_job_flow_labels(
        job_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        development_only: bool = False,
    ) -> dict[str, Any]:
        if repo.get_job_summary(job_id) is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return review_page(repo.list_flow_labels(job_id), job_id, page, page_size, development_only)

    @app.post("/api/v1/analysis-jobs/{job_id}/flow-labels", status_code=201)
    def create_flow_label(
        job_id: str,
        payload: FlowLabelCreate,
        reviewer: Annotated[Reviewer, Depends(review_author)] = _UNATTRIBUTED,
    ) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        selected = next(
            (
                item
                for item in filter_flows(job, labels=repo.list_flow_labels(job_id))
                if item["flow_id"] == payload.flow_id
            ),
            None,
        )
        if selected is None:
            raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다")
        if payload.create_signature and not selected.get("payload_hash"):
            raise ApiError(
                422,
                "PAYLOAD_FEATURES_UNAVAILABLE",
                "Payload hash가 없는 Flow에서는 signature를 만들 수 없습니다",
            )
        if payload.create_signature:
            _check_signature_conflict(repo, selected)
        now = timestamp()
        record = {
            "id": str(uuid.uuid4()),
            "job_id": job_id,
            "flow_id": payload.flow_id,
            "verdict": payload.verdict,
            "confidence": payload.confidence,
            "note": payload.note,
            "flow_snapshot": label_snapshot(selected),
            "dataset_id": job.get("dataset_id"),
            "created_by": reviewer.subject,
            "review_source": reviewer.source,
            "created_at": now,
        }
        label = repo.save_flow_label(reviewed_label(record, payload, job))
        signature = None
        if payload.create_signature:
            feature_fields = (
                "payload_hash",
                "payload_prefix_hash",
                "payload_length",
                "payload_entropy",
                "payload_printable_ratio",
                "payload_simhash",
                "payload_feature_version",
            )
            signature = {
                "id": str(uuid.uuid4()),
                "name": payload.signature_name
                or f"{selected.get('protocol', 'payload')} {str(selected['payload_hash'])[:12]}",
                "description": payload.signature_description or payload.note,
                "version": 1,
                "enabled": True,
                "source_job_id": job_id,
                "source_flow_id": payload.flow_id,
                "source_label_id": label["id"],
                "protocol": selected.get("protocol"),
                "direction": selected.get("direction"),
                "service_port": selected.get("service_port"),
                "length_tolerance_ratio": 0.15,
                "entropy_tolerance": 0.75,
                "simhash_max_distance": 8,
                **DEFAULT_SIGNATURE_WEIGHTS,
                "created_by": reviewer.subject,
                "created_at": now,
                "updated_at": now,
                **{
                    field: selected[field]
                    for field in feature_fields
                    if selected.get(field) is not None
                },
            }
            signature = repo.save_payload_signature(signature)
        return {"label": label, "signature": signature}

    return app
