"""Offline guidance with independent saved publication and rescore outcomes."""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "analysis/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controller/src"))

from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.candidate_workflow_service import (
    get_global_candidate,
    update_candidate,
)
from c2hunter_controller.detection_guidance import build_detection_guidance
from c2hunter_controller.flow_review import flow_id, flow_page
from c2hunter_controller.job_actions_api import job_actions_router
from c2hunter_controller.job_candidates_api import job_candidates_router
from c2hunter_controller.job_flows_api import job_flows_router
from c2hunter_controller.jobs import calculate
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import CandidateUpdate, FlowLabelCreate
from fastapi.encoders import jsonable_encoder


def rescore(minimum: int, samples: int) -> dict[str, Any]:
    sample = {
        **job,
        "flow_records": job["flow_records"][:samples],
        "analysis": {**job["analysis"], "minimum_candidate_score": minimum},
    }
    retained = calculate(sample)
    sample["candidate_count"] = len(retained)
    return build_detection_guidance(sample, winner, retained_candidates=retained)


def review_row(benign_time: str) -> dict[str, Any]:
    labels = [
        {"id": "a", "flow_id": winner, "verdict": "BENIGN", "created_at": benign_time},
        {
            "id": "b",
            "flow_id": winner,
            "verdict": "C2",
            "created_at": "2026-01-11T00:00:00Z",
        },
    ]
    page = flow_page(job, page=1, page_size=50, labels=labels, candidate_ip="192.0.2.1")
    return next(row for row in page["items"] if row["flow_id"] == winner)


def refresh_history(candidate: bool, minimum: int = 0) -> dict[str, Any]:
    """Exercise real save, list and guidance handlers without running a server."""
    source = {
        **job,
        "idempotency_key": "refresh",
        "status": "ANALYZING",
        "analysis": {
            **job["analysis"],
            "minimum_candidate_score": minimum,
        },
        "flow_records": [dict(record) for record in job["flow_records"][:5]],
    }
    source["flow_records"][0]["payload_hash"] = hashlib.sha256(b"fixture").hexdigest()
    repo = MemoryRepository()
    repo.create_job(source)
    retained = calculate(source)
    source.update(status="COMPLETED", candidate_count=len(retained))
    assert repo.complete_job_with_candidates(source, retained)
    key = flow_id(source["id"], source["flow_records"][0])
    case: dict[str, Any] = {"id": key}
    candidates = {r.name: r.endpoint for r in job_candidates_router(repo).routes}
    clock = "2026-01-11T00:00:00Z"
    flows = {
        r.name: r.endpoint
        for r in job_flows_router(repo, None, timestamp=lambda: clock).routes
    }
    guide = next(
        r.endpoint
        for r in job_actions_router(repo, None, None, None, None, None).routes
        if r.name == "get_detection_guidance"
    )

    def snapshot(name: str) -> None:
        page = flows["list_analysis_flows"](
            source["id"],
            page=1,
            page_size=50,
            analysis_scope=candidate,
            candidate_ip="192.0.2.1" if candidate else None,
            include_filter=None if candidate else ['{"has_payload":true}'],
            direction=None,
            protocol=None,
            port=None,
            source_port=None,
            destination_port=None,
        )
        try:
            report = guide(source["id"], key)
        except ApiError as exc:
            assert (exc.status, exc.code) == (409, "C2_LABEL_REQUIRED")
            report = {
                "status": exc.status,
                "error": {"code": exc.code, "message": exc.message},
            }
        case[name] = {"page": page, "guidance": report}
        if retained:
            candidate_id = retained[0]["id"]
            case[name]["detail"] = (
                get_global_candidate(repo, candidate_id)
                if candidate
                else candidates["get_candidate"](source["id"], candidate_id)
            )
            if not candidate:
                case[name]["queue"] = candidates["list_candidates"](
                    source["id"], page=1, page_size=25, minimum_score=0
                )

    snapshot("empty")
    for name, verdict, clock in (
        ("valid", "C2", "2026-01-11T00:00:00Z"),
        ("conflict", "BENIGN", "2026-01-11T02:00:00+02:00"),
        ("renewed", "C2", "2026-01-11T00:00:00.000000001Z"),
        ("benign", "BENIGN", "2026-01-11T00:00:01Z"),
        ("restored", "C2", "2026-01-11T00:00:02Z"),
    ):
        saved = flows["create_flow_label"](
            source["id"],
            FlowLabelCreate(
                flow_id=key,
                verdict=verdict,
                confidence="HIGH",
                note=name,
                create_signature=False,
            ),
        )
        snapshot(name)
        case[name]["saved"] = saved
    if retained:
        update_candidate(
            repo, retained[0]["id"], CandidateUpdate(exclude_reason="later")
        )
        snapshot("excluded")
        update_candidate(repo, retained[0]["id"], CandidateUpdate(score_adjustment=5))
        snapshot("adjusted")
    return case


job: dict[str, Any] = {
    "id": "review",
    "dataset_id": "fixture",
    "status": "COMPLETED",
    "sensor_ids": ["test"],
    "internal_networks": ["10.0.0.0/8"],
    "created_at": "2026-01-10T00:00:00+00:00",
    "start_time": "2026-01-01T00:00:00+00:00",
    "end_time": "2026-01-01T01:00:00+00:00",
    "analysis": {
        "c2_policy_version": "service-v1",
        "periodicity_min_samples": 5,
        "minimum_candidate_score": 0,
        "max_candidates": 1,
        "single_host_detection_enabled": False,
    },
    "flow_records": [
        {
            "sensor_id": "test",
            "timestamp": f"2026-01-01T00:0{minute}:00+00:00",
            "source_ip": "10.0.0.1",
            "destination_ip": f"192.0.2.{peer}",
            "source_port": 12000 + minute,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "OUTBOUND",
            "total_bytes": 100 * (minute + 1),
        }
        for peer in (1, 2)
        for minute in range(5)
    ],
}
winner = flow_id(job["id"], job["flow_records"][0])
if sys.argv[1:] == ["freshness"]:
    histories = {
        "job": refresh_history(False, minimum=5),
        "candidate": refresh_history(True),
        "published": refresh_history(False),
    }
    print(json.dumps(jsonable_encoder(histories), sort_keys=True))
    sys.exit(0)
other = flow_id(job["id"], job["flow_records"][-1])
no_evidence = rescore(0, 1)
no_evidence_positive_minimum = rescore(5, 1)
below_minimum = rescore(5, 5)
rows = calculate(job)
job["candidate_count"] = len(rows)
reports = {
    "conflict": review_row("2026-01-11T00:00:00Z"),
    "later": review_row("2026-01-11T01:00:00+02:00"),
    "none0": no_evidence,
    "none5": no_evidence_positive_minimum,
    "below": below_minimum,
    "capped": build_detection_guidance(job, other, retained_candidates=rows),
    # Synthetic contradiction only. A real retrospective exclusion does not
    # inject the new rule into the original snapshot used for HTTP rescoring.
    "excluded": build_detection_guidance(
        job,
        winner,
        retained_candidates=[{**rows[0], "excluded": True}],
        allowlist=[{"type": "IP", "value": "192.0.2.1", "description": "later rule"}],
    ),
    "deleted": build_detection_guidance(job, winner, retained_candidates=[]),
}
print(json.dumps(reports, sort_keys=True))
