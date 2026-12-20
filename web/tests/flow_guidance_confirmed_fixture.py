"""Continuous offline candidate edits and matching publication reads for two flows."""

import json
import sys
from pathlib import Path
from threading import Lock
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "analysis/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controller/src"))

from c2hunter_controller.candidate_workflow_service import (
    create_candidate_verdict,
    update_candidate,
)
from c2hunter_controller.job_actions_api import job_actions_router
from c2hunter_controller.job_candidates_api import job_candidates_router
from c2hunter_controller.job_flows_api import job_flows_router
from c2hunter_controller.jobs import build_job, calculate
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import (
    AnalysisJobCreate,
    CandidateUpdate,
    CandidateVerdictCreate,
    FlowLabelCreate,
)
from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.routing import APIRoute


def endpoints(router: APIRouter) -> dict[str, Any]:
    return {r.name: r.endpoint for r in router.routes if isinstance(r, APIRoute)}


def history(policy: str, delta: int) -> dict[str, Any]:
    peers = ["192.0.2.31", "192.0.2.32"]
    records = [
        {
            "sensor_id": "test",
            "timestamp": f"2026-01-05T00:0{minute}:00Z",
            "source_ip": f"10.1.0.{host}",
            "destination_ip": ip,
            "source_port": 30000 + minute,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "OUTBOUND",
            "packet_count": 1,
            "total_bytes": 100 * (minute + 1),
            "payload_hash": "a" * 64 if not minute and host == 1 else None,
        }
        for ip in peers
        for minute in range(5)
        for host in range(1, 5 if ip == peers[0] else 2)
    ]
    request = AnalysisJobCreate.model_validate(
        {
            "name": "Confirmed edits",
            "mode": "HISTORICAL",
            "capture": {},
            "sensor_ids": ["test"],
            "internal_networks": ["10.0.0.0/8"],
            "analysis": {
                "c2_policy_version": policy,
                "minimum_candidate_score": 5,
                "max_candidates": 2,
            },
            "flow_records": records,
            "start_time": "2026-01-05T00:00:00Z",
            "end_time": "2026-01-05T01:00:00Z",
            "idempotency_key": "offline-confirmed",
        }
    )
    job = build_job(request)
    assert job["analysis"].get("c2_policy_version", "legacy") == policy
    job.update(
        status="ANALYZING", created_at="2026-01-06T00:00:00Z", payload_signatures=[]
    )
    pin_policy_signatures(job)
    key = job["id"]
    repo = MemoryRepository()
    repo.create_job(job)
    (winner,) = calculate(job)
    assert winner["candidate_ip"] == peers[0] and winner["score"] == 60
    job.update(status="COMPLETED", candidate_count=1)
    assert repo.complete_job_with_candidates(job, [winner])
    cid = winner["id"]
    unused: Any = None
    flows = endpoints(
        job_flows_router(repo, unused, timestamp=lambda: "2026-01-07T00:00:00Z")
    )
    candidates = endpoints(job_candidates_router(repo))
    actions = job_actions_router(repo, unused, unused, unused, unused, unused)
    guide = endpoints(actions)["get_detection_guidance"]

    def page():
        return flows["list_analysis_flows"](
            key,
            analysis_scope=False,
            page=1,
            page_size=50,
            candidate_ip=None,
            include_filter=['{"has_payload":true}'],
            direction=None,
            protocol=None,
            port=None,
            source_port=None,
            destination_port=None,
        )

    ids = [
        next(r["flow_id"] for r in page()["items"] if r["external_ip"] == ip)
        for ip in peers
    ]
    for identifier in ids:
        flows["create_flow_label"](
            key,
            FlowLabelCreate(
                flow_id=identifier,
                verdict="C2",
                confidence="HIGH",
                note="synthetic",
                create_signature=False,
            ),
        )
    labeled = page()
    phases: dict[str, Any] = {}
    stamps = []
    for phase, amount in (
        ("initial", None),
        ("first", delta),
        ("restored", -delta),
        ("second", delta),
        ("unchanged", 0),
        ("repaired", -delta),
        ("review", None),
    ):
        if phase == "review":
            create_candidate_verdict(
                repo,
                cid,
                CandidateVerdictCreate(
                    verdict="UNDER_REVIEW", confidence="HIGH", note="review"
                ),
                lambda: "synthetic",
                timestamp=lambda: "2026-01-08T00:00:00Z",
                candidate_action_lock=Lock(),
            )
            # A workflow record plus a touch with no score or exclusion fields.
            update_candidate(repo, cid, CandidateUpdate())
        elif amount is not None:
            update_candidate(repo, cid, CandidateUpdate(score_adjustment=amount))
        queue = candidates["list_candidates"](
            key, page=1, page_size=25, minimum_score=0, sort="-score"
        )
        detail = candidates["get_candidate"](key, cid)
        (row,) = queue["items"]
        assert page() == labeled and row["id"] == detail["id"] == cid
        assert row["score"] == detail["score"]
        if phase != "initial":
            assert row["updated_at"] == detail["updated_at"]
            stamps.append(row["updated_at"])
        guides = [guide(key, identifier) for identifier in ids]
        assert guides[1]["recommended_reanalysis"]
        phases[phase] = {"queue": queue, "detail": detail, "guides": guides}
    assert stamps == sorted(set(stamps))
    for phase in ("first", "unchanged"):
        assert phases[phase]["guides"] == phases["second"]["guides"]
    for phase in ("initial", "repaired", "review"):
        assert phases[phase]["guides"] == phases["restored"]["guides"]
    assert phases["repaired"]["detail"]["workflow_status"] == "NEEDS_REVIEW"
    assert phases["review"]["detail"]["workflow_status"] == "IN_REVIEW"
    for projection in (lambda p: p["detail"], lambda p: p["queue"]["items"][0]):
        first, second = (projection(phases[name]) for name in ("first", "second"))
        assert {**first, "updated_at": second["updated_at"]} == second
    return {
        "job": {k: job[k] for k in ("id", "name", "status", "analysis", "dataset_id")},
        "ids": ids,
        "page": labeled,
        "phases": phases,
    }


ROOT = Path(__file__).resolve().parents[2]
cases = {
    "service": history("service-v1", 5),
    "legacy": history("legacy", -56),
    "above": history("legacy", 5),
}
for name, module in tuple(sys.modules.items()):
    if name.startswith(("c2hunter_controller.", "c2hunter_analysis.")):
        assert module.__file__, name
        assert Path(module.__file__).resolve().is_relative_to(ROOT), name
print(json.dumps(jsonable_encoder(cases), allow_nan=False))
