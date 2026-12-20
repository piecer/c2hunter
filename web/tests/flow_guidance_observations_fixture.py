"""Chronological offline Controller reads for two labeled flows on each of two peers."""

import json
import sys
from pathlib import Path
from threading import Lock
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "analysis/src"), str(ROOT / "controller/src")]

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


def history(policy: str, delta: int, *, multiple: bool = False) -> dict[str, Any]:
    ips = ["192.0.2.41", "192.0.2.42"]
    records = [
        {
            "sensor_id": "synthetic",
            "timestamp": f"2026-03-04T01:0{minute}:00Z",
            "source_ip": f"10.0.0.{host}",
            "destination_ip": ip,
            "source_port": 20000 + minute,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "OUTBOUND",
            "total_bytes": (minute + 1) * 100,
            "packet_count": 1,
            "payload_hash": "bc"[minute] * 64 if host == 1 and minute < 2 else None,
        }
        for minute in range(5)
        for ip in ips
        for host in range(1, 5 if ip == ips[0] else 2)
    ]
    request = AnalysisJobCreate.model_validate(
        {
            "name": "Publication observations",
            "mode": "HISTORICAL",
            "capture": {},
            "sensor_ids": ["synthetic"],
            "internal_networks": ["10.0.0.0/8"],
            "analysis": {
                "c2_policy_version": policy,
                "minimum_candidate_score": 0 if multiple else 5,
                "max_candidates": 2,
            },
            "flow_records": records,
            "start_time": "2026-03-04T01:00:00Z",
            "end_time": "2026-03-04T02:00:00Z",
            "idempotency_key": "offline-observations",
        }
    )
    job = build_job(request)
    job.update(status="ANALYZING", created_at="2026-03-05T00:00:00Z", payload_signatures=[])
    pin_policy_signatures(job)
    repo = MemoryRepository()
    repo.create_job(job)
    winners = calculate(job)
    assert len(winners) == job["candidate_selection"]["selected_count"] == (2 if multiple else 1)
    assert winners[0]["candidate_ip"] == ips[0] and winners[0]["score"] == 59
    job.update(status="COMPLETED", candidate_count=len(winners))
    assert repo.complete_job_with_candidates(job, winners)
    key, cid = job["id"], winners[0]["id"]
    unused: Any = None
    flows = endpoints(job_flows_router(repo, unused, timestamp=lambda: "2026-03-06T00:00:00Z"))
    candidates = endpoints(job_candidates_router(repo))
    guide = endpoints(job_actions_router(repo, unused, unused, unused, unused, unused))[
        "get_detection_guidance"
    ]

    def page():
        return flows["list_analysis_flows"](
            key,
            page=1,
            page_size=50,
            analysis_scope=False,
            candidate_ip=None,
            include_filter=['{"has_payload":true}'],
            direction=None,
            protocol=None,
            port=None,
            source_port=None,
            destination_port=None,
        )

    rows = page()["items"]
    ids = [row["flow_id"] for ip in ips for row in rows if row["external_ip"] == ip]
    assert len(set(ids)) == len(ids) == 4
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
    for name, amount in (
        ("initial", None),
        ("base", 0),
        ("first", delta),
        ("restored", -delta),
        ("second", delta),
        ("other_touch", None),
        ("same", 0),
        ("repaired", -delta),
        ("review", None),
        ("excluded", None),
    ):
        if name == "other_touch":
            if not multiple:
                continue
            update_candidate(repo, winners[1]["id"], CandidateUpdate(score_adjustment=0))
        elif name == "review":
            create_candidate_verdict(
                repo,
                cid,
                CandidateVerdictCreate(verdict="UNDER_REVIEW", confidence="HIGH", note="review"),
                lambda: "synthetic",
                timestamp=lambda: "2026-03-07T00:00:00Z",
                candidate_action_lock=Lock(),
            )
            update_candidate(repo, cid, CandidateUpdate())
        elif name == "excluded":
            update_candidate(repo, cid, CandidateUpdate(exclude_reason="synthetic"))
        elif amount is not None:
            update_candidate(repo, cid, CandidateUpdate(score_adjustment=amount))
        detail = candidates["get_candidate"](key, cid)
        queue = candidates["list_candidates"](key, page=1, page_size=25, minimum_score=0, sort="-score")
        if name not in ("initial", "other_touch"):
            stamps.append(detail["updated_at"])
        if name != "excluded":
            row = next(r for r in queue["items"] if r["id"] == cid)
            assert row["score"] == detail["score"]
            assert row.get("updated_at") == detail.get("updated_at")
        guides = [guide(key, identifier) for identifier in ids]
        for i, result in enumerate(guides):
            assert result["flow_id"] == ids[i] and result["candidate_ip"] == ips[i // 2]
            assert result["actual_publication"] == guides[i ^ 1]["actual_publication"]
            if i >= 2 and not multiple:
                assert result["recommended_reanalysis"]
        assert page() == labeled
        phases[name] = {"detail": detail, "queue": queue, "guides": guides}
    assert stamps == sorted(set(stamps))
    assert phases["base"]["guides"] == phases["restored"]["guides"] == phases["repaired"]["guides"]
    assert phases["first"]["guides"] == phases["second"]["guides"] == phases["same"]["guides"]
    assert phases["review"]["guides"] == phases["repaired"]["guides"]
    assert phases["review"]["detail"]["workflow_status"] == "IN_REVIEW"
    assert phases["excluded"]["guides"][0]["actual_publication"]["retention"] == "EXCLUDED"
    for g in phases["second"]["guides"]:
        assert (g["actual_publication"]["status"] == "UNKNOWN") == (policy == "service-v1" or delta < 0)
    return {
        "job": {k: job[k] for k in ("id", "name", "status", "analysis", "candidate_count", "candidate_selection")},
        "ids": ids,
        "page": labeled,
        "phases": phases,
    }


cases = {
    "service": history("service-v1", 5),
    "legacy": history("legacy", -55),
    "above": history("legacy", 5),
    "multiple": history("service-v1", 5, multiple=True),
}
for name, module in tuple(sys.modules.items()):
    if name.startswith(("c2hunter_controller.", "c2hunter_analysis.")):
        assert module.__file__ and Path(module.__file__).resolve().is_relative_to(ROOT), name
print(json.dumps(jsonable_encoder(cases), allow_nan=False))
