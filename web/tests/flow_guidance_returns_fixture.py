"""Real list, label, preview and guidance responses along one offline history per job."""

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "analysis/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controller/src"))

from c2hunter_controller.candidate_workflow_service import update_candidate
from c2hunter_controller.job_actions_api import job_actions_router
from c2hunter_controller.job_candidates_api import job_candidates_router
from c2hunter_controller.job_flows_api import job_flows_router
from c2hunter_controller.jobs import build_job, calculate
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import (
    AnalysisJobCreate,
    CandidateUpdate,
    FlowLabelCreate,
)
from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.routing import APIRoute


def endpoints(router: APIRouter) -> dict[str, Any]:
    return {r.name: r.endpoint for r in router.routes if isinstance(r, APIRoute)}


def history(*, legacy: bool, exclude: bool = False) -> dict[str, Any]:
    peers = ["192.0.2.11", "192.0.2.12"]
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
            "name": "Flow returns",
            "mode": "HISTORICAL",
            "capture": {},
            "sensor_ids": ["test"],
            "internal_networks": ["10.0.0.0/8"],
            "analysis": {
                "c2_policy_version": "legacy" if legacy else "service-v1",
                "minimum_candidate_score": 5,
                "max_candidates": 2,
            },
            "flow_records": records,
            "start_time": "2026-01-05T00:00:00Z",
            "end_time": "2026-01-05T01:00:00Z",
            "idempotency_key": "offline-returns",
        }
    )
    job = build_job(request)
    key = job["id"]
    job.update(
        status="ANALYZING", created_at="2026-01-06T00:00:00Z", payload_signatures=[]
    )
    pin_policy_signatures(job)
    repo = MemoryRepository()
    repo.create_job(job)
    (winner,) = calculate(job)
    assert winner["candidate_ip"] == peers[0] and winner["score"] == 60
    job.update(status="COMPLETED", candidate_count=1)
    assert repo.complete_job_with_candidates(job, [winner])
    cid = winner["id"]
    clock = "2026-01-07T00:00:00Z"
    # No runtime services for unused routes or raw capture access.
    unused: Any = None
    flows = endpoints(job_flows_router(repo, unused, timestamp=lambda: clock))
    candidates = endpoints(job_candidates_router(repo))
    actions = job_actions_router(repo, unused, unused, unused, unused, unused)
    guide = endpoints(actions)["get_detection_guidance"]

    def page(tcp=False):
        criteria: dict[str, Any] = {"has_payload": True}
        if tcp:
            criteria["protocol"] = "TCP"
        return flows["list_analysis_flows"](
            key,
            analysis_scope=False,
            page=1,
            page_size=50,
            candidate_ip=None,
            include_filter=[json.dumps(criteria)],
            direction=None,
            protocol=None,
            port=None,
            source_port=None,
            destination_port=None,
        )

    ids = [
        next(r for r in page()["items"] if r["external_ip"] == ip)["flow_id"]
        for ip in peers
    ]

    def save(index, verdict):
        return flows["create_flow_label"](
            key,
            FlowLabelCreate(
                flow_id=ids[index],
                verdict=verdict,
                confidence="HIGH",
                note="synthetic",
                create_signature=False,
            ),
        )

    save(0, "C2")
    labels = {}
    for name, verdict, clock in (
        ("old", "C2", "2026-01-07T02:00:00+02:00"),
        ("benign", "BENIGN", "2026-01-07T00:00:00.000000001Z"),
        ("new", "C2", "2026-01-07T03:00:00.000000002+03:00"),
        ("renew", "C2", "2026-01-07T00:00:00.000000003Z"),
        ("tie", "BENIGN", "2026-01-07T01:00:00.000000003+01:00"),
        ("latest", "C2", "2026-01-07T00:00:01Z"),
    ):
        saved = save(1, verdict)
        current = page()
        assert current == page(tcp=True)
        row = next(r for r in current["items"] if r["flow_id"] == ids[1])
        if name == "tie":
            assert row["current_label"] is None and row["current_label_unresolved"]
        else:
            assert row["current_label"] == saved["label"]
        labels[name] = {"page": current, "save": saved}
        if verdict == "C2":
            labels[name]["guide"] = guide(key, ids[1])

    phases: dict[str, Any] = {}
    stamps = []
    for name, delta in (
        ("initial", None),
        ("plus", 5),
        ("returned", -5),
        ("again", 5),
        ("reset", -5),
        ("floor", -55),
        ("under", -1),
        ("recovered", 56),
        ("prior", None if legacy or exclude else 5),
        ("missing", None),
    ):
        if name == "missing":
            if exclude:
                update_candidate(repo, cid, CandidateUpdate(exclude_reason="synthetic"))
            else:
                assert repo.delete_candidate(cid)
        elif delta is not None:
            update_candidate(repo, cid, CandidateUpdate(score_adjustment=delta))
        queue = candidates["list_candidates"](
            key, page=1, page_size=25, minimum_score=0
        )
        detail = None
        if name != "missing" or exclude:
            detail = candidates["get_candidate"](key, cid)
        if delta is not None:
            assert detail and queue["items"][0]["updated_at"] == detail["updated_at"]
            stamps.append(detail["updated_at"])
        assert page() == labels["latest"]["page"]
        phases[name] = {
            "queue": queue,
            "detail": detail,
            "guides": [guide(key, identifier) for identifier in ids],
        }
    assert stamps == sorted(set(stamps))
    assert phases["missing"]["queue"]["total"] == 0
    assert phases["initial"]["guides"] == phases["returned"]["guides"]
    assert phases["under"]["guides"][1]["actual_publication"]["status"] == "UNKNOWN"
    if legacy:
        assert phases["initial"]["guides"][1] == phases["floor"]["guides"][1]
    else:
        assert phases["again"]["guides"][1]["actual_publication"]["status"] == "UNKNOWN"
    assert (phases["prior"]["guides"][1] == phases["missing"]["guides"][1]) == exclude
    return {
        "job": {k: job[k] for k in ("id", "name", "status", "analysis", "dataset_id")},
        "ids": ids,
        "labels": labels,
        "phases": phases,
    }


ROOT = Path(__file__).resolve().parents[2]
cases = {
    "service": history(legacy=False),
    "legacy": history(legacy=True),
    "excluded": history(legacy=False, exclude=True),
}
for name, module in tuple(sys.modules.items()):
    if name.startswith(("c2hunter_controller.", "c2hunter_analysis.")):
        assert Path(module.__file__).resolve().is_relative_to(ROOT), name
print(json.dumps(jsonable_encoder(cases), allow_nan=False))
