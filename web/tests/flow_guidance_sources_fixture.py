"""Ordered, offline handler responses for intersecting flow and candidate views."""

import hashlib
import json
import sys
from ipaddress import ip_address
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "analysis/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controller/src"))

from c2hunter_controller.candidate_workflow_service import update_candidate
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.job_actions_api import job_actions_router
from c2hunter_controller.job_candidates_api import job_candidates_router
from c2hunter_controller.job_flows_api import job_flows_router
from c2hunter_controller.jobs import build_job, calculate
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import (
    AnalysisJobCreate,
    CandidateUpdate,
    FlowLabelCreate,
)
from fastapi.encoders import jsonable_encoder


def history(*, v6=False, miss=False, legacy=False) -> dict[str, Any]:
    peers = ["192.0.2.1", "192.0.2.2"]
    if v6:
        peers = ["2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:DB8::2"]
    payload = hashlib.sha256(b"fixture").hexdigest()
    rows = [
        {
            "sensor_id": "test",
            "timestamp": f"2026-01-01T00:0{minute}:00Z",
            "source_ip": f"fd00::{host}" if v6 else f"10.0.0.{host}",
            "destination_ip": peer,
            "source_port": 12000 + minute,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "OUTBOUND",
            "total_bytes": 100 * (minute + 1),
            "packet_count": 1,
            "payload_hash": payload if not minute else None,
        }
        for peer in peers
        for minute in range(5)
        for host in range(1, 5 if miss and peer == peers[0] else 2)
    ]
    request = AnalysisJobCreate.model_validate(
        {
            "name": "Sources",
            "mode": "HISTORICAL",
            "capture": {},
            "idempotency_key": "sources",
            "sensor_ids": ["test"],
            "internal_networks": ["fd00::/8" if v6 else "10.0.0.0/8"],
            "start_time": "2026-01-01T00:00:00Z",
            "end_time": "2026-01-01T01:00:00Z",
            "flow_records": rows,
            "analysis": {
                "c2_policy_version": "legacy" if legacy else "service-v1",
                "minimum_candidate_score": 5 if miss else 0,
                "max_candidates": 2,
            },
        }
    )
    job = build_job(request)
    job.update(status="ANALYZING", created_at="2026-01-10T00:00:00Z")
    key = job["id"]
    repo = MemoryRepository()
    repo.create_job(job)
    candidates = calculate(job)
    job.update(status="COMPLETED", candidate_count=len(candidates))
    assert repo.complete_job_with_candidates(job, candidates)
    assert len(candidates) == (1 if miss else 2)
    candidate_id = candidates[0]["id"]
    assert ip_address(candidates[0]["candidate_ip"]) == ip_address(peers[0])
    ids = [
        flow_id(
            key, next(r for r in job["flow_records"] if r["destination_ip"] == peer)
        )
        for peer in peers
    ]
    clock = "2026-01-11T00:00:00Z"
    flows = {
        r.name: r.endpoint
        for r in job_flows_router(repo, None, timestamp=lambda: clock).routes
    }
    queue = {r.name: r.endpoint for r in job_candidates_router(repo).routes}
    guide = next(
        r.endpoint
        for r in job_actions_router(repo, None, None, None, None, None).routes
        if r.name == "get_detection_guidance"
    )

    def save(identifier, verdict):
        return flows["create_flow_label"](
            key,
            FlowLabelCreate(
                flow_id=identifier,
                verdict=verdict,
                confidence="HIGH",
                note="synthetic",
                create_signature=False,
            ),
        )

    def page(tcp=False):
        criteria: dict[str, Any] = {"has_payload": True}
        if tcp:
            criteria["protocol"] = "TCP"
        return flows["list_analysis_flows"](
            key,
            page=1,
            page_size=50,
            analysis_scope=False,
            candidate_ip=None,
            include_filter=[json.dumps(criteria)],
            direction=None,
            protocol=None,
            port=None,
            source_port=None,
            destination_port=None,
        )

    result: dict[str, Any] = {
        "job": {k: job[k] for k in ("id", "name", "analysis", "status", "dataset_id")},
        "ids": ids,
    }
    save(ids[0], "C2")
    if miss:
        labels = []
        reports = []
        # Increasing UTC instants, deliberately not lexical or JS millisecond order.
        for verdict, clock in (
            ("BENIGN", "2026-01-11T02:00:00+02:00"),
            ("C2", "2026-01-11T00:00:00.000000001Z"),
            ("BENIGN", "2026-01-11T03:00:00.000000002+03:00"),
            ("C2", "2026-01-11T00:00:00.000000003Z"),
        ):
            saved = save(ids[1], verdict)
            row_page = page()
            assert row_page == page(tcp=True)
            row = next(r for r in row_page["items"] if r["flow_id"] == ids[1])
            assert row["current_label"] == saved["label"]
            labels.append({"page": row_page, "saved": saved})
            if verdict == "C2":
                reports.append(guide(key, ids[1]))
        assert reports[0] == reports[1]
        result["labels"] = labels
    else:
        save(ids[1], "C2")
    result["page"] = page()

    def observe():
        assert page() == result["page"]
        return {
            "queue": queue["list_candidates"](
                key, page=1, page_size=25, minimum_score=0
            ),
            "detail": queue["get_candidate"](key, candidate_id),
            "guides": [guide(key, identifier) for identifier in ids],
        }

    result["before"] = observe()
    for phase, edit in (
        ("changed", CandidateUpdate(score_adjustment=5)),
        ("restored", CandidateUpdate(score_adjustment=-5)),
        ("excluded", CandidateUpdate(exclude_reason="later")),
        ("adjusted", CandidateUpdate(score_adjustment=5)),
    ):
        updated = update_candidate(repo, candidate_id, edit)
        result[phase] = observe()
        assert updated["score"] == result[phase]["detail"]["score"]
    assert result["before"]["guides"] == result["restored"]["guides"]
    if legacy:
        assert result["changed"]["guides"][1] == result["before"]["guides"][1]
    else:
        assert (
            result["excluded"]["guides"][0]["actual_publication"]["retention"]
            == "EXCLUDED"
        )
        for phase in ("changed", "adjusted"):
            assert all(
                g["actual_publication"]["status"] == "UNKNOWN"
                for g in result[phase]["guides"]
            )
    return result


cases = {
    "siblings": history(),
    "ipv6": history(v6=True),
    "miss": history(miss=True),
    "legacy": history(legacy=True),
}
ROOT = Path(__file__).resolve().parents[2]
for name, module in tuple(sys.modules.items()):
    if name.startswith(("c2hunter_controller.", "c2hunter_analysis.")):
        assert Path(module.__file__).resolve().is_relative_to(ROOT), name
print(json.dumps(jsonable_encoder(cases)))
