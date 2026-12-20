"""Offline publication histories: capture real guides between edits to the same winner."""

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "analysis/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controller/src"))

from c2hunter_controller.candidates_api import candidate_router
from c2hunter_controller.job_actions_api import job_actions_router
from c2hunter_controller.job_candidates_api import job_candidates_router
from c2hunter_controller.job_flows_api import job_flows_router
from c2hunter_controller.jobs import build_job, calculate
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate, CandidateUpdate, FlowLabelCreate
from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.routing import APIRoute

ROOT = Path(__file__).resolve().parents[2]
WINNER, MISS, OTHER = "192.0.2.11", "192.0.2.12", "192.0.2.13"


def endpoints(router: APIRouter) -> dict[str, Any]:
    return {r.name: r.endpoint for r in router.routes if isinstance(r, APIRoute)}


def records(ip: str, hosts: int) -> list[dict[str, Any]]:
    return [
        {
            "sensor_id": "fixture",
            "timestamp": f"2026-03-04T01:0{minute}:00Z",
            "source_ip": f"10.0.0.{host}",
            "destination_ip": ip,
            "source_port": 20000 + minute,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "OUTBOUND",
            "packet_count": 1,
            "total_bytes": (minute + 1) * 100,
            "payload_hash": "a" * 64 if host == 1 and minute == 0 else None,
        }
        for minute in range(5)
        for host in range(1, hosts + 1)
    ]


def operational_record() -> dict[str, Any]:
    return {
        **records(WINNER, 1)[0],
        "payload_hash": None,
        "packet_count": 4,
        "total_bytes": 240,
        "duration_seconds": 12,
        "tcp_flags": {"syn": 4},
        "tcp_flags_observed": True,
        "tcp_syn_count": 4,
        "tcp_ack_count": 0,
        "tcp_rst_count": 0,
        "tcp_syn_only_count": 4,
        "tcp_syn_ack_count": 0,
        "tcp_ack_only_count": 0,
        "tcp_syn_only_observations": [
            {"offset_us": offset, "sequence": 12345}
            for offset in (0, 2_000_000, 6_000_000, 12_000_000)
        ],
        "bidirectional": False,
        "packet_sizes": [60],
    }


def history(policy: str, operational: bool, count: int, *, retention: bool = False) -> dict[str, Any]:
    inputs = [operational_record()] if operational else records(WINNER, 4)
    inputs += records(MISS, 1)
    if count == 2:
        inputs += records(OTHER, 4)
    request = AnalysisJobCreate.model_validate(
        {
            "name": "Selection eligibility",
            "mode": "HISTORICAL",
            "capture": {},
            "sensor_ids": ["fixture"],
            "internal_networks": ["10.0.0.0/8"],
            "analysis": {
                "c2_policy_version": policy,
                "minimum_candidate_score": 5,
                "max_candidates": 2,
            },
            "flow_records": inputs,
            "start_time": "2026-03-04T01:00:00Z",
            "end_time": "2026-03-04T02:00:00Z",
            "idempotency_key": "offline-eligibility",
        }
    )
    job = build_job(request)
    job.update(status="ANALYZING", created_at="2026-03-05T00:00:00Z", payload_signatures=[])
    pin_policy_signatures(job)
    repo = MemoryRepository()
    repo.create_job(job)
    winners = {r["candidate_ip"]: r for r in calculate(job)}
    assert len(winners) == job["candidate_selection"]["selected_count"] == count
    assert winners[WINNER]["candidate_kind"] == ("COMMUNICATION_STATUS" if operational else "C2")
    assert winners[WINNER]["score"] == (0 if operational else 60)
    job.update(status="COMPLETED", candidate_count=count)
    assert repo.complete_job_with_candidates(job, list(winners.values()))
    key, cid = job["id"], winners[WINNER]["id"]
    unused: Any = None
    flows = endpoints(job_flows_router(repo, unused, timestamp=lambda: "2026-03-06T00:00:00Z"))
    candidates = endpoints(job_candidates_router(repo))
    guide = endpoints(job_actions_router(repo, unused, unused, unused, unused, unused))[
        "get_detection_guidance"
    ]
    patch = endpoints(
        candidate_router(
            repo,
            request_actor=unused,
            timestamp=unused,
            candidate_action_lock=unused,
            misp_export_lock=unused,
            integration_settings=unused,
            threat_intel_for=unused,
            misp_for=unused,
            run_misp_export=unused,
            enrich_candidate=unused,
        )
    )["update_candidate"]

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

    ids = {row["external_ip"]: row["flow_id"] for row in page()["items"]}
    assert MISS in ids and (WINNER in ids) != operational
    for identifier in ids.values():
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
    previous = winners[WINNER]["score"]
    # Each column is a target score, not an assertion about the guide outcome.
    for phase, c2, communication in (
        ("initial", None, None),
        ("base", 5, 0),
        ("bad", 4, 1),
        ("returned", 60, 0),
        ("again", 4, 1),
        ("touch", 4, 1),
        ("otherBad", 3, 5),
        ("floor", 5, 0),
        ("under", 4, 7),
        ("upper", 65, 0),
        ("between", 60, 1),
        ("renewed", 65, 0),
        ("otherLow", 65, 1),
        ("blocked", 60, 0),
    ):
        if phase == "otherLow":
            if count == 1 or retention:
                break
            other = winners[OTHER]
            lowered = patch(other["id"], CandidateUpdate(score_adjustment=4 - other["score"]))
            assert lowered["score"] == 4
        target = communication if operational else c2
        if target is not None:
            updated = patch(cid, CandidateUpdate(score_adjustment=target - previous))
            assert updated["score"] == target
            previous = target
            stamps.append(updated["updated_at"])
        detail = candidates["get_candidate"](key, cid)
        queue = candidates["list_candidates"](
            key, page=1, page_size=25, minimum_score=0, sort="-score"
        )
        assert len(queue["items"]) == queue["total"] == count
        row = next(r for r in queue["items"] if r["id"] == cid)
        assert row["score"] == detail["score"] == previous
        assert row.get("updated_at") == detail.get("updated_at") == (stamps[-1] if stamps else None)
        assert page() == labeled
        sibling = guide(key, ids[MISS])
        assert sibling["candidate_ip"] == MISS and sibling["flow_id"] == ids[MISS]
        assert set(sibling["recommended_reanalysis"]) == {
            "minimum_candidate_score",
            "detector_weights",
        }
        assert any(
            r["kind"] in ("DETECTOR_WEIGHT", "MINIMUM_SCORE") for r in sibling["recommendations"]
        )
        phases[phase] = {
            "queue": queue,
            "detail": detail,
            "sibling": sibling,
            "winner": guide(key, ids[WINNER]) if not operational else None,
        }
    assert stamps == sorted(set(stamps))
    assert phases["initial"]["sibling"]["actual_publication"]["status"] == "NOT_PUBLISHED"
    assert phases["bad"]["sibling"]["actual_publication"]["status"] == "UNKNOWN"
    assert phases["initial"]["sibling"] == phases["returned"]["sibling"]
    assert phases["bad"]["sibling"] == phases["again"]["sibling"] == phases["touch"]["sibling"]
    assert phases["otherBad"]["sibling"] == phases["bad"]["sibling"]
    if count == 2 and not retention:
        assert phases["blocked"]["sibling"] == phases["bad"]["sibling"]
    if retention:
        assert not operational and policy == "service-v1"

        def snapshot(name: str, selected: str = cid):
            phases[name] = {
                "queue": candidates["list_candidates"](
                    key, page=1, page_size=25, minimum_score=0, sort="-score"
                ),
                "detail": candidates["get_candidate"](key, selected) if name != "gone" else None,
                "winner": guide(key, ids[WINNER]),
                "sibling": guide(key, ids[MISS]),
            }

        patch(cid, CandidateUpdate(score_adjustment=-5))
        snapshot("full")
        if count == 2:
            other_id = winners[OTHER]["id"]
            patch(other_id, CandidateUpdate(score_adjustment=0))
            snapshot("otherTouch", other_id)
        patch(cid, CandidateUpdate(score_adjustment=0))
        snapshot("winnerTouch")
        assert phases["full"]["winner"] == phases["winnerTouch"]["winner"]
        patch(cid, CandidateUpdate(exclude_reason="synthetic"))
        snapshot("excluded")
        assert repo.delete_candidate(cid)
        snapshot("gone")
        assert phases["excluded"]["queue"] == phases["gone"]["queue"]
        assert phases["excluded"]["winner"]["actual_publication"]["retention"] == "EXCLUDED"
        assert phases["gone"]["winner"]["actual_publication"]["retention"] == "NOT_RETAINED"
        if count == 2:
            patch(other_id, CandidateUpdate(score_adjustment=0))
            snapshot("goneTouch", other_id)
            assert phases["goneTouch"]["winner"] == phases["gone"]["winner"]
    repo.close()
    return {
        "job": {
            k: job[k]
            for k in ("id", "name", "status", "analysis", "candidate_count", "candidate_selection")
        },
        "page": labeled,
        "phases": phases,
    }


policy = sys.argv[1]
if policy == "retention":
    cases = {
        f"retention-{count}": history("service-v1", False, count, retention=True)
        for count in (1, 2)
    }
else:
    assert policy in ("legacy", "service-v1")
    cases = {
        f"{policy}-{kind}-{count}": history(policy, kind == "operational", count)
        for kind in ("operational", "c2")
        for count in (1, 2)
    }
for name, module in tuple(sys.modules.items()):
    if name.startswith(("c2hunter_controller.", "c2hunter_analysis.")):
        assert module.__file__ and Path(module.__file__).resolve().is_relative_to(ROOT), name
print(json.dumps(jsonable_encoder(cases), allow_nan=False))
