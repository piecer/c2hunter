"""Synthetic rows through both C2 engines and the controller's public policy projection."""

import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT / path) for path in ("analysis/src", "controller/src", "sensor/worker/src")
]
os.environ.pop("C2HUNTER_CUSTOM_DETECTORS_DIR", None)

START = datetime(2026, 1, 1, tzinfo=UTC)


def row(peer: int, host: int, second: int) -> dict:
    return {
        "sensor_id": "s",
        "timestamp": (START + timedelta(seconds=second)).isoformat(),
        "source_ip": f"10.0.0.{host}",
        "destination_ip": f"192.0.2.{peer}",
        "source_port": 41000 + second,
        "destination_port": 443,
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "total_bytes": 240,
        "packet_count": 3,
        "payload_length": 40,
        "tcp_flags_observed": True,
        "tcp_syn_count": 1,
        "tcp_syn_only_count": 1,
        "tcp_ack_count": 2,
        "tcp_ack_only_count": 2,
    }


def publish(
    version: str, limit: int, minimum: int, rows: list[dict], *, live: bool = False
) -> dict:
    from c2hunter_controller.c2_result_admission import admit_c2_result
    from c2hunter_controller.jobs import build_job, calculate
    from c2hunter_controller.live_capture_policy import attach_live_capture_delivery
    from c2hunter_controller.observation_publication import (
        private_observation_keys,
        public_job_fields,
    )
    from c2hunter_controller.policy_publication import admit_policy, private_policy_keys
    from c2hunter_controller.schemas import AnalysisJobCreate
    from c2hunter_worker.analysis import execute_analysis

    job = build_job(
        AnalysisJobCreate(
            name="Synthetic coverage",
            idempotency_key="synthetic-coverage",
            sensor_ids=["s"],
            mode="LIVE" if live else "HISTORICAL",
            start_time=START,
            end_time=START + timedelta(hours=1),
            internal_networks=["10.0.0.0/8"],
            capture={},
            analysis={
                "c2_policy_version": version,
                "max_candidates": limit,
                "minimum_candidate_score": minimum,
            },
            flow_records=rows,
        ),
        dataset_id="synthetic-source",
    )
    job.update(
        id=f"{version}-{limit}-{minimum}",
        created_at=START.isoformat(),
        updated_at=START.isoformat(),
        transitions=[],
    )
    if live:
        attach_live_capture_delivery(job)
    result = json.loads(json.dumps(execute_analysis(job)))
    candidates, selection = admit_c2_result(job["analysis"], result, job["id"])
    fields = admit_policy(job, result, candidates, selection)
    retained = calculate(job)
    assert len(retained) == len(candidates)
    assert selection == job["candidate_selection"] == result["candidate_selection"]
    assert all(job[key] == value for key, value in fields.items())
    job.update(status="COMPLETED", candidate_count=len(retained))
    private = (
        private_policy_keys(job) | private_observation_keys(job) | {"flow_records"}
    )
    public = public_job_fields(
        {key: value for key, value in job.items() if key not in private}
    )
    assert "c2_policy_trace" not in public and "flow_records" not in public
    assert ("c2_policy_coverage" in public) == (version == "service-v1")
    assert public["candidate_selection"] == selection
    if version == "service-v1":
        assert public["c2_policy_coverage"] == fields["c2_policy_coverage"]
    return public


if __name__ == "__main__":
    rows = [
        row(peer, host, t) for peer in (1, 2) for host in (1, 2, 3) for t in (0, 30)
    ]
    rows.extend(row(3, 1, t) for t in range(0, 150, 30))
    mixed = [dict(row(1, host, 0), destination_port=443 + host) for host in (1, 2, 3)]
    wide = [
        dict(
            row(1, 1, t),
            source_ip="192.0.2.4",
            destination_ip="10.0.0.1",
            direction="INBOUND",
            source_port=4000 + t,
        )
        for t in range(9)
    ]
    # Common destinations just beyond the trace's real peer cap, without changing any limits.
    dense = [
        dict(row(1, host, 0), destination_ip=f"2001:db8::{index:x}")
        for index in range(1, 2050)
        for host in (1, 2, 3)
    ]
    reports = {
        "truncated": publish("service-v1", 2, 0, dense),
        "capped": publish("service-v1", 1, 48, rows),
        "zero": publish("service-v1", 100, 100, rows),
        "legacy": publish("legacy", 100, 0, rows),
        "unconfirmed": publish("service-v1", 100, 0, [], live=True),
        "ambiguous": publish("service-v1", 5, 0, mixed),
        "fallback": publish("service-v1", 6, 0, rows + wide),
    }
    for name, module in sys.modules.copy().items():
        path = getattr(module, "__file__", None)
        if name.startswith("c2hunter_") and path:
            assert Path(path).resolve().is_relative_to(ROOT)
    print(json.dumps(reports, sort_keys=True, allow_nan=False))
