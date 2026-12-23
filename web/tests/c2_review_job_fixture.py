"""Actual worker → publication → saved API bytes for a synthetic capped analysis."""

import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT / p)
    for p in ("controller/tests", "controller/src", "analysis/src", "sensor/worker/src")
]
os.environ.pop("C2HUNTER_CUSTOM_DETECTORS_DIR", None)


def offline(event, args):
    if event in {
        "socket.bind",
        "socket.connect",
        "socket.getaddrinfo",
        "subprocess.Popen",
    }:
        raise RuntimeError("Offline fixture")


def comparison(client, root, public, proposal):
    assert proposal["single_host_detection_enabled"] is True
    assert proposal["idempotency_key"]
    assert set(proposal) <= {
        "idempotency_key",
        "single_host_detection_enabled",
        "c2_policy_version",
    }
    assert proposal.get("c2_policy_version", "service-v1") == "service-v1"
    created = client.post(root + "/reanalyze", json=proposal)
    assert created.status_code == 201, created.status_code
    child = created.json()
    assert child["parent_job_id"] == public["id"] and child["id"] != public["id"]
    assert (
        child["dataset_id"] == public["dataset_id"] and child["status"] == "COMPLETED"
    )
    assert child["analysis"]["single_host_detection_enabled"] is True
    assert (
        child["candidate_selection"]["limit"] == public["candidate_selection"]["limit"]
    )
    readback = client.get("/api/v1/analysis-jobs/" + child["id"])
    assert (
        readback.status_code == 200 and readback.json()["parent_job_id"] == public["id"]
    )
    assert client.post(root + "/reanalyze", json=proposal).json()["id"] == child["id"]
    return {"created": created.text, "child": readback.text}


def generate(path: Path) -> dict[str, Any]:
    from c2hunter_controller.config import Settings
    from c2hunter_controller.jobs import build_job
    from c2hunter_controller.policy_publication import pin_policy_signatures
    from c2hunter_controller.repositories import SQLiteRepository
    from c2hunter_controller.schemas import AnalysisJobCreate
    from c2hunter_worker.analysis import execute_analysis
    from test_analysis_job_api import api, payload, synthetic_flows

    repo = SQLiteRepository(path)
    client = None
    try:
        client = api(
            repository=repo,
            settings=Settings(
                _env_file=None, environment="test", ai_analysis_enabled=False
            ),
        )
        flows = [
            {**row, "destination_ip": peer, "payload_hash": "a" * 64}
            for peer in ("192.0.2.11", "192.0.2.12")
            for row in synthetic_flows()
        ]
        body = payload(flows=flows, key="offline-review")
        body["analysis"].update(c2_policy_version="service-v1", max_candidates=1)
        job = build_job(AnalysisJobCreate.model_validate(body))
        job.update(status="ANALYZING", payload_signatures=[])
        pin_policy_signatures(job)
        repo.create_job(job)
        key = job["id"]
        queue = client.app.state.queue
        result = execute_analysis(repo.get_job(key))
        queue.results.append(
            {"job_id": key, "receipt": key, "status": "COMPLETED", "result": result}
        )
        assert client.app.state.process_results_once() and not queue.results
        root = "/api/v1/analysis-jobs/" + key

        def read(suffix):
            response = client.get(root + suffix)
            assert response.status_code == 200, response.status_code
            return response.text

        job_wire = read("")
        public = json.loads(job_wire)
        assert public["status"] == "COMPLETED" and "c2_policy_trace" not in public
        assert public["candidate_selection"]["omitted_count"] == 1
        candidates = read("/candidates?page=1&page_size=25&minimum_score=0&sort=-score")
        (winner,) = json.loads(candidates)["items"]
        assert winner["job_id"] == key
        detail = client.get("/api/v1/candidates/" + winner["id"])
        assert detail.status_code == 200 and detail.json()["id"] == winner["id"]
        archives = client.get("/api/v1/sensor-pcaps", params={"analysis_job_id": key})
        assert archives.status_code == 200 and not archives.json()["items"]
        flows_url = "/flows?page=1&page_size=50"
        missing = next(
            row
            for row in json.loads(read(flows_url))["items"]
            if row["external_ip"] != winner["candidate_ip"]
        )
        identifier = missing["flow_id"]
        review = client.post(
            root + "/flow-labels",
            json={
                "flow_id": identifier,
                "verdict": "C2",
                "confidence": "MEDIUM",
                "note": "Synthetic review only",
            },
        )
        assert review.status_code == 201 and review.json()["signature"] is None
        guide = read(f"/flows/{identifier}/detection-guidance")
        assert json.loads(guide)["actual_publication"]["reason"] == "TOP_N_CAP"
        presets = client.get("/api/v1/detector-weight-presets")
        assert presets.status_code == 200
        wire = {
            "job": job_wire,
            "candidates": candidates,
            "detail": detail.text,
            "archives": archives.text,
            "presets": presets.text,
            "flows": read(flows_url),
            "guide": guide,
            "tail": read("/flows?page=2&page_size=50"),
        }
        if sys.argv[1:] == ["--interactive"]:
            print(json.dumps(wire, allow_nan=False), flush=True)
            request = sys.stdin.readline(4096)
            if not request:
                return {}
            proposal = json.loads(request)
        else:
            proposal = {
                "idempotency_key": "host-comparison",
                "single_host_detection_enabled": True,
            }
        response = comparison(client, root, public, proposal)
        assert client.get("/api/v1/detector-weight-presets").text == presets.text
        assert read("") == job_wire
        return {**wire, **response}
    finally:
        if client:
            client.close()
        repo.connection.close()


if __name__ == "__main__":
    sys.addaudithook(offline)
    with TemporaryDirectory() as directory:
        response = generate(Path(directory) / "analysis.sqlite")
        print(json.dumps(response, allow_nan=False))
