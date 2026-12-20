"""Private selection reports belong to the original job, not their container key."""

import json
from collections import UserDict
from contextlib import closing
from copy import deepcopy

import pytest
from c2hunter_worker.analysis import execute_analysis
from c2hunter_worker.runtime import Worker
from fastapi.testclient import TestClient
from test_analysis_job_api import payload, synthetic_flows

from c2hunter_controller.app import _public_job, create_app
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.candidate_read import _candidate_list_projection, _public_candidate
from c2hunter_controller.config import Settings
from c2hunter_controller.job_history import history_row
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import SQLiteRepository
from c2hunter_controller.schemas import FlowRecord
from c2hunter_controller.storage import MemoryFlowStore

JOBS = "/api/v1/analysis-jobs"
TRACE = "c2_policy_trace"
NETWORK = "network_anomaly"
PEERS = ("203.0.113.44", "203.0.113.45")
FACTORS = {"peers": 3, "factors": [{"name": "connections", "value": 5}]}


@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    path = tmp_path / "jobs.sqlite"
    queue = MemoryControllerQueue()
    store = MemoryFlowStore()
    bridge = LocalWorkerQueue()
    worker = Worker(queue=bridge, execute=execute_analysis, health_path=tmp_path / "health")
    flows = [
        FlowRecord.model_validate(dict(row, destination_ip=ip)).model_dump(mode="json")
        for row in synthetic_flows()
        for ip in PEERS
    ]
    assert store.ingest_batch("s1", "batch", flows) == (True, len(flows))
    config = Settings(
        environment="test", inline_flow_records_enabled=False, candidate_auto_enrichment_limit=0
    )
    with closing(SQLiteRepository(path)) as repo:
        repo.upsert_sensor({"sensor_id": "s1"})
        app = create_app(config, repo, flow_store=store, queue=queue)
        with closing(TestClient(app)) as client:

            def produce(tag, module="c2"):
                body = payload(key=tag)
                if module == "c2":
                    body["analysis"].update(c2_policy_version="service-v1", max_candidates=1)
                elif module != "legacy":
                    body["analysis"] = {"module": module}
                response = client.post(JOBS, json=body)
                assert response.status_code == 201
                request = queue.jobs.pop(0)
                assert response.json()["id"] == request["id"]
                result = worker._execute_job(request)
                assert result["status"] == "COMPLETED"
                queue.results.append(bridge.results.get_nowait())
                assert app.state.process_results_once()
                return result

            def deliver(result):
                uid = result["job_id"]
                acks = []
                with monkeypatch.context() as patch:
                    patch.setattr(
                        queue,
                        "ack_result",
                        lambda key: acks.append((key, repo.get_job_summary(uid))),
                    )
                    wire = json.dumps(dict(result, receipt=uid), allow_nan=False)
                    queue.results.append(json.loads(wire))
                    assert app.state.process_results_once()
                app.state.wait_for_candidate_enrichment()
                assert [key for key, _ in acks] == [uid]
                return acks[0][1]

            source = produce("source")
            trace = deepcopy(source["result"][TRACE])
            assert set(trace["peers"]) == set(PEERS) and trace["selected_count"] == 1
            assert deliver(source)[TRACE] == trace
            detail = client.get(f"{JOBS}/{source['job_id']}")
            assert detail.status_code == 200 and trace["binding"] not in detail.text
            assert detail.json()["c2_policy_coverage"]["traced_peer_count"] == 2
            yield path, repo, trace, produce, deliver
            assert repo.get_job_summary(source["job_id"])[TRACE] == trace


@pytest.mark.parametrize(
    "module,location",
    [
        (NETWORK, "warning"),
        (NETWORK, "named"),
        (NETWORK, "control"),
        ("c2", "metrics"),
        ("legacy", "wrapped"),
        ("c2", "control"),
    ],
)
def test_mixed_worker_rejected_before_ack(pipeline, module, location):
    path, _, trace, produce, deliver = pipeline
    result = produce("target", module)
    output = result["result"]
    if module == NETWORK:
        warnings = output[NETWORK]["warnings"]
        assert warnings
        if location != "control":
            warnings.append({TRACE: trace} if location == "named" else trace)
    else:
        item = output["candidates"][0]["evidence"][0]
        item["metrics"] = {"nested": [trace]} if location == "wrapped" else trace
        if location == "control":
            item["metrics"] = FACTORS
    saved = deliver(result)
    uid = result["job_id"]
    with closing(SQLiteRepository(path)) as reader:
        assert reader.get_job_summary(uid) == saved
        assert not reader.list_flow_labels(uid)
        if location == "control":
            assert saved["status"] == "COMPLETED"
            if module == NETWORK:
                assert saved[NETWORK] == output[NETWORK]
            else:
                assert reader.get_candidates(uid)[0]["evidence"][0]["metrics"] == FACTORS
            return
        assert saved["status"] == "FAILED" and saved["error_code"] == "INVALID_C2_RESULT"
        assert {TRACE, "candidate_selection", "c2_policy_coverage", NETWORK}.isdisjoint(saved)
        assert trace["binding"] not in json.dumps(saved)
        assert reader.get_candidates(uid) == []
        with closing(TestClient(create_app(Settings(environment="test"), reader))) as client:
            detail = client.get(f"{JOBS}/{uid}")
            assert detail.status_code == 200 and detail.json()["status"] == "FAILED"
            assert client.get(f"{JOBS}/{uid}/candidates").json()["items"] == []


def _private_parts(trace):
    omitted = next(ip for ip, row in trace["peers"].items() if not row["selected"])
    return trace["binding"], omitted, TRACE, "private-warning"


def _read(client, routes, trace):
    replies = {url: client.get(url) for url in routes}
    assert all(reply.status_code == 200 for reply in replies.values())
    assert not [
        url
        for url, reply in replies.items()
        if any(part in reply.text for part in _private_parts(trace))
    ]
    return [reply.json() for reply in replies.values()]


@pytest.mark.parametrize("location", ["warnings", "report"])
def test_saved_job_reads_hide_entire_trace_before_history_picks_fields(pipeline, location):
    path, repo, trace, produce, deliver = pipeline
    job = deliver(produce("network", NETWORK))
    uid = job["id"]
    assert job["status"] == "COMPLETED"
    normal = job[NETWORK]["warnings"].copy()
    damaged = dict(trace, version=None, warnings=["private-warning"], extra=FACTORS)
    if location == "warnings":
        job[NETWORK]["warnings"].extend([trace, {TRACE: trace, "visible": 1}, damaged])
        job["warnings"] = ["ok", trace]
    else:
        job[NETWORK] = damaged
        job["candidate_selection"] = trace
    repo.save_job_metadata(job)
    with closing(SQLiteRepository(path)) as reader:
        assert not reader.list_flow_labels(uid)
        with closing(TestClient(create_app(Settings(environment="test"), reader))) as client:
            detail, page, history = _read(
                client, [f"{JOBS}/{uid}", JOBS, JOBS + "?view=history"], trace
            )
            rows = [next(r for r in p["items"] if r["id"] == uid) for p in (page, history)]
            for row in [detail, *rows, history_row(job)]:
                if location == "warnings":
                    assert row[NETWORK]["warnings"] == [*normal, {"visible": 1}]
                    assert row["warnings"] == ["ok"]
                else:
                    assert not row.get(NETWORK) and not row.get("candidate_selection")
        assert reader.get_job_summary(uid)[NETWORK] == job[NETWORK]


def test_saved_candidate_typed_projection_on_all_reads(pipeline, tmp_path):
    _, repo, trace, produce, deliver = pipeline
    job = deliver(produce("candidate"))
    uid = job["id"]
    candidate = repo.get_candidates(uid)[0]
    cid = candidate["id"]
    original = deepcopy(candidate["evidence"])
    candidate["evidence"].extend(
        [
            {"metrics": trace},
            {"metrics": {"attack_target": trace, "samples": [trace, FACTORS]}},
            {"metrics": {TRACE: trace, **FACTORS}},
            trace,
        ]
    )
    candidate["hosts"] = ["10.0.0.1", trace]
    candidate["adjustments"] = [trace, FACTORS]
    db = tmp_path / "old.sqlite"
    with closing(SQLiteRepository(db)) as legacy:
        legacy.save_job(job)
        legacy.save_candidates(uid, [candidate])
    with closing(SQLiteRepository(db)) as reader:
        assert not reader.list_flow_labels(uid)
        with closing(TestClient(create_app(Settings(environment="test"), reader))) as client:
            routes = [
                base + suffix
                for base in (f"{JOBS}/{uid}/candidates", "/api/v1/candidates")
                for suffix in ("", "?sort=ti_priority", f"/{cid}")
            ]
            *responses, dashboard = _read(client, [*routes, "/api/v1/dashboard"], trace)
            assert dashboard["priority_candidates"][0]["id"] == cid
            for response in [*responses, _public_candidate(candidate, job)]:
                row = response["items"][0] if "items" in response else response
                assert row["id"] == cid and row["hosts"] == ["10.0.0.1"]
                assert row["adjustments"] == [FACTORS] and row["related_attack_targets"] == []
                assert row["evidence"] == [
                    *original,
                    {"metrics": {}},
                    {"metrics": {"samples": [FACTORS]}},
                    {"metrics": FACTORS},
                ]
        assert reader.get_candidates(uid) == [candidate]
    projected = _candidate_list_projection(candidate)
    assert not any(part in json.dumps(projected) for part in _private_parts(trace))
    assert projected["evidence"][0] is candidate["evidence"][0]


@pytest.mark.parametrize(
    "module,case",
    [
        ("legacy", "payload"),
        (NETWORK, "absent"),
        (NETWORK, "wrong_type"),
        (NETWORK, "malformed_warning"),
        ("c2", "malformed_metrics"),
        ("ddos_attack", "wrong_owner"),
    ],
)
def test_malformed_delivery_is_terminal_not_partial(pipeline, module, case):
    path, _, trace, produce, deliver = pipeline
    result = produce("target", module)
    output = result["result"]
    if case == "payload":
        result["result"] = trace
    elif case == "absent":
        output.pop(NETWORK)
    elif case == "wrong_type":
        output[NETWORK] = []
    elif case == "malformed_warning":
        output[NETWORK]["warnings"].append(trace["peers"])
    elif case == "malformed_metrics":
        output["candidates"][0]["evidence"][0]["metrics"] = [trace["peers"]]
    else:
        output[module]["warnings"].append(trace)
    saved = deliver(result)
    with closing(SQLiteRepository(path)) as reader:
        assert reader.get_job_summary(result["job_id"]) == saved
        assert saved["status"] == "FAILED" and saved["error_code"] == "INVALID_C2_RESULT"
        assert not reader.get_candidates(result["job_id"])
        unpublished = {TRACE, "candidate_selection", "c2_policy_coverage", NETWORK, "ddos_attack"}
        assert unpublished.isdisjoint(saved)


def test_unselected_candidates_and_factors_do_not_bypass_ownership(pipeline):
    _, _, trace, produce, _ = pipeline
    candidate = produce("pre-filter")["result"]["candidates"][0]
    candidate["score"] = 1
    metrics = candidate["evidence"][0]["metrics"]
    factors = {**FACTORS, "binding": "interface", "version": "service-v1"}
    metrics["factors"] = [factors]
    admitted, _ = admit_c2_result({}, {"candidates": [candidate]}, "job")
    assert admitted[0]["evidence"] is candidate["evidence"]
    assert _public_candidate(candidate, {"id": "job"})["evidence"][0]["metrics"] is metrics
    metrics["factors"].append(trace)
    with pytest.raises(ValueError):
        admit_c2_result({"minimum_candidate_score": 10}, {"candidates": [candidate]}, "job")
    row = _public_candidate(candidate, {"id": "job"})
    assert row["evidence"][0]["metrics"]["factors"] == [factors]
    assert metrics["factors"][1] is trace


def test_deep_cyclic_and_unsupported_branches_fail_closed_before_coercion(pipeline):
    _, _, trace, _, _ = pipeline
    deep = trace
    for _ in range(1200):
        deep = {"arbitrary": [deep]}
    cycle = [trace]
    cycle.append(cycle)
    for value in (deep, cycle, UserDict(trace)):
        row = {"score": 5, "extra": value, "keep": FACTORS}
        with pytest.raises(ValueError):
            admit_c2_result({}, {"candidates": [row]}, "job")
        for projection in (_public_candidate(row, {"id": "job"}), _candidate_list_projection(row)):
            assert "extra" not in projection and projection["keep"] is FACTORS
        projected = _public_job({"id": "job", "processing": {"phase": value}, "extra": value})
        assert projected["id"] == "job" and "extra" not in projected
        assert not any(part in json.dumps(projected) for part in _private_parts(trace))


def test_validation_charges_aliases_across_candidates_and_worker_extensions():
    block = [0] * 4096
    entries = [block] * 512
    row = {"score": 3, "measurements": entries}
    small = {"candidates": [row]}
    assert admit_c2_result({}, small, "job")[0][0]["measurements"] is entries
    for result in ({"candidates": [row, row]}, {**small, "other": entries}):
        with pytest.raises(ValueError):
            admit_c2_result({}, result, "job")
    assert _candidate_list_projection(row)["measurements"] is entries
    oversized = {"score": 3, "extra": [entries, entries]}
    assert "extra" not in _candidate_list_projection(oversized)


def test_displaced_report_does_not_require_copying_an_oversized_dirty_branch(pipeline):
    _, _, trace, _, _ = pipeline
    values = [FACTORS] * 65536
    clean = {"extra": values, "keep": FACTORS}
    assert _candidate_list_projection(clean)["extra"] is values
    values[-1] = trace
    projected = _candidate_list_projection(clean)
    assert "extra" not in projected and projected["keep"] is FACTORS
    assert values[-1] is trace


def test_damaged_legacy_values_never_publish_a_partial_decision(pipeline):
    _, _, trace, _, _ = pipeline
    damaged = {"version": trace["version"], "binding": trace["binding"], "peers": None}
    stripped = {"peers": trace["peers"], "binding": trace["binding"]}
    warnings = ["normal", trace["peers"], damaged, stripped]
    job = {"id": "job", NETWORK: {"warnings": warnings}}
    for projected in (_public_job(job), history_row(job)):
        assert projected[NETWORK]["warnings"] == ["normal"]
    row = {
        "id": "candidate",
        "candidate_ip": PEERS[0],
        "score": 3,
        "evidence": [{"metrics": data} for data in ([trace], trace["peers"], damaged)],
    }
    for projected in (_public_candidate(row, job), _candidate_list_projection(row)):
        assert projected["evidence"] == [{"metrics": {}}] * 3
    for item in row["evidence"]:
        with pytest.raises(ValueError):
            admit_c2_result({}, {"candidates": [{**row, "evidence": [item]}]}, "job")
    assert warnings[1] is trace["peers"] and row["evidence"][0]["metrics"] == [trace]


def test_report_merged_into_legacy_root_keeps_owner_identity_not_trace_fields(pipeline):
    _, _, trace, _, _ = pipeline
    merged = {**trace, "warnings": ["private-warning"], "id": "owner", "candidate_ip": PEERS[0]}
    for public in (
        _public_job(merged),
        history_row(merged),
        _public_candidate(merged, {"id": "job"}),
        _candidate_list_projection(merged),
    ):
        assert public["id"] == "owner"
        assert trace.keys().isdisjoint(public)
    with pytest.raises(ValueError):
        admit_c2_result({}, {"candidates": [merged]}, "job")


def test_oversized_legacy_root_keeps_only_safe_identity(pipeline):
    _, _, trace, _, _ = pipeline
    owner = {"id": "candidate", "candidate_ip": PEERS[0], "score": 5}
    row = {**owner, **dict.fromkeys(map(str, range(32768)), trace)}
    public = _public_candidate(row, {"id": "job"})
    assert all(public[k] == v for k, v in owner.items())
    assert not any(part in json.dumps(public) for part in _private_parts(trace))
    assert len(row) > 32768 and row["0"] is trace
