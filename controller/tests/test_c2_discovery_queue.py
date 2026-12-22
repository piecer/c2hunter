"""Exercise the actual inline job producer, manual publication and durable readback."""

from __future__ import annotations

import json
from copy import deepcopy
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from tests.test_analysis_job_api import payload, synthetic_flows
from tests.test_discovery_api import _settings

JOBS = "/api/v1/analysis-jobs"
HEADERS = {"Authorization": "Bearer test-analyst"}


def _data(count: int) -> dict[str, Any]:
    row = synthetic_flows()[0]
    values = [
        dict(row, destination_ip=f"203.0.113.{i}", payload_length=8, domain="Updates.Example.Test.")
        for i in range(1, count + 1)
    ]
    body = payload(flows=values)
    body["analysis"] = {"minimum_candidate_score": 100, "c2_policy_version": "service-v1"}
    return body


def _config(path: Path, *, kind: str = "DOMAIN", value: str = "updates.example.test") -> Settings:
    raw = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "fixture-v1",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
            "indicators": [
                {"kind": kind, "value": value, "source": source}
                for source in ["provider-a", "provider-b"]
            ],
        }
    ).encode()
    path.write_bytes(raw)
    return _settings(
        api_auth_required=True,
        c2_review_snapshot_path=str(path),
        c2_review_snapshot_sha256=sha256(raw).hexdigest(),
        ai_analysis_enabled=False,
    )


def _create(client: TestClient, count: int) -> str:
    created = client.post(JOBS, json=_data(count))
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "COMPLETED"
    assert created.json()["candidate_count"] == 0
    return f"{JOBS}/{created.json()['id']}"


def test_analyst_sees_pre_rule_hits_without_ai_or_rule_publication(tmp_path: Path) -> None:
    db = tmp_path / "source.sqlite"
    config = _config(tmp_path / "feed.json")
    repo = SQLiteRepository(db)
    repo.upsert_sensor({"sensor_id": "s1"})
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        job = _create(client, 21)
        path = job + "/discovery-queue"
        assert client.get(path).status_code == 404
        candidates = client.get(job + "/candidates")
        assert candidates.status_code == 200 and candidates.json()["total"] == 0
        result = client.post(path)
        assert result.status_code == 200, result.text
        body = result.json()
        assert body["manual_only"] and body["history"] == "NOT_EVALUATED"
        assert body["external_ti"] == "NOT_QUERIED"
        assert body["snapshot"]["state"] == "READY"
        assert body["snapshot"]["revision"] == "fixture-v1"
        assert body["total"] == body["observation_count"] == 21
        assert body["selected_count"] == 5 and body["omitted_count"] == 16
        assert len(body["items"]) == 20
        assert len(result.content) == int(result.headers["content-length"]) <= 65536
        assert result.headers["cache-control"] == "no-store"
        for absent in ("example.test", "provider-", "10.0.0.", "payload", "pin", "feed.json"):
            assert absent not in result.text
        assert client.get(job + "/candidates").content == candidates.content
        assert client.get(job).json()["candidate_count"] == 0
    with TestClient(
        create_app(_settings(api_auth_required=True), SQLiteRepository(db)), headers=HEADERS
    ) as reopened:
        assert reopened.get(path).content == reopened.post(path).content == result.content
        last = reopened.get(path, params={"page": 2}).json()
        rows = body["items"] + last["items"]
        assert len(rows) == 21
        assert {row["peer"] for row in rows} == {f"203.0.113.{i}" for i in range(1, 22)}
        assert all(row["kinds"] == ["DOMAIN"] and row["distinct"] == 1 for row in rows)
        assert all(row["rule_score"] is None and row["priority"] == "IOC" for row in rows)
        assert sum(row["reason"] == "BUDGET_LIMIT" for row in rows) == 16
        rules, behavior, ioc, combined = last["arms"]
        assert rules["selected"] == behavior["selected"] == []
        assert combined["gained"] == ioc["selected"] == [row["peer"] for row in rows[:5]]


def test_inline_memory_review_preserves_native_rule_scores_and_audits(tmp_path: Path) -> None:
    from tests.test_account_auth_http import ORIGIN, configured_app, login

    app, _ = configured_app(tmp_path)
    repo = app.state.repository
    repo.upsert_sensor({"sensor_id": "s1"})
    with TestClient(app, base_url=ORIGIN) as client:
        login(client)
        response = client.post(JOBS, json=payload(flows=synthetic_flows()))
        assert response.status_code == 201 and response.json()["candidate_count"] == 1
        job_id = response.json()["id"]
        path = f"{JOBS}/{job_id}/discovery-queue"
        before = repo.get_candidates(job_id)
        denied = client.post(path, headers={"x-csrf-token": "wrong"})
        assert denied.status_code == 403 and client.get(path).status_code == 404
        result = client.post(path)
        assert result.status_code == 200, result.text
        public = result.json()
        assert public["snapshot"]["state"] == "MISSING"
        assert public["arms"][0]["selected"] == ["203.0.113.77"]
        assert public["items"] == [] and public["total"] == 0
        assert repo.get_candidates(job_id) == before
        assert client.get(path).content == result.content
        target = f"{JOBS}/{{job_id}}/discovery-queue"
        audit = client.get("/api/v1/admin/audit", params={"target": target}).json()["items"]
        request_id = result.headers["x-request-id"]
        outcomes = [row["outcome"] for row in audit if row["request_id"] == request_id]
        assert sorted(outcomes) == ["started", "succeeded"]


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_review_preserves_saved_ipv6_rule_ties_before_formatting(policy: str) -> None:
    from c2hunter_controller.ai_discovery import select_shadow_candidates

    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    config = _settings(api_auth_required=True, ai_analysis_enabled=False)
    peers = ["2001:0db8::6", *(f"2001:db8::{i}" for i in range(1, 6))]
    rows = [
        dict(
            row,
            source_ip="2001:db8:100::" + str(row["source_ip"]).split(".")[-1],
            destination_ip=ip,
        )
        for ip in peers
        for row in synthetic_flows()
    ]
    body = payload(flows=rows)
    body["internal_networks"] = ["2001:db8:100::/64"]
    analysis = body["analysis"]
    assert isinstance(analysis, dict)
    analysis["c2_policy_version"] = policy
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        created = client.post(JOBS, json=body)
        assert created.status_code == 201 and created.json()["candidate_count"] == 6
        key = created.json()["id"]
        saved = repo.get_candidates(key)
        assert len({row["score"] for row in saved}) == 1
        baseline, _, _ = select_shadow_candidates(saved, [], limit=5)
        expected = [str(ip_address(row["candidate_ip"])) for row in baseline]
        assert expected[0] == ("2001:db8::6" if policy == "legacy" else "2001:db8::1")
        path = f"{JOBS}/{key}/discovery-queue"
        response = client.post(path)
        assert response.status_code == 200 and response.json()["items"] == []
        for arm in response.json()["arms"]:
            assert arm["selected"] == expected
            assert arm["gained"] == arm["displaced"] == []
        assert client.get(path).content == response.content
        assert repo.get_candidates(key) == saved


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("adjust", [False, True])
def test_rule_lane_cannot_swap_a_tied_winner_after_manual_edit(policy: str, adjust: bool) -> None:
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    config = _settings(api_auth_required=True, ai_analysis_enabled=False)
    peers = [f"203.0.113.{i}" for i in range(1, 7)]
    rows = [dict(row, destination_ip=ip) for ip in peers for row in synthetic_flows()]
    body = payload(flows=rows)
    analysis = body["analysis"]
    assert isinstance(analysis, dict)
    analysis["c2_policy_version"] = policy
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        created = client.post(JOBS, json=body)
        assert created.status_code == 201 and created.json()["candidate_count"] == len(peers)
        job_id = created.json()["id"]
        path = f"{JOBS}/{job_id}/discovery-queue"
        original = sorted(repo.get_candidates(job_id), key=lambda row: row["candidate_ip"])
        assert [row["candidate_ip"] for row in original] == peers
        assert len({row["score"] for row in original}) == 1 and original[0]["score"] > 0
        if adjust:
            edit = client.patch(
                f"/api/v1/candidates/{original[0]['id']}", json={"score_adjustment": -1}
            )
            assert edit.status_code == 200
            assert edit.json()["score"] == original[0]["score"] - 1
        before = repo.get_candidates(job_id)
        result = client.post(path)
        assert repo.get_candidates(job_id) == before
        if adjust:
            assert result.status_code == 409 and result.json()["error"]["code"] == "REVIEW_INVALID"
            assert client.get(path).status_code == 404
        else:
            assert result.status_code == 200
            assert result.json()["arms"][0]["selected"] == peers[:5]
            assert client.get(path).content == result.content


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("manual_first", [False, True])
def test_retrospective_allowlist_preserves_unaffected_peer_after_reopen(
    tmp_path: Path, policy: str, manual_first: bool
) -> None:
    db = tmp_path / "retrospective.sqlite"
    repo = SQLiteRepository(db)
    repo.upsert_sensor({"sensor_id": "s1"})
    config = _config(tmp_path / "feed.json")
    peers = [f"203.0.113.{n}" for n in (1, 2, 3)]
    rows = [
        dict(row, destination_ip=ip, domain="updates.example.test")
        for ip in peers
        for row in synthetic_flows()
    ]
    body = payload(flows=rows)
    analysis = body["analysis"]
    assert isinstance(analysis, dict)
    analysis["c2_policy_version"] = policy
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        created = client.post(JOBS, json=body)
        assert created.status_code == 201 and created.json()["candidate_count"] == 3
        key = created.json()["id"]
        original = {row["candidate_ip"]: row for row in repo.get_candidates(key)}
        path = f"{JOBS}/{key}/discovery-queue"
        for manual in (manual_first, not manual_first):
            if manual:
                edit = client.patch(
                    f"/api/v1/candidates/{original[peers[1]]['id']}",
                    json={"exclude_reason": "manual"},
                )
                assert edit.status_code == 200
            else:
                entry = client.post(
                    "/api/v1/allowlist",
                    json={"type": "IP", "value": peers[0], "description": "retrospective"},
                )
                assert entry.status_code == 201
        saved = repo.get_job(key)
        assert saved is not None and saved["candidate_count"] == (1 if manual_first else 2)
        assert saved["candidate_selection"]["selected_count"] == 3
        retained = repo.get_candidates(key)
        assert len(retained) == 3 and original[peers[2]] in retained
        assert client.get(path).status_code == 404
        result = client.post(path)
        assert result.status_code == 200, result.text
        page = result.json()
        assert page["excluded_peers"] == 2 and page["observation_count"] == len(synthetic_flows())
        assert all(arm["selected"] == peers[2:] for arm in page["arms"])
        (item,) = page["items"]
        assert item["peer"] == peers[2] and item["rule_score"] == original[peers[2]]["score"]
        assert repo.get_job(key) == saved and repo.get_candidates(key) == retained
    with TestClient(
        create_app(_settings(api_auth_required=True), SQLiteRepository(db)), headers=HEADERS
    ) as reopened:
        assert reopened.get(path).content == reopened.post(path).content == result.content


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_certificate_exception_keeps_other_rows_on_the_same_peer(
    tmp_path: Path, policy: str
) -> None:
    excluded = "Ab12" * 16
    repo = SQLiteRepository(tmp_path / "cert.sqlite")
    repo.upsert_sensor({"sensor_id": "s1"})
    config = _config(tmp_path / "feed.json", kind="CERT_SHA256", value=excluded.lower())
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        exception = client.post(
            "/api/v1/allowlist",
            json={"type": "CERT_FINGERPRINT", "value": excluded, "description": "test exception"},
        )
        assert exception.status_code == 201 and exception.json()["value"] == excluded.lower()
        body = _data(3)
        body["analysis"]["c2_policy_version"] = policy
        body["capture"]["directions"] = ["INBOUND"]
        for row, (peer, cert) in zip(
            body["flow_records"],
            [(1, excluded), (2, excluded.upper()), (2, "cd34" * 16)],
            strict=True,
        ):
            row.update(
                direction="INBOUND",
                source_ip=f"203.0.113.{peer}",
                source_port=443,
                destination_ip="10.0.0.1",
                destination_port=41000,
                certificate_fingerprint=cert,
            )
        created = client.post(JOBS, json=body)
        assert created.status_code == 201 and created.json()["status"] == "COMPLETED"
        key = created.json()["id"]
        original = repo.get_job(key)
        assert original is not None and original["flow_count"] == 3
        path = f"{JOBS}/{key}/discovery-queue"
        result = client.post(path)
        assert result.status_code == 200, result.text
        review = result.json()
        assert review["snapshot"]["state"] == "READY"
        assert review["observation_count"] == 1 and review["excluded_peers"] == 1
        assert review["total"] == 0 and review["items"] == []
        assert client.get(path).content == result.content and repo.get_job(key) == original


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_selected_inline_cut_replays_published_rows_after_reopen(
    tmp_path: Path, policy: str
) -> None:
    db = tmp_path / "cut.sqlite"
    repo = SQLiteRepository(db)
    repo.upsert_sensor({"sensor_id": "s1"})
    config = _config(tmp_path / "feed.json")
    body = _data(4)
    body["analysis"]["c2_policy_version"] = policy
    body["capture"]["max_packets"] = 2
    rows = body["flow_records"]
    rows[0]["destination_port"] = 80
    rows[2]["packet_count"] = 2
    rows[2]["total_bytes"] = 120
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        parent = client.post(JOBS, json=body)
        assert parent.status_code == 201 and parent.json()["status"] == "COMPLETED"
        root = parent.json()["id"]
        original = repo.get_job(root)
        assert original is not None and len(original["flow_records"]) == 4
        assert original["packet_count"] == 2
        # Removing the first row moves the cap into an aggregate. Its domain
        # must disappear, and the final unanalysed row must not become a hit.
        selection = {"exclude_filters": [{"destination_port": 80}]}
        child = client.post(
            f"{JOBS}/{root}/reanalyze",
            json={"idempotency_key": "cut-subset", "traffic_selection": selection},
        )
        assert child.status_code == 201 and child.json()["status"] == "COMPLETED"
        key = child.json()["id"]
        saved = repo.get_job(key)
        assert saved is not None and saved["packet_count"] == saved["flow_count"] == 2
        assert saved["traffic_selection"]["source_packet_count"] == 5
        assert saved["traffic_selection"]["selected_packet_count"] == 4
        assert saved["flow_records"][1]["domain"] == "Updates.Example.Test."
        path = f"{JOBS}/{key}/discovery-queue"
        result = client.post(path)
        assert result.status_code == 200, result.text
        review = result.json()
        assert review["observation_count"] == 2 and "SOURCE_PARTIAL" in review["warnings"]
        assert [item["peer"] for item in review["items"]] == ["203.0.113.2"]
        assert repo.get_job(root) == original and repo.get_job(key) == saved
    with TestClient(
        create_app(_settings(api_auth_required=True), SQLiteRepository(db)), headers=HEADERS
    ) as reopened:
        assert reopened.get(path).content == result.content == reopened.post(path).content


def test_review_lineage_budget_through_reanalysis_api() -> None:
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    config = _settings(api_auth_required=True, ai_analysis_enabled=False)
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        job = _create(client, 1)
        for depth in range(2, 18):
            result = client.post(job + "/reanalyze", json={"idempotency_key": f"depth-{depth}"})
            assert result.status_code == 201
            child = result.json()
            assert child["status"] == "COMPLETED"
            assert child["parent_job_id"] == job.rsplit("/", 1)[1]
            job = f"{JOBS}/{child['id']}"
            if depth == 16:
                allowed = job + "/discovery-queue"
                saved = client.post(allowed)
                assert saved.status_code == 200 and saved.content == client.get(allowed).content
        path = job + "/discovery-queue"
        before = deepcopy((repo.jobs, repo.candidates, repo.ai_runs, repo._manual_reviews))
        refused = [client.post(path), client.get(path)]
        assert before == (repo.jobs, repo.candidates, repo.ai_runs, repo._manual_reviews)
        for response in refused:
            assert response.status_code == 413
            assert response.json()["error"]["code"] == "REVIEW_LIMIT"


def test_review_error_schema_matches_the_application_not_fastapi_defaults() -> None:
    app = create_app(_settings(api_auth_required=True), MemoryRepository())
    schema = app.openapi()
    endpoint = JOBS + "/{job_id}/discovery-queue"
    operations = schema["paths"][endpoint]
    components = schema["components"]["schemas"]
    with TestClient(app, headers=HEADERS) as client:
        for method, query, code in (
            ("get", "?page=14", "VALIDATION_ERROR"),
            ("get", "?page=1&page=2", "REVIEW_REQUEST"),
            ("post", "?page=1", "REVIEW_REQUEST"),
            ("get", "", "REVIEW_NOT_FOUND"),
            ("post", "", "REVIEW_NOT_FOUND"),
        ):
            response = client.request(method, endpoint.format(job_id="example") + query)
            assert response.status_code == (422 if query else 404)
            body = response.json()
            assert body["error"]["code"] == code
            assert body["error"]["request_id"] == response.headers["x-request-id"]
            responses = operations[method]["responses"]
            spec = responses.get(str(response.status_code)) or responses["4XX"]
            ref = spec["content"]["application/json"]["schema"]["$ref"]
            envelope = components[ref.rsplit("/", 1)[1]]
            assert envelope.get("required") == list(body) == ["error"]
            detail = components[envelope["properties"]["error"]["$ref"].rsplit("/", 1)[1]]
            assert set(detail["required"]) == {"code", "message"}
            assert body["error"].keys() <= detail["properties"].keys()
            assert responses["503"]["content"] == spec["content"]


def test_manual_request_cannot_choose_policy_feed_or_supply_traffic(tmp_path: Path) -> None:
    feed = tmp_path / "feed.json"
    config = _config(feed)
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    with TestClient(create_app(config, repo), headers=HEADERS) as client:
        path = _create(client, 1) + "/discovery-queue"
        for bad in (
            client.post(path, params={"snapshot": "untrusted"}),
            client.post(path, json={"traffic": []}),
            client.get(path + "?page=1&page=2"),
            client.get(path + "?include_raw=true"),
        ):
            assert bad.status_code == 422 and "untrusted" not in bad.text
        assert client.get(path).status_code == 404
        approved = feed.read_bytes()
        feed.write_bytes(approved + b" ")
        refused = client.post(path)
        assert refused.status_code == 503 and str(feed) not in refused.text
        assert client.get(path).status_code == 404
        feed.write_bytes(approved)
        first = client.post(path)
        assert first.status_code == 200 and first.json()["total"] == 1
        feed.write_bytes(b"unusable")
        assert client.post(path).content == first.content == client.get(path).content
