"""Synthetic flow evidence at the HTTP boundary; no production account data."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.auth_models import AuthSession, SafeUser
from c2hunter_controller.config import Settings
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.job_flows_api import job_flows_router
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.security import Principal, Role

BASE = "/api/v1/analysis-jobs/review"
OBSERVED = "2026-01-01T01:00:00.123456789Z"
FLOW = {
    "sensor_id": "lab",
    "timestamp": OBSERVED,
    "source_ip": "10.0.0.1",
    "destination_ip": "192.0.2.1",
    "destination_port": 443,
    "direction": "OUTBOUND",
    "protocol": "TCP",
    "payload_hash": "a" * 64,
    "packet_count": 1,
    "total_bytes": 128,
}
KEY = flow_id("review", FLOW)
BODY = {"flow_id": KEY, "confidence": "CONFIRMED", "note": "reviewed local evidence"}


def seed(repo: MemoryRepository | SQLiteRepository) -> None:
    repo.create_job(
        {
            "id": "review",
            "dataset_id": "captured",
            "idempotency_key": "feedback-test",
            "name": "Inspection",
            "internal_networks": ["10.0.0.0/8"],
            "sensor_ids": ["lab"],
            "created_at": "2026-01-02T00:00:00Z",
            "status": "COMPLETED",
            "analysis": {"module": "c2"},
            "flow_records": [FLOW.copy()],
        }
    )


def client_for(
    repo: MemoryRepository | SQLiteRepository, *, named: bool = True, role: Role = Role.ANALYST
) -> TestClient:
    # Exercise the route with the same principal and safe actor projections as the middleware.
    def identify(request: Request) -> None:
        if named:
            user = SafeUser("reviewer-1", "reviewer", role, True, False)
            session = AuthSession(user, "unused", 0, 0, 1)
            request.state.auth_session = session
            request.state.principal = Principal(session.identity_scope, role)
        else:
            request.state.principal = Principal("static-analyst", role)

    times = iter(datetime(2026, 1, 3, tzinfo=UTC) + timedelta(seconds=i) for i in range(100))
    app = FastAPI(dependencies=[Depends(identify)])

    @app.exception_handler(ApiError)
    async def failure(request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse({"code": exc.code}, status_code=exc.status)

    app.include_router(
        job_flows_router(
            repo, Settings(environment="test"), timestamp=lambda: next(times).isoformat()
        )
    )
    return TestClient(app)


def test_unknown_is_an_explicit_decision_not_missing_benign_or_approved() -> None:
    repo = MemoryRepository()
    seed(repo)
    with client_for(repo) as client:
        assert client.get(f"{BASE}/flows").json()["items"][0]["current_label"] is None
        for verdict in ["BENIGN", "C2", "UNKNOWN"]:
            response = client.post(f"{BASE}/flow-labels", json={**BODY, "verdict": verdict})
            assert response.status_code == 201
            label = response.json()["label"]
            row = client.get(f"{BASE}/flows").json()["items"][0]
            assert row["current_label"] == label
            assert label["verdict"] == verdict
            assert label["created_by"] == "user:reviewer-1"
            assert label["review_source"] == "ACCOUNT"
            assert label["dataset_id"] == "captured" and label["job_id"] == "review"
            assert label["flow_id"] == KEY and label["flow_snapshot"]["timestamp"] == OBSERVED
            assert label["note"] == BODY["note"] and label["created_at"]
            assert "development_sample" not in label and response.json()["signature"] is None
        assert len(repo.list_flow_labels("review")) == 3


def test_approval_versions_survive_reopen_without_enabling_an_operational_signature(
    tmp_path: Path,
) -> None:
    path = tmp_path / "reviews.sqlite"
    repo = SQLiteRepository(path)
    try:
        seed(repo)
        with client_for(repo) as client:
            versions = []
            for verdict, choice in [("C2", "LABEL_AND_SIGNATURE"), ("BENIGN", "LABEL")]:
                body = {**BODY, "verdict": verdict, "development_review": choice}
                saved = client.post(f"{BASE}/flow-labels", json=body)
                assert saved.status_code == 201
                assert saved.json()["signature"] is None
                label = saved.json()["label"]
                sample = label["development_sample"]
                assert sample["schema"] == "flow-feedback-v1"
                assert sample["split"] == "DEVELOPMENT"
                assert sample["approval"] == choice
                assert len(sample["revision"]) == 64
                if verdict == "C2":
                    assert sample["signature"] == {
                        "version": 1,
                        "protocol": "TCP",
                        "direction": "OUTBOUND",
                        "service_port": 443,
                        "payload_hash": FLOW["payload_hash"],
                    }
                else:
                    assert sample["signature"] is None
                versions.append(label)
            assert (
                versions[0]["development_sample"]["revision"]
                != versions[1]["development_sample"]["revision"]
            )
            original = {**BODY, "verdict": "UNKNOWN"}
            assert client.post(f"{BASE}/flow-labels", json=original).status_code == 201
    finally:
        repo.connection.close()
    reopened = SQLiteRepository(path)
    try:
        assert not reopened.list_payload_signatures()
        assert len(reopened.list_flow_labels("review")) == 3
        with client_for(reopened) as client:
            for page, expected in enumerate(versions, 1):
                response = client.get(
                    f"{BASE}/flow-labels?development_only=true&page_size=1&page={page}"
                )
                assert response.json() == {
                    "page": page,
                    "page_size": 1,
                    "total": 2,
                    "items": [expected],
                }
    finally:
        reopened.connection.close()


def test_development_approval_is_not_an_implicit_rule_or_an_automatic_truth_label() -> None:
    repo = MemoryRepository()
    seed(repo)
    approved = {**BODY, "verdict": "C2", "development_review": "LABEL"}
    for named, role in [(False, Role.ANALYST), (True, Role.VIEWER)]:
        with client_for(repo, named=named, role=role) as client:
            assert client.post(f"{BASE}/flow-labels", json=approved).status_code == 403
    with client_for(repo) as client:
        for edit in [
            {"created_by": "author"},
            {"review_source": "ACCOUNT"},
            {"verdict": "LIKELY_C2"},
            {"verdict": "UNKNOWN"},
            {"verdict": "BENIGN", "development_review": "LABEL_AND_SIGNATURE"},
            {"confidence": "HIGH"},
            {"create_signature": True},
            {"note": "  "},
            {"development_review": True},
        ]:
            assert client.post(f"{BASE}/flow-labels", json={**approved, **edit}).status_code == 422
    assert not repo.list_payload_signatures() and not repo.list_flow_labels()


def test_history_preserves_explicit_unknown_without_clearing_a_benign_signature_hold() -> None:
    repo = MemoryRepository()
    seed(repo)
    with client_for(repo) as client:
        for verdict in ["BENIGN", "UNKNOWN"]:
            row = client.post(f"{BASE}/flow-labels", json={**BODY, "verdict": verdict})
            assert row.status_code == 201
        body = {**BODY, "verdict": "C2", "create_signature": True}
        assert client.post(f"{BASE}/flow-labels", json=body).status_code == 409
        assert not repo.list_payload_signatures()


def test_oversize_approval_is_refused_before_save_but_the_original_flow_is_preserved() -> None:
    repo = MemoryRepository()
    seed(repo)
    job = repo.get_job("review")
    assert job
    job["flow_records"][0]["domain"] = "x" * 50_000
    repo.save_job(job)
    with client_for(repo) as client:
        body = {**BODY, "verdict": "C2", "development_review": "LABEL"}
        reply = client.post(f"{BASE}/flow-labels", json=body)
        assert reply.status_code == 422 and reply.json()["code"] == "INVALID_REVIEW_SAMPLE"
        assert not repo.list_flow_labels("review")
        ordinary = client.post(f"{BASE}/flow-labels", json={**body, "development_review": "OFF"})
        assert ordinary.status_code == 201
        assert ordinary.json()["label"]["flow_snapshot"]["domain"] == "x" * 50_000


def test_changed_revision_does_not_look_like_a_valid_development_page() -> None:
    repo = MemoryRepository()
    seed(repo)
    with client_for(repo) as client:
        for verdict in ["BENIGN", "C2"]:
            body = {**BODY, "verdict": verdict, "development_review": "LABEL"}
            assert client.post(f"{BASE}/flow-labels", json=body).status_code == 201
        original, altered = repo.list_flow_labels()
        repo.save_flow_label({**altered, "note": "replaced"})
        url = f"{BASE}/flow-labels?development_only=true&page_size=1"
        assert client.get(url).status_code == 409
        repo.save_flow_label(altered)
        assert client.get(url).json()["items"] == [original]
