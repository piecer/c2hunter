"""Controller wire contract captured before router extraction at 0855558."""

import hashlib
import json
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from test_account_auth_http import ORIGIN, configured_app, login
from test_operational_sensor_api import register, sensor_payload

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository

OPENAPI = Path(__file__).with_name("fixtures") / "controller_openapi.json"
DOCUMENTATION = {
    (method, path)
    for path in ("/docs", "/docs/oauth2-redirect", "/openapi.json", "/redoc")
    for method in ("GET", "HEAD")
}
HIDDEN_OPERATIONS: set[tuple[str, str]] = set()


def _assert_openapi(app):
    # Compare JSON, not Python equality (e.g. false must not match a default of 0).
    actual = json.dumps(app.openapi(), ensure_ascii=False, sort_keys=True, indent=2)
    assert (actual + "\n").split("\n") == OPENAPI.read_text(encoding="utf-8").split("\n")


def test_controller_openapi_matches_reviewed_snapshot():
    _assert_openapi(create_app(Settings(environment="test"), MemoryRepository()))


def test_snapshot_rejects_response_status_drift():
    app = create_app(Settings(environment="test"), MemoryRepository())
    responses = app.openapi()["paths"]["/api/v1/allowlist"]["post"]["responses"]
    responses["202"] = responses.pop("201")
    with pytest.raises(AssertionError, match="202"):
        _assert_openapi(app)


def _assert_inventory(app, expected):
    # FastAPI may keep inclusions as branches. Count effective registrations, not
    # OpenAPI keys: two handlers can publish the same method and path.
    visible = Counter()
    hidden = Counter()
    for route in iter_route_contexts(app.routes):
        assert route.methods and route.path, f"Unexpected non-HTTP registration: {route}"
        inventory = visible if route.include_in_schema else hidden
        inventory.update((method, route.path) for method in route.methods)
    assert visible == Counter(expected)
    assert hidden == Counter(DOCUMENTATION | HIDDEN_OPERATIONS)


def test_effective_route_inventory():
    app = create_app(Settings(environment="test"), MemoryRepository())
    paths = json.loads(OPENAPI.read_text(encoding="utf-8"))["paths"]
    expected = {(method.upper(), path) for path, item in paths.items() for method in item}
    _assert_inventory(app, expected)


@pytest.mark.parametrize("duplicate", [True, False], ids=["duplicate", "hidden"])
def test_inventory_rejects_unreported_nested_routes(duplicate):
    app = FastAPI()
    leaf = APIRouter()
    leaf.get("/health")(lambda: {"status": "ok"})
    parent = APIRouter()
    parent.include_router(leaf, prefix="/v1")
    app.include_router(parent, prefix="/api")
    expected = {("GET", "/api/v1/health")}
    _assert_inventory(app, expected)
    if duplicate:
        app.include_router(parent, prefix="/api")
    else:
        app.include_router(parent, prefix="/extra", include_in_schema=False)
    with pytest.raises(AssertionError, match="/v1/health"):
        _assert_inventory(app, expected)


def _assert_health(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_shadowing_can_change_dispatch_without_changing_schema_or_inventory():
    static = APIRouter()
    static.get("/health")(lambda: {"status": "ok"})
    dynamic = APIRouter()
    dynamic.get("/{name}")(lambda name: {"fallback": name})

    def build(first, second):
        app = FastAPI()
        app.include_router(first, prefix="/api/v1")
        app.include_router(second, prefix="/api/v1")
        _assert_inventory(app, {("GET", "/api/v1/health"), ("GET", "/api/v1/{name}")})
        return app

    good = build(static, dynamic)
    shadowed = build(dynamic, static)
    assert good.openapi() == shadowed.openapi()
    with TestClient(good) as client:
        _assert_health(client)
    with TestClient(shadowed) as client, pytest.raises(AssertionError, match="fallback"):
        _assert_health(client)


def _request_id(response):
    headers = response.headers
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert (
        headers["content-security-policy"]
        == "frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    )
    return str(UUID(headers["x-request-id"]))


def _assert_api_error(response, status, code, message):
    assert response.status_code == status
    assert response.headers["content-type"] == "application/json"
    assert response.json() == {
        "error": {
            "code": code,
            "message": message,
            "details": None,
            "request_id": _request_id(response),
        }
    }


def test_browser_write_denial_and_success_are_correlated_with_durable_audit(tmp_path):
    app, _ = configured_app(tmp_path)
    path = "/api/v1/allowlist"
    payload = {"type": "IP", "value": "192.0.2.1", "description": "fixture"}
    with TestClient(app, base_url=ORIGIN) as client:
        user_id = login(client).json()["user"]["id"]
        denied = client.post(path, json=payload, headers={"x-csrf-token": "wrong"})
        assert denied.status_code == 403
        assert denied.json() == {
            "error": {"code": "CSRF_INVALID", "message": "CSRF_INVALID"},
            "request_id": _request_id(denied),
        }
        assert client.get(path).json()["items"] == []
        created = client.post(path, json=payload)
        assert created.status_code == 201
        entry = created.json()
        assert datetime.fromisoformat(entry["created_at"]).tzinfo == UTC
        assert entry == {
            **payload,
            "enabled": True,
            "expires_at": None,
            "id": str(UUID(entry["id"])),
            "created_at": entry["created_at"],
        }
        assert client.get(path).json() == {"items": [entry], "page": 1, "page_size": 50, "total": 1}
        audit = client.get("/api/v1/admin/audit", params={"target": path})
        assert audit.status_code == 200
        events = audit.json()["items"]
        assert all(event["actor_id"] == user_id and event["target"] == path for event in events)
        assert [
            (event["request_id"], event["action"], event["outcome"], event["status"])
            for event in reversed(events)
        ] == [
            (_request_id(denied), "access.denied", "denied", 403),
            (_request_id(created), "http.operation", "started", None),
            (_request_id(created), "http.operation", "succeeded", 201),
        ]
        deleted = client.delete(f"{path}/{entry['id']}")
        assert (deleted.status_code, deleted.content) == (204, b"")


def test_public_health_and_sensor_registration_do_not_grant_human_read_access(tmp_path):
    app, _ = configured_app(tmp_path)
    path = "/api/v1/sensors/register"
    with TestClient(app, base_url=ORIGIN) as client:
        _assert_health(client)
        _assert_api_error(
            client.post(path, json=sensor_payload("register")),
            401,
            "SENSOR_TOKEN_REQUIRED",
            "X-Sensor-Token 헤더가 필요합니다",
        )
        # The same URL must dispatch to POST /register and GET /{sensor_id}.
        registered, token = register(client, sensor_payload("register"))
        assert registered.status_code == 201
        assert registered.json()["sensor_id"] == "register"
        denied = client.get(path, headers={"X-Sensor-Token": token})
        assert denied.status_code == 401
        assert denied.json() == {
            "error": {"code": "AUTH_REQUIRED", "message": "AUTH_REQUIRED"},
            "request_id": _request_id(denied),
        }
        login(client)
        detail = client.get(path)
        assert detail.status_code == 200
        assert detail.json() == registered.json()


def test_legacy_bearer_roles_and_included_source_preview_dispatch():
    settings = Settings(
        environment="test",
        account_auth_enabled=False,
        api_auth_required=True,
        viewer_token_sha256=hashlib.sha256(b"reader").hexdigest(),
        analyst_token_sha256=hashlib.sha256(b"analyst").hexdigest(),
    )
    with TestClient(create_app(settings, MemoryRepository())) as client:
        _assert_health(client)
        path = "/api/v1/allowlist"
        _assert_api_error(
            client.get(path), 401, "AUTH_TOKEN_REQUIRED", "Bearer 인증 토큰이 필요합니다"
        )
        client.headers["authorization"] = "Bearer reader"
        assert client.get(path).json() == {"items": [], "page": 1, "page_size": 50, "total": 0}
        _assert_api_error(
            client.post(path, json={}), 403, "INSUFFICIENT_ROLE", "ANALYST 역할이 필요합니다"
        )
        client.headers["authorization"] = "Bearer analyst"
        # POST must reach the static preview handler; GET treats the suffix as a run ID.
        preview = "/api/v1/analysis-jobs/fixture/ai-investigations/source-preview"
        _assert_api_error(
            client.post(preview, json={}), 422, "INVALID_REQUEST", "Invalid investigation request"
        )
        _assert_api_error(client.get(preview), 404, "NOT_FOUND", "Investigation resource not found")


def test_download_stream_finishes_with_exact_bytes_headers_and_closed_spool(monkeypatch):
    repo = MemoryRepository()
    app = create_app(Settings(environment="test"), repo)
    content = b"x" * (1024 * 1024) + b"last chunk"
    spools = []
    open_spool = tempfile.SpooledTemporaryFile

    def observe_spool(*args, **kwargs):
        spool = open_spool(*args, **kwargs)
        spools.append(spool)  # Retain it so GC cannot stand in for explicit close.
        return spool

    with TestClient(app) as client:
        repo.save_job({"id": "job", "status": "COMPLETED"})
        repo.save_export({"id": "sample", "job_id": "job", "status": "COMPLETED"}, content)
        monkeypatch.setattr(tempfile, "SpooledTemporaryFile", observe_spool)
        with client.stream("GET", "/api/v1/pcap-exports/sample/download") as response:
            assert response.status_code == 200
            assert response.headers["content-type"] == "application/vnd.tcpdump.pcap"
            assert response.headers["content-length"] == str(len(content))
            assert (
                response.headers["content-disposition"]
                == 'attachment; filename="c2hunter-sample.pcap"'
            )
            _request_id(response)
            assert b"".join(response.iter_bytes()) == content
        assert response.is_closed
        assert len(spools) == 1 and spools[0].closed
