"""Session policy is a named-admin operation, not a bearer-token setting."""

import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_account_auth_http import ORIGIN, PASSWORD, configured_app, login

from c2hunter_controller.app import create_app
from c2hunter_controller.auth_policy import lookup_rule
from c2hunter_controller.config import Settings
from c2hunter_controller.security import Role

POLICY = "/api/v1/admin/session-policy"


@pytest.mark.parametrize("method", ["GET", "PUT"])
def test_session_policy_catalog_requires_named_admin(method):
    rule = lookup_rule(method, POLICY)
    assert rule is not None
    assert rule.access == "session"
    assert rule.minimum_role == Role.ADMIN
    assert not rule.forced_change


def test_admin_can_read_default_session_policy(tmp_path: Path):
    app, _ = configured_app(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        login(client)
        response = client.get(POLICY)
        assert response.status_code == 200, response.text
        assert response.json() == {
            "revision": 1,
            "idle_timeout_seconds": 1800,
            "absolute_timeout_seconds": 43200,
            "source": "bootstrap",
            "applies_to": "new_sessions",
        }
        assert response.headers["cache-control"] == "no-store"


def test_save_policy_conflict_and_issued_cookie(tmp_path: Path):
    app, _ = configured_app(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        first = login(client)
        assert "Max-Age=43200" in first.headers["set-cookie"]
        body = {
            "expected_revision": 1,
            "idle_timeout_seconds": 7200,
            "absolute_timeout_seconds": 86400,
        }
        updated = client.put(POLICY, json=body)
        assert updated.status_code == 200, updated.text
        assert updated.json() == {
            "revision": 2,
            "idle_timeout_seconds": 7200,
            "absolute_timeout_seconds": 86400,
            "source": "saved",
            "applies_to": "new_sessions",
        }
        old = client.get("/api/v1/auth/me").json()["session_timeouts"]
        assert old["idle_timeout_seconds"] == 1800
        assert old["absolute_timeout_seconds"] == 43200
        conflict = client.put(POLICY, json=body)
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "SESSION_POLICY_CONFLICT"
        assert client.get(POLICY).json() == updated.json()
        fresh = login(client)
        assert "Max-Age=86400" in fresh.headers["set-cookie"]
        for attribute in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
            assert attribute in fresh.headers["set-cookie"]
        current = client.get("/api/v1/auth/me").json()["session_timeouts"]
        assert current["idle_timeout_seconds"] == 7200
        assert current["absolute_timeout_seconds"] == 86400
        assert set(current) == {
            "idle_timeout_seconds",
            "absolute_timeout_seconds",
            "idle_expires_at",
            "expires_at",
        }


@pytest.mark.parametrize(
    "override",
    [
        {"expected_revision": True},
        {"expected_revision": 0},
        {"idle_timeout_seconds": True},
        {"idle_timeout_seconds": "7200"},
        {"idle_timeout_seconds": 7200.0},
        {"idle_timeout_seconds": 0},
        {"absolute_timeout_seconds": 172801},
        {"absolute_timeout_seconds": 3600},
        {"unknown": 1},
    ],
)
def test_policy_write_rejects_invalid_body_without_change(tmp_path: Path, override):
    app, _ = configured_app(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        login(client)
        before = client.get(POLICY).json()
        body = {
            "expected_revision": 1,
            "idle_timeout_seconds": 7200,
            "absolute_timeout_seconds": 86400,
            **override,
        }
        response = client.put(POLICY, json=body)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "VALIDATION_ERROR"
        assert client.get(POLICY).json() == before


@pytest.mark.parametrize("role", ["VIEWER", "ANALYST", "ADMIN"])
def test_non_admin_and_forced_change_sessions_denied(tmp_path: Path, role):
    app, store = configured_app(tmp_path)
    admin = store.login("admin", PASSWORD)
    store.create_user(admin.token, "other", PASSWORD, Role[role])
    with TestClient(app, base_url=ORIGIN) as client:
        login(client, "other")
        code = "PASSWORD_CHANGE_REQUIRED" if role == "ADMIN" else "INSUFFICIENT_ROLE"
        assert client.get(POLICY).json()["error"]["code"] == code
        assert client.put(POLICY, json={}).status_code == 403
        if role != "ADMIN":
            assert (
                client.post(
                    "/api/v1/auth/password",
                    json={
                        "current_password": PASSWORD,
                        "new_password": "another strong test password",
                    },
                ).status_code
                == 204
            )
            login(client, "other", "another strong test password")
            assert client.get(POLICY).status_code == 403
            assert client.put(POLICY, json={}).status_code == 403
    assert store.get_session_policy(admin.token)["revision"] == 1


def test_policy_requires_named_session_not_static_admin(tmp_path: Path):
    _, store = configured_app(tmp_path)
    app = create_app(
        Settings(
            environment="test",
            account_auth_enabled=True,
            api_auth_required=True,
            auth_public_origin=ORIGIN,
            admin_token_sha256=hashlib.sha256(b"test-service").hexdigest(),
        ),
        auth_store=store,
    )
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get(POLICY).status_code == 401
        assert client.put(POLICY, json={}).status_code == 401
        client.headers["authorization"] = "Bearer test-service"
        assert client.get(POLICY).status_code == 403
        assert client.put(POLICY, json={}).status_code == 403


@pytest.mark.parametrize(
    "headers,code",
    [
        ({"origin": "https://attacker.example"}, "ORIGIN_INVALID"),
        ({"host": "attacker.example"}, "ORIGIN_INVALID"),
        ({"x-csrf-token": "invalid"}, "CSRF_INVALID"),
    ],
)
def test_policy_write_retains_browser_guards(tmp_path: Path, headers, code):
    app, _ = configured_app(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        login(client)
        response = client.put(
            POLICY,
            headers=headers,
            json={
                "expected_revision": 1,
                "idle_timeout_seconds": 7200,
                "absolute_timeout_seconds": 86400,
            },
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == code
        assert client.get(POLICY).json()["revision"] == 1
