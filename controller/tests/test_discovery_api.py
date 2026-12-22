from hashlib import sha256
from typing import Any

import pytest
from fastapi.testclient import TestClient

from c2hunter_controller.app import create_app
from c2hunter_controller.auth_policy import lookup_rule
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.security import Role, required_role

URL = "/api/v1/analysis-jobs/example/discovery-queue"


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_manual_review_is_analyst_only(method: str) -> None:
    rule = lookup_rule(method, URL)
    assert rule is not None
    assert (rule.minimum_role, rule.access, rule.external_read) == (
        Role.ANALYST,
        "principal",
        False,
    )
    assert required_role(method, URL) == Role.ANALYST


def _settings(**options: Any) -> Settings:
    return Settings(
        environment="test",
        account_auth_enabled=False,
        viewer_token_sha256=sha256(b"test-reader").hexdigest(),
        analyst_token_sha256=sha256(b"test-analyst").hexdigest(),
        **options,
    )


def test_discovery_refuses_unauthenticated_development_and_rate_limits_creation() -> None:
    with TestClient(create_app(_settings(api_auth_required=False), MemoryRepository())) as client:
        for method in ("GET", "POST"):
            assert client.request(method, URL).status_code == 403
    config = _settings(api_auth_required=True, analysis_job_rate_limit=1)
    with TestClient(create_app(config, MemoryRepository())) as client:
        for method in ("GET", "POST"):
            assert client.request(method, URL).status_code == 401
            reader = client.request(method, URL, headers={"Authorization": "Bearer test-reader"})
            assert reader.status_code == 403
        client.headers["Authorization"] = "Bearer test-analyst"
        assert client.post(URL).status_code == 404
        assert client.post(URL).status_code == 429
        assert client.get(URL).status_code == 404
