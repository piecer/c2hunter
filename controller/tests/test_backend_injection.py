"""Preparation stays local and readiness checks resolve each dependency at request time."""

from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from c2hunter_controller import operations_api
from c2hunter_controller.ai_investigation_store import InvestigationStoreError, _backend
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


def test_investigation_backend_is_nominal_and_preserves_subclasses():
    for cls, kind in [
        (MemoryRepository, "memory"),
        (SQLiteRepository, "sqlite"),
        (PostgresRepository, "postgres"),
    ]:

        class Custom(cls):
            pass

        assert _backend(object.__new__(Custom)) == kind
    with pytest.raises(InvestigationStoreError, match="UNSUPPORTED_REPOSITORY"):
        _backend(Mock(_repository_backend="postgres"))


def test_readiness_uses_injected_probe_on_every_request():
    probe = Mock(side_effect=[{"db": False, "queue": True}, {"db": True, "queue": True}])
    app = FastAPI()
    app.include_router(operations_api.operations_router(probe, CollectorRegistry()))
    assert probe.call_count == 0
    with TestClient(app) as client:
        for code, status, ready in [(503, "not_ready", False), (200, "ready", True)]:
            response = client.get("/api/v1/ready")
            assert response.status_code == code
            assert response.json() == {
                "status": status,
                "dependencies": {"db": ready, "queue": True},
            }
    assert probe.call_count == 2
