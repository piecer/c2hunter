from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


def signature(identifier: str, *, enabled: bool, created_at: str) -> dict[str, Any]:
    return {
        "id": identifier,
        "name": identifier,
        "description": "",
        "enabled": enabled,
        "version": 1,
        "created_at": created_at,
    }


def test_payload_signature_list_filters_sorts_and_paginates() -> None:
    repository = MemoryRepository()
    repository.save_payload_signature(signature("older", enabled=True, created_at="2026-01-01"))
    repository.save_payload_signature(signature("newer", enabled=True, created_at="2026-01-02"))
    repository.save_payload_signature(signature("disabled", enabled=False, created_at="2026-01-03"))
    client = TestClient(create_app(Settings(environment="test"), repository))

    response = client.get(
        "/api/v1/payload-signatures",
        params={"enabled": True, "page": 1, "page_size": 1},
    )

    assert response.status_code == 200
    assert response.json() == {
        "items": [signature("newer", enabled=True, created_at="2026-01-02")],
        "page": 1,
        "page_size": 1,
        "total": 2,
    }


def test_payload_signature_update_and_delete_not_found_contracts() -> None:
    repository = MemoryRepository()
    repository.save_payload_signature(signature("signature", enabled=True, created_at="2026-01-01"))
    client = TestClient(create_app(Settings(environment="test"), repository))

    updated = client.patch("/api/v1/payload-signatures/signature", json={"name": "renamed"})
    missing_update = client.patch("/api/v1/payload-signatures/missing", json={"enabled": False})
    missing_delete = client.delete("/api/v1/payload-signatures/missing")
    deleted = client.delete("/api/v1/payload-signatures/signature")

    assert updated.status_code == 200
    assert updated.json()["version"] == 2
    assert missing_update.status_code == 404
    assert missing_update.json()["error"]["code"] == "SIGNATURE_NOT_FOUND"
    assert missing_delete.status_code == 404
    assert deleted.json() == {"deleted": True, "signature_id": "signature"}


class ConcurrentDeleteRepository(MemoryRepository):
    def delete_payload_signature(self, signature_id: str) -> bool:
        self.payload_signatures.pop(signature_id, None)
        return False


def test_payload_signature_delete_handles_concurrent_removal() -> None:
    repository = ConcurrentDeleteRepository()
    repository.save_payload_signature(signature("signature", enabled=True, created_at="2026-01-01"))
    client = TestClient(create_app(Settings(environment="test"), repository))

    response = client.delete("/api/v1/payload-signatures/signature")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "SIGNATURE_NOT_FOUND"


_WEIGHTS = {
    "exact_match_weight": 0.625,
    "payload_only_weight": 0.4,
    "simhash_weight": 0.0,
    "prefix_only_weight": 1,
}


def test_signature_weights_round_trip_and_legacy_patch(tmp_path: Path) -> None:
    path = tmp_path / "policy.sqlite"
    repo = SQLiteRepository(path)
    base = signature("saved", enabled=True, created_at="2026-01-01")
    repo.save_payload_signature(base)
    client = TestClient(create_app(Settings(environment="test"), repo))
    url = "/api/v1/payload-signatures/saved"
    try:
        assert client.patch(url, json={"name": "renamed"}).json() == {
            **base,
            "name": "renamed",
            "version": 2,
        }
        response = client.patch(url, json=_WEIGHTS)
        assert response.status_code == 200, response.text
        assert response.json() == {**base, **_WEIGHTS, "name": "renamed", "version": 3}
        changed = client.patch(url, json={"simhash_weight": 0.25})
        assert changed.json() == {**response.json(), "simhash_weight": 0.25, "version": 4}
    finally:
        repo.close()
    reopened = SQLiteRepository(path)
    try:
        assert reopened.get_payload_signature("saved") == changed.json()
    finally:
        reopened.close()


@pytest.mark.parametrize("key", _WEIGHTS)
def test_signature_weights_reject_invalid_types_and_ranges_without_mutation(key: str) -> None:
    repo = MemoryRepository()
    original = signature("saved", enabled=True, created_at="2026-01-01")
    repo.save_payload_signature(original)
    client = TestClient(create_app(Settings(environment="test"), repo))
    for bad in (None, "0.2", False, True, -0.01, 1.01, [], {}):
        response = client.patch(
            "/api/v1/payload-signatures/saved", json={"enabled": False, key: bad}
        )
        assert response.status_code == 422
        assert repo.get_payload_signature("saved") == original
    schema = client.get("/openapi.json").json()["components"]["schemas"]["PayloadSignatureUpdate"]
    weight = schema["properties"][key]
    assert weight["type"] == "number" and weight["minimum"] == 0 and weight["maximum"] == 1
    assert key not in schema.get("required", ()) and "default" not in weight
