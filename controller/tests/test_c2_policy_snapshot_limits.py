"""The final service policy includes settings that are not part of the request."""

from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from test_analysis_job_api import payload, synthetic_flows
from test_analysis_jobs_router import JOBS, REANALYZE, Harness, parent
from test_c2_policy_admission import SERVICE, submit

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AllowlistCreate


def saved_rules():
    # Each description fits the public setting. Together they exceed the trace budget.
    entry = AllowlistCreate(
        type="DOMAIN_SUFFIX", value="allowed.test", description="private-" + "x" * 992
    ).model_dump(mode="json")
    return [{**entry, "id": str(i), "value": f"{i}.allowed.test"} for i in range(1024)]


def test_excessive_saved_settings_do_not_leave_an_inline_job_or_consume_its_key(monkeypatch):
    with closing(MemoryRepository()) as repo:
        repo.upsert_sensor({"sensor_id": "s1"})
        config = Settings(environment="test", candidate_auto_enrichment_limit=0)
        app = create_app(config, repo)
        with closing(TestClient(app, raise_server_exceptions=False)) as client:
            body = payload(flows=synthetic_flows(), key="policy-limits")
            body["analysis"].update(SERVICE)
            with monkeypatch.context() as patch:
                patch.setattr(repo, "list_allowlist", saved_rules)
                denied = client.post(JOBS, json=body)
                assert denied.status_code == 409
                assert repo.get_job_by_idempotency("policy-limits") is None
                assert denied.json()["error"]["code"] == "C2_POLICY_SNAPSHOT_INVALID"
                assert "private-" not in denied.text
            retry = client.post(JOBS, json=body)
            assert retry.status_code == 201 and retry.json()["status"] == "COMPLETED"
            app.state.wait_for_candidate_enrichment()


@pytest.mark.parametrize("method", ["ordinary", "staged", "binary"])
def test_budget_check_runs_after_freeze_but_before_reservation(method):
    h = Harness()
    h.calls.allowlist.return_value = saved_rules()
    denied = submit(h, method, SERVICE)
    assert denied.status_code == 409
    assert denied.json()["code"] == "C2_POLICY_SNAPSHOT_INVALID"
    assert h.repo.get_job_by_idempotency("x") is None
    h.calls.reserve.assert_not_called()
    h.calls.execute.assert_not_called()
    h.calls.worker.assert_not_called()
    h.calls.queue.assert_not_called()
    h.calls.allowlist.return_value = []
    created = submit(h, method, SERVICE)
    assert created.status_code == 201
    h.calls.allowlist.side_effect = AssertionError("exact replay must not read current settings")
    assert submit(h, method, SERVICE).json() == created.json()


def test_child_uses_current_settings_without_rejecting_a_legacy_parent():
    h = Harness()
    source = parent(h)
    h.calls.allowlist.return_value = saved_rules()
    assert submit(h, "ordinary", {}).status_code == 201
    h.calls.reset_mock()
    body = {"idempotency_key": "child", **SERVICE}
    denied = h.client.post(REANALYZE, json=body)
    assert denied.status_code == 409
    assert denied.json()["code"] == "C2_POLICY_SNAPSHOT_INVALID"
    h.calls.reserve.assert_not_called()
    assert h.repo.get_job_by_idempotency("child") is None
    assert h.repo.get_job(source["id"]) == source
    h.calls.allowlist.return_value = []
    assert h.client.post(REANALYZE, json=body).status_code == 201
