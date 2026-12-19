"""LIVE direction requests stay literal in the negotiated sensor assignment."""

from contextlib import closing

import pytest
from test_durable_pipeline import AGENT_HEADERS
from test_live_delivery_http import CONFIG, VERSION, Session

from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

LIVE_LABELS = ["INBOUND", "OUTBOUND", "BIDIRECTIONAL", "UNKNOWN"]


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
def test_live_direction_assignment_on_bidirectional_source(backend, tmp_path, monkeypatch):
    repo = MemoryRepository() if backend == "memory" else SQLiteRepository(tmp_path / "directions")
    with closing(repo):
        session = Session(repo, monkeypatch)
        with closing(session.client):
            selections = [LIVE_LABELS, ["INBOUND", "OUTBOUND"], [], *([d] for d in LIVE_LABELS)]
            expected = {session.job: ["OUTBOUND"]}
            for index, selected in enumerate(selections):
                job = session.create(
                    idempotency_key=f"direction-{index}", capture={"directions": selected}
                )
                saved = repo.get_job(job)
                assert saved is not None and saved["capture"]["directions"] == selected
                expected[job] = sorted(selected or LIVE_LABELS)

            response = session.client.get(
                CONFIG, headers={**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION}
            )
            assert response.status_code == 200, response.text
            config = response.json()
            assert config["capture_sources"][0]["direction"] == "BIDIRECTIONAL"
            assert {job["capture_id"] for job in config["capture_jobs"]} == set(expected)
            assert config["capture_scopes"] == {
                job: {"directions": labels, "protocols": ["ICMP", "TCP", "UDP", "UNKNOWN"]}
                for job, labels in expected.items()
            }
