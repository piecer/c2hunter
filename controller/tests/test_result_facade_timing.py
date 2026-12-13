"""Late application clock lookups for deliveries and LIVE snapshots."""

from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from test_analysis_job_api import payload
from test_result_publication import Delivery

from c2hunter_controller import app as assembly
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import build_job
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate

NOW = datetime(2099, 1, 1, tzinfo=UTC)


def test_live_deadline_resolves_parser_before_end_time_coercion(monkeypatch):
    repo = MemoryRepository()
    job = {
        "id": "live",
        "mode": "LIVE",
        "status": "CAPTURING",
        "transitions": [],
        "end_time": NOW.isoformat(),
    }
    repo.save_job(job)
    app = assembly.create_app(Settings(environment="test"), repo)
    clock = Mock(wraps=datetime)
    clock.now.return_value = NOW
    later = Mock()
    later.fromisoformat.return_value = NOW + timedelta(days=1)

    class EndTime(str):
        def __str__(self):
            monkeypatch.setattr(assembly, "datetime", later)
            return super().__str__()

    with TestClient(app):
        monkeypatch.setattr(assembly, "datetime", clock)
        live = {**job, "end_time": EndTime(job["end_time"])}
        monkeypatch.setattr(repo, "list_active_live_jobs", lambda: [live])
        assert app.state.process_due_live_jobs_once()
        assert assembly.datetime is later
        clock.fromisoformat.assert_called_once_with(job["end_time"])
        later.fromisoformat.assert_not_called()
        stored = repo.get_job_summary("live")
        assert stored and stored["status"] == "UPLOADING"


def test_live_snapshot_resolves_both_parsers_again_after_reload(monkeypatch):
    repo = MemoryRepository()
    queue = MemoryControllerQueue()
    job = build_job(AnalysisJobCreate.model_validate({**payload(), "mode": "LIVE"}))
    job["status"] = "UPLOADING"
    repo.save_job(job)
    app = assembly.create_app(Settings(environment="test"), repo, queue=queue)
    read = repo.get_job
    clock = Mock(wraps=datetime)
    clock.now.return_value = NOW
    start, end = Mock(), Mock()
    end.fromisoformat.side_effect = RuntimeError("snapshot failed")

    def parse_start(value):
        monkeypatch.setattr(assembly, "datetime", end)
        return datetime.fromisoformat(value)

    def reload(key):
        monkeypatch.setattr(assembly, "datetime", start)
        return read(key)

    with TestClient(app):
        start.fromisoformat.side_effect = parse_start
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(repo, "get_job", reload)
        with pytest.raises(RuntimeError, match="snapshot failed"):
            app.state.process_due_live_jobs_once()
        clock.fromisoformat.assert_called_once_with(job["end_time"])
        start.fromisoformat.assert_called_once_with(job["start_time"])
        end.fromisoformat.assert_called_once_with(job["end_time"])
        stored = read(job["id"])
        assert stored and stored["status"] == "UPLOADING"
        assert not queue.jobs


@pytest.mark.parametrize("dated", [True, False])
def test_started_event_uses_zone_after_summary_read_only_if_undated(monkeypatch, dated):
    repo = MemoryRepository()
    repo.save_job({"id": "job", "status": "ANALYZING", "processing": {"phase": "ANALYSIS_QUEUED"}})
    queue = Delivery()
    queue.result.update(status="EVENT", event="ANALYSIS_STARTED")
    if dated:
        queue.result["occurred_at"] = NOW.isoformat()
    app = assembly.create_app(Settings(environment="test"), repo, queue=queue)
    read = repo.get_job_summary
    zone = timezone(timedelta(hours=1))
    clock = Mock()
    clock.now.side_effect = NOW.astimezone

    def reload(key):
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(assembly, "UTC", zone)
        return read(key)

    with TestClient(app):
        monkeypatch.setattr(repo, "get_job_summary", reload)
        assert app.state.process_results_once()
        assert queue.acked == ["delivery-1"]
        stored = read("job")
        expected = NOW if dated else NOW.astimezone(zone)
        assert stored and stored["processing"]["phase_started_at"] == expected.isoformat()
        if dated:
            clock.now.assert_not_called()
        else:
            clock.now.assert_called_once_with(zone)
