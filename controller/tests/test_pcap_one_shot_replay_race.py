"""A validation-only PCAP parse cannot reserve or adopt a different job."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from threading import Event
from unittest.mock import patch

import pytest
from c2_observation_witness import _frame, capture_bytes
from fastapi.testclient import TestClient

from c2hunter_controller import app as application
from c2hunter_controller.config import Settings
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

PCAP = "/api/v1/pcap-analysis-jobs"
JOBS = "/api/v1/analysis-jobs"
KEY = "one-shot-retry"
CAPTURE = capture_bytes([(0, _frame(443, b""), 0)])
OTHER = capture_bytes([(0, _frame(8443, b""), 0)])


@pytest.fixture(params=["memory", "sqlite"])
def stores(request, tmp_path):
    with ExitStack() as stack:
        if request.param == "memory":
            owner = reader = stack.enter_context(closing(MemoryRepository()))
        else:
            path = tmp_path / "owner.db"
            owner = stack.enter_context(closing(SQLiteRepository(path)))
            reader = stack.enter_context(closing(SQLiteRepository(path)))
        yield owner, reader


def _client(repo, enabled, queue):
    settings = Settings(
        _env_file=None,
        environment="test",
        inline_flow_records_enabled=False,
        c2_observations_enabled=enabled,
    )
    return TestClient(application.create_app(settings, repo, queue=queue))


def _post(client, content=CAPTURE, **params):
    return client.post(
        PCAP,
        params={"name": "offline", "filename": "offline.pcap", "idempotency_key": KEY, **params},
        content=content,
        headers={"content-type": "application/vnd.tcpdump.pcap"},
    )


def _create(client, reader, observed, **params):
    response = _post(client, **params)
    assert response.status_code == 201 and response.json()["status"] == "COMPLETED"
    client.app.state.wait_for_candidate_enrichment()
    job_id = response.json()["id"]
    stored = reader.get_job(job_id)
    assert reader.get_job_by_idempotency(KEY)["id"] == job_id
    assert reader.get_job_capture(job_id) == CAPTURE
    assert ("c2_observation_version" in stored) == observed
    assert ("expected_c2_observations" in stored) == observed
    assert ("c2_observation" in stored["flow_records"][0]) == observed
    assert ("c2_observations" in response.json()) == observed
    return job_id


def _change_winner(peer, reader, job_id, action, enabled):
    path = f"{JOBS}/{job_id}"
    if action == "rename":
        renamed = peer.patch(path, json={"name": "renamed"})
        assert renamed.status_code == 200 and renamed.json()["name"] == "renamed"
        return
    assert peer.delete(path).status_code == 204
    assert peer.get(path).status_code == 404
    assert reader.get_job_by_idempotency(KEY) is None
    assert reader.get_job(job_id) is None and reader.get_job_capture(job_id) is None
    if action == "delete":
        return
    params = {"target_ip": "10.0.0.1"} if action == "replace-target" else {}
    replacement = _create(peer, reader, enabled, **params)
    assert replacement != job_id


def _state(reader):
    return reader.get_job_by_idempotency(KEY), {
        job["id"]: (reader.get_job(job["id"]), reader.get_job_capture(job["id"]))
        for job in reader.list_jobs()
    }


def _delayed_post(client, content, observed, while_paused):
    parser = application.parse_pcap
    entered, resume = Event(), Event()
    parsed = []

    def pause(*args, **kwargs):
        entered.set()
        assert resume.wait(10)
        result = parser(*args, **kwargs)
        parsed.append((kwargs.get("retain_c2_observations"), "c2_observation" in result.records[0]))
        return result

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            with patch.object(application, "parse_pcap", pause):
                future = pool.submit(_post, client, content)
                assert entered.wait(10)
            # The peer uses the unmodified parser while the first request is suspended.
            before_resume = while_paused()
        finally:
            resume.set()
        result = future.result(timeout=10)
    client.app.state.wait_for_candidate_enrichment()
    assert parsed == [(True if observed else None, observed)]
    return result, before_resume


def _check_replay(result, action, peer, job_id):
    if action == "rename":
        assert result.status_code == 201
        assert result.json() == peer.get(f"{JOBS}/{job_id}").json()
        assert result.json()["name"] == "renamed"
        return
    assert result.status_code == 409
    code = (
        "C2_TARGET_IDEMPOTENCY_CONFLICT" if action == "replace-target" else "PCAP_REPLAY_CONFLICT"
    )
    assert result.json()["error"]["code"] == code


@pytest.mark.parametrize("original", [True, False])
@pytest.mark.parametrize(
    ("action", "module", "content"),
    [
        pytest.param("delete", "c2", CAPTURE, id="deleted"),
        pytest.param("replace", "c2", CAPTURE, id="replaced-same-capture"),
        pytest.param("replace-identical", "c2", CAPTURE, id="replaced-same-policy-and-capture"),
        pytest.param("replace-target", "c2", CAPTURE, id="replaced-other-target"),
        pytest.param("delete", "c2", OTHER, id="deleted-other-dataset"),
        pytest.param("delete", "ddos_attack", CAPTURE, id="deleted-other-module"),
        pytest.param("rename", "c2", CAPTURE, id="same-winner-renamed"),
    ],
)
def test_delayed_validation_can_return_only_the_current_copy_of_its_winner(
    stores, original, action, module, content
):
    owner, reader = stores
    queue = MemoryControllerQueue()
    observed = original and module == "c2"
    peer_enabled = original if action == "replace-identical" else not original
    with closing(_client(owner, original, queue)) as first:
        job_id = _create(first, reader, observed, analysis_module=module)
    with (
        closing(_client(owner, not original, queue)) as retry,
        closing(_client(owner, peer_enabled, queue)) as peer,
        patch.object(owner, "create_job", wraps=owner.create_job) as reserve,
        patch.object(owner, "save_job_capture", wraps=owner.save_job_capture) as save,
        patch.object(application, "calculate", wraps=application.calculate) as calculate,
    ):

        def intervene():
            _change_winner(peer, reader, job_id, action, peer_enabled)
            return _state(reader)

        result, before = _delayed_post(retry, content, observed and content == CAPTURE, intervene)
        _check_replay(result, action, peer, job_id)
        # Only the peer's explicit new request may reserve, store or execute.
        expected = int(action in {"replace", "replace-target", "replace-identical"})
        assert reserve.call_count == save.call_count == calculate.call_count == expected
        assert queue.jobs == []
        assert before == _state(reader)


@pytest.mark.parametrize("target", [False, True])
def test_fresh_preflight_can_still_lose_a_real_reservation(stores, target):
    owner, reader = stores
    queue = MemoryControllerQueue()
    with (
        closing(_client(owner, True, queue)) as pending,
        closing(_client(owner, False, queue)) as peer,
        patch.object(owner, "create_job", wraps=owner.create_job) as reserve,
        patch.object(owner, "save_job_capture", wraps=owner.save_job_capture) as save,
        patch.object(application, "calculate", wraps=application.calculate) as calculate,
    ):
        params = {"target_ip": "10.0.0.1"} if target else {}
        result, winner = _delayed_post(
            pending, CAPTURE, True, lambda: _create(peer, reader, False, **params)
        )
        if target:
            assert result.status_code == 409
            assert result.json()["error"]["code"] == "C2_TARGET_IDEMPOTENCY_CONFLICT"
        else:
            assert result.status_code == 201
            assert result.json()["id"] == winner
            assert "c2_observations" not in result.json()
        assert reader.get_job_by_idempotency(KEY)["id"] == winner
        assert reserve.call_count == 2 and save.call_count == calculate.call_count == 1
        assert len(reader.list_jobs()) == 1 and queue.jobs == []
