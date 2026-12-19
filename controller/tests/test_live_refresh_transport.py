"""A failed exact read is neither a missing observation nor a successful refresh."""

import io
from copy import deepcopy
from http.client import HTTPException, HTTPResponse, IncompleteRead
from unittest.mock import Mock, patch

import pytest
import test_live_delivery_http as delivery
from test_c2_capture_completeness import finish_analysis
from test_clickhouse_delivery import go_batch

from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.capture_snapshot import refresh_source
from c2hunter_controller.storage import ClickHouseFlowStore

live = delivery.live


def test_truncated_chunked_delivery_read_preserves_transport_cause():
    sock = Mock()
    sock.makefile.return_value = io.BufferedReader(
        io.BytesIO(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n0\t")
    )
    response = HTTPResponse(sock)
    response.begin()
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.return_value = response
        with pytest.raises(OSError) as failure:
            store.read_delivery(go_batch().commitment())
    assert isinstance(failure.value.__cause__, IncompleteRead)
    assert response.closed


def late_batch(live, monkeypatch):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0) and live.due(13)
    finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    assert live.send(live.body(1)).json()["accepted"]
    detail = live.client.get(f"{delivery.JOBS}/{live.job}").json()
    assert detail["late_delivery"]["refresh_available"]
    return deepcopy(live.repo.get_job(live.job))


def test_refresh_transport_failure_is_retryable_not_a_new_child(live, monkeypatch):
    original = late_batch(live, monkeypatch)
    url = f"{delivery.JOBS}/{live.job}/reanalyze"
    body = {"idempotency_key": "same-refresh", "refresh_live_delivery": True}
    queued = len(live.queue.jobs)
    for error in (IncompleteRead(b"partial"), HTTPException("upstream"), OSError("offline")):
        with patch.object(live.flows, "read_delivery", side_effect=error) as read:
            response = live.client.post(url, json=body)
            read.assert_called_once()
            assert response.status_code == 409
            assert response.json()["error"]["code"] == "LIVE_REFRESH_UNAVAILABLE"
            assert "upstream" not in response.text
            assert len(live.queue.jobs) == queued
            assert live.repo.get_job(live.job) == original
    restored = live.client.post(url, json=body)
    assert restored.status_code == 201 and restored.json()["packet_count"] == 1
    assert live.client.post(url, json=body).json()["id"] == restored.json()["id"]
    assert len(live.queue.jobs) == queued + 1


def test_refresh_preserves_transport_cause_and_does_not_swallow_bugs(live, monkeypatch):
    source = late_batch(live, monkeypatch)
    error = IncompleteRead(b"")
    with patch.object(live.flows, "read_delivery", side_effect=error):
        with pytest.raises(ApiError) as failure:
            refresh_source(live.repo, source, live.flows)
        assert failure.value.__cause__ is error
    bug = RuntimeError("programming error")
    with patch.object(live.flows, "read_delivery", side_effect=bug):
        with pytest.raises(RuntimeError) as unexpected:
            refresh_source(live.repo, source, live.flows)
        assert unexpected.value is bug
