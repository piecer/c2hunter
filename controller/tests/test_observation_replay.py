"""Observation custody on legacy ingestion and reuse of retained datasets."""

from contextlib import ExitStack, closing
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_analysis_history_pcap_api import _pcap
from test_c2_capture_completeness import finish_analysis
from test_capture_observation_custody import OBSERVED, poll
from test_durable_pipeline import AGENT_HEADERS, flow, register_sensor
from test_live_delivery_http import BATCH, END, JOBS, START, VERSION, Session
from test_observation_snapshots import EXPECTED, PIN, PUBLIC, client_for, source_job

from c2hunter_controller import app as application
from c2hunter_controller.config import Settings
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.storage import MemoryFlowStore

PCAP = "/api/v1/pcap-analysis-jobs"
PARAMS = {"name": "observation", "filename": "sample.pcap", "idempotency_key": "one-shot"}
HEADERS = {"content-type": "application/octet-stream"}
TCP_ONLY = {"include_filters": [{"protocol": "TCP"}]}
RAW = "c2_observation"


@pytest.fixture(params=["memory", "sqlite"])
def repo(request, tmp_path):
    store = MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "jobs")
    with closing(store):
        yield store


def test_legacy_tcp_flag_name_is_not_a_record_observation(repo, monkeypatch):
    live = Session(repo, monkeypatch)
    with closing(live.client):
        for name in ("C2_OBSERVATION", "c2_observation"):
            record = {**flow(), "timestamp": START.isoformat(), "tcp_flags": {name: 1}}
            response = live.client.post(
                BATCH, headers=AGENT_HEADERS, json={"batch_id": name, "records": [record]}
            )
            assert response.status_code == 202 and response.json()["accepted"]
        rows = live.flows.snapshot(["s1"], START, END).records
        assert [row["tcp_flags"] for row in rows] == [{"c2_observation": 1}] * 2
        assert all("c2_observation" not in row for row in rows)


class Capture(Session):
    def __init__(self, repo, monkeypatch, enabled=True):
        self.repo = repo
        self.now = START
        monkeypatch.setattr(application, "_now", lambda: self.now)
        self.queue = MemoryControllerQueue()
        self.flows = MemoryFlowStore()
        settings = Settings(
            environment="test",
            _env_file=None,
            inline_flow_records_enabled=False,
            flow_ingestion_grace_seconds=3,
            c2_observations_enabled=enabled,
        )
        self.app = application.create_app(settings, repo, queue=self.queue, flow_store=self.flows)
        self.client = TestClient(self.app)
        register_sensor(self.client)
        self.configure("eth0")
        self.job = self.create(capture={"directions": ["OUTBOUND"], "max_packets": 3})
        self.origin = {
            "version": VERSION,
            "capture_id": self.job,
            "boot_id": str(uuid4()),
            "stream_epoch": str(uuid4()),
        }
        assert ("observation_grants" in poll(self)) == enabled
        assert self.open().status_code == 202

    def finish(self, monkeypatch, job_id):
        return finish_analysis(self.app, self.client, self.queue, job_id, monkeypatch)


def child(client, parent, key, **params):
    return client.post(f"{JOBS}/{parent}/reanalyze", json={"idempotency_key": key, **params})


def refused(client, repo, parent, **params):
    before = repo.get_job(parent)
    with patch.object(application, "build_job", wraps=application.build_job) as allocate:
        response = child(client, parent, "invalid-retained", **params)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "REANALYSIS_SOURCE_INVALID"
    assert all(key not in response.text for key in ("private-marker", RAW, PIN, EXPECTED))
    allocate.assert_not_called()
    assert repo.get_job_by_idempotency("invalid-retained") is None
    assert repo.get_job(parent) == before


@pytest.mark.parametrize("fault", ["lost", "kind", "kind-and-summary"])
def test_part_fault_cannot_become_a_new_live_snapshot(repo, monkeypatch, tmp_path, fault):
    live = Capture(repo, monkeypatch)
    with closing(live.client):
        assert live.send(live.body(1, c2_observation=OBSERVED)).json()["accepted"]
        assert live.end(1).status_code == 202 and live.due(0) and live.due(13)
        detail = live.finish(monkeypatch, live.job)
        assert detail[PUBLIC]["aggregate"] == 1
    saved = repo.get_job(live.job)
    row = saved["flow_records"][0]
    if fault == "lost":
        del row[RAW]
    else:
        row[RAW] = OBSERVED.replace("AGGREGATE", "PACKET")
    if fault == "kind-and-summary":
        saved[EXPECTED] = saved[PUBLIC] = {**saved[EXPECTED], "packet": 1, "aggregate": 0}
    repo.save_job(saved)
    with ExitStack() as stack:
        reader = repo
        if isinstance(repo, SQLiteRepository):
            reader = stack.enter_context(closing(SQLiteRepository(tmp_path / "jobs")))
        client = stack.enter_context(closing(client_for(reader, inline=False, enabled=False)))
        assert reader.get_job(live.job) == saved
        refused(client, reader, live.job)


@pytest.mark.parametrize("fault", ["missing", "bool", "float", "null", "pin", "raw", "unbound"])
def test_selection_checks_even_excluded_observations_and_exact_metadata(repo, fault):
    parent = source_job(repo)
    if fault == "missing":
        del parent[EXPECTED]
    elif fault == "null":
        parent[EXPECTED] = None
    elif fault == "pin":
        del parent[PIN]
    elif fault == "unbound":
        del parent[PIN], parent[EXPECTED], parent[PUBLIC]
    elif fault == "raw":
        parent["flow_records"][1][RAW] = "private-marker"
    else:
        parent[EXPECTED] = {**parent[EXPECTED], "aggregate": True if fault == "bool" else 1.0}
    repo.save_job(parent)
    with closing(client_for(repo, inline=False, enabled=False)) as client:
        refused(client, repo, parent["id"], traffic_selection=TCP_ONLY)


@pytest.mark.parametrize("fault", ["root", "parent", "different-pin"])
def test_reselection_checks_parent_and_original_before_filtering(repo, fault):
    root = source_job(repo)
    with closing(client_for(repo, inline=True, enabled=False)) as client:
        selection = child(client, root["id"], "selected", traffic_selection=TCP_ONLY)
        assert selection.status_code == 201
        parent = repo.get_job(selection.json()["id"])
        assert parent[PIN] == root[PIN] and EXPECTED not in parent
        reset = child(client, parent["id"], "reset", traffic_selection={})
        assert reset.status_code == 201 and reset.json()[PUBLIC] == root[EXPECTED]
        if fault == "root":
            del root["flow_records"][1][RAW]
            repo.save_job(root)
        else:
            if fault == "parent":
                parent[EXPECTED] = None
            else:
                del parent[PIN]
            repo.save_job(parent)
        refused(client, repo, parent["id"], traffic_selection=TCP_ONLY)


def test_pcap_reanalysis_never_admits_an_aggregate_even_with_matching_totals(repo):
    with closing(client_for(repo, inline=True, enabled=True)) as client:
        initial = client.post(PCAP, params=PARAMS, content=_pcap(), headers=HEADERS)
        assert initial.status_code == 201
        client.app.state.wait_for_candidate_enrichment()
        root = repo.get_job(initial.json()["id"])
        assert root[EXPECTED]["packet"] == 18
        selected = child(
            client,
            root["id"],
            "one-host",
            traffic_selection={"include_filters": [{"source_port": 50001}]},
        )
        assert selected.status_code == 201 and selected.json()[PUBLIC]["packet"] == 6
        reset = child(client, selected.json()["id"], "reset", traffic_selection={})
        assert reset.status_code == 201 and reset.json()[PUBLIC] == root[EXPECTED]
        client.app.state.wait_for_candidate_enrichment()
        root["flow_records"][0][RAW] = root["flow_records"][0][RAW].replace("PACKET", "AGGREGATE")
        root[EXPECTED] = root[PUBLIC] = {**root[EXPECTED], "packet": 17, "aggregate": 1}
        repo.save_job(root)
        refused(client, repo, root["id"])


def freeze_at_limit(live, monkeypatch, enabled, late, warning):
    fields = {"packet_count": 2, "total_bytes": 120}
    if enabled:
        fields[RAW] = OBSERVED
    first = live.body(1, **fields)
    second = live.body(2, destination_port=80, **fields)
    assert live.send(first).json()["accepted"]
    if not late:
        assert live.send(second).json()["accepted"]
    assert live.end(2).status_code == 202 and live.due(0) and live.due(13)
    parent = live.finish(monkeypatch, live.job)
    assert parent.get("warnings", []).count(warning) == int(not late)
    if late:
        assert live.send(second).json()["accepted"]
    saved = live.repo.get_job(live.job)
    saved.setdefault("warnings", []).append("previous attempt only")
    live.repo.save_job_metadata(saved)
    return saved


def check_cut(detail, retained, enabled):
    assert detail["capture_delivery"]["status"] == "COMPLETE"
    assert detail["capture_limit"]["discarded_packets"] == 1
    assert RAW not in retained["flow_records"][1]
    assert (PUBLIC in detail) == enabled
    if enabled:
        assert detail[PUBLIC] == retained[EXPECTED]
        assert detail[PUBLIC]["aggregate"] == detail[PUBLIC]["legacy"] == 1


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("late", [False, True])
def test_quota_warning_follows_dataset_once_in_detail_and_history(repo, monkeypatch, enabled, late):
    live = Capture(repo, monkeypatch, enabled)
    warning = (
        "capture.max_packets 제한으로 분석 데이터셋을 3 packets로 절단했습니다 (1 packets 제외)"
    )
    with closing(live.client):
        saved = freeze_at_limit(live, monkeypatch, enabled, late, warning)
        response = child(live.client, live.job, "cut", refresh_live_delivery=late)
        assert response.status_code == 201
        detail = live.finish(monkeypatch, response.json()["id"])
        check_cut(detail, repo.get_job(detail["id"]), enabled)
        assert repo.get_job(live.job) == saved

        selected = child(
            live.client,
            detail["id"],
            "boundary",
            traffic_selection={"include_filters": [{"destination_port": 80}]},
        )
        assert selected.status_code == 201
        boundary = live.finish(monkeypatch, selected.json()["id"])
        assert boundary["packet_count"] == 1 and PUBLIC not in boundary
        assert (PIN in repo.get_job(boundary["id"])) == enabled
        history = live.client.get(JOBS, params={"view": "history"})
        assert history.status_code == 200
        assert all(key not in history.text for key in (RAW, PIN, EXPECTED, PUBLIC))
        rows = {item["id"]: item for item in history.json()["items"]}
        for job in (detail, boundary):
            assert job.get("warnings") == [warning]
            assert rows[job["id"]]["warnings"] == [warning]


def one_shot(repo, enabled, params):
    with closing(client_for(repo, inline=True, enabled=enabled)) as client:
        original = client.post(PCAP, params=params, content=_pcap(), headers=HEADERS)
        assert original.status_code == 201 and original.json()["status"] == "COMPLETED"
        client.app.state.wait_for_candidate_enrichment()
        before = repo.get_job(original.json()["id"])
    assert (PIN in before) == enabled
    return original, before


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("target", [False, True])
def test_one_shot_retry_keeps_original_parser_policy(repo, monkeypatch, enabled, target):
    parser = application.parse_pcap
    calls = []

    def observe(*args, **options):
        parsed = parser(*args, **options)
        calls.append((options.get("retain_c2_observations"), sum(RAW in r for r in parsed.records)))
        return parsed

    monkeypatch.setattr(application, "parse_pcap", observe)
    params = {**PARAMS, **({"target_ip": "10.0.0.1"} if target else {})}
    original, before = one_shot(repo, enabled, params)
    with closing(client_for(repo, inline=True, enabled=not enabled)) as client:
        replay = client.post(PCAP, params=params, content=_pcap(), headers=HEADERS)
        assert replay.status_code == 201 and replay.json() == original.json()
        assert all(key not in replay.json() for key in (PIN, EXPECTED, "flow_records"))
        assert repo.get_job(before["id"]) == before and len(repo.list_jobs()) == 1
        conflict = client.post(
            PCAP, params={**params, "target_ip": "10.0.0.2"}, content=_pcap(), headers=HEADERS
        )
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "C2_TARGET_IDEMPOTENCY_CONFLICT"
    assert calls == ([(True, 18)] if enabled else [(None, 0)]) * (1 if target else 2)


def test_targetless_retry_still_validates_upload_limits_and_body(repo):
    _, before = one_shot(repo, True, PARAMS)
    settings = Settings(environment="test", _env_file=None, pcap_upload_max_packets=1)
    with closing(TestClient(application.create_app(settings, repo))) as client:
        limited = client.post(PCAP, params=PARAMS, content=_pcap(), headers=HEADERS)
        assert limited.status_code == 413
        assert limited.json()["error"]["code"] == "PCAP_PACKET_LIMIT_EXCEEDED"
        invalid = client.post(PCAP, params=PARAMS, content=b"invalid", headers=HEADERS)
        assert invalid.status_code == 422 and invalid.json()["error"]["code"] == "INVALID_PCAP"
    settings = Settings(environment="test", _env_file=None, pcap_upload_max_bytes=1)
    with closing(TestClient(application.create_app(settings, repo))) as client:
        limited = client.post(PCAP, params=PARAMS, content=_pcap(), headers=HEADERS)
        assert limited.status_code == 413
    assert repo.get_job(before["id"]) == before


def test_binary_key_collision_does_not_skip_validation_or_borrow_observation_authority(repo):
    with closing(client_for(repo, inline=True, enabled=True)) as client:
        params = {**PARAMS, "analysis_module": "ddos_attack"}
        first = client.post(PCAP, params=params, content=_pcap(), headers=HEADERS)
        assert first.status_code == 201
        before = repo.get_job(first.json()["id"])
        assert PIN not in before
        invalid = client.post(PCAP, params=PARAMS, content=b"invalid", headers=HEADERS)
        assert invalid.status_code == 422 and invalid.json()["error"]["code"] == "INVALID_PCAP"
        with patch.object(application, "parse_pcap", wraps=application.parse_pcap) as parse:
            conflict = client.post(PCAP, params=PARAMS, content=_pcap(), headers=HEADERS)
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
        assert repo.get_job(before["id"]) == before
        assert parse.call_count == 1 and "retain_c2_observations" not in parse.call_args.kwargs
