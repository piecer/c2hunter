"""Shared behavior and intentional differences across the three repository backends."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401

from c2hunter_controller import historical_ai
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.historical_ai_builder import build_historical_target_snapshot
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from tests.historical_ai_fixtures import rule
from tests.test_historical_ai_storage import prepared as prepare_historical_ai


def signature():
    return {"id": "shared", "name": "test", "created_at": "2026-01-01", "enabled": True}


def test_dashboard_projection_contract(adapter, monkeypatch):
    from test_dashboard_read import NOW, reference_repository

    from c2hunter_controller.dashboard_read import _dashboard_snapshot

    for job_id in ("z", "a"):
        adapter.save_job(
            {
                "id": job_id,
                "status": "COMPLETED",
                "created_at": "same",
                "completed_at": (NOW - timedelta(hours=24)).isoformat(),
                "network_anomaly": {"flows": [{"x": "x" * 10000}]},
            }
        )
        adapter.save_candidates(
            job_id,
            [
                {
                    "id": job_id + str(i),
                    "candidate_ip": "203.0.113.7",
                    "last_seen": "same",
                    "first_seen": (NOW - timedelta(hours=i)).isoformat(),
                    "excluded": i == 1,
                    "severity": "high" if i % 2 else "CRITICAL",
                    "candidate_kind": "COMMUNICATION_STATUS" if i == 2 else "C2",
                    "evidence": [None, {"x": "z" * 500}, True, {}],
                    "evidence_count": 8,
                }
                for i in range(26)
            ],
        )
    frozen = reference_repository([], adapter.list_jobs(), adapter.list_candidate_sets())
    frozen.list_candidate_decisions = adapter.list_candidate_decisions
    frozen.list_candidate_actions = adapter.list_candidate_actions
    original = adapter.list_candidate_sets
    for name in (
        "list_jobs",
        "list_candidate_sets",
        "list_candidate_misp_actions",
        "list_candidate_ti_lookups",
    ):
        monkeypatch.setattr(adapter, name, lambda *a: pytest.fail("full inventory read"))

    def compare():
        expected = _dashboard_snapshot(frozen, NOW)
        got = _dashboard_snapshot(adapter, NOW)
        assert got == expected
        return got["candidates"]

    assert compare()["total"] == 48
    decision = {
        "id": "decision",
        "candidate_id": "a0",
        "verdict": "CONFIRMED_C2",
        "confidence": "HIGH",
        "note": "reviewed",
        "created_by": "operator",
        "created_at": NOW.isoformat(),
    }
    adapter.save_candidate_decision(decision)
    assert compare()["action_required"] == 1
    adapter.save_candidate_action(
        {
            "id": "action",
            "candidate_id": "a0",
            "verdict_id": "decision",
            "status": "COMPLETED",
            "created_at": NOW.isoformat(),
        }
    )
    assert compare()["action_completed"] == 1
    adapter.save_candidate_decision(
        {
            **decision,
            "id": "later",
            "verdict": "UNDER_REVIEW",
            "created_at": (NOW + timedelta(seconds=1)).isoformat(),
        }
    )
    assert compare()["in_review"] == 1
    assert adapter.delete_candidate("a0")
    frozen.list_candidate_sets = original
    assert compare()["total"] == 47


def test_history_page_and_compact_report_contract(adapter, monkeypatch):
    client = TestClient(create_app(Settings(environment="test"), adapter))
    for key in ("z", "a", "m"):
        adapter.save_job(
            {
                "id": key,
                "name": "관측 Straße",
                "status": "COMPLETED",
                "created_at": "same",
                "source_type": "SENSOR_CAPTURE",
                "sensor_ids": ["s1", "s2"],
                "sensor_count": 999,
                "candidate_selection": {"truncated": True, "omitted_count": 13, "unused": "detail"},
                "description": "기록 " + key,
                "candidate_count": 0,
                "analysis": {"module": "network_anomaly", "settings": "hidden"},
                "warnings": ["limited"],
                "network_anomaly": {
                    "summary": {
                        "issue_count": 0,
                        "coverage_complete": False,
                        "counts_are_lower_bounds": True,
                        "truncated": True,
                        "large": "x" * 5000,
                    },
                    "warnings": ["partial"],
                    "flows": [{"detail": "x" * 20000}],
                },
            }
        )
    path = "/api/v1/analysis-jobs"
    params = {"page": 2, "page_size": 1, "sort": "-created_at"}
    expected = adapter.list_jobs()[1]["id"]
    full = client.get(path, params=params)
    assert full.json()["items"][0]["id"] == expected
    assert full.json()["items"][0]["network_anomaly"]["flows"]
    compact = client.get(path, params={**params, "view": "history"})
    assert compact.status_code == 200 and len(compact.content) < 1024
    assert compact.json() == {
        "page": 2,
        "page_size": 1,
        "total": 3,
        "items": [
            {
                "id": expected,
                "name": "관측 Straße",
                "description": "기록 " + expected,
                "source_type": "SENSOR_CAPTURE",
                "sensor_count": 2,
                "candidate_selection": {"truncated": True, "omitted_count": 13},
                "created_at": "same",
                "analysis": {"module": "network_anomaly"},
                "warnings": ["limited"],
                "status": "COMPLETED",
                "candidate_count": 0,
                "network_anomaly": {
                    "summary": {
                        "issue_count": 0,
                        "coverage_complete": False,
                        "counts_are_lower_bounds": True,
                        "truncated": True,
                    },
                    "warnings": ["partial"],
                },
            }
        ],
    }
    assert client.get(f"{path}/{expected}").json()["network_anomaly"]["flows"]
    assert client.get(path, params={"view": "other"}).status_code == 422
    monkeypatch.setattr(adapter, "list_jobs", lambda: pytest.fail("full job inventory"))
    assert client.get(path, params=params).content == full.content
    for search in ("관측", "STRASSE", "기록"):
        query = {**params, "view": "history", "search": search, "status": "COMPLETED"}
        assert client.get(path, params=query).content == compact.content
    empty = client.get(path, params={**params, "page": 4, "view": "history"})
    assert empty.json() == {"page": 4, "page_size": 1, "total": 3, "items": []}


def test_page_and_dashboard_read_boundaries(adapter):
    from test_dashboard_read import NOW, reference_repository

    from c2hunter_controller.dashboard_read import _dashboard_snapshot
    from c2hunter_controller.job_history import HistoryQuery

    for field in ("status", "source_type"):
        for value in ([], {}):
            for size in (0, 4096):
                adapter.save_job(
                    {
                        "id": "types",
                        "name": "ok",
                        "status": "COMPLETED",
                        "description": "x" * size,
                        field: value,
                    }
                )
                for search in (None, "ok"):
                    query = HistoryQuery(
                        page=1,
                        page_size=2,
                        status=str(value) if field == "status" else None,
                        source_type=str(value) if field == "source_type" else None,
                        search=search,
                        sort="-created_at",
                        history=True,
                    )
                    assert adapter.query_job_page(query)["total"] == 0
    adapter.save_job({"id": "types", "name": "ok", "status": "COMPLETED", "source_type": "[]"})
    assert adapter.query_job_page(HistoryQuery(1, 2, None, "[]", None, "name", True))["total"] == 1

    for key, values in (("x", {}), ("y", {"name": None}), ("z", {"name": "관측\0ok"})):
        adapter.save_job({"id": key, "status": "COMPLETED", **values})
    adapter.save_candidates(
        "z",
        [
            {
                "id": "first",
                "candidate_ip": "203.0.113.4",
                "severity": None,
                "last_seen": None,
                "current_verdict": {"verdict": "CONFIRMED_C2"},
                "current_action": {"status": "IN_PROGRESS"},
            },
            {
                "id": "second",
                "candidate_ip": "203.0.113.4",
                "first_seen": "2026-08-13T21:30:00+09:00",
            },
        ],
    )
    jobs = adapter.list_jobs()
    expected = _dashboard_snapshot(
        reference_repository([], jobs, adapter.list_candidate_sets()), NOW
    )
    for sort in ("name", "-name", "-updated_at", "status", "source_type"):
        for search in (None, "None", "관측", "\0"):
            query = HistoryQuery(1, 2, "COMPLETED", None, search, sort, False)
            assert adapter.query_job_page(query) == query.select(jobs)
    assert _dashboard_snapshot(adapter, NOW) == expected
    if isinstance(adapter, MemoryRepository):
        return
    conn = adapter.connection
    conn.execute("BEGIN")
    try:
        conn.execute("CREATE TEMP TABLE borrowed_work(n INTEGER)")
        assert adapter.query_job_page(query) == query.select(jobs)
        assert _dashboard_snapshot(adapter, NOW) == expected
        assert conn.execute("SELECT COUNT(*) FROM borrowed_work").fetchone()[0] == 0
    finally:
        conn.rollback()
    if isinstance(adapter, SQLiteRepository):
        assert not conn.execute(
            "SELECT 1 FROM sqlite_temp_master WHERE name='borrowed_work'"
        ).fetchone()
    else:
        assert conn.execute("SELECT to_regclass('pg_temp.borrowed_work')").fetchone()[0] is None
        conn.rollback()


def test_sqlite_mixed_history_does_not_scan_small_rows_with_json1():
    from test_dashboard_read import NOW, reference_repository

    from c2hunter_controller.dashboard_read import _dashboard_snapshot
    from c2hunter_controller.job_history import HistoryQuery

    with closing(SQLiteRepository(":memory:")) as repo, closing(sqlite3.connect(":memory:")) as db:
        # Count JSON validation without replacing the native validity decision.
        inspected = []

        def observe(raw):
            inspected.append(len(raw))
            return db.execute("SELECT json_valid(?)", (raw,)).fetchone()[0]

        for i in range(2049):
            repo.save_job({"id": str(i), "name": "same", "created_at": "same"})
        report = [{"text": "x" * 8192}]
        repo.save_job({"id": "large", "name": "same", "network_anomaly": {"flows": report}})
        repo.save_job({"id": "text", "name": "same", "extra": "x" * 65536})
        repo.save_candidates(
            "large",
            [
                {"id": str(i), "candidate_ip": "192.0.2.1", "evidence": report if i == 1 else []}
                for i in range(32)
            ],
        )
        jobs = repo.list_jobs()
        expected = reference_repository([], jobs, repo.list_candidate_sets())
        query = HistoryQuery(205, 10, None, None, None, "-name", False)
        repo.connection.create_function("json_valid", 1, observe)
        assert repo.query_job_page(query) == query.select(jobs)
        assert _dashboard_snapshot(repo, NOW) == _dashboard_snapshot(expected, NOW)
        assert len(inspected) <= 3
        assert all(8192 <= size < 65536 for size in inspected)


@pytest.mark.parametrize("table", ["objects", "candidate_records"])
@pytest.mark.parametrize("padding", [0, 65536])
def test_sqlite_dashboard_and_history_keep_blob_json(tmp_path, table, padding):
    from test_dashboard_read import NOW

    from c2hunter_controller.dashboard_read import _dashboard_snapshot
    from c2hunter_controller.job_history import HistoryQuery

    with closing(SQLiteRepository(tmp_path / "legacy.db")) as repo:
        repo.save_job({"id": "a", "name": "서울", "description": "x" * padding})
        repo.save_candidates(
            "a", [{"id": "c", "candidate_ip": "192.0.2.1", "detail": "x" * padding}]
        )
        query = HistoryQuery(1, 1, None, None, "서울", "name", False)
        expected = _dashboard_snapshot(repo, NOW)
        with repo.connection:
            repo.connection.execute(
                "UPDATE objects SET data=CAST(data AS BLOB) WHERE kind='job'"
                if table == "objects"
                else "UPDATE candidate_records SET data=CAST(data AS BLOB)"
            )
        assert repo.query_job_page(query) == query.select(repo.list_jobs())
        assert _dashboard_snapshot(repo, NOW) == expected


@pytest.mark.parametrize("padding", [0, 8192])
def test_sqlite_legacy_json_selection_and_off_page_guide(tmp_path, padding):
    from test_dashboard_read import NOW

    from c2hunter_controller.job_history import HistoryQuery
    from c2hunter_controller.pcap_attack_guidance_schema import GuidanceError

    with closing(SQLiteRepository(tmp_path / "keys.db")) as repo:
        repo.save_job({"id": "a", "name": "B", "description": "x" * padding})
        repo.save_job({"id": "b", "name": "A"})
        query = HistoryQuery(1, 1, None, None, None, "name", False)
        prefix = '{"payload":["' + "x" * padding + '"],"id":"b",'
        for data in (prefix + r'"\u006eame":"Z"}', prefix + r'"name":"A","name":"Z"}'):
            with repo.connection:
                repo.connection.execute(
                    "UPDATE objects SET data=? WHERE kind='job' AND id='b'", (data,)
                )
            assert repo.query_job_page(query) == query.select(repo.list_jobs())
        with repo.connection:
            repo.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id='b'",
                (prefix + r'"name":"Z","\u0070cap_attack_guidance":null}',),
            )
        with pytest.raises(GuidanceError):
            repo.query_job_page(query)
        with pytest.raises(GuidanceError):
            repo.query_dashboard(NOW)
        assert not repo.connection.in_transaction


@pytest.mark.parametrize("padding", [0, 8192])
def test_sqlite_dashboard_uses_persisted_candidate_values(tmp_path, padding):
    from test_dashboard_read import NOW, reference_repository

    from c2hunter_controller.dashboard_read import _dashboard_snapshot

    with closing(SQLiteRepository(tmp_path / "candidate-keys.db")) as repo:
        repo.save_job({"id": "j"})
        repo.save_candidates("j", [{"id": "c", "candidate_ip": "192.0.2.1"}])
        repo.save_job({"id": "other"})
        repo.save_candidates(
            "other", [{"id": "other", "candidate_ip": "192.0.2.2", "description": "x" * padding}]
        )
        for fields in (
            r'"\u0065xcluded":true',
            r'"excluded":true,"excluded":false',
            r'"severity":"HIGH","severity":"LOW"',
            r'"unused":NaN',
        ):
            prefix = '{"id":"c","candidate_ip":"192.0.2.1","payload":["' + "x" * padding + '"],'
            data = prefix + fields + "}"
            with repo.connection:
                repo.connection.execute(
                    "UPDATE candidate_records SET data=? WHERE candidate_id='c'", (data,)
                )
            expected = reference_repository([], repo.list_jobs(), repo.list_candidate_sets())
            assert _dashboard_snapshot(repo, NOW) == _dashboard_snapshot(expected, NOW)


def test_signature_round_trip(adapter):
    item = signature()
    assert adapter.save_payload_signature(item) == item
    adapter.save_allowlist({"id": "shared"})
    adapter.save_job({"id": "job", "payload_signatures": [item]})
    assert adapter.get_payload_signature("shared") == item
    assert adapter.list_payload_signatures() == [item]
    assert adapter.delete_payload_signature("shared") is True
    assert adapter.get_payload_signature("shared") is None
    assert adapter.delete_payload_signature("shared") is False
    assert adapter.list_payload_signatures() == []
    assert adapter.list_allowlist() == [{"id": "shared"}]
    assert adapter.get_job("job")["payload_signatures"] == [item]


def test_signature_delete_http(adapter):
    adapter.save_payload_signature(signature())
    client = TestClient(create_app(Settings(environment="test"), adapter))
    deleted = client.delete("/api/v1/payload-signatures/shared")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "signature_id": "shared"}
    missing = client.delete("/api/v1/payload-signatures/shared")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SIGNATURE_NOT_FOUND"


def test_sensor_replacement_and_group_isolation(adapter):
    assert adapter.get_sensor("shared") is None
    assert adapter.list_sensors() == adapter.list_groups() == []
    group = {"id": "shared", "name": "group"}
    assert adapter.create_group(group) == group
    original = {"sensor_id": "shared", "name": "first", "tags": ["old"]}
    assert adapter.upsert_sensor(original) == original
    original["tags"].clear()
    assert adapter.get_sensor("shared")["tags"] == ["old"]
    replacement = {"sensor_id": "shared", "name": "second"}
    assert adapter.upsert_sensor(replacement) == replacement
    with pytest.raises(KeyError, match="sensor_id"):
        adapter.upsert_sensor({"id": "shared"})
    assert adapter.get_sensor("shared") == replacement
    assert adapter.list_sensors() == [replacement]
    assert adapter.list_groups() == [group]


def test_integration_settings_conflict_and_reuse(adapter):
    first = {"version": 1, "options": {"enabled": True}}
    second = {"version": 2, "options": {"enabled": False}}
    assert adapter.get_integration_settings() is None
    assert adapter.save_integration_settings(first, expected_version=1) == (None, "CONFLICT")
    assert adapter.get_integration_settings() is None
    assert adapter.save_integration_settings(first, expected_version=0) == (first, "OK")
    current, outcome = adapter.save_integration_settings(second, expected_version=0)
    assert (current, outcome) == (first, "CONFLICT")
    current["options"].clear()
    assert adapter.get_integration_settings() == first
    assert adapter.save_integration_settings(second, expected_version=1) == (second, "OK")
    assert adapter.get_integration_settings() == second


def test_flow_label_order_and_reassignment(adapter):
    assert adapter.list_flow_labels() == []
    late = {"id": "z", "job_id": "one", "created_at": "2026-01-02"}
    tied = {**late, "id": "a"}
    early = {**late, "id": "b", "created_at": "2026-01-01"}
    for label in (late, tied, early):
        assert adapter.save_flow_label(label) == label
    # A stable date sort retains the backend's existing order on ties.
    same_date = [tied, late] if isinstance(adapter, PostgresRepository) else [late, tied]
    assert adapter.list_flow_labels() == [early, *same_date]
    assert adapter.list_flow_labels("one") == [early, *same_date]
    assert adapter.list_flow_labels("two") == []
    moved = {**early, "job_id": "two"}
    assert adapter.save_flow_label(moved) == moved
    with pytest.raises(KeyError, match="id"):
        adapter.save_flow_label({"job_id": "two"})
    assert adapter.list_flow_labels("one") == same_date
    assert adapter.list_flow_labels("two") == [moved]
    assert adapter.list_flow_labels() == [moved, *same_date]


def test_allowlist_replacement_and_delete(adapter):
    assert adapter.list_allowlist() == []
    assert adapter.delete_allowlist("shared") is False
    item = {"id": "shared", "description": "old", "enabled": False}
    replacement = {"id": "shared", "description": "new"}
    assert adapter.save_allowlist(item) == item
    assert adapter.list_allowlist() == [item]
    assert adapter.save_allowlist(replacement) == replacement
    with pytest.raises(KeyError, match="id"):
        adapter.save_allowlist({})
    assert adapter.list_allowlist() == [replacement]
    assert adapter.delete_allowlist("shared") is True
    assert adapter.list_allowlist() == []
    assert adapter.delete_allowlist("shared") is False


def ai_run():
    return {
        "id": "run",
        "analysis_job_id": "job",
        "idempotency_key": "request",
        "created_at": "2026-01-01T00:00:00+00:00",
        "status": "QUEUED",
    }


@pytest.fixture
def ai_reader(adapter):
    worker = adapter.for_background_worker()
    if isinstance(adapter, MemoryRepository):
        assert worker is adapter
        yield adapter
    else:
        with closing(worker):
            assert worker.connection is not adapter.connection
            yield worker


def test_ai_run_replay_and_terminal_winner(adapter, ai_reader):
    # Keep one required ID per backend and reuse the request key across jobs.
    for status in ("COMPLETED", "FAILED", "CANCELLED"):
        job_id = f"job-{status}"
        run_id = f"run-{status}"
        run = {**ai_run(), "id": run_id, "analysis_job_id": job_id}
        adapter.save_job({"id": job_id, "status": "COMPLETED"})
        assert ai_reader.get_ai_run(run_id) is None
        assert ai_reader.get_ai_run_by_request(job_id, "request") is None
        assert ai_reader.list_ai_runs(job_id) == []
        with pytest.raises(ValueError, match="^historical admission requires atomic owner$"):
            adapter.create_ai_run({**run, "baseline_mode": "historical"})
        assert adapter.create_ai_run(run) == (run, True)
        assert ai_reader.get_ai_run(run_id) == run
        assert ai_reader.get_ai_run_by_request("other", "request") is None
        assert ai_reader.get_ai_run_by_request(job_id, "other") is None
        winner = {**run, "status": status}
        assert adapter.save_ai_run(winner) == winner
        assert ai_reader.get_ai_run(run_id) == winner
        replay, created = adapter.create_ai_run({**run, "id": "loser"})
        assert created is False and replay == winner
        replay.clear()
        assert ai_reader.get_ai_run("loser") is None
        late = "FAILED" if status == "COMPLETED" else "COMPLETED"
        assert adapter.save_ai_run({**run, "status": late}) == winner
        assert ai_reader.get_ai_run_by_request(job_id, "request") == winner
        assert ai_reader.list_ai_runs(job_id) == [winner]
        assert ai_reader.list_ai_runs("other") == []


def test_ai_descendant_duplicate_policies(adapter, ai_reader):
    run = ai_run()
    adapter.save_job({"id": "job", "status": "COMPLETED"})
    assert adapter.create_ai_run(run) == (run, True)
    stamp = run["created_at"]
    assessment = {"id": "a", "ai_run_id": "run", "created_at": stamp, "score": 80}
    assert ai_reader.get_ai_assessment("a") is None
    assert ai_reader.list_ai_assessments("run") == []
    assert adapter.save_ai_assessment(assessment) == assessment
    assert ai_reader.get_ai_assessment("a") == assessment
    changed = {**assessment, "score": 10}
    # PostgreSQL returns the proposal even though the first insert wins.
    expected = changed if isinstance(adapter, PostgresRepository) else assessment
    assert adapter.save_ai_assessment(changed) == expected
    assert ai_reader.get_ai_assessment("a") == assessment
    assert ai_reader.list_ai_assessments("run") == [assessment]
    assert ai_reader.list_ai_assessments("other") == []

    child = {"assessment_id": "a", "created_at": stamp}
    artifact = {**child, "id": "report", "artifact_type": "report", "body": "first"}
    assert ai_reader.get_ai_artifact("report") is None
    assert ai_reader.list_ai_artifacts("a") == []
    assert adapter.save_ai_artifact(artifact) == artifact
    assert ai_reader.get_ai_artifact("report") == artifact
    revised = {**artifact, "body": "revised"}
    assert adapter.save_ai_artifact(revised) == revised
    assert ai_reader.get_ai_artifact("report") == revised
    assert ai_reader.list_ai_artifacts("a") == [revised]
    assert ai_reader.list_ai_artifacts("other") == []

    feedback = {**child, "id": "review", "comment": "first"}
    assert ai_reader.list_ai_feedback("a") == []
    assert adapter.save_ai_feedback(feedback) == feedback
    assert ai_reader.list_ai_feedback("a") == [feedback]
    duplicate = {**feedback, "comment": "second"}
    # Both SQL adapters return the ignored proposal; memory returns the stored row.
    expected = feedback if isinstance(adapter, MemoryRepository) else duplicate
    assert adapter.save_ai_feedback(duplicate) == expected
    assert ai_reader.list_ai_feedback("a") == [feedback]
    assert ai_reader.list_ai_feedback("other") == []


def historical_request(adapter):
    template, inputs, _ = prepare_historical_ai(adapter)
    reference = template.payload.baseline_reference
    assert reference is not None
    # Bind the persisted projection: JSONB need not preserve input key order.
    target = adapter.read_historical_source(
        template.analysis_job_id,
        purpose="COMPARISON",
        scope=inputs["scope"].config,
        quality_review=reference.quality_review,
    )
    assert len(target.candidates) == 1
    raw = template.to_mapping()
    raw["payload"]["baseline_reference"]["target_source_binding_sha256"] = (
        target.source_binding_sha256
    )
    payload = historical_ai.FrozenAIAnalysisRunCreate.model_validate(raw["payload"])
    raw["request_fingerprint"] = historical_ai.request_fingerprint(
        template.analysis_job_id, template.actor, payload
    )
    return historical_ai.HistoricalAdmissionRequest.model_validate(raw)


def test_historical_ai_admission_replays_snapshot(adapter):
    request = historical_request(adapter)
    job_id = request.analysis_job_id
    adapter.save_candidates(job_id, [rule(score=79)])
    with pytest.raises(historical_ai.HistoricalAIError, match="^BASELINE_SOURCE_CHANGED$"):
        adapter.admit_historical_ai_run(request, build_historical_target_snapshot)
    assert adapter.get_ai_run(request.run_id) is None
    assert adapter.get_ai_run_by_request(job_id, request.payload.idempotency_key) is None
    adapter.save_candidates(job_id, [rule()])
    run, created = adapter.admit_historical_ai_run(request, build_historical_target_snapshot)
    assert created is True
    assert run["id"] == request.run_id
    assert run["baseline_mode"] == "historical"
    assert run["_historical_admission"]["snapshot_canonical_json"]
    assert adapter.get_ai_run(run["id"]) == run
    adapter.save_candidates(job_id, [rule(score=70)])
    assert adapter.get_candidates(job_id)[0]["score"] == 70
    replay, created = adapter.admit_historical_ai_run(
        request, lambda *_: pytest.fail("rebuilt historical replay")
    )
    assert created is False and replay == run
    replay["_historical_admission"].clear()
    assert adapter.get_ai_run_by_request(job_id, request.payload.idempotency_key) == run
    assert adapter.list_ai_runs(job_id) == [run]


def audit_rows(adapter):
    if isinstance(adapter, MemoryRepository):
        return [(e["kind"], e["object_id"], e["data"]) for e in adapter.audit_events]
    query = "SELECT kind,object_id,data FROM audit_events ORDER BY sequence"
    if isinstance(adapter, SQLiteRepository):
        uri = adapter.local_runtime_database_path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as reader:
            return [(k, oid, json.loads(data)) for k, oid, data in reader.execute(query)]
    import psycopg

    with psycopg.connect(adapter.database_url, autocommit=True) as reader:
        return reader.execute(query).fetchall()


def test_explicit_audit_appends_detached_events(adapter):
    assert audit_rows(adapter) == []
    data = {"changes": ["first"]}
    event = ("review", "item", {"changes": ["first"]})
    assert adapter.append_audit_event("review", "item", data) is None
    data["changes"].clear()
    assert audit_rows(adapter) == [event]
    adapter.append_audit_event("review", "item", {"changes": ["first"]})
    adapter.append_audit_event("publish", "other", {})
    assert audit_rows(adapter) == [event, event, ("publish", "other", {})]


@pytest.mark.parametrize("adapter", ["postgres"], indirect=True)
def test_postgres_pcap_cleanup_claims_only_unreferenced_objects(adapter):
    import psycopg

    now = datetime(2026, 8, 24, tzinfo=UTC)
    cutoff = now - timedelta(seconds=60)
    with psycopg.connect(adapter.database_url, autocommit=True) as control:
        control.execute(
            "INSERT INTO pcap_export_jobs (export_id,principal_scope,request_fingerprint,"
            "coalesce_fingerprint,parent_job_id,source_job_id,source_generation,status,"
            "attempt,lease_token,queued_at,data) VALUES "
            "('live','user','a','a','job','src','v','RUNNING',1,'current',%s,'{}'),"
            "('done','user','b','b','job','src','v','COMPLETED',1,NULL,%s,%s)",
            (cutoff, cutoff, json.dumps({"object_key": "published"})),
        )
        control.execute(
            "INSERT INTO pcap_capture_source_versions (source_kind,source_id,object_key,"
            "source_version_id,source_size_bytes,source_sha256,updated_at) "
            "VALUES ('PCAP_UPLOAD','src','capture','v',1,%s,%s)",
            ("a" * 64, now),
        )
        # Protected rows sort first, so filtering after LIMIT would lose eligible work.
        # Neither an unbound ID nor a digest-bound empty key may consume a slot.
        cleanup_ids = {}
        for key, state, created, lease in [
            ("active", "UPLOADING", cutoff, "current"),
            ("bad-id", "READY", cutoff, None),
            ("capture", "DELETING", cutoff, None),
            ("", "READY", cutoff, None),
            ("fresh", "UPLOADING", now, "old"),
            ("published", "READY", cutoff, None),
            ("ready", "READY", now, None),
            ("stale", "UPLOADING", cutoff, "old"),
        ]:
            cleanup_ids[key] = (
                key if key == "bad-id" else adapter._pcap_cleanup_id(key or "empty", key)
            )
            data = {
                "object_key": key,
                "state": state,
                "created_at": created.isoformat(),
                "export_id": "live",
                "attempt": 1,
                "lease_token": lease,
            }
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (cleanup_ids[key], json.dumps(data)),
            )

        states = "SELECT id,data->>'state' FROM controller_objects WHERE kind='pcap_export_cleanup'"
        deleted = []

        def delete(key):
            deleted.append((key, dict(control.execute(states))[cleanup_ids[key]]))

        adapter.blob_store.delete = delete
        removed = adapter.cleanup_pcap_export_orphans(now=now, max_age_seconds=60, limit=2)
        assert removed == ["ready", "stale"]
        assert deleted == [("ready", "DELETING"), ("stale", "DELETING")]
        assert dict(control.execute(states)) == {
            cleanup_ids["active"]: "UPLOADING",
            "bad-id": "READY",
            cleanup_ids["capture"]: "DELETING",
            cleanup_ids[""]: "READY",
            cleanup_ids["fresh"]: "UPLOADING",
            cleanup_ids["published"]: "READY",
        }


def test_sqlite_delete_rollback_and_reuse(tmp_path):
    path = tmp_path / "signature.db"
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(signature())
        repo.connection.execute(
            "CREATE TEMP TRIGGER reject_delete AFTER DELETE ON objects "
            "BEGIN SELECT RAISE(ABORT, 'delete fault'); END"
        )
        with pytest.raises(sqlite3.IntegrityError, match="delete fault"):
            repo.delete_payload_signature("shared")
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as other:
            query = "SELECT id FROM objects WHERE kind='payload_signature'"
            assert other.execute(query).fetchall() == [("shared",)]
            assert not repo.connection.in_transaction
            repo.connection.execute("DROP TRIGGER reject_delete")
            assert repo.delete_payload_signature("shared") is True
            assert other.execute(query).fetchall() == []


@pytest.mark.parametrize("failure", [False, True])
def test_sqlite_delete_borrows_an_active_transaction(tmp_path, failure):
    path = tmp_path / "borrowed.db"
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(signature())
        db = repo.connection
        db.execute("BEGIN")
        db.execute("CREATE TABLE private_work (n INTEGER)")
        if failure:
            db.execute(
                "CREATE TEMP TRIGGER reject_delete BEFORE DELETE ON objects "
                "BEGIN SELECT RAISE(ABORT, 'rejected'); END"
            )
            with pytest.raises(sqlite3.IntegrityError, match="rejected"):
                repo.delete_payload_signature("shared")
        else:
            assert repo.delete_payload_signature("shared") is True
        assert db.in_transaction
        assert db.execute("SELECT COUNT(*) FROM private_work").fetchone()[0] == 0
        db.rollback()
        assert repo.get_payload_signature("shared") == signature()


def _reject_signature_update(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TEMP TRIGGER reject_update AFTER UPDATE ON objects "
        "WHEN NEW.kind='payload_signature' AND NEW.id='a' "
        "BEGIN SELECT RAISE(ABORT, 'update fault'); END"
    )


def _stored_signatures(db: sqlite3.Connection) -> dict[str, dict[str, object]]:
    rows = db.execute("SELECT id,data FROM objects WHERE kind='payload_signature'")
    return {key: json.loads(data) for key, data in rows}


def _fail_signature_patch(
    client: TestClient, db: sqlite3.Connection, reader: sqlite3.Connection, fault: str
) -> None:
    if fault == "update-abort":
        _reject_signature_update(db)
    else:
        db.execute("PRAGMA busy_timeout=0")
        reader.execute("BEGIN")
        assert set(_stored_signatures(reader)) == {"a", "b"}  # Hold a shared lock through COMMIT.

    statements: list[str] = []
    db.set_trace_callback(statements.append)
    try:
        response = client.patch("/api/v1/payload-signatures/a", json={"name": "edited"})
    finally:
        db.set_trace_callback(None)
        reader.rollback()
    assert response.status_code == 500
    assert any(sql.startswith("INSERT INTO objects") for sql in statements)
    assert ("COMMIT" in statements) == (fault == "commit-busy")


@pytest.mark.parametrize("fault", ["update-abort", "commit-busy"])
def test_sqlite_signature_delete_after_failed_patch(tmp_path: Path, fault: str) -> None:
    path = tmp_path / "patch.db"
    original = {"id": "a", "name": "original", "created_at": "2026-01-01"}
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(original)
        repo.save_payload_signature({**original, "id": "b"})
        app = create_app(Settings(environment="test"), repo)
        client = TestClient(app, raise_server_exceptions=False)
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0)) as reader:
            _fail_signature_patch(client, repo.connection, reader, fault)
            active_after_patch = repo.connection.in_transaction
            deleted = client.delete("/api/v1/payload-signatures/b")
            assert deleted.status_code == 200
            assert deleted.json() == {"deleted": True, "signature_id": "b"}
            assert _stored_signatures(reader) == {"a": original}
            assert not active_after_patch
            assert not repo.connection.in_transaction
    with closing(SQLiteRepository(path)) as reopened:
        assert reopened.get_payload_signature("a") == original
        assert reopened.get_payload_signature("b") is None


@pytest.mark.parametrize("failure", [False, True])
def test_sqlite_signature_save_borrows_an_active_transaction(tmp_path: Path, failure: bool) -> None:
    path = tmp_path / "borrowed-save.db"
    original = {"id": "a", "name": "original"}
    updated = {**original, "name": "edited"}
    other = {**original, "id": "b"}
    with closing(SQLiteRepository(path)) as repo:
        repo.save_payload_signature(original)
        repo.save_payload_signature(other)
        db = repo.connection
        db.execute("BEGIN")
        db.execute("DELETE FROM objects WHERE kind='payload_signature' AND id='b'")
        if failure:
            _reject_signature_update(db)
            with pytest.raises(sqlite3.IntegrityError, match="update fault"):
                repo.save_payload_signature(updated)
        else:
            assert repo.save_payload_signature(updated) == updated
        assert db.in_transaction
        assert _stored_signatures(db) == {"a": original if failure else updated}
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:
            assert _stored_signatures(reader) == {"a": original, "b": other}
        db.rollback()
        assert _stored_signatures(db) == {"a": original, "b": other}
