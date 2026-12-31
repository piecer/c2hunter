"""Per-job candidate pages select by source position, not global IP occurrence."""

from contextlib import closing
from unittest.mock import Mock

import psycopg
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.pq import TransactionStatus

from c2hunter_controller import job_candidates_api
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from tests import test_postgres_schema_lifecycle as lifecycle
from tests.test_candidate_workflow_extraction import decision

database = lifecycle.database
URL = "/api/v1/analysis-jobs/job/candidates"


@pytest.fixture
def pg(database):
    dsn, _ = database
    with closing(lifecycle.repository(dsn)) as repo:
        repo.initialize_schema()
        repo.save_job({"id": "job", "status": "COMPLETED"})
        repo.save_candidates(
            "job",
            [
                {
                    "id": f"c{i}",
                    "candidate_ip": "192.0.2.1",
                    "last_seen": "2026-01-01T01:00:00Z",
                    "score": 90,
                    "severity": "HIGH" if i % 2 else "LOW",
                    "excluded": i == 3,
                    "evidence": [{"type": "fact", "text": "가" * 250}],
                    "flow_count": "5",
                }
                for i in range(64)
            ],
        )
        yield repo


def test_job_candidate_page_hydrates_only_selected_postgres_rows(pg, monkeypatch):
    app = create_app(Settings(environment="test"), pg)
    with TestClient(app) as api:
        original = job_candidates_api._public_candidate
        materialized = Mock(wraps=original)
        monkeypatch.setattr(job_candidates_api, "_public_candidate", materialized)
        monkeypatch.setattr(pg, "get_candidates", Mock(side_effect=AssertionError("whole job")))
        page = api.get(URL, params={"page_size": 2, "page": 2, "severity": "HIGH"}).json()
        assert [item["id"] for item in page["items"]] == ["c7", "c9"]
        assert page["total"] == 31 and page["workflow_counts"]["needs_review"] == 63
        assert all(item["evidence"][0]["text"] == "가" * 250 for item in page["items"])
        assert materialized.call_count == 2
        assert api.get(URL, params={"page": 100}).json()["items"] == []
        assert materialized.call_count == 2


def test_job_candidate_page_matches_canonical_filters_and_preserves_snapshot(pg, monkeypatch):
    pg.save_candidate_decision(dict(decision("d"), candidate_id="c5"))
    pg.save_candidate_decision(dict(decision("f", verdict="FALSE_POSITIVE"), candidate_id="c3"))
    pg.save_candidate_ti_lookup(
        {
            "id": "ti",
            "candidate_id": "c7",
            "fetched_at": "now",
            "providers": {"misp": {"event_count": 2}},
        }
    )
    reference = FastAPI()
    reference.include_router(job_candidates_api.job_candidates_router(pg))
    app = create_app(Settings(environment="test"), pg)
    with TestClient(reference) as baseline, TestClient(app) as api:
        for query in (
            {"sort": "-ti_priority"},
            {"verdict": "FALSE_POSITIVE"},
            {"workflow_status": "ACTION_REQUIRED"},
            {"ti_filter": "MISP_MATCH"},
            {"severity": "LOW", "page": 3},
            {"include_suppressed": True, "sort": "-last_seen"},
            {"minimum_score": 91},
        ):
            params = {**query, "page_size": 3}
            assert api.get(URL, params=params).json() == baseline.get(URL, params=params).json()
        before = baseline.get(URL, params={"page_size": 2}).json()
        old = pg.list_candidate_workflow_records

        def replace(ids):
            with closing(pg.for_background_worker()) as peer:
                peer.save_candidates("job", [{"id": "new", "score": 100}])
            return old(ids)

        with monkeypatch.context() as patch:
            patch.setattr(pg, "list_candidate_workflow_records", replace)
            assert api.get(URL, params={"page_size": 2}).json() == before
        assert api.get(URL).json()["items"][0]["id"] == "new"


def test_job_page_preserves_client_encoding_error_in_unselected_evidence(pg):
    reference = FastAPI()
    reference.include_router(job_candidates_api.job_candidates_router(pg))
    app = create_app(Settings(environment="test"), pg)
    with TestClient(reference) as baseline, TestClient(app) as api:
        # No candidate meets the filter, but the full read still has to send Korean evidence.
        pg.connection.execute("SET client_encoding = 'LATIN1'")
        pg.connection.commit()
        try:
            for client in (baseline, api):
                with pytest.raises(psycopg.errors.UntranslatableCharacter):
                    client.get(URL, params={"minimum_score": 100})
                assert pg.connection.info.transaction_status == TransactionStatus.IDLE
        finally:
            pg.connection.execute("RESET client_encoding")
            pg.connection.commit()
        assert api.get(URL, params={"minimum_score": 100}).json()["total"] == 0


def test_one_large_row_does_not_force_a_second_full_read(pg, monkeypatch):
    from c2hunter_controller import job_candidate_window

    with pg._shared_cursor() as cursor:
        cursor.execute(
            "UPDATE candidate_records SET data=jsonb_set(data,'{extra}',to_jsonb(%s::text)) "
            "WHERE candidate_id='c1'",
            ("a" * 8192,),
        )
    app = create_app(Settings(environment="test"), pg)
    with TestClient(app) as api:
        fetched = Mock(wraps=job_candidate_window._fetch)
        monkeypatch.setattr(job_candidate_window, "_fetch", fetched)
        monkeypatch.setattr(pg, "get_candidates", Mock(side_effect=AssertionError("whole job")))
        page = api.get(URL, params={"page_size": 2}).json()
        assert [item["id"] for item in page["items"]] == ["c0", "c1"]
        assert page["items"][1]["extra"] == "a" * 8192
        assert [key for call in fetched.call_args_list for key in call.args[2]] == ["c0"]


@pytest.mark.parametrize("legacy", ["verdict", "wrong-id", "missing-id"])
def test_late_legacy_candidate_never_refetches_large_originals(pg, monkeypatch, legacy):
    from c2hunter_controller import job_candidate_window

    rows: list[dict[str, object]] = [{"id": f"c{i}", "score": 1} for i in range(1000)]
    for row in rows[16:-1]:
        row["evidence"] = [{"text": "x" * 8192}]
    rows[-1]["current_verdict"] = {"verdict": "UNDER_REVIEW"}
    rows[-1]["score"] = 100
    pg.save_candidates("job", rows)
    if legacy != "verdict":
        value = '{"id":"other"}' if legacy == "wrong-id" else "{}"
        with pg._shared_cursor() as cursor:
            cursor.execute(
                "UPDATE candidate_records SET data=(data - 'id') || %s::jsonb "
                "WHERE candidate_id='c999'",
                (value,),
            )
    with TestClient(create_app(Settings(environment="test"), pg)) as api:
        fetched = Mock(wraps=job_candidate_window._fetch)
        monkeypatch.setattr(job_candidate_window, "_fetch", fetched)
        monkeypatch.setattr(pg, "get_candidates", Mock(side_effect=AssertionError("second scan")))
        if legacy == "missing-id":
            with pytest.raises(KeyError, match="^'id'$"):
                api.get(URL, params={"page_size": 1})
        else:
            page = api.get(URL, params={"page_size": 1}).json()
            assert page["total"] == 1000 and page["workflow_counts"]["in_review"] == 1
            assert page["items"][0]["id"] == ("other" if legacy == "wrong-id" else "c999")
        keys = [key for call in fetched.call_args_list for key in call.args[2]]
        assert set(keys).isdisjoint(r["id"] for r in rows[16:-1])
        assert len(keys) == len(set(keys))


@pytest.mark.parametrize("profile", ["small", "large", "workflows"])
def test_window_avoids_double_loading_unprofitable_jobs(pg, monkeypatch, profile):
    if profile == "small":
        pg.save_candidates("job", [{"id": "c0", "score": 1}])
    elif profile == "large":
        with pg._shared_cursor() as cursor:
            cursor.execute(
                "UPDATE candidate_records SET data=jsonb_set(data,'{extra}',to_jsonb(%s::text))",
                ("x" * 8192,),
            )
    else:
        for i in range(64):
            pg.save_candidate_ti_lookup({"id": str(i), "candidate_id": f"c{i}", "fetched_at": "a"})
    app = create_app(Settings(environment="test"), pg)
    with TestClient(app) as api:
        full = Mock(wraps=pg.get_candidates)
        monkeypatch.setattr(pg, "get_candidates", full)
        assert api.get(URL, params={"page_size": 1}).json()["items"][0]["id"] == "c0"
        full.assert_called_once_with("job")


def test_job_candidate_page_checks_off_page_data_and_borrows_existing_transaction(pg):
    with TestClient(create_app(Settings(environment="test"), pg)) as api:
        with pg._shared_cursor() as cursor:
            cursor.execute(
                "UPDATE candidate_records SET data=data || %s::jsonb WHERE candidate_id='c62'",
                ('{"flow_count":"bad count"}',),
            )
        with pytest.raises(ValueError, match="bad count"):
            api.get(URL, params={"page_size": 1, "severity": "HIGH"})
        pg.connection.execute("DELETE FROM candidate_records WHERE candidate_id='c62'")
        try:
            assert api.get(URL, params={"page_size": 1}).json()["total"] == 62
            assert pg.connection.info.transaction_status == TransactionStatus.INTRANS
        finally:
            pg.connection.rollback()
        with pytest.raises(ValueError, match="bad count"):
            api.get(URL, params={"page_size": 1})


@pytest.mark.parametrize(
    "extra",
    [
        {"evidence": [{"text": "x" * 8192}]},
        {"current_verdict": {"verdict": "UNDER_REVIEW"}},
        {"192.0.2.1": None, "last_seen": "z"},
        {"flow_count": ["bad"]},
    ],
)
def test_job_candidate_page_legacy_rows_use_canonical_projection(pg, extra):
    rows = pg.get_candidates("job")
    rows.append({"id": "c", "score": 1, **extra})
    pg.save_candidates("job", rows)
    reference = FastAPI()
    reference.include_router(job_candidates_api.job_candidates_router(pg))
    app = create_app(Settings(environment="test"), pg)
    with TestClient(reference) as baseline, TestClient(app) as api:
        if isinstance(extra.get("flow_count"), list):
            with pytest.raises(TypeError):
                api.get(URL)
        else:
            params = {"page_size": 100, "sort": "-last_seen"}
            assert api.get(URL, params=params).json() == baseline.get(URL, params=params).json()
