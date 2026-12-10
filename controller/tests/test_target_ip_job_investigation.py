"""JOB-AI preparation must not widen a selected analysis back to raw input."""

from copy import deepcopy

import pytest
from test_https_beacon_pipeline import PEER, request

from c2hunter_controller import ai_job_investigation_read as reader
from c2hunter_controller.ai_investigation_contract import canonical_bytes, digest
from c2hunter_controller.ai_job_investigation_schema import JobPreparation
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


def source(target="10.0.0.1"):
    raw = request(single_host_detection_enabled=True)
    unrelated = request(peers=(PEER, "203.0.113.99"))["flow_records"]
    for row in unrelated:
        for field in ("source_ip", "destination_ip"):
            if row[field] == "10.0.0.1":
                row[field] = "10.0.0.2"
    raw["flow_records"].extend(unrelated)
    raw.update(id="job", status="COMPLETED", capture_incomplete=True)
    if target is not None:
        raw["analysis"]["target_ip"] = target
    return raw


@pytest.fixture(params=["memory", "sqlite"])
def repository(request, tmp_path):
    repo = (
        MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "job.db")
    )
    try:
        yield repo
    finally:
        repo.close()


def test_job_preparation_scopes_projection_and_discovery_without_changing_source(
    repository, monkeypatch
):
    raw = source()
    repository.save_job(raw)
    before = deepcopy(repository.get_job("job"))
    selected = [
        r for r in before["flow_records"] if "10.0.0.1" in (r["source_ip"], r["destination_ip"])
    ]
    calls = []
    original = reader.discover

    def discover(metadata, rows):
        calls.append(deepcopy(rows))
        return original(metadata, rows)

    monkeypatch.setattr(reader, "discover", discover)
    prep = repository.read_job_investigation_source("job")
    assert calls == [selected]
    assert len(prep.snapshot.rows) == 12
    assert {r.direction for r in prep.snapshot.rows} == {"INBOUND", "OUTBOUND"}
    assert {peer.ip for peer in prep.pool.entries} == {"10.0.0.1", PEER}
    assert prep.pool.source_sha256 == prep.snapshot.binding.source_sha256
    assert prep.snapshot.binding.rows_sha256 == digest([digest(row) for row in selected])
    metadata = reader.bounded._metadata(before)
    assert prep.snapshot.binding.metadata_sha256 == digest(metadata)
    assert repository.get_job("job") == before
    assert (
        repository.read_job_investigation_source(
            "job", expected_source_sha256=prep.snapshot.binding.source_sha256
        )
        == prep
    )
    assert JobPreparation.model_validate_json(canonical_bytes(prep.model_dump())) == prep


@pytest.mark.parametrize("target,expected_rows", [(None, 36), ("192.0.2.200", 0)])
def test_absent_target_preserves_source_and_unmatched_target_is_empty(
    repository, target, expected_rows
):
    raw = source(target)
    repository.save_job(raw)
    prep = repository.read_job_investigation_source("job")
    assert len(prep.snapshot.rows) == expected_rows
    if target is None:
        assert prep.snapshot == reader._project(reader.bounded._metadata(raw), raw["flow_records"])
    else:
        assert prep.pool.entries == ()
        assert prep.pool.observed_peers == 0
        assert prep.pool.discovery.state == "UNAVAILABLE"
    assert JobPreparation.model_validate_json(canonical_bytes(prep.model_dump())) == prep


@pytest.mark.parametrize("axis", ["rows", "row_bytes"])
def test_target_does_not_bypass_raw_admission_before_projection(repository, monkeypatch, axis):
    raw = source()
    unrelated = raw["flow_records"][-1]
    if axis == "rows":
        raw["flow_records"] = [unrelated] * 8193
    else:
        raw["flow_records"] = [dict(unrelated, unused="x" * 65536)]
    repository.save_job(raw)

    def premature(*args, **kwargs):
        raise AssertionError("raw limit must fail before projection/discovery")

    monkeypatch.setattr(reader, "_project", premature)
    monkeypatch.setattr(reader, "discover", premature)
    with pytest.raises(ValueError, match="SOURCE_LIMIT"):
        repository.read_job_investigation_source("job")


@pytest.mark.parametrize("change", ["target", "selected_row", "coverage"])
def test_expected_scoped_source_rejects_changed_binding_before_discovery(
    repository, monkeypatch, change
):
    raw = source()
    repository.save_job(raw)
    prep = repository.read_job_investigation_source("job")
    if change == "target":
        raw["analysis"]["target_ip"] = "10.0.0.2"
    elif change == "selected_row":
        raw["flow_records"][0]["total_bytes"] += 1
    else:
        raw["capture_incomplete"] = False
    repository.save_job(raw)

    def premature(*args, **kwargs):
        raise AssertionError("source check must precede discovery")

    monkeypatch.setattr(reader, "discover", premature)
    with pytest.raises(ValueError, match="SOURCE_CHANGED"):
        repository.read_job_investigation_source(
            "job", expected_source_sha256=prep.snapshot.binding.source_sha256
        )


def test_scoped_preparation_survives_sqlite_reopen_and_persisted_custody(tmp_path):
    from c2hunter_controller.ai_job_investigation_store import (
        JobInvestigationRunStore,
        initialize_job_investigation_store,
    )

    path = tmp_path / "custody.db"
    repo = SQLiteRepository(path)
    try:
        repo.save_job(source())
        before = deepcopy(repo.get_job("job"))
        prep = repo.read_job_investigation_source("job")
        initialize_job_investigation_store(repo)
        store = JobInvestigationRunStore(repo)
        run, created = store.admit(
            owner_id="analyst",
            job_id="job",
            idempotency_key="scope",
            request_json=canonical_bytes({"idempotency_key": "scope"}),
            binding_json=canonical_bytes(prep.snapshot.binding.model_dump()),
            snapshot_json=canonical_bytes(prep.model_dump()),
        )
        assert created
    finally:
        repo.close()
    reopened = SQLiteRepository(path)
    try:
        stored = JobInvestigationRunStore(reopened).saved_input("analyst", "job", run["id"])
        assert stored is not None
        saved = JobPreparation.model_validate_json(stored["snapshot_json"])
        assert saved == prep
        assert len(saved.snapshot.rows) == 12
        assert (
            reopened.read_job_investigation_source(
                "job", expected_source_sha256=saved.snapshot.binding.source_sha256
            )
            == saved
        )
        assert reopened.get_job("job") == before
    finally:
        reopened.close()
