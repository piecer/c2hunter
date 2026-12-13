"""Observable order of worker checks before handing a source to the builder."""

from dataclasses import replace
from typing import cast

import pytest
from test_pcap_posting_index_operation_b2b import _settings
from test_pcap_posting_index_repository import _claim, _prepare

from c2hunter_controller.pcap_posting_index import (
    PostingIndexPermanentError,
    PostingIndexTransientError,
)
from c2hunter_controller.pcap_posting_index_worker import (
    PostingIndexRepository,
    create_posting_operation_builder,
)
from c2hunter_controller.repositories import MemoryRepository


@pytest.mark.parametrize(
    "cut,expected,error,code",
    [
        ("claim", [], PostingIndexPermanentError, "POSTING_TASK_STALE"),
        ("contract", [], PostingIndexPermanentError, "POSTING_CONTRACT_UNSUPPORTED"),
        ("early", ["cancel"], PostingIndexTransientError, "POSTING_BUILD_CANCELLED"),
        (
            "parent",
            ["cancel", "clock", "version", "parent"],
            PostingIndexPermanentError,
            "POSTING_PARENT_INVALID",
        ),
        (
            "late",
            ["cancel", "clock", "version", "parent", "cancel"],
            PostingIndexTransientError,
            "POSTING_BUILD_CANCELLED",
        ),
    ],
)
def test_posting_cancellation_order(monkeypatch, cut, expected, error, code):
    repository = MemoryRepository()
    source, parent, _, _ = _prepare(repository)
    claimed, _ = _claim(repository, source, parent)
    if cut in {"claim", "contract"}:
        spec = replace(
            claimed.spec, filter_contract_version=claimed.spec.filter_contract_version + 1
        )
        claimed = replace(claimed, spec=spec)
    trace = []
    get_version = repository.get_capture_source_version
    get_parent = repository.get_structural_index
    invalid_parent = ValueError("invalid parent")

    def version(source_id):
        trace.append("version")
        return get_version(source_id)

    def structural_index(binding):
        trace.append("parent")
        if cut == "parent":
            raise invalid_parent
        return get_parent(binding)

    def cancel():
        trace.append("cancel")
        return cut not in {"late", "parent"} or "parent" in trace

    def clock():
        trace.append("clock")
        return 0.0

    monkeypatch.setattr(repository, "get_capture_source_version", version)
    monkeypatch.setattr(repository, "get_structural_index", structural_index)
    monkeypatch.setattr(repository, "open_job_capture", lambda _: pytest.fail("unexpected open"))
    assert claimed.lease_token is not None
    operation = create_posting_operation_builder(_settings(), monotonic=clock)(
        cast(PostingIndexRepository, repository),
        task=claimed,
        attempt=claimed.attempt,
        lease_token="stale" if cut == "claim" else claimed.lease_token,
        deadline=10.0,
        should_cancel=cancel,
    )
    try:
        assert trace == []
        with pytest.raises(error) as caught:
            operation()
        assert caught.value.code == code
        if cut == "parent":
            assert caught.value.__cause__ is invalid_parent
        assert trace == expected
    finally:
        repository.close()
