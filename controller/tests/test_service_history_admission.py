"""Use the existing controller's real synthetic approval and comparison snapshots."""

import json
from dataclasses import replace
from datetime import datetime, timedelta
from importlib import import_module
from importlib.util import find_spec
from typing import Any

import pytest

from c2hunter_controller import historical_ai as dto
from c2hunter_controller import historical_baseline as h
from c2hunter_controller import historical_generation as g
from c2hunter_controller.historical_read import HistoricalReadSnapshot, memory_snapshot
from tests.historical_ai_fixtures import START, config, job, review, world


def admission() -> Any:
    name = "c2hunter_controller._service_admission"
    assert find_spec(name) is not None, "missing service-history admission"
    return import_module(name)


def inputs(
    *, target: dict[str, Any] | None = None, count: int = 3, reviewed: bool = True
) -> tuple[dto.HistoricalAdmissionInput, tuple[HistoricalReadSnapshot, ...]]:
    rows = [job(i, changed=False) for i in range(count)]
    data = world(target=target, sources=count, reference_jobs=rows, reviewed=reviewed)
    snapshots = tuple(
        memory_snapshot({r["id"]: r}, {}, r["id"], "APPROVAL", config(), review()) for r in rows
    )
    return dto.HistoricalAdmissionInput(**data), snapshots


def test_active_reference_must_bind_named_version_and_reviewed_receipts() -> None:
    value, refs = inputs()
    module = admission()
    result = module.admit(value, refs, version="service-history-v1")
    assert result.target.request.source_receipt_id is None
    assert result.target.request.scope.feature_version == "behavior-window-v1"
    assert value.generation is not None
    assert [r.request.source_receipt_id for r in result.history] == [
        s.source_receipt_id for s in value.generation.sources
    ]
    assert result.history == module.admit(value, refs[::-1], version=module.VERSION).history
    assert result.baseline_statuses == (("READY", 1),)
    assert set(result.warnings) >= {"HISTORY_MATCH_IS_NOT_BENIGN", "RETROSPECTIVE_NOT_AS_WAS"}
    for version in ("behavior-window-v1", "service-history-v2", None):
        with pytest.raises(ValueError, match="^SERVICE_VERSION$"):
            module.admit(value, refs, version=version)


@pytest.mark.parametrize(
    "sources,reviewed,status",
    [(0, True, "MISSING"), (1, True, "INSUFFICIENT"), (3, False, "INCOMPATIBLE")],
)
def test_unavailable_history_is_not_a_negative(sources: int, reviewed: bool, status: str) -> None:
    value, refs = inputs(count=sources, reviewed=reviewed)
    m = admission()
    result = m.admit(value, refs, version=m.VERSION)
    assert result.baseline_statuses == ((status, 1),)
    assert (result.target is None) == (not reviewed)
    if not reviewed:
        assert "TARGET_REVIEW_REQUIRED" in result.warnings and not result.history


@pytest.mark.parametrize("index", [0, 1, 2])
def test_same_job_and_future_receipts_never_supply_history(index: int) -> None:
    value, refs = inputs(target=job(index, changed=False))
    m = admission()
    result = m.admit(value, refs, version=m.VERSION)
    assert len(result.history) == index
    assert "TARGET_SOURCE_EXCLUDED" in result.warnings
    if index < 2:
        assert "FUTURE_OR_OVERLAPPING_WINDOWS_EXCLUDED" in result.warnings


def test_dataset_and_clock_bound_exclude_even_with_new_job_ids() -> None:
    raw = job(3)
    raw["dataset_id"] = "dataset-0"
    end = START + timedelta(days=1, seconds=60)
    start = end + timedelta(milliseconds=200)
    raw.update(start_time=start.isoformat(), end_time=(start + timedelta(seconds=60)).isoformat())
    for i, row in enumerate(raw["flow_records"]):
        row["timestamp"] = (start + timedelta(seconds=i)).isoformat()
    value, refs = inputs(target=raw)
    m = admission()
    result = m.admit(value, refs, version=m.VERSION)
    assert [j.request.event_start for j in result.history] == [START + timedelta(hours=12)]
    assert {"TARGET_SOURCE_EXCLUDED", "CLOCK_BOUND_OVERLAP"} <= set(result.warnings)


@pytest.mark.parametrize("collision", ["dataset", "clock"])
def test_distinct_reference_receipts_must_be_independent(collision: str) -> None:
    rows = [job(i, changed=False) for i in range(3)]
    if collision == "dataset":
        rows[1]["dataset_id"] = rows[0]["dataset_id"]
    else:
        start = START + timedelta(seconds=60, milliseconds=200)
        rows[1].update(
            start_time=start.isoformat(), end_time=(start + timedelta(minutes=1)).isoformat()
        )
        for i, row in enumerate(rows[1]["flow_records"]):
            row["timestamp"] = (start + timedelta(seconds=i)).isoformat()
    value = dto.HistoricalAdmissionInput(**world(reference_jobs=rows))
    refs = tuple(
        memory_snapshot({r["id"]: r}, {}, r["id"], "APPROVAL", config(), review()) for r in rows
    )
    m = admission()
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        m.admit(value, refs, version=m.VERSION)


def test_stale_and_known_partial_do_not_turn_into_normality() -> None:
    raw = job(18)
    args = world(target=raw)
    args["request"]["admitted_at"] = (START + timedelta(days=11)).isoformat()
    _, refs = inputs()
    m = admission()
    result = m.admit(dto.HistoricalAdmissionInput(**args), refs, version=m.VERSION)
    assert result.baseline_statuses == (("STALE", 1),)
    assert "STALE_REFERENCE" in result.warnings
    value, refs = inputs(target=dict(job(3), capture_incomplete=True))
    refused = m.admit(value, refs, version=m.VERSION)
    assert refused.target is None and "TARGET_PARTIAL_CAPTURE" in refused.warnings


@pytest.mark.parametrize("offset", [-100.5, 101, 100, -100])
@pytest.mark.parametrize("index", [0, 3])
def test_observed_clock_must_fit_review_on_both_sides(index: int, offset: float) -> None:
    rows = [job(i, changed=False) for i in range(4)]
    rows[index]["operations"] = {"sensors": {"sensor": {"clock_offset_ms": offset}}}
    value = dto.HistoricalAdmissionInput(**world(target=rows[3], reference_jobs=rows[:3]))
    refs = tuple(
        memory_snapshot({r["id"]: r}, {}, r["id"], "APPROVAL", config(), review()) for r in rows[:3]
    )
    m = admission()
    if abs(offset) <= 100:
        assert len(m.admit(value, refs, version=m.VERSION).history) == 3
    elif index == 3:
        result = m.admit(value, refs, version=m.VERSION)
        assert result.target is None and "SOURCE_CLOCK_UNCERTAIN" in result.warnings
        assert result.baseline_statuses == (("INCOMPATIBLE", 1),)
    else:
        with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
            m.admit(value, refs, version=m.VERSION)


def test_reanalysis_reuses_neither_its_parent_nor_a_partial_ancestor() -> None:
    m = admission()
    value, refs = inputs()
    parent = job(2, changed=False)
    child = dict(parent, id="reanalysis", parent_job_id=parent["id"])
    for lost in (False, True):
        parent["capture_incomplete"] = lost
        target = memory_snapshot(
            {parent["id"]: parent, child["id"]: child},
            {},
            child["id"],
            "COMPARISON",
            config(),
            review(),
        )
        raw = value.request.to_mapping()
        raw["analysis_job_id"] = child["id"]
        raw["payload"]["baseline_reference"]["target_source_binding_sha256"] = (
            target.source_binding_sha256
        )
        raw["request_fingerprint"] = dto.request_fingerprint(
            child["id"], raw["actor"], dto.FrozenAIAnalysisRunCreate(**raw["payload"])
        )
        current = dto.HistoricalAdmissionInput(
            request=dto.HistoricalAdmissionRequest.model_validate(raw),
            target=target.source,
            candidates=target.candidates,
            scope=value.scope,
            generation=value.generation,
            target_source_binding_sha256=target.source_binding_sha256,
        )
        result = m.admit(current, refs, version=m.VERSION)
        if lost:
            assert result.target is None and "TARGET_PARTIAL_CAPTURE" in result.warnings
        else:
            assert len(result.history) == 2 and "TARGET_SOURCE_EXCLUDED" in result.warnings


@pytest.mark.parametrize(
    "kind,reviewed",
    [(k, True) for k in ("window", "feature", "source", "lineage", "clock", "version")]
    + [("window", False)],
)
def test_even_a_repinned_generation_must_reproduce_approved_source_facts(
    kind: str, reviewed: bool
) -> None:
    value, refs = inputs(reviewed=reviewed)
    m = admission()
    doc = value.generation
    assert doc is not None
    first, *rest = doc.sources
    edited: Any = None
    if kind == "window":
        window, *others = doc.windows
        bad = replace(window, outbound_record_count=window.outbound_record_count + 1)
        edited = doc.model_copy(update={"windows": (bad, *others)})
    elif kind == "version":
        edited = doc.model_copy(update={"feature_version": "behavior-window-v2"})
    else:
        patches: dict[str, dict[str, object]] = {
            "feature": {"feature_observation_sha256": "a" * 64},
            "source": {"observation_sha256": "b" * 64},
            "lineage": {"ancestry_job_ids": (*first.ancestry_job_ids, "unrelated")},
            "clock": {"limitations": ("SOURCE_CLOCK_UNCERTAIN",)},
        }
        edited = doc.model_copy(update={"sources": (first.model_copy(update=patches[kind]), *rest)})
    scope = value.scope
    if kind != "version":
        scope = scope.model_copy(update={"active": g.generation_view(edited)})
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        m.admit(
            value.model_copy(update={"scope": scope, "generation": edited}), refs, version=m.VERSION
        )


def test_changed_epoch_revision_or_series_membership_cannot_use_old_approvals() -> None:
    value, refs = inputs()
    m = admission()
    scope = value.scope
    changed = scope.config.hosts[0].model_copy(update={"epoch": "reassigned"})
    for patch in (
        {"control_revision": 10},
        {"config": scope.config.model_copy(update={"hosts": (changed,)})},
        {"config": scope.config.model_copy(update={"identity_assertion": "SHARED_NAT"})},
    ):
        bad_value = value.model_copy(update={"scope": scope.model_copy(update=patch)})
        with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
            m.admit(bad_value, refs, version=m.VERSION)
    raw = job(0, changed=False)
    raw["flow_records"][0]["domain"] = "changed.example.test"
    new = memory_snapshot({raw["id"]: raw}, {}, raw["id"], "APPROVAL", config(), review())
    assert new.source.feature_observation_sha256 == refs[0].source.feature_observation_sha256
    assert new.source_binding_sha256 != refs[0].source_binding_sha256
    for group in (refs[:-1], (refs[1], *refs[1:]), (new, *refs[1:])):
        with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
            m.admit(value, group, version=m.VERSION)
    partial, originals = inputs(target=dict(job(3), capture_incomplete=True))
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        m.admit(partial, (new, *originals[1:]), version=m.VERSION)


def test_cumulative_limits_before_derivation_and_cooperative_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value, refs = inputs()
    m = admission()
    result = m.admit(value, refs, version=m.VERSION)
    assert result.rows == 36 and result.windows == 4 and result.input_bytes > 0
    assert result.input_bytes == m.admit(value, refs[::-1], version=m.VERSION).input_bytes
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        m.admit(value, refs * 6, version=m.VERSION)
    for field, bound in (("MAX_ROWS", 36), ("MAX_WINDOWS", 4), ("MAX_BYTES", result.input_bytes)):
        with monkeypatch.context() as context:
            context.setattr(m, field, bound)
            assert m.admit(value, refs, version=m.VERSION) == result
            context.setattr(m, field, bound - 1)
            with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
                m.admit(value, refs, version=m.VERSION)
    calls = iter((0, 1, 2, 3))
    monkeypatch.setattr(m, "monotonic_ns", lambda: next(calls, 10**15))
    with pytest.raises(ValueError, match="^SERVICE_TIMEOUT$"):
        m.admit(value, refs, version=m.VERSION)


def _encoded_size(value: object) -> int:
    def encode(item: Any) -> object:
        if isinstance(item, datetime):
            return item.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if isinstance(item, h.FrozenObject):
            return h.thaw_original_json(item)
        return vars(item)

    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=encode)
    return len(text.encode())


def test_budget_counts_full_source_objects_and_all_bindings_before_first_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = job(3)
    raw["allowlist"] = [{"type": "IP", "value": "192.0.2.9", "description": '한글 "예외"'}]
    value, refs = inputs(target=raw)
    m = admission()
    assert value.generation is not None
    components = (
        value.request,
        value.scope,
        value.candidates,
        value.target.source_binding(),
        value.target_source_binding_sha256,
        *(r.source.source_binding() for r in refs),
        *(r.source_binding_sha256 for r in refs),
    )
    size = sum(map(_encoded_size, components)) + len(g.generation_json(value.generation).encode())
    assert m.admit(value, refs, version=m.VERSION).input_bytes == size
    monkeypatch.setattr(m.b, "build_behavior_windows", lambda *_: pytest.fail("late preflight"))
    for field, limit in (("MAX_BYTES", size - 1), ("MAX_ROWS", 35)):
        with monkeypatch.context() as context:
            context.setattr(m, field, limit)
            with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
                m.admit(value, refs, version=m.VERSION)


@pytest.mark.parametrize("side", ["target", "reference"])
def test_tcp_qualification_uses_only_each_jobs_saved_gates(side: str) -> None:
    target = job(3)
    target["analysis"].update(
        c2_policy_version="service-v1",
        tcp_allow_legacy_without_flags=False,
        tcp_scan_probe_ratio=0.6,
        tcp_established_contribution=15,
    )
    rows = [job(i, changed=False) for i in range(2)]
    rows[0]["analysis"].update(
        tcp_require_established_outbound=True,
        tcp_syn_retry_min_intervals=5,
        tcp_outbound_initiated_contribution=2,
    )
    value = dto.HistoricalAdmissionInput(**world(target=target, sources=2, reference_jobs=rows))
    refs = tuple(
        memory_snapshot({r["id"]: r}, {}, r["id"], "APPROVAL", config(), review()) for r in rows
    )
    m = admission()
    result = m.admit(value, refs[::-1], version=m.VERSION)
    if side == "target":
        assert result.target.tcp_parameters == (
            ("tcp_allow_legacy_without_flags", False),
            ("tcp_scan_probe_ratio", 0.6),
        )
    else:
        first, second = result.history
        assert first.tcp_parameters == (
            ("tcp_require_established_outbound", True),
            ("tcp_syn_retry_min_intervals", 5),
        )
        assert second.tcp_parameters == ()


def test_unreviewed_target_without_history_still_rejects_unmatched_capture() -> None:
    value, refs = inputs(count=0, reviewed=False)
    m = admission()
    result = m.admit(value, refs, version=m.VERSION)
    assert result.windows == 1 and result.target is None and result.history == ()
    assert result.baseline_statuses == (("INCOMPATIBLE", 1),)
    assert set(result.warnings) == {
        *m.b.BASE_LIMITATIONS,
        "TARGET_REVIEW_REQUIRED",
        "PRODUCER_COMPLETENESS_UNKNOWN",
    }
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        m.admit(value, refs, version=m.VERSION, captures=(b"not bound",))


def test_policy_is_saved_per_job_and_only_original_capture_can_supply_dns() -> None:
    raw = job(3)
    raw["allowlist"] = [
        {"type": "DOMAIN_SUFFIX", "value": "a.example.test", "description": "saved"},
        {"type": "IP", "value": "192.0.2.6", "description": "old", "enabled": False},
    ]
    value, refs = inputs(target=raw)
    m = admission()
    result = m.admit(value, refs, version=m.VERSION)
    assert [entry.type for entry in result.target.entries] == ["DOMAIN_SUFFIX"]
    assert result.target.capture is None and all(not j.entries for j in result.history)
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        m.admit(value, refs, version=m.VERSION, captures=(b"not bound",))
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        m.admit(value, refs, version=m.VERSION, captures=(bytes((1 << 20) + 1),))
    del raw["allowlist"]
    value, refs = inputs(target=raw)
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        m.admit(value, refs, version=m.VERSION)


@pytest.mark.parametrize("profiles", [127, 128])
@pytest.mark.parametrize(
    "veto", ["TARGET_PARTIAL_CAPTURE", "TARGET_REVIEW_REQUIRED", "SOURCE_CLOCK_UNCERTAIN"]
)
def test_veto_still_charges_raw_profiles_including_the_approved_source(
    profiles: int, veto: str
) -> None:
    m = admission()
    raw = job(3)
    if veto == "TARGET_PARTIAL_CAPTURE":
        raw["capture_incomplete"] = True
    elif veto == "SOURCE_CLOCK_UNCERTAIN":
        raw["operations"] = {"sensors": {"sensor": {"clock_offset_ms": 101}}}
    sample = raw["flow_records"][0]
    raw["flow_records"] = [
        dict(sample, destination_ip=f"192.0.2.{i}") for i in range(1, profiles + 1)
    ]
    value, refs = inputs(target=raw, count=1, reviewed=veto != "TARGET_REVIEW_REQUIRED")
    assert value.generation is not None and len(value.generation.windows) == 1
    if profiles == 128:
        with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
            m.admit(value, refs, version=m.VERSION)
        return
    result = m.admit(value, refs, version=m.VERSION)
    assert result.windows == 128
    assert result.target is None and result.history == ()
    assert result.baseline_statuses == (("INCOMPATIBLE", profiles),)
    assert set(result.warnings) == {*m.b.BASE_LIMITATIONS, veto, "PRODUCER_COMPLETENESS_UNKNOWN"}


def test_real_profile_limit_is_not_reported_as_changed_approval() -> None:
    m = admission()
    raw = job(3)
    sample = raw["flow_records"][0]
    raw["flow_records"] = [dict(sample, destination_ip=f"192.0.2.{i}") for i in range(1, 129)]
    value, refs = inputs(target=raw, count=0)
    assert m.admit(value, refs, version=m.VERSION).windows == 128
    raw["flow_records"].append(dict(sample, destination_ip="192.0.2.129"))
    value, refs = inputs(target=raw, count=0)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        m.admit(value, refs, version=m.VERSION)
