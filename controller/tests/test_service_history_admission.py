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


def test_history_flow_addresses_are_parsed_once_in_each_projection(monkeypatch):
    from c2hunter_controller import historical_source as source

    value, _ = inputs(count=0)
    binding = value.target.source_binding()
    unique = {ip for f in value.target.strict_flows for ip in (f.source_ip, f.destination_ip)}
    calls = []
    parse = source.ip_address

    def tracked(address):
        calls.append(address)
        return parse(address)

    monkeypatch.setattr(source, "ip_address", tracked)
    for _ in range(2):
        calls.clear()
        assert source._flows(binding) == value.target.strict_flows
        assert sorted(calls) == sorted(unique)
    # Do not borrow a classification from a previous call under another scope.
    displaced = binding.model_copy(update={"internal_networks": ("0.0.0.0/0",)})
    assert source._flows(displaced) == value.target.strict_flows
    assert len(calls) == 2 * len(unique)


def test_admission_reuses_declared_field_rules_not_dto_values(monkeypatch):
    value, refs = inputs()
    m = admission()
    expected = m.admit(value, refs, version=m.VERSION)
    resolve = h.get_origin
    checks = []

    def track(kind):
        checks.append(kind)
        return resolve(kind)

    monkeypatch.setattr(h, "get_origin", track)
    assert m.admit(value, refs, version=m.VERSION) == expected
    assert not checks
    with pytest.raises(ValueError):
        h.Absent.model_validate({"present": 0})
    assert h.Absent.model_validate({"present": False}).present is False


def test_repeated_flow_preflight_resolves_only_schema_not_measurements(monkeypatch):
    value, refs = inputs()
    flow = value.target.strict_flows[0]
    g._snapshot_flow(flow)
    original = g.get_origin
    calls = []

    def record(kind):
        if kind is int or kind is float or kind is bool or kind is str:
            calls.append(kind)
        return original(kind)

    monkeypatch.setattr(g, "get_origin", record)
    for source in (value.target, *(r.source for r in refs)):
        for item in source.strict_flows:
            g._snapshot_flow(item)
    assert not calls
    for bad in ({"total_bytes": True}, {"tcp_flags_observed": 1}, {"domain": 7}):
        with pytest.raises(ValueError, match="BASELINE_GENERATION_MISMATCH"):
            g._snapshot_flow(replace(flow, **bad))


@pytest.mark.parametrize("capacity", [5, 12, 13])
def test_known_key_refusal_keeps_the_exact_meter_state(capacity):
    raw = {"source_ip": True}
    original = h._OriginalBudget(capacity)
    with pytest.raises(ValueError, match="BASELINE_SOURCE_LIMIT"):
        original.visit(raw)
    # Original admission checks the unquoted length before charging the key.
    assert (original.nodes, original.size) == (2, 3 if capacity < 12 else 14)
    canonical = dto._CanonicalBudget(capacity)
    with pytest.raises(dto.HistoricalAIError, match="BASELINE_RUN_SNAPSHOT_LIMIT"):
        canonical.visit(raw)
    # The canonical lower bound includes the two quote bytes.
    assert (canonical.nodes, canonical.size, canonical.active) == (2, 3, set())


def test_schema_keys_keep_node_and_byte_charges_without_repeated_encoding(monkeypatch):
    value, refs = inputs()
    m = admission()
    expected = m.admit(value, refs, version=m.VERSION)
    measured = []
    original = h._plain_string_bytes

    def track(text):
        if text in ("source_ip", "destination_ip", "flow_records"):
            measured.append(text)
        return original(text)

    monkeypatch.setattr(h, "_plain_string_bytes", track)
    assert m.admit(value, refs, version=m.VERSION) == expected
    assert not measured
    for budget in (h._OriginalBudget(128), dto._CanonicalBudget(128)):
        budget.visit({"source_ip": "example", "destination_ip": None})
        assert budget.nodes == 5
        assert budget.size == len('{"source_ip":"example","destination_ip":null}')


def test_frozen_row_is_validated_once_at_the_tighter_budget(monkeypatch: pytest.MonkeyPatch):
    raw = h.FrozenObject((("label", "shared"),))
    checked = []
    validate = h._validate_original

    def track(value, **kwargs):
        if value is raw:
            checked.append(kwargs.get("max_bytes"))
        return validate(value, **kwargs)

    monkeypatch.setattr(h, "_validate_original", track)
    assert h._row_frozen_object(raw) is raw
    assert checked == [65536]
    # The prior invocation never makes a changed object valid on the next one.
    object.__setattr__(raw, "entries", (("label", "x" * 65536),))
    with pytest.raises(ValueError, match="BASELINE_SOURCE_LIMIT"):
        h._row_frozen_object(raw)


def test_history_budget_common_strings_need_no_json_copies_or_per_character_charges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = 'service "updates" \\ name' * 2500
    size = len(json.dumps(text, ensure_ascii=False).encode())
    budget = dto._CanonicalBudget(size)
    calls = []
    charge = budget.add

    def record(amount: int) -> None:
        calls.append(amount)
        charge(amount)

    def unexpected(*args: Any, **kwargs: Any) -> None:
        pytest.fail("serialized an ASCII history scalar to measure it")

    monkeypatch.setattr(budget, "add", record)
    with monkeypatch.context() as scoped:
        scoped.setattr(h.json, "dumps", unexpected)
        assert h._validate_original(text, max_bytes=size) == size
    budget.visit(text)
    assert budget.size == size and len(calls) == 1
    with pytest.raises(ValueError, match="BASELINE_SOURCE_LIMIT"):
        h._validate_original(text, max_bytes=size - 1)
    with pytest.raises(dto.HistoricalAIError, match="BASELINE_RUN_SNAPSHOT_LIMIT"):
        dto._CanonicalBudget(size - 1).visit(text)


@pytest.mark.parametrize("text", ["", "normal", "\\", '"', "도메인🦉", "\u2028", "é"])
def test_history_string_byte_limits_match_original_encoding(text: str) -> None:
    expected = len(json.dumps(text, ensure_ascii=False).encode())
    assert h._validate_original(text, max_bytes=expected) == expected
    budget = dto._CanonicalBudget(expected)
    budget.visit(text)
    assert budget.size == expected


@pytest.mark.parametrize("text", ["\x00", "\x1f", "\x7f", "\x9f", "\ud800"])
def test_history_original_still_rejects_control_and_surrogate_characters(text: str) -> None:
    with pytest.raises(ValueError, match="BASELINE_SOURCE_INVALID"):
        h._validate_original("prefix" + text)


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
