"""Offline manual-review scope against synthetic, saved controller jobs."""

import json
from collections.abc import Callable
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from types import SimpleNamespace
from typing import Any, TypeGuard

import pytest
from c2hunter_analysis.intelligence_matching import Hit, Observation, match_snapshot
from fastapi.testclient import TestClient

from c2hunter_controller import historical_baseline, historical_read, jobs
from c2hunter_controller._discovery_scope import _Occurrence, _Row, review_scope
from c2hunter_controller.app import create_app
from c2hunter_controller.capture_limits import limit_flow_records
from c2hunter_controller.config import Settings
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate

_START = datetime(2026, 1, 1, tzinfo=UTC)
_HOST = "192.0.2.10"
_PEER = "203.0.113.31"
_JOBS = "/api/v1/analysis-jobs"
_AGGREGATE = (
    '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":0,'
    '"bursts":[],"parser":"NONE","meta":[]}'
)


def _row(peer: str = _PEER, **changes: Any) -> dict[str, Any]:
    return {
        "sensor_id": "s1",
        "timestamp": _START,
        "source_ip": _HOST,
        "destination_ip": peer,
        "source_port": 41000,
        "destination_port": 443,
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "packet_count": 1,
        "total_bytes": 100,
        "duration_seconds": 0,
    } | changes


def _saved(
    rows: list[dict[str, Any]],
    *,
    allowlist: list[dict[str, Any]] | None = None,
    max_packets: int | None = None,
    post_cut: bool = False,
    **parameters: Any,
) -> historical_read._Acquired:
    request = AnalysisJobCreate.model_validate(
        {
            "name": "synthetic",
            "idempotency_key": "offline",
            "sensor_ids": ["s1"],
            "start_time": _START,
            "end_time": _START + timedelta(hours=1),
            "mode": "HISTORICAL",
            "capture": {"max_packets": max_packets},
            "analysis": parameters,
            "internal_networks": ["192.0.2.0/24"],
            "flow_records": rows,
        }
    )
    job = jobs.build_job(request)
    job.update(created_at=_START.isoformat(), allowlist=allowlist or [], payload_signatures=[])
    if any("c2_observation" in row for row in rows):
        job["c2_observation_version"] = "c2-observation-v1"
    pin_policy_signatures(job)
    original = job["flow_records"]
    if max_packets is not None:
        limited, summary = limit_flow_records(original, max_packets)
        if summary["discarded_packets"]:
            job.update(
                flow_records=limited,
                flow_count=len(limited),
                packet_count=summary["retained_packets"],
                capture_limit=summary,
            )
    inline = jobs.calculate(job, job["allowlist"])
    candidates = json.loads(json.dumps(inline, default=datetime.isoformat, allow_nan=False))
    job.update(status="COMPLETED", candidate_count=len(candidates))
    if not post_cut:
        # Inline publication updates metadata but leaves the reserved parts in place.
        job["flow_records"] = original
    key = job["id"]
    return historical_read._memory_acquire({key: job}, {key: candidates}, key, "COMPARISON")


def test_sparse_observation_survives_without_rule_or_behavior() -> None:
    saved = _saved([_row("2001:0db8:0:0:0:0:0:1", protocol="UDP")], minimum_candidate_score=100)
    before = deepcopy(saved)
    result = review_scope(saved)
    assert result.observations == (("2001:db8::1", _START, None, None),)
    assert result.rules == ()
    assert result.behavior == ()
    assert result.excluded == 0
    assert "PRODUCER_COMPLETENESS_UNKNOWN" in result.warnings
    assert saved == before


def _series(peer: str = _PEER) -> list[dict[str, Any]]:
    return [_row(peer, timestamp=_START + timedelta(seconds=i * 25)) for i in range(8)]


def test_uses_only_original_retained_c2_scores() -> None:
    saved = _saved(_series(), c2_policy_version="service-v1")
    assert len(saved.candidates) == 1
    _, candidate = saved.candidates[0]
    assert candidate["candidate_kind"] == "C2"
    candidate.update(prefilter_score=77, behavior_anomaly_score=89)
    before = deepcopy(saved)
    assert review_scope(saved).rules == ((_PEER, candidate["score"]),)
    assert saved == before


def test_rule_tie_keeps_saved_spelling_but_authorizes_by_numeric_peer() -> None:
    literal = "2001:0db8::6"
    saved = _saved(_series(literal), c2_policy_version="legacy")
    _, candidate = saved.candidates[0]
    assert candidate["candidate_ip"] == literal
    scope = review_scope(saved)
    assert {row[0] for row in scope.observations} == {"2001:db8::6"}
    assert scope.rules == ((literal, candidate["score"]),)
    candidate["excluded"] = True
    blocked = review_scope(saved)
    assert blocked.observations == ()
    assert blocked.rules == ()
    assert blocked.excluded == 1


@pytest.mark.parametrize(("adjustment", "score"), [(17, 57), (-100, 0), (0, 40)])
def test_legacy_rule_loses_score_provenance_on_workflow_edit(adjustment: int, score: int) -> None:
    from c2hunter_controller.candidate_workflow_service import update_candidate
    from c2hunter_controller.schemas import CandidateUpdate

    saved = _saved(_series(), c2_policy_version="legacy")
    position, row = saved.candidates[0]
    assert "updated_at" not in row
    assert review_scope(saved).rules == ((_PEER, 40),)
    repo = MemoryRepository()
    job = saved.metadata[0]
    repo.save_job(dict(job, flow_records=saved.flows, payload_signatures=[]))
    repo.save_candidates(job["id"], [row])
    update_candidate(repo, row["id"], CandidateUpdate(score_adjustment=adjustment))
    stored = repo.get_candidate(row["id"])
    assert stored is not None
    _, changed = stored
    assert changed["score"] == score
    assert "updated_at" in changed and "score_adjustment" not in changed
    saved.candidates[0] = (position, changed)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)
    changed["excluded"] = True
    assert review_scope(saved).rules == ()


def test_only_unbound_retained_rules_require_absent_edit_marker() -> None:
    traced = _saved(_series(), c2_policy_version="service-v1")
    traced.candidates[0][1]["updated_at"] = _START.isoformat()
    assert review_scope(traced).rules == ((_PEER, 40),)
    legacy = _saved(_series())
    legacy.candidates[0][1]["updated_at"] = None
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(legacy)


def _legacy_allowlisted(*, all_peers: bool = False, cap: int = 3) -> historical_read._Acquired:
    peers = [_PEER, "203.0.113.32", "203.0.113.33" if all_peers else "198.51.100.9"]
    saved = _saved([row for peer in peers for row in _series(peer)], max_candidates=cap)
    job = saved.metadata[0]
    repo = MemoryRepository()
    repo.save_job(dict(job, flow_records=saved.flows, payload_signatures=[]))
    repo.save_candidates(job["id"], [row for _, row in saved.candidates])
    with closing(_inline_client(repo)) as client:
        path = "/api/v1/allowlist"
        entry = client.post(path, json=_entry("CIDR", "203.0.113.0/24"))
        assert entry.status_code == 201
        assert client.delete(f"{path}/{entry.json()['id']}").status_code == 204
    return _acquire(repo, job["id"])


@pytest.mark.parametrize("all_peers", [False, True])
def test_legacy_allowlist_counts_do_not_replace_original_selection(all_peers: bool) -> None:
    from c2hunter_controller import policy_publication

    saved = _legacy_allowlisted(all_peers=all_peers)
    job = saved.metadata[0]
    assert job["candidate_selection"]["selected_count"] == len(saved.candidates) == 3
    assert job["candidate_count"] == (0 if all_peers else 1)
    assert job["allowlist"] == []
    before = deepcopy(saved)
    with pytest.raises(ValueError, match="^invalid C2 policy result$"):
        policy_publication._saved_selection(job, [row for _, row in saved.candidates])
    scope = review_scope(saved)
    assert scope.rules == (() if all_peers else (("198.51.100.9", 40),))
    assert [row[0] for row in scope.observations] == ([] if all_peers else ["198.51.100.9"] * 8)
    assert scope.behavior == ()
    assert scope.excluded == (3 if all_peers else 2)
    assert saved == before


@pytest.fixture(scope="module")
def legacy_recount() -> historical_read._Acquired:
    return _legacy_allowlisted()


@pytest.mark.parametrize("visible", [True, 1.0, "1", None, -1, 0, 2, 3, 4])
def test_legacy_recount_requires_exact_visible_count_without_manual_edits(
    legacy_recount: historical_read._Acquired, visible: object
) -> None:
    saved = deepcopy(legacy_recount)
    saved.metadata[0]["candidate_count"] = visible
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("excluded", False),
        ("excluded", 1),
        ("suppressed_by_allowlist_id", None),
        ("suppressed_by_allowlist_id", "invalid"),
        ("suppressed_at", None),
        ("suppressed_at", "2026-01-01T00:00:00"),
        ("updated_at", None),
        ("updated_at", "invalid"),
        ("exclude_reason", ""),
    ],
)
def test_legacy_recount_requires_supported_suppression_markers(
    legacy_recount: historical_read._Acquired, field: str, value: object
) -> None:
    saved = deepcopy(legacy_recount)
    hidden = next(row for _, row in saved.candidates if row.get("excluded"))
    if value is None:
        del hidden[field]
    else:
        hidden[field] = value
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize(
    "damage", ["selected-type", "missing", "collision", "position", "trace", "edit", "truncated"]
)
def test_legacy_recount_never_excuses_invalid_publication(
    legacy_recount: historical_read._Acquired, damage: str
) -> None:
    saved = deepcopy(legacy_recount)
    job = saved.metadata[0]
    if damage == "selected-type":
        job["candidate_selection"]["selected_count"] = 3.0
    elif damage == "missing":
        saved.candidates.pop()
    elif damage == "collision":
        saved.candidates[1][1]["candidate_ip"] = saved.candidates[0][1]["candidate_ip"]
    elif damage == "position":
        saved.candidates[1] = (0, saved.candidates[1][1])
    elif damage == "trace":
        job["c2_policy_trace"] = {}
    elif damage == "edit":
        survivor = next(row for _, row in saved.candidates if not row.get("excluded"))
        survivor.update(updated_at=_START.isoformat(), score=41)
    else:
        saved = _legacy_allowlisted(cap=2)
        assert saved.metadata[0]["candidate_selection"]["truncated"] is True
        assert saved.metadata[0]["candidate_count"] == 1
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def test_legacy_recount_includes_manual_edits_only_until_last_allowlist_write() -> None:
    peers = [_PEER, "203.0.113.32", "203.0.113.33", "203.0.113.34"]
    saved = _saved([row for peer in peers for row in _series(peer)])
    job = saved.metadata[0]
    repo = MemoryRepository()
    repo.save_job(dict(job, flow_records=saved.flows, payload_signatures=[]))
    repo.save_candidates(job["id"], [row for _, row in saved.candidates])
    paths = {row["candidate_ip"]: f"/api/v1/candidates/{row['id']}" for _, row in saved.candidates}
    with closing(_inline_client(repo)) as client:
        assert client.patch(paths[peers[0]], json={"exclude_reason": "before"}).status_code == 200
        manual = _acquire(repo, job["id"])
        assert manual.metadata[0]["candidate_count"] == 4
        assert review_scope(manual).excluded == 1
        manual.metadata[0]["candidate_count"] = 3
        with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
            review_scope(manual)
        assert client.post("/api/v1/allowlist", json=_entry("IP", peers[1])).status_code == 201
        assert client.patch(paths[peers[2]], json={"exclude_reason": "after"}).status_code == 200
        assert client.patch(paths[peers[1]], json={"exclude_reason": "revised"}).status_code == 200
    mixed = _acquire(repo, job["id"])
    assert mixed.metadata[0]["candidate_count"] == 2
    assert mixed.metadata[0]["candidate_selection"]["selected_count"] == 4
    before = deepcopy(mixed)
    scope = review_scope(mixed)
    assert scope.rules == ((peers[3], 40),)
    assert [row[0] for row in scope.observations] == [peers[3]] * 8
    assert scope.excluded == 3
    assert mixed == before
    first = next(row for _, row in mixed.candidates if row["candidate_ip"] == peers[0])
    del first["updated_at"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(mixed)


@pytest.mark.parametrize(
    "corruption", ["state", "module", "created", "allowlist", "score", "binding", "position"]
)
def test_requires_complete_saved_c2_selection(corruption: str) -> None:
    saved = _saved(_series(), c2_policy_version="service-v1")
    job = saved.metadata[0]
    _, row = saved.candidates[0]
    if corruption == "state":
        job["status"] = "PARTIALLY_COMPLETED"
    elif corruption == "module":
        job["analysis"]["module"] = "ddos_attack"
    elif corruption == "created":
        job["created_at"] = "2026-01-01T00:00:00"
    elif corruption == "allowlist":
        del job["allowlist"]
    elif corruption == "score":
        row["score"] += 1
    elif corruption == "binding":
        job["c2_policy_trace"]["binding"] = "0" * 64
    else:
        saved.candidates[0] = (True, row)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("removed", [False, True])
def test_never_reintroduces_suppressed_or_removed_winner(removed: bool) -> None:
    saved = _saved(_series(), c2_policy_version="service-v1")
    assert saved.candidates
    if removed:
        saved.candidates.clear()
    else:
        saved.candidates[0][1]["excluded"] = True
    result = review_scope(saved)
    assert result.observations == ()
    assert result.rules == ()
    assert result.behavior == ()
    assert result.excluded == 1


def _attempt() -> list[dict[str, Any]]:
    return [
        _row(
            "2001:0db8:0:0:0:0:0:2" if second else "2001:db8::2",
            timestamp=_START + timedelta(seconds=second),
            tcp_flags_observed=True,
            tcp_flags={"syn": 1},
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_syn_only_observations=[{"offset_us": 0, "sequence": 42}],
        )
        for second in (0, 2, 6, 12)
    ]


@pytest.mark.parametrize("cap", [1, 2])
def test_attempt_is_not_discovery_even_when_not_published(cap: int) -> None:
    saved = _saved(_series() + _attempt(), c2_policy_version="service-v1", max_candidates=cap)
    trace = saved.metadata[0]["c2_policy_trace"]["peers"]["2001:db8::2"]
    assert trace == {"kind": "COMMUNICATION_STATUS", "score": 0, "selected": cap == 2}
    result = review_scope(saved)
    assert {row[0] for row in result.observations} == {_PEER}
    assert result.excluded == 1
    assert result.rules == ((_PEER, 40),)


def test_legacy_omissions_cannot_prove_absence_of_operational_peers() -> None:
    saved = _saved(_series() + _series("203.0.113.42"), max_candidates=1)
    assert saved.metadata[0]["candidate_selection"]["truncated"] is True
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def test_target_window_and_sensor_restrict_the_raw_numeric_peer_universe() -> None:
    saved = _saved(
        [
            _row(),
            _row("198.51.100.1", source_ip="192.0.2.11"),
            _row("2001:db8::42", sensor_id="not-selected"),
            _row("2001:0db8:0:0:0:0:0:42", timestamp=_START + timedelta(days=1)),
            _row("192.0.2.77"),
            _row("198.51.100.2", source_ip="203.0.113.62", direction="UNKNOWN"),
        ],
        target_ip=_HOST,
        minimum_candidate_score=100,
    )
    result = review_scope(saved)
    assert result.observations == ((_PEER, _START, None, None),)
    assert result.excluded == 2


@pytest.mark.parametrize("field", ["packet_count", "flow_count"])
@pytest.mark.parametrize("value", [True, 1.0, None, 0, 2])
def test_untagged_parts_must_match_exact_published_counts(field: str, value: object) -> None:
    saved = _saved([_row()])
    saved.metadata[0][field] = value
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("tagged", [False, True])
@pytest.mark.parametrize("partial", [False, True])
def test_inline_quota_replays_only_the_published_population(
    version: str, tagged: bool, partial: bool
) -> None:
    # The intact row must carry a payload for its name to be usable.
    hello = (
        '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,'
        '"bursts":[[0,0,1,60]],"parser":"HEADER","meta":["TLS_CLIENT_HELLO",3,0]}'
    )
    tag = {"c2_observation": hello} if tagged else {}
    first = _row(domain="head.test", packet_count=2 if partial else 1, **tag)
    rows = [first, _row("203.0.113.99", domain="tail.test", **tag)]
    full = _saved(rows, c2_policy_version=version, max_packets=3)
    assert {r[2] for r in review_scope(full).observations} == {"head.test", "tail.test"}
    saved = _saved(rows, c2_policy_version=version, max_packets=1)
    assert len(saved.flows) == 2 and saved.metadata[0]["flow_count"] == 1
    before = deepcopy(saved)
    result = review_scope(saved)
    assert result.observations == ((_PEER, _START, None if partial else "head.test", None),)
    assert result.excluded == 0
    assert "SOURCE_PARTIAL" in result.warnings
    assert saved == before
    stored = _saved(rows, c2_policy_version=version, max_packets=1, post_cut=True)
    assert len(stored.flows) == 1
    assert review_scope(stored) == result


def test_cut_clears_inbound_sample_and_precedes_target_filtering() -> None:
    row = _row(
        _HOST,
        source_ip=_PEER,
        source_port=443,
        destination_port=41000,
        direction="INBOUND",
        packet_count=2,
        certificate_fingerprint="ab" * 32,
    )
    assert review_scope(_saved([row])).observations[0][-1] == "ab" * 32
    assert review_scope(_saved([row], max_packets=1)).observations == ((_PEER, _START, None, None),)
    rows = [_row(source_ip="192.0.2.11"), _row(domain="discarded.test")]
    assert review_scope(_saved(rows, target_ip=_HOST, max_packets=1)).observations == ()


def test_cut_does_not_hide_excessive_or_invalid_tail() -> None:
    saved = _saved([_row(), _row(c2_observation=_AGGREGATE)], max_packets=1)
    assert review_scope(saved).observations == ((_PEER, _START, None, None),)
    saved.flows[-1]["c2_observation"] = "not a tag"
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)
    rows = [_row(f"2001:db8::{i:x}") for i in range(257)]
    with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
        review_scope(_saved(rows, max_packets=1))


@pytest.mark.parametrize("post_cut", [False, True])
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("configured_max_packets", True),
        ("retained_packets", 1.0),
        ("discarded_packets", True),
        ("observed_packets", 2.0),
        ("observed_packets", 3),
        ("discarded_packets", 0),
        ("extra", 0),
        ("max_packets", True),
        ("max_packets", 2),
        ("max_packets", None),
    ],
)
def test_no_projection_without_exact_cut_evidence(
    monkeypatch: pytest.MonkeyPatch, post_cut: bool, key: str, value: object
) -> None:
    saved = _saved([_row(), _row()], max_packets=1, post_cut=post_cut)
    job = saved.metadata[0]
    job["capture" if key == "max_packets" else "capture_limit"][key] = value

    def forbidden(*args: Any) -> None:
        pytest.fail("an unproven cut cannot authorize projection")

    monkeypatch.setattr("c2hunter_controller.capture_limits.limit_flow_records", forbidden)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def test_post_cut_parts_are_not_relimited_or_repaired(monkeypatch: pytest.MonkeyPatch) -> None:
    saved = _saved([_row(), _row(), _row()], max_packets=2, post_cut=True)

    def forbidden(*args: Any) -> None:
        pytest.fail("stored post-cut parts cannot be projected again")

    monkeypatch.setattr("c2hunter_controller.capture_limits.limit_flow_records", forbidden)
    assert len(review_scope(saved).observations) == 2
    saved.flows.pop()
    _sync_counts(saved)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("damage", ["processing", "capture_delivery", "absent", "counts", "pin"])
def test_contradictory_inline_provenance_is_not_a_cut(damage: str) -> None:
    saved = _saved([_row(), _row(c2_observation=_AGGREGATE)], max_packets=1)
    job = saved.metadata[0]
    if damage == "absent":
        del job["capture_limit"]
    elif damage == "counts":
        _sync_counts(saved)
    elif damage == "pin":
        del job["c2_observation_version"]
    else:
        job[damage] = {}
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def _inline_client(repo: MemoryRepository) -> TestClient:
    repo.upsert_sensor({"sensor_id": "s1"})
    config = Settings(
        environment="test",
        api_auth_required=True,
        admin_token_sha256=sha256(b"offline-test").hexdigest(),
        inline_flow_records_enabled=True,
        ai_analysis_enabled=False,
        c2_review_snapshot_path=None,
        c2_review_snapshot_sha256=None,
    )
    return TestClient(create_app(config, repo), headers={"Authorization": "Bearer offline-test"})


def _inline_root(
    client: TestClient, version: str, rows: list[dict[str, Any]], cap: int | None = None
) -> str:
    created = client.post(
        _JOBS,
        json={
            "name": "synthetic",
            "idempotency_key": "root",
            "sensor_ids": ["s1"],
            "mode": "HISTORICAL",
            "start_time": _START.isoformat(),
            "end_time": (_START + timedelta(hours=1)).isoformat(),
            "capture": {"max_packets": cap},
            "analysis": {"minimum_candidate_score": 100, "c2_policy_version": version},
            "internal_networks": ["192.0.2.0/24"],
            "flow_records": [dict(row, timestamp=row["timestamp"].isoformat()) for row in rows],
        },
    )
    assert created.status_code == 201 and created.json()["status"] == "COMPLETED"
    return str(created.json()["id"])


def _inline_child(client: TestClient, parent: str, key: str, **options: Any) -> str:
    response = client.post(f"{_JOBS}/{parent}/reanalyze", json={"idempotency_key": key, **options})
    assert response.status_code == 201 and response.json()["status"] == "COMPLETED"
    return str(response.json()["id"])


def _acquire(repo: MemoryRepository, key: str) -> historical_read._Acquired:
    return deepcopy(historical_read._memory_acquire(repo.jobs, repo.candidates, key, "COMPARISON"))


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("cap", [None, 3, 2])
@pytest.mark.parametrize("action", ["ordinary", "reset", "filter", "inherit"])
def test_inline_selection_uses_raw_counts_but_reviews_published_rows(
    version: str, cap: int | None, action: str
) -> None:
    rows = [
        _row(f"203.0.113.{i}", destination_port=port, domain=f"lab{i}.test")
        for i, port in enumerate((443, 80, 8443), 1)
    ]
    repo = MemoryRepository()
    with closing(_inline_client(repo)) as client:
        root = _inline_root(client, version, rows, cap)
        options: dict[str, Any] = {}
        if action == "reset":
            options["traffic_selection"] = {}
        elif action != "ordinary":
            options["traffic_selection"] = {"include_filters": [{"destination_port": 80}]}
        key = _inline_child(client, root, action, **options)
        if action == "inherit":
            key = _inline_child(client, key, "inherited")
        saved = _acquire(repo, key)
        head, source = saved.metadata[0], saved.metadata[-1]
        assert source["packet_count"] == source["flow_count"] == (cap or 3)
        subset = action in {"filter", "inherit"}
        expected = ["lab2.test"] if subset else [row["domain"] for row in rows[:cap]]
        assert head["packet_count"] == head["flow_count"] == len(expected)
        if action != "ordinary":
            selection = head["traffic_selection"]
            assert selection["source_packet_count"] == selection["source_flow_count"] == 3
            assert selection["selected_packet_count"] == len(saved.flows) == (1 if subset else 3)
        path = f"{_JOBS}/{key}/discovery-queue"
        published = client.post(path)
        assert published.status_code == 200
        assert published.json()["observation_count"] == len(expected)
        assert client.get(path).content == published.content
        result = review_scope(saved)
        assert [r[2] for r in result.observations] == expected
        assert ("SOURCE_PARTIAL" in result.warnings) is (cap == 2)
        assert _acquire(repo, key) == saved


# Module-scoped parameters regroup tests by policy after CI records collection order.
@pytest.fixture(params=["legacy", "service-v1"])
def selected_cuts(request: pytest.FixtureRequest) -> dict[str, historical_read._Acquired]:
    rows = [
        _row(f"203.0.113.{i}", destination_port=port, domain=f"lab{i}.test", packet_count=count)
        for i, (port, count) in enumerate(((443, 1), (80, 1), (8443, 2), (8080, 1)), 1)
    ]
    repo = MemoryRepository()
    with closing(_inline_client(repo)) as client:
        root = _inline_root(client, request.param, rows, cap=2)
        source = _inline_child(client, root, "ordinary")
        keys = {}
        parent = source
        for name, criteria in (
            ("cut", {"exclude_filters": [{"destination_port": 443}]}),
            ("inherit-cut", None),
            ("replace", {"include_filters": [{"destination_port": 80}]}),
            ("inherit-replacement", None),
            ("reset", {}),
        ):
            options = {"traffic_selection": criteria} if criteria is not None else {}
            parent = _inline_child(client, parent, name, **options)
            keys[name] = _acquire(repo, parent)
    return keys


@pytest.mark.parametrize(
    ("case", "selected", "observed", "domains"),
    [
        ("cut", 4, 4, ["lab2.test", None]),
        ("inherit-cut", 4, 4, ["lab2.test", None]),
        ("replace", 1, 4, ["lab2.test"]),
        ("inherit-replacement", 1, 4, ["lab2.test"]),
        ("reset", 5, 5, ["lab1.test", "lab2.test"]),
    ],
)
def test_reselection_inherits_only_its_immediate_parents_loss_unless_cut_locally(
    selected_cuts: dict[str, historical_read._Acquired],
    case: str,
    selected: int,
    observed: int,
    domains: list[str | None],
) -> None:
    saved = selected_cuts[case]
    before = deepcopy(saved)
    head, source = saved.metadata[0], saved.metadata[-2]
    selection = head["traffic_selection"]
    assert selection["source_job_id"] == source["id"]
    assert selection["source_packet_count"] == source["capture_limit"]["observed_packets"] == 5
    assert selection["selected_packet_count"] == selected
    assert head["capture_limit"]["observed_packets"] == observed
    if case in {"cut", "inherit-cut"}:
        assert saved.flows[1]["domain"] == "lab3.test" and saved.flows[1]["packet_count"] == 2
    result = review_scope(saved)
    assert [r[2] for r in result.observations] == domains
    assert "SOURCE_PARTIAL" in result.warnings
    assert saved == before


@pytest.mark.parametrize(
    ("part", "field", "value"),
    [
        ("head_selection", "source_job_id", "absent"),
        ("head_selection", "source_packet_count", 4),
        ("head_selection", "source_flow_count", 3),
        ("head_selection", "selected_flow_count", True),
        ("head_selection", "selected_packet_count", 1.0),
        ("head", "traffic_selection", None),
        ("head", "capture_limit", None),
        ("head", "packet_count", 2),
        ("parent", "mode", "HISTORICAL"),
        ("parent", "status", "FAILED"),
        ("parent", "processing", {}),
        ("parent", "flow_count", 3),
        ("parent_selection", "source_dataset_id", "wrong"),
        ("parent_selection", "source_packet_count", 4),
        ("parent_selection", "selected_packet_count", 3),
        ("parent_selection", "selected_flow_count", 4),
        ("source", "capture_limit", None),
        ("source", "processing", {}),
        ("source", "flow_count", 0),
        ("source", "packet_count", True),
        ("source_analysis", "module", "network_anomaly"),
        ("source_capture", "max_packets", 3),
    ],
)
def test_selection_needs_consistent_raw_source_and_intermediate_cuts(
    selected_cuts: dict[str, historical_read._Acquired], part: str, field: str, value: object
) -> None:
    saved = deepcopy(selected_cuts["replace"])
    head, parent, _, source, _ = saved.metadata
    target = {
        "head": head,
        "head_selection": head["traffic_selection"],
        "parent": parent,
        "parent_selection": parent["traffic_selection"],
        "source": source,
        "source_analysis": source["analysis"],
        "source_capture": source["capture"],
    }[part]
    if value is None:
        del target[field]
    else:
        target[field] = value
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize(
    "damage",
    [
        "skip-source",
        "parent-switch",
        "lost-selection",
        "missing-cut",
        "borrow-source-cut",
        "wrong-inheritance",
        "switched-source-quota",
        "wrong-full-count",
        "wrong-prefix",
    ],
)
def test_reselection_cannot_change_source_or_reassign_a_cut(
    selected_cuts: dict[str, historical_read._Acquired], damage: str
) -> None:
    saved = deepcopy(selected_cuts["reset"])
    head, inherited, replacement, parent, cut, source, root = saved.metadata
    if damage == "skip-source":
        head["traffic_selection"]["source_job_id"] = root["id"]
    elif damage == "parent-switch":
        parent["traffic_selection"]["source_job_id"] = root["id"]
    elif damage == "lost-selection":
        del inherited["traffic_selection"]
    elif damage == "missing-cut":
        del cut["capture_limit"]
    elif damage == "borrow-source-cut":
        parent["capture_limit"] = source["capture_limit"]
    elif damage == "wrong-inheritance":
        replacement["capture_limit"] = source["capture_limit"]
    elif damage == "switched-source-quota":
        root["capture_limit"] = cut["capture_limit"]
    elif damage == "wrong-full-count":
        head["traffic_selection"]["source_flow_count"] = 5
    else:
        # Even a plausible flow count is contradicted by the exact reset prefix.
        source["flow_count"] = root["flow_count"] = 1
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("damage", ["missing-selection", "wrong-filter", "tail", "scope"])
def test_child_cut_does_not_excuse_a_contradictory_selection(
    selected_cuts: dict[str, historical_read._Acquired], damage: str
) -> None:
    saved = deepcopy(selected_cuts["cut"])
    head = saved.metadata[0]
    if damage == "missing-selection":
        del head["traffic_selection"]  # A different cut from an ordinary parent is unexplained.
    elif damage == "wrong-filter":
        head["traffic_selection"]["exclude_filters"][0]["destination_port"] = 80
    elif damage == "tail":
        saved.flows[-1]["destination_port"] = 443  # Outside the published prefix, still selected.
    else:
        head["internal_networks"] = ["192.0.2.0/28"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def _session(
    monkeypatch: pytest.MonkeyPatch, *, cap: int | None = None, version: str = "legacy"
) -> Any:
    from tests import test_live_delivery_http as delivery

    def request() -> dict[str, Any]:
        return {
            "name": "offline",
            "idempotency_key": "capture",
            "sensor_ids": ["s1"],
            "internal_networks": ["192.0.2.0/24"],
            "capture": {"directions": ["OUTBOUND"], "max_packets": cap},
            "analysis": {"minimum_candidate_score": 100, "c2_policy_version": version},
        }

    monkeypatch.setattr(delivery, "job_payload", request)
    factory: Callable[..., Any] = delivery.Session
    session = factory(MemoryRepository(), monkeypatch)
    session.negotiate()
    assert session.open().status_code == 202
    assert session.end(2).status_code == 202
    return session


def _finish(session: Any, key: str, monkeypatch: pytest.MonkeyPatch) -> historical_read._Acquired:
    from tests.test_c2_capture_completeness import finish_analysis

    finish: Callable[..., Any] = finish_analysis
    finish(session.app, session.client, session.queue, key, monkeypatch)
    return deepcopy(
        historical_read._memory_acquire(
            session.repo.jobs, session.repo.candidates, key, "COMPARISON"
        )
    )


def _child(
    session: Any, parent: str, key: str, monkeypatch: pytest.MonkeyPatch, **options: Any
) -> historical_read._Acquired:
    from tests.test_live_delivery_http import JOBS

    result = session.client.post(
        f"{JOBS}/{parent}/reanalyze", json={"idempotency_key": key, **options}
    )
    assert result.status_code == 201
    return _finish(session, result.json()["id"], monkeypatch)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_real_worker_cut_and_selected_descendants_use_their_own_parts(
    monkeypatch: pytest.MonkeyPatch, version: str
) -> None:
    session = _session(monkeypatch, cap=3, version=version)
    with closing(session.client):
        for seq, port in ((1, 443), (2, 80)):
            data = session.body(
                seq,
                source_ip=_HOST,
                destination_ip=_PEER,
                destination_port=port,
                packet_count=2,
                total_bytes=200,
                domain="head.test" if seq == 1 else "boundary.test",
            )
            assert session.send(data).json()["accepted"]
        assert session.due(0) and session.due(13)
        parent = _finish(session, session.job, monkeypatch)
        child = _child(
            session,
            session.job,
            "subset",
            monkeypatch,
            traffic_selection={"include_filters": [{"destination_port": 80}]},
        )
        grandchild = _child(session, child.metadata[0]["id"], "inherited", monkeypatch)
    assert [row["packet_count"] for row in parent.flows] == [2, 1]
    assert {r[2] for r in review_scope(parent).observations} == {"head.test", None}
    for subset in (child, grandchild):
        job = subset.metadata[0]
        assert (job["packet_count"], job["capture_limit"]["retained_packets"]) == (1, 3)
        result = review_scope(subset)
        assert len(result.observations) == 1 and result.observations[0][2:] == (None, None)
        assert "SOURCE_PARTIAL" in result.warnings
        job["traffic_selection"]["source_packet_count"] = 2
        with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
            review_scope(subset)


# Keep policy parameters function-scoped here for the same shard ordering guarantee.
@pytest.fixture(params=["legacy", "service-v1"])
def frozen_captures(request: pytest.FixtureRequest) -> dict[str, historical_read._Acquired]:
    from tests import test_live_delivery_http as delivery

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(delivery, "END", delivery.START + timedelta(hours=1))
        session = _session(mp, version=request.param)
        with closing(session.client):
            rows = _cohort()
            for sequence, parts in enumerate((rows[:1], rows[1:]), 1):
                batch = json.loads(session.body(sequence))
                batch["records"] = [
                    dict(row, timestamp=(delivery.START + (row["timestamp"] - _START)).isoformat())
                    for row in parts
                ]
                assert session.send(json.dumps(batch).encode()).json()["accepted"]
            assert session.due(0) and session.due(13)
            root = _finish(session, session.job, mp)
            copy = _child(session, session.job, "copy", mp)
            subset = _child(
                session,
                copy.metadata[0]["id"],
                "subset",
                mp,
                traffic_selection={"include_filters": [{"destination_port": 443}]},
            )
            inherited = _child(session, subset.metadata[0]["id"], "inherited", mp)
    return {"root": root, "copy": copy, "subset": subset, "inherited": inherited}


@pytest.mark.parametrize("key", ["root", "copy", "subset", "inherited"])
def test_same_dataset_complete_cannot_mask_stream_loss(
    frozen_captures: dict[str, historical_read._Acquired], key: str
) -> None:
    saved = deepcopy(frozen_captures[key])
    assert review_scope(saved).behavior == ((_PEER, 49, True),)
    for node in saved.metadata:
        receipt = node["capture_delivery"]
        assert receipt["status"] == "COMPLETE"
        receipt["sensors"][0]["streams"][0]["kernel_drops"] = 1
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)
    for node in saved.metadata:
        receipt = node["capture_delivery"]
        sensor = receipt["sensors"][0]
        receipt["status"] = sensor["status"] = sensor["streams"][0]["status"] = "PARTIAL"
    partial = review_scope(saved)
    assert "SOURCE_PARTIAL" in partial.warnings and not partial.behavior
    assert len(partial.observations) == len(saved.flows)


@pytest.mark.parametrize("key", ["root", "inherited"])
def test_only_legacy_unconfirmed_delivery_can_omit_the_census(
    frozen_captures: dict[str, historical_read._Acquired], key: str
) -> None:
    from c2hunter_controller.live_capture_policy import attach_live_capture_delivery

    saved = deepcopy(frozen_captures[key])
    for node in saved.metadata:
        receipt = node["capture_delivery"]
        sensor = receipt["sensors"][0]
        stream = sensor["streams"][0]
        stream["kernel_drops"] = None
        receipt["status"] = sensor["status"] = stream["status"] = "UNCONFIRMED"
    result = review_scope(saved)
    assert not result.behavior and "SOURCE_PARTIAL" in result.warnings
    for node in saved.metadata:
        del node["capture_delivery"]["revision"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)

    root = saved.metadata[-1]
    attach_live_capture_delivery(root)
    for node in saved.metadata[:-1]:
        node["capture_delivery"] = deepcopy(root["capture_delivery"])
    legacy = review_scope(saved)
    assert not legacy.behavior and "SOURCE_PARTIAL" in legacy.warnings
    assert len(legacy.observations) == len(saved.flows)
    for node in saved.metadata:
        node["capture_delivery"]["status"] = "COMPLETE"
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.fixture(scope="module")
def deliveries() -> dict[str, historical_read._Acquired]:
    with pytest.MonkeyPatch.context() as mp:
        session = _session(mp)
        with closing(session.client):
            fields = {"source_ip": _HOST, "destination_ip": _PEER}
            assert session.send(session.body(2, domain="initial.test", **fields)).json()["accepted"]
            assert session.due(0) and session.due(13)
            _finish(session, session.job, mp)
            assert session.send(session.body(1, domain="late.test", **fields)).json()["accepted"]
            ordinary = _child(session, session.job, "ordinary", mp)
            fresh = _child(session, session.job, "refresh", mp, refresh_live_delivery=True)
            child = _child(session, fresh.metadata[0]["id"], "descendant", mp)
            changed = _child(
                session,
                session.job,
                "changed",
                mp,
                refresh_live_delivery=True,
                c2_policy_version="service-v1",
                target_ip=None,
                max_candidates=3,
                minimum_candidate_score=100,
            )
    return {"ordinary": ordinary, "refresh": fresh, "descendant": child, "changed": changed}


@pytest.mark.parametrize("key", ["ordinary", "refresh", "descendant", "changed"])
def test_only_review_accepts_proven_late_delivery_and_keeps_ancestor_loss(
    deliveries: dict[str, historical_read._Acquired], key: str
) -> None:
    saved = deliveries[key]
    before = deepcopy(saved)
    head, root = saved.metadata[0], saved.metadata[-1]
    assert root["capture_delivery"]["status"] == "PARTIAL"
    labels = {"initial.test"}
    if key == "ordinary":
        assert head["dataset_id"] == root["dataset_id"]
    else:
        assert head["capture_delivery"]["status"] == "COMPLETE"
        assert head["dataset_id"] != root["dataset_id"]
        assert head["capture_delivery"]["revision"] > root["capture_delivery"]["revision"]
        labels.add("late.test")
        with pytest.raises(ValueError, match="BASELINE_SOURCE_LINEAGE_INVALID"):
            historical_baseline.aggregate_lineage_quality(
                tuple(map(historical_baseline.project_lineage_node, saved.metadata)),
                selected_job_id=head["id"],
            )
    result = review_scope(saved)
    assert {row[2] for row in result.observations} == labels
    assert "SOURCE_PARTIAL" in result.warnings
    assert saved == before


@pytest.mark.parametrize(
    ("part", "field", "value"),
    [
        ("child", "mode", "HISTORICAL"),
        ("child", "source_type", "PCAP_UPLOAD"),
        ("child", "sensor_ids", ["other"]),
        ("child", "start_time", _START.isoformat()),
        ("child", "reanalysis_request_binding", "0" * 64),
        ("child", "reanalysis_request_binding", None),
        ("child", "parent_job_id", "not-parent"),
        ("child", "traffic_selection", {}),
        ("child", "capture_incomplete", True),
        ("parent", "mode", "REANALYSIS"),
        ("parent", "status", "FAILED"),
        ("parent", "internal_networks", ["192.0.2.0/28"]),
        ("parent", "packet_count", 0),
        ("capture", "protocols", ["TCP"]),
        ("old", "revision", True),
        ("old", "dataset_id", "other"),
        ("old", "scope", "OTHER"),
        ("new", "version", "future"),
        ("new", "revision", 1.0),
        ("new", "dataset_id", "other"),
        ("new", "timed_out", True),
        ("new", "status", "PARTIAL"),
        ("new", "sensors", []),
        ("sensor", "sensor_id", "other"),
        ("sensor", "verified_records", 3),
        ("sensor", "streams", []),
        ("sensor", "status", "UNCONFIRMED"),
        ("sensor", "missing_interfaces", ["eth0"]),
        ("stream", "verified_records", 1),
        ("stream", "verified_slots", True),
        ("stream", "reserved_slots", 1),
        ("stream", "observed_slots", 3),
        ("stream", "declared_range_verified", False),
        ("stream", "missing_sequences", 1),
        ("stream", "first_missing_sequence", 1),
        ("stream", "unavailable_records", 1),
        ("stream", "unavailable_records", False),
        ("stream", "excluded_records", 1),
        ("stream", "kernel_drops", 1),
        ("stream", "conflict", True),
        ("stream", "interface", "other"),
        ("stream", "boot_id", "00000000-0000-4000-8000-000000000000"),
        ("stream", "config_version", 2),
        ("prior", "stream_epoch", "00000000-0000-4000-8000-000000000000"),
        ("prior", "verified_records", True),
        ("prior", "final_sequence", 3),
        ("prior", "missing_sequences", 0),
    ],
)
def test_refresh_requires_consistent_delivery_and_verified_stream_growth(
    deliveries: dict[str, historical_read._Acquired], part: str, field: str, value: object
) -> None:
    saved = deepcopy(deliveries["refresh"])
    child, parent = saved.metadata
    old, new = parent["capture_delivery"], child["capture_delivery"]
    sensor = new["sensors"][0]
    targets = {
        "child": child,
        "parent": parent,
        "capture": child["capture"],
        "old": old,
        "new": new,
        "sensor": sensor,
        "stream": sensor["streams"][0],
        "prior": old["sensors"][0]["streams"][0],
    }
    targets[part][field] = value
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("damage", ["same-revision", "no-growth", "binding", "switch", "orphan"])
def test_delivery_revision_alone_never_authorizes_substitution(
    deliveries: dict[str, historical_read._Acquired], damage: str
) -> None:
    saved = deepcopy(deliveries["refresh"])
    child, parent = saved.metadata
    old, new = parent["capture_delivery"], child["capture_delivery"]
    if damage == "same-revision":
        new["revision"] = old["revision"]
    elif damage == "no-growth":
        new["sensors"] = old["sensors"]
    elif damage == "binding":
        ordinary = deliveries["ordinary"].metadata[0]
        for field in ("idempotency_key", "reanalysis_request_binding"):
            child[field] = ordinary[field]
    elif damage == "switch":
        child["dataset_id"] = parent["dataset_id"]
    else:
        del child["capture_delivery"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("key", ["refresh", "descendant", "ordinary"])
@pytest.mark.parametrize(
    "mutation",
    [
        {"sensor_id": "unassigned"},
        {"timestamp": _START.isoformat()},
        {"duration_seconds": 60.0},
        {"direction": "UNKNOWN"},
    ],
)
def test_refreshed_parts_must_fit_the_capture_before_policy_filtering(
    deliveries: dict[str, historical_read._Acquired], key: str, mutation: dict[str, Any]
) -> None:
    saved = deepcopy(deliveries[key])
    saved.flows[0].update(mutation)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("key", ["root", "inherited"])
@pytest.mark.parametrize("change", ["direction", "protocol", "sensor", "end", "duration"])
def test_ordinary_frozen_parts_require_the_exact_capture_scope(
    frozen_captures: dict[str, historical_read._Acquired], key: str, change: str
) -> None:
    saved = deepcopy(frozen_captures[key])
    for node in saved.metadata:
        node["capture"]["protocols"] = ["tcp"]
    row = saved.flows[0]
    end = datetime.fromisoformat(saved.metadata[0]["end_time"])
    row["timestamp"] = end.isoformat()
    assert len(review_scope(saved).observations) == len(saved.flows)
    if change == "direction":
        row["direction"] = "UNKNOWN"
    elif change == "protocol":
        row["protocol"] = "UDP"
    elif change == "sensor":
        row["sensor_id"] = "unassigned"
    elif change == "end":
        row["timestamp"] = end.strftime("%Y-%m-%dT%H:%M:%S.000000001Z")
    else:
        row["duration_seconds"] = 0.000000001
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize(
    "change",
    [
        "broadened",
        "intermediate",
        "missing-selector",
        "null-selector",
        "sensors",
        "window",
        "mode",
        "missing-row",
    ],
)
def test_ordinary_copy_cannot_replace_frozen_scope_or_counts(
    frozen_captures: dict[str, historical_read._Acquired], change: str
) -> None:
    saved = deepcopy(frozen_captures["copy" if change == "missing-row" else "inherited"])
    head, root = saved.metadata[0], saved.metadata[-1]
    if change == "broadened":
        head["capture"]["directions"] = []
        saved.flows[0]["direction"] = "UNKNOWN"
    elif change == "intermediate":
        saved.metadata[1]["capture"]["protocols"] = ["UDP"]
    elif change == "missing-selector":
        del root["capture"]["directions"]
    elif change == "null-selector":
        for node in saved.metadata:
            node["capture"]["directions"] = None
    elif change == "sensors":
        head["sensor_ids"] = ["other"]
    elif change == "window":
        head["start_time"] = _START.isoformat()
    elif change == "mode":
        root["mode"] = "HISTORICAL"
    else:
        saved.flows.pop()
        _sync_counts(saved)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("key", ["root", "inherited"])
@pytest.mark.parametrize("other", ["unavailable", "legacy"])
def test_frozen_parts_cannot_shift_verified_rows_to_an_empty_sensor(
    frozen_captures: dict[str, historical_read._Acquired], key: str, other: str
) -> None:
    saved = deepcopy(frozen_captures[key])
    for node in saved.metadata:
        node["sensor_ids"].append("s2")
        receipt = node["capture_delivery"]
        sensor = deepcopy(receipt["sensors"][0])
        sensor["sensor_id"] = "s2"
        if other == "unavailable":
            stream = sensor["streams"][0]
            stream["boot_id"] = "00000000-0000-4000-8000-000000000001"
            stream["stream_epoch"] = "00000000-0000-4000-8000-000000000002"
            stream["unavailable_records"] = stream["verified_records"]
            stream["status"] = sensor["status"] = "PARTIAL"
            receipt["revision"] *= 2
        else:
            sensor.update(streams=[], verified_records=None, status="UNCONFIRMED")
        receipt["sensors"].append(sensor)
        receipt["status"] = sensor["status"]
        node["capture_incomplete"] = True
    # The service-v1 publication binds the sensor list. Publish the synthetic
    # two-sensor control through the producer before perturbing its parts.
    head = saved.metadata[0]
    head["flow_records"] = saved.flows
    candidates = jobs.calculate(head, head["allowlist"])
    assert not candidates and not saved.candidates
    del head["flow_records"]
    result = review_scope(saved)
    assert "SOURCE_PARTIAL" in result.warnings and len(result.observations) == len(saved.flows)
    saved.flows[-1]["sensor_id"] = "s2"
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)
    if other == "legacy":
        for node in saved.metadata:
            first = node["capture_delivery"]["sensors"][0]
            first["verified_records"] -= 1
            first["streams"][0]["verified_records"] -= 1
        assert len(review_scope(saved).observations) == len(saved.flows)


@pytest.mark.parametrize("change", ["rewind", "second-switch", "missing-row", "capture-change"])
def test_descendant_cannot_replace_the_refreshed_snapshot(
    deliveries: dict[str, historical_read._Acquired], change: str
) -> None:
    saved = deepcopy(deliveries["descendant"])
    head, refresh, root = saved.metadata
    if change == "rewind":
        for job in (head, refresh):
            job["capture_delivery"]["dataset_id"] = job["dataset_id"] = root["dataset_id"]
    elif change == "second-switch":
        head["dataset_id"] = head["capture_delivery"]["dataset_id"] = head["id"]
    elif change == "missing-row":
        saved.flows.pop()
        _sync_counts(saved)
    else:
        head["capture"]["protocols"] = ["UDP"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def _sync_counts(saved: historical_read._Acquired) -> None:
    saved.metadata[0].update(
        flow_count=len(saved.flows), packet_count=sum(row["packet_count"] for row in saved.flows)
    )


def test_raw_limits_precede_target_selection_and_suppression() -> None:
    saved = _saved([], target_ip=_HOST)
    for index in range(256):
        saved.flows.extend(
            _row(
                f"2001:db8::{index:x}",
                source_ip="192.0.2.90",
                destination_port=port,
                timestamp=_START.isoformat(),
            )
            for port in range(1000, 1008)
        )
    original = saved.flows[0]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)
    _sync_counts(saved)
    assert review_scope(saved).excluded == 256
    for extra in (
        {"destination_port": 1008},
        {"destination_ip": "2001:db8::ffff", "destination_port": None},
        {"packet_sizes": [1] * 33},
        {"tcp_flags": {str(i): 1 for i in range(17)}},
        {"tcp_syn_only_observations": [[0, 1]] * 257},
    ):
        saved.flows.append(original | extra)
        with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
            review_scope(saved)
        saved.flows.pop()
    saved.flows.extend(saved.flows * 3)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)
    _sync_counts(saved)
    assert review_scope(saved).excluded == 256
    saved.flows.append(original)
    with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
        review_scope(saved)


@pytest.mark.parametrize(
    "change",
    [
        {"duration_seconds": None},
        {"timestamp": "2026-01-01T00:00:00"},
        {"packet_count": True},
        {"total_bytes": -1},
        {"bidirectional": "false"},
        {"source_ip": "192.0.2.10/32"},
        {"direction": "INBOUND"},
        {"direction": "OTHER"},
        {"sensor_id": 1},
        {"protocol": "☃"},
        {"destination_port": True},
        {"tcp_syn_only_observations": [{"offset_us": 0, "sequence": 42, "extra": 0}]},
        {"transport_payload_packet_count": False},
        {"transport_payload_packet_count": 0.0},
        {"transport_payload_packet_count": "0"},
        {"transport_payload_packet_count": -1},
        {"transport_payload_packet_count": 2},
    ],
)
def test_malformed_unselected_observation_refuses_entire_review(change: dict[str, Any]) -> None:
    saved = _saved([_row(), _row("198.51.100.3")], target_ip=_PEER)
    saved.flows[-1].update(change)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def _entry(kind: str, value: str, **fields: Any) -> dict[str, Any]:
    return {"type": kind, "value": value, "description": "synthetic"} | fields


def test_policy_at_creation_filters_peers_and_rows_after_mixed_control_gate() -> None:
    rules = [
        _entry("IP", "198.51.100.10"),
        _entry("CIDR", "2001:db8::/64"),
        _entry("TRUSTED_DNS", "198.51.100.11"),
        _entry("TRUSTED_NTP", "198.51.100.12"),
        _entry("DOMAIN_SUFFIX", "allowed.test"),
        _entry("TLS_FINGERPRINT", "client"),
        _entry("CERT_FINGERPRINT", "a" * 64),
        _entry("IP", _PEER, expires_at=_START.isoformat()),
        _entry("IP", _PEER, enabled=False),
        _entry("IP", "198.51.100.13", expires_at=(_START + timedelta(seconds=1)).isoformat()),
    ]
    rows = [
        _row("198.51.100.10"),
        _row("2001:0db8:0:0:0:0:0:2"),
        _row("198.51.100.11", destination_port=53),
        _row("198.51.100.12", destination_port=123),
        _row("198.51.100.13", timestamp=_START + timedelta(seconds=2)),
        _row(domain="host.ALLOWED.TEST."),
        _row(tls_fingerprint="client"),
        _row(certificate_fingerprint="a" * 64),
        _row(tcp_flags={"syn": 1}),
        _row(
            destination_port=None,
            packet_count=2000,
            duration_seconds=1,
            tcp_flags={"syn": 2000},
            domain="allowed.test",
        ),
        _row(protocol="UDP", timestamp=_START + timedelta(seconds=3)),
    ]
    saved = _saved(rows, allowlist=rules, c2_policy_version="service-v1")
    result = review_scope(saved)
    assert result.observations == ((_PEER, _START + timedelta(seconds=3), None, None),)
    assert result.excluded == 5
    assert {"SUPPRESSED_CONTROL_OR_RETRY_ROWS", "TRUSTED_PEERS_EXCLUDED"} <= set(result.warnings)


@pytest.mark.parametrize(
    "entry",
    [
        _entry("IP", _PEER, expires_at="not-a-time"),
        _entry("IP", _PEER, enabled=0),
        _entry("IP", _PEER, expires_at="2026-01-02T00:00:00"),
        _entry("DOMAIN_SUFFIX", "bad..test"),
        _entry("UNSUPPORTED", "untrusted"),
        _entry("TLS_FINGERPRINT", ""),
    ],
)
def test_malformed_saved_policy_cannot_be_treated_as_inactive(entry: dict[str, Any]) -> None:
    saved = _saved([_row()])
    saved.metadata[0]["allowlist"] = [entry]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def _microsecond_rows(rows: tuple[_Occurrence, ...]) -> TypeGuard[tuple[_Row, ...]]:
    return all(len(row) == 4 for row in rows)


def test_only_directly_owned_names_and_explicit_certificate_hashes() -> None:
    digest = "ab" * 32
    incoming = _row(
        _HOST,
        source_ip=_PEER,
        source_port=443,
        destination_port=41000,
        direction="INBOUND",
        certificate_fingerprint=digest,
    )
    rows = [
        _row(tls_fingerprint=digest),
        incoming,
        _row(destination_port=53, protocol="UDP"),
        _row(source_port=53),
        _row(destination_port=123),
        _row(direction="UNKNOWN"),
        _row(bidirectional=True),
        _row(destination_port=None),
        _row(certificate_fingerprint="abc", destination_port=80),
    ]
    for index, row in enumerate(rows):
        row.update(domain="service.test", timestamp=_START + timedelta(seconds=index))
    result = review_scope(_saved(rows))
    assert _microsecond_rows(result.observations)
    labels = {at: (domain, cert) for _, at, domain, cert in result.observations}
    assert len(labels) == len(rows)
    assert labels[_START] == ("service.test", None)
    assert labels[_START + timedelta(seconds=1)] == (None, digest)
    assert labels[_START + timedelta(seconds=8)] == ("service.test", None)
    assert all(labels[_START + timedelta(seconds=i)] == (None, None) for i in range(2, 8))


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_certificate_belongs_only_to_a_direct_external_tcp_presenter(version: str) -> None:
    digest = "ab" * 32
    incoming = _row(
        _HOST,
        source_ip=_PEER,
        source_port=443,
        destination_port=41000,
        direction="INBOUND",
        certificate_fingerprint=digest,
    )
    recipient = "198.51.100.7"
    rows = [
        incoming,
        dict(incoming, source_port=8443),
        _row(recipient, source_port=443, destination_port=41000, certificate_fingerprint=digest),
        _row(recipient, certificate_fingerprint=digest, domain="service.test"),
        dict(incoming, direction="UNKNOWN"),
        dict(incoming, bidirectional=True),
        dict(incoming, protocol="UDP"),
        dict(incoming, source_port=80),
        dict(incoming, destination_port=53),
        dict(incoming, destination_port=None),
        dict(incoming, destination_port=0),
        dict(incoming, certificate_fingerprint=None, tls_fingerprint=digest),
        dict(incoming, tls_fingerprint="cd" * 32),
        dict(incoming, certificate_fingerprint=digest[:-1]),
    ]
    for index, row in enumerate(rows):
        row["timestamp"] = _START + timedelta(seconds=index)
    result = review_scope(_saved(rows, c2_policy_version=version, minimum_candidate_score=100))
    assert len(result.observations) == len(rows)
    assert (recipient, rows[3]["timestamp"], "service.test", None) in result.observations
    assert _microsecond_rows(result.observations)
    assert {(peer, at, cert) for peer, at, _, cert in result.observations if cert} == {
        (_PEER, row["timestamp"], digest) for row in rows[:2]
    }


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("kind", ["CERT_SHA256", "DOMAIN"])
def test_explicit_zero_payload_vetoes_direct_labels_not_exclusions(version: str, kind: str) -> None:
    if kind == "CERT_SHA256":
        label = "ab" * 32
        exception = _entry("CERT_FINGERPRINT", label.upper())
        row = _row(
            _HOST,
            source_ip=_PEER,
            source_port=443,
            destination_port=41000,
            direction="INBOUND",
            certificate_fingerprint=label,
            total_bytes=1024,
        )
    else:
        label = "service.test"
        exception = _entry("DOMAIN_SUFFIX", label)
        row = _row(domain=label)
    data = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "synthetic",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "indicators": [{"kind": kind, "value": label, "source": "test"}],
        }
    ).encode()
    for count in (None, 1, 0):
        record = dict(row, transport_payload_packet_count=count)
        saved = _saved([record], c2_policy_version=version, minimum_candidate_score=100)
        assert saved.flows[0]["transport_payload_packet_count"] == count
        result = review_scope(saved)
        assert len(result.observations) == 1 and result.excluded == 0
        if count is None:
            del saved.flows[0]["transport_payload_packet_count"]
            assert review_scope(saved) == result
        matched = match_snapshot(
            tuple(Observation(*item) for item in result.observations),
            data=data,
            approved_sha256=sha256(data).hexdigest(),
            reviewed_at=_START + timedelta(hours=1),
        )
        assert matched.hits == (() if count == 0 else (Hit(_PEER, (kind,), 1),))
        if count == 0:
            assert result.observations == ((_PEER, _START, None, None),)
            blocked = _saved([record], c2_policy_version=version, allowlist=[exception])
            assert review_scope(blocked).observations == ()
            mixed = _saved([record, row], c2_policy_version=version)
            assert sum(label in item[2:] for item in review_scope(mixed).observations) == 1
            tagged = _saved([dict(record, c2_observation=_AGGREGATE)], c2_policy_version=version)
            assert review_scope(tagged).observations == result.observations


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("kind", ["PACKET", "AGGREGATE"])
def test_tag_alone_can_disprove_payload_without_erasing_the_peer(version: str, kind: str) -> None:
    tag = _AGGREGATE.replace("AGGREGATE", kind)
    row = _row(domain="service.test", c2_observation=tag)
    saved = _saved([row], c2_policy_version=version)
    assert saved.flows[0].get("transport_payload_packet_count") is None
    assert review_scope(saved).observations == ((_PEER, _START, None, None),)
    blocked = _saved(
        [row], c2_policy_version=version, allowlist=[_entry("DOMAIN_SUFFIX", "service.test")]
    )
    assert review_scope(blocked).observations == ()


@pytest.mark.parametrize("kind", ["PACKET", "AGGREGATE"])
def test_tagged_hello_or_unsupported_row_cannot_supply_a_certificate(kind: str) -> None:
    digest = "ab" * 32
    peer = "2001:db8::7"
    incoming = _row(
        _HOST,
        source_ip=peer,
        source_port=443,
        destination_port=41000,
        direction="INBOUND",
        certificate_fingerprint=digest,
    )
    tags = [
        '"state":"COMPLETE","payload_packets":1,"bursts":[[0,0,1,90]],"parser":"INCOMPLETE","meta":[]',
        '"state":"COMPLETE","payload_packets":1,"bursts":[[0,0,1,90]],"parser":"HEADER",'
        '"meta":["TLS_SERVER_HELLO",3,0]',
        '"state":"UNSUPPORTED","payload_packets":null,"bursts":[],"parser":"UNSUPPORTED","meta":[]',
        '"state":"COMPLETE","payload_packets":0,"bursts":[],"parser":"NONE","meta":[]',
    ]
    rows = [
        dict(
            incoming,
            timestamp=_START + timedelta(seconds=index),
            c2_observation=f'{{"v":1,"kind":"{kind}",{tag}}}',
        )
        for index, tag in enumerate(tags)
    ]
    result = review_scope(_saved(rows))
    assert len(result.observations) == len(rows)
    assert _microsecond_rows(result.observations)
    assert [(ip, at, cert) for ip, at, _, cert in result.observations if cert] == [
        (peer, _START, digest)
    ]
    blocked = _saved(rows, allowlist=[_entry("CERT_FINGERPRINT", digest)])
    assert review_scope(blocked).observations == ()


def _descendant(saved: historical_read._Acquired) -> dict[str, Any]:
    head = saved.metadata[0]
    parent = dict(head, id="root", parent_job_id=None)
    head.update(parent_job_id="root", mode="REANALYSIS")
    saved.metadata.append(parent)
    return parent


@pytest.mark.parametrize("child", [False, True])
def test_pcap_lineage_omits_unverified_labels_not_addresses(child: bool) -> None:
    saved = _saved([_row(domain="service.test", certificate_fingerprint="a" * 64)])
    saved.metadata[0].update(source_type="PCAP_UPLOAD", mode="PCAP_UPLOAD")
    if child:
        _descendant(saved)
    result = review_scope(saved)
    assert result.observations == ((_PEER, _START, None, None),)
    assert "PCAP_ORIGINAL_UNAVAILABLE" in result.warnings


@pytest.mark.parametrize(
    "facts",
    [
        {"status": "PARTIALLY_COMPLETED", "operations": {"warnings": ["CLOCK_SKEW", "raw"]}},
        {"capture_quality": {"capture_incomplete": True, "clock_skew_detected": True}},
        {
            "source": {"skipped_packet_count": 2},
            "operations": {"sensors": {"s1": {"clock_offset_ms": 2100}}},
        },
        {"capture_limit": {"discarded_packets": 1}, "operations": {"warnings": ["CLOCK_SKEW"]}},
    ],
)
def test_quality_union_keeps_ancestor_limits_without_raw_diagnostics(facts: dict[str, Any]) -> None:
    saved = _saved([])
    ancestor = _descendant(saved)
    ancestor.update(facts)
    saved.metadata[0]["operations"] = {"warnings": ["OTHER_WARNING"]}
    result = review_scope(saved)
    assert result.warnings == (
        "CAPTURE_CLOCK_UNCERTAINTY",
        "CAPTURE_COMPLETENESS_UNVERIFIED",
        "MULTISTREAM_BEST_ONLY",
        "PRODUCER_COMPLETENESS_UNKNOWN",
        "SOURCE_PARTIAL",
    )


def _cohort() -> list[dict[str, Any]]:
    jitter = (0, 1, 3, 11, 43, 171, 683, 2731)
    rows = [
        _row(
            f"198.51.100.{peer}",
            timestamp=_START + timedelta(seconds=seconds),
            total_bytes=(64, 128, 256, 512)[i % 4],
        )
        for peer in range(1, 8)
        for i, seconds in enumerate(jitter)
    ]
    rows.extend(_series())
    rows.extend(
        _row(destination_port=8443, timestamp=_START + timedelta(seconds=seconds))
        for seconds in (*jitter, 3500)
    )
    return rows


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_certificate_exception_identity_precedes_manual_behavior_and_ioc(version: str) -> None:
    digest, other = "AB12" * 16, "CD34" * 16
    cohort = _cohort()
    assert review_scope(_saved(cohort, c2_policy_version=version)).behavior == ((_PEER, 49, True),)
    for row in cohort:
        if row["destination_ip"] == _PEER and row["destination_port"] == 443:
            row["certificate_fingerprint"] = digest
    variants = {
        "203.0.113.1": digest,
        "203.0.113.2": digest.lower(),
        "203.0.113.3": "Ab12" * 16,
        "203.0.113.4": other,
    }
    incoming = [
        _row(
            _HOST,
            source_ip=peer,
            source_port=443,
            destination_port=41000,
            direction="INBOUND",
            certificate_fingerprint=value,
        )
        for peer, value in variants.items()
    ]
    repo = MemoryRepository()
    with closing(_inline_client(repo)) as client:
        posted = client.post("/api/v1/allowlist", json=_entry("CERT_FINGERPRINT", digest))
        assert posted.status_code == 201 and posted.json()["value"] == digest.lower()
        key = _inline_root(client, version, incoming + cohort)
        saved = _acquire(repo, key)
        assert any(item["value"] == digest.lower() for item in saved.metadata[0]["allowlist"])
        assert [r["certificate_fingerprint"] for r in saved.flows[:4]] == list(variants.values())
        result = review_scope(saved)
        assert result.excluded == 3
        assert [r for r in result.observations if r[0] in variants] == [
            ("203.0.113.4", _START, None, other)
        ]
        assert sum(r[0] == _PEER for r in result.observations) == 9
        assert not result.behavior
        assert saved == _acquire(repo, key)
    data = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "synthetic",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "indicators": [
                {"kind": "CERT_SHA256", "value": value, "source": "test"}
                for value in (digest, other)
            ],
        }
    ).encode()
    matched = match_snapshot(
        tuple(Observation(*item) for item in result.observations),
        data=data,
        approved_sha256=sha256(data).hexdigest(),
        reviewed_at=_START + timedelta(hours=1),
    )
    assert matched.hits == (Hit("203.0.113.4", ("CERT_SHA256",), 1),)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("kind", "label", "excluded"),
    [
        ("CERT_FINGERPRINT", "AB" * 32, True),
        ("CERT_FINGERPRINT", "AB" * 31, False),
        ("CERT_FINGERPRINT", "GZ" * 32, False),
        ("CERT_FINGERPRINT", "Custom", False),
        ("TLS_FINGERPRINT", "AB" * 32, False),
    ],
)
def test_only_exact_certificate_hashes_fold_case_in_active_exceptions(
    version: str, kind: str, label: str, excluded: bool
) -> None:
    field = "certificate_fingerprint" if kind == "CERT_FINGERPRINT" else "tls_fingerprint"
    rows = [_row(**{field: label.lower()})]
    cases: list[tuple[str, dict[str, Any], bool]] = [
        (label.lower(), {}, True),
        (label, {}, excluded),
        (label, {"enabled": False}, False),
        (label, {"expires_at": _START.isoformat()}, False),
    ]
    for value, options, expected in cases:
        saved = _saved(rows, allowlist=[_entry(kind, value, **options)], c2_policy_version=version)
        scope = review_scope(saved)
        assert (not scope.observations) is expected
        assert scope.excluded == int(expected)


def test_saved_authorized_multistream_ranking_preserves_existing_score() -> None:
    rows = _cohort()
    saved = _saved(rows, c2_policy_version="service-v1", minimum_candidate_score=100)
    saved.metadata[0]["operations"] = {"sensors": {"s1": {"clock_offset_ms": 0}}}
    before = deepcopy(saved)
    result = review_scope(saved)
    assert result.behavior == ((_PEER, 49, True),)
    assert result.rules == ()
    assert len(result.observations) == len(rows)
    assert saved == before
    fewer = _saved(rows, allowlist=[_entry("IP", "198.51.100.1")])
    assert review_scope(fewer).behavior == ()
    assert "INSUFFICIENT_SERVICE_COHORT" in review_scope(fewer).warnings


def test_late_completion_never_restores_timing_credit_from_a_partial_lineage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests import test_live_delivery_http as delivery

    rows = _cohort()
    assert review_scope(_saved(rows, minimum_candidate_score=100)).behavior == ((_PEER, 49, True),)
    monkeypatch.setattr(delivery, "END", delivery.START + timedelta(hours=1))
    session = _session(monkeypatch)
    with closing(session.client):
        batch = json.loads(session.body(2, source_ip=_HOST, destination_ip=_PEER))
        batch["records"] = [
            dict(row, timestamp=(delivery.START + (row["timestamp"] - _START)).isoformat())
            for row in rows[1:]
        ]
        assert session.send(json.dumps(batch).encode()).json()["accepted"]
        assert session.due(0) and session.due(13)
        _finish(session, session.job, monkeypatch)
        late = dict(rows[0], timestamp=delivery.START.isoformat())
        assert session.send(session.body(1, **late)).json()["accepted"]
        fresh = _child(session, session.job, "refresh", monkeypatch, refresh_live_delivery=True)
        saved = _child(session, fresh.metadata[0]["id"], "child", monkeypatch)
    assert len(saved.flows) == len(rows)
    assert not review_scope(saved).behavior
    root = saved.metadata[-1]
    assert root["capture_delivery"]["status"] == "PARTIAL"
    # The frozen census is independent evidence even without a convenience flag.
    del root["capture_incomplete"]
    partial = review_scope(saved)
    assert "SOURCE_PARTIAL" in partial.warnings
    assert not partial.behavior
    node = historical_baseline.project_lineage_node(root)
    inherited = historical_baseline.aggregate_lineage_quality((node,), selected_job_id=node.id)
    root["source_observation_quality"] = dict(inherited.to_mapping(), clock_uncertain=True)
    assert "CAPTURE_CLOCK_UNCERTAINTY" in review_scope(saved).warnings
    del root["source_observation_quality"]
    saved.metadata[1]["operations"] = {"sensors": {"s1": {"clock_offset_ms": 3000}}}
    assert "CAPTURE_CLOCK_UNCERTAINTY" in review_scope(saved).warnings


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_timing_requires_existing_recurrence_and_no_known_capture_defect(version: str) -> None:
    saved = _saved(_cohort(), minimum_candidate_score=100, c2_policy_version=version)
    assert review_scope(saved).behavior == ((_PEER, 49, True),)
    parent = _descendant(saved)
    parent["capture_quality"] = {"dropped_packet_count": 1}
    partial = review_scope(saved)
    assert "SOURCE_PARTIAL" in partial.warnings
    # Recurrence was the second required factor. A flag alone cannot undo the vote.
    assert not partial.behavior and len(partial.observations) == len(saved.flows)
    del parent["capture_quality"]
    saved.metadata[0]["operations"] = {"sensors": {"s1": {"clock_offset_ms": 2300}}}
    skew = review_scope(saved)
    assert "CAPTURE_CLOCK_UNCERTAINTY" in skew.warnings
    assert not skew.behavior and len(skew.observations) == len(saved.flows)
    assert "INSUFFICIENT_DISTINCT_TIMESTAMPS" not in partial.warnings
    assert "INSUFFICIENT_DISTINCT_TIMESTAMPS" not in skew.warnings
    aggregate = _saved(
        [dict(row, packet_count=2, duration_seconds=0.25) for row in _cohort()],
        c2_policy_version=version,
    )
    result = review_scope(aggregate)
    assert result.behavior == ()
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in result.warnings


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_capture_veto_preserves_only_actual_timestamp_shortage(version: str) -> None:
    for sparse in (True, False):
        rows = _series()
        if sparse:
            rows[-1]["timestamp"] = rows[-2]["timestamp"]
        saved = _saved(rows, c2_policy_version=version)
        saved.metadata[0]["capture_quality"] = {"dropped_packet_count": 1}
        result = review_scope(saved)
        assert _microsecond_rows(result.observations)
        assert len({at for _, at, _, _ in result.observations}) == (7 if sparse else 8)
        assert "SOURCE_PARTIAL" in result.warnings
        assert ("INSUFFICIENT_DISTINCT_TIMESTAMPS" in result.warnings) is sparse


@pytest.mark.parametrize(
    "field", ["source_type", "sensor_ids", "internal_networks", "excluded", "position", "pin"]
)
def test_rejects_ambiguous_detached_metadata(field: str) -> None:
    saved = _saved(_series(), c2_policy_version="service-v1" if field == "pin" else "legacy")
    head = saved.metadata[0]
    if field == "source_type":
        head[field] = "UNVERIFIED"
    elif field in {"sensor_ids", "internal_networks"}:
        head[field] = []
    elif field == "excluded":
        saved.candidates[0][1][field] = 0
    elif field == "position":
        saved.candidates[0] = (100, saved.candidates[0][1])
    else:
        del head["c2_policy_signature_digest"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("kind", ["lineage", "allowlist", "candidates", "infra", "sensors"])
def test_auxiliary_inputs_share_the_admission_caps(kind: str) -> None:
    saved = _saved(_series())
    job = saved.metadata[0]
    if kind == "lineage":
        saved.metadata.extend([job] * 16)
    elif kind == "allowlist":
        job["allowlist"] = [_entry("IP", _PEER)] * 129
    elif kind == "candidates":
        saved.candidates.extend(saved.candidates * 256)
    elif kind == "infra":
        job["analysis"]["trusted_infrastructure_ips"] = [_PEER] * 129
    else:
        job["sensor_ids"] = ["s1"] * 129
    with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
        review_scope(saved)


def test_saved_infrastructure_survives_context_preparation_and_deduplication() -> None:
    saved = _saved([_row(f"2001:db8::{i}") for i in range(1, 6)])
    saved.metadata[0]["analysis"].update(
        trusted_dns_servers=["2001:0db8:0:0:0:0:0:1"],
        trusted_ntp_servers=["2001:db8::2"],
        public_dns_ntp_servers=["2001:db8::3"],
        trusted_infrastructure_ips=["2001:db8::4", "2001:db8::4"],
    )
    result = review_scope(saved)
    assert result.observations == (("2001:db8::5", _START, None, None),)
    assert result.excluded == 4


@pytest.mark.parametrize(
    ("warnings", "code"),
    [
        (("raw text",), "REVIEW_SOURCE"),
        (("UNREVIEWED_CODE",), "REVIEW_SOURCE"),
        (("STREAM_BUDGET_PARTIAL",), "REVIEW_LIMIT"),
        (tuple(f"CODE_{i}" for i in range(33)), "REVIEW_LIMIT"),
    ],
)
def test_no_partial_or_open_ended_rank_diagnostics(
    monkeypatch: pytest.MonkeyPatch, warnings: tuple[str, ...], code: str
) -> None:
    from c2hunter_analysis.behavior_discovery import BehaviorDiscoveryResult, BehaviorScope

    saved = _saved([_row()])
    monkeypatch.setattr(
        BehaviorScope, "rank", lambda self: BehaviorDiscoveryResult((), 0, 0, warnings)
    )
    with pytest.raises(ValueError, match=f"^{code}$"):
        review_scope(saved)


@pytest.mark.parametrize("change", ["peer", "score", "duplicate", "count"])
def test_rank_cannot_expand_authority_or_exceed_output_limit(
    monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    from dataclasses import replace

    from c2hunter_analysis.behavior_discovery import BehaviorDiscoveryResult, BehaviorScope

    saved = _saved(_cohort(), minimum_candidate_score=100)
    rank = BehaviorScope.rank

    def inconsistent(scope: BehaviorScope) -> BehaviorDiscoveryResult:
        result = rank(scope)
        (item,) = result.candidates
        if change == "peer":
            item = replace(item, candidate_ip="203.0.113.99")
        elif change == "score":
            item = replace(item, anomaly_score=101.0)
        count = {"count": 257, "duplicate": 2}.get(change, 1)
        return replace(result, candidates=(item,) * count)

    monkeypatch.setattr(BehaviorScope, "rank", inconsistent)
    code = "REVIEW_LIMIT" if change == "count" else "REVIEW_SOURCE"
    with pytest.raises(ValueError, match=f"^{code}$"):
        review_scope(saved)


@pytest.mark.parametrize(
    "corrupt",
    [
        {"domain": ["service.test"]},
        {"tls_fingerprint": 42},
        {"payload_hash": {"unexpected": True}},
        {"tcp_syn_only_count": 2},
        {"tcp_syn_only_observations_truncated": True},
        {"tcp_flags_observed": "false"},
        {"payload_length": True},
        {"tcp_syn_retry_detection_enabled": 0},
    ],
)
def test_bad_suppression_input_is_not_permission(corrupt: dict[str, Any]) -> None:
    saved = _saved([_row()])
    if "tcp_syn_retry_detection_enabled" in corrupt:
        saved.metadata[0]["analysis"].update(corrupt)
    else:
        saved.flows[0].update(corrupt)
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("peer", [_PEER, "2001:db8::2"])
def test_explicit_aggregate_vetoes_timing_even_for_singleton_flush(peer: str) -> None:
    tagged = (
        '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":0,'
        '"bursts":[],"parser":"NONE","meta":[]}'
    )
    rows = _cohort()
    for row in rows:
        if row["destination_ip"] == _PEER and row["destination_port"] == 443:
            row["c2_observation"] = tagged
            row["destination_ip"] = peer
    result = review_scope(_saved(rows, minimum_candidate_score=100))
    assert result.behavior == ()
    assert len(result.observations) == len(rows)
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in result.warnings


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_an_aggregate_cannot_supply_the_eighth_timing_reference(version: str) -> None:
    rows = _cohort()
    rows[0]["c2_observation"] = _AGGREGATE
    saved = _saved(rows, minimum_candidate_score=100, c2_policy_version=version)
    result = review_scope(saved)
    assert result.behavior == ()
    assert len(result.observations) == len(rows)
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in result.warnings
    job = saved.metadata[0]
    assert job["expected_c2_observations"]["aggregate"] == job["c2_observations"]["aggregate"] == 1
    del saved.flows[0]["c2_observation"]
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("field", ["expected_c2_observations", "c2_observations"])
@pytest.mark.parametrize("damage", ["missing", "null", "bool", "float", "extra"])
def test_summaries_bind_even_unselected_tags(field: str, damage: str) -> None:
    saved = _saved([_row(), _row(sensor_id="other", c2_observation=_AGGREGATE)])
    assert review_scope(saved).observations == ((_PEER, _START, None, None),)
    job = saved.metadata[0]
    if damage == "missing":
        del job[field]
    elif damage == "null":
        job[field] = None
    elif damage == "extra":
        job[field]["extra"] = 0
    else:
        job[field]["aggregate"] = True if damage == "bool" else 1.0
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


@pytest.mark.parametrize("damage", ["missing-pin", "missing-summaries", "both-wrong"])
def test_tagged_data_requires_valid_pin_and_both_correct_summaries(damage: str) -> None:
    saved = _saved([_row(), _row(sensor_id="other", c2_observation=_AGGREGATE)])
    job = saved.metadata[0]
    if damage == "missing-pin":
        del job["c2_observation_version"]
    elif damage == "missing-summaries":
        del job["expected_c2_observations"], job["c2_observations"]
    else:
        job["expected_c2_observations"]["aggregate"] = job["c2_observations"]["aggregate"] = 0
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def test_untagged_data_accepts_absent_summaries_with_or_without_valid_pin() -> None:
    saved = _saved([_row()])
    job = saved.metadata[0]
    assert review_scope(saved).observations == ((_PEER, _START, None, None),)
    job["c2_observation_version"] = "c2-observation-v1"
    assert review_scope(saved).observations == ((_PEER, _START, None, None),)
    job["c2_observation_version"] = None
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        review_scope(saved)


def test_blocked_winners_leave_the_detector_context_before_ranking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from c2hunter_analysis.behavior_discovery import BehaviorDiscoveryResult, BehaviorScope

    saved = _saved(_cohort(), c2_policy_version="service-v1")
    suppressed = next(row for _, row in saved.candidates if row["candidate_ip"] == _PEER)
    suppressed["excluded"] = True
    rank = BehaviorScope.rank
    sizes = []

    def record(scope: BehaviorScope) -> BehaviorDiscoveryResult:
        sizes.append(sum(row.destination_ip == _PEER for row in scope.context.flows))
        return rank(scope)

    monkeypatch.setattr(BehaviorScope, "rank", record)
    result = review_scope(saved)
    assert sizes == [0]
    assert not result.behavior
    assert not any(o[0] == _PEER for o in result.observations)


def test_tagged_aggregate_from_an_excepted_row_never_vetoes_other_evidence() -> None:
    rows = _cohort()
    rows.append(
        _row(
            domain="safe.test",
            c2_observation=(
                '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":0,'
                '"bursts":[],"parser":"NONE","meta":[]}'
            ),
        )
    )
    saved = _saved(rows, allowlist=[_entry("DOMAIN_SUFFIX", "safe.test")])
    result = review_scope(saved)
    assert result.behavior == ((_PEER, 49, True),)
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" not in result.warnings


@pytest.mark.parametrize("cap", ["context", "tagged", "ancestor"])
def test_existing_producer_limits_are_not_invalid_data_or_empty_results(cap: str) -> None:
    saved = _saved([])
    if cap == "context":
        parameters = saved.metadata[0]["analysis"]
        parameters.update({f"field{i}": 0 for i in range(128 - len(parameters))})
    elif cap == "tagged":
        tagged = (
            '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":0,'
            '"bursts":[],"parser":"NONE","meta":[]}'
        )
        saved.flows.extend([_row(timestamp=_START.isoformat(), c2_observation=tagged)] * 4097)
    else:
        ancestor = _descendant(saved)
        ancestor["operations"] = {"sensors": {str(i): {} for i in range(129)}}
    with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
        review_scope(saved)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("pcap", [False, True])
def test_capture_tail_stays_with_each_occurrence_after_cut_sort_and_exclusion(
    version: str, pcap: bool
) -> None:
    peer = "2001:db8::1"
    rows = [
        _row("2001:0DB8::1", source_port=41001, domain="later.test"),
        _row(peer, domain="except.test"),
        _row(peer, domain="same.test"),
        _row(peer, domain="same.test"),
        _row(peer, source_port=41002, domain="empty.test", c2_observation=_AGGREGATE),
        _row(peer, source_port=41003, domain="cut.test", packet_count=2),
    ]
    saved = _saved(
        rows,
        max_packets=6,
        post_cut=pcap,
        c2_policy_version=version,
        allowlist=[_entry("DOMAIN_SUFFIX", "except.test")],
    )
    if pcap:
        saved.metadata[0].update(source_type="PCAP_UPLOAD", mode="PCAP_UPLOAD")
    # Inline request validation itself only preserves microseconds.
    for row, tail in zip(saved.flows, (999, 77, 1, 0, 300, 400), strict=True):
        row["timestamp"] = f"2026-01-01T00:00:00.000000{tail:03d}Z"
    same = None if pcap else "same.test"
    assert review_scope(saved).observations == (
        (peer, _START, same, None, 1),
        (peer, _START, same, None),
        (peer, _START, None if pcap else "later.test", None, 999),
        (peer, _START, None, None, 300),
        (peer, _START, None, None, 400),
    )


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("later", [False, True])
def test_historical_worker_review_uses_exact_capture_instants(
    monkeypatch: pytest.MonkeyPatch, version: str, later: bool
) -> None:
    from c2hunter_controller import c2_discovery_queue as review
    from c2hunter_controller import capture_ingress
    from c2hunter_controller._discovery_storage import read_review
    from c2hunter_controller.queueing import MemoryControllerQueue
    from c2hunter_controller.storage import MemoryFlowStore
    from tests.test_c2_capture_completeness import finish_analysis

    stamps = [
        f"2099-01-01T00:00:00.{fraction}Z"
        for fraction in (123455999, 123456, 123457, 123457001, 123458)
    ]
    peers = [f"203.0.113.{i}" for i in range(1, 6)]
    rows = [_row(ip, timestamp=t) for ip, t in zip(peers, stamps, strict=True)]
    repo, store, queue = MemoryRepository(), MemoryFlowStore(), MemoryControllerQueue()
    repo.upsert_sensor({"sensor_id": "s1"})
    body = json.dumps({"batch_id": "clock", "records": rows}).encode()
    assert capture_ingress._legacy(store, "s1", body)["accepted"]
    config = Settings(
        environment="test",
        inline_flow_records_enabled=False,
        ai_analysis_enabled=False,
        c2_review_snapshot_path=None,
        c2_review_snapshot_sha256=None,
    )
    app = create_app(config, repo, flow_store=store, queue=queue)
    with closing(TestClient(app)) as client:
        response = client.post(
            _JOBS,
            json={
                "name": "clock",
                "idempotency_key": version,
                "mode": "HISTORICAL",
                "sensor_ids": ["s1"],
                "internal_networks": ["192.0.2.0/24"],
                "start_time": "2099-01-01T00:00:00.123455Z",
                "end_time": stamps[-1],
                "capture": {"max_packets": None},
                "analysis": {"c2_policy_version": version, "minimum_candidate_score": 100},
            },
        )
        assert response.status_code == 201
        job = response.json()["id"]
        finish: Callable[..., Any] = finish_analysis
        finish(app, client, queue, job, monkeypatch)
    acquired = read_review(repo, job).acquired
    assert [row["timestamp"] for row in acquired.flows] == stamps
    feed = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "clock",
            "approved_at": stamps[1],
            "expires_at": "2099-01-01T01:00:00Z",
            "indicators": [{"kind": "IP", "value": ip, "source": "test"} for ip in peers],
        }
    ).encode()
    at = stamps[-1] if later else stamps[2]
    monkeypatch.setattr(
        review, "datetime", SimpleNamespace(now=lambda _: datetime.fromisoformat(at))
    )
    monkeypatch.setattr(review, "load_feed", lambda _: (feed, sha256(feed).hexdigest()))
    page = review.manual_review(repo, job, config=config, create=True, page=1)
    assert page.reviewed_at == at and page.snapshot.state == "READY"
    expected = peers[1:] if later else peers[1:3]
    assert ([item.peer for item in page.items], page.snapshot.outside_count) == (
        expected,
        len(stamps) - len(expected),
    )


def _reset_row(count: int, port: int = 443) -> dict[str, Any]:
    return _row(
        destination_port=port,
        packet_count=count,
        total_bytes=60 * count,
        duration_seconds=1,
        tcp_flags_observed=True,
        tcp_flags={"ack": 0, "rst": count},
        tcp_rst_count=count,
        tcp_ack_count=0,
        tcp_ack_only_count=0,
        tcp_syn_only_observations=[],
        transport_payload_packet_count=0,
    )


def _review_config() -> Settings:
    return Settings(
        environment="test",
        api_auth_required=False,
        inline_flow_records_enabled=True,
        ai_analysis_enabled=False,
        c2_review_snapshot_path=None,
        c2_review_snapshot_sha256=None,
    )


def _check_reset_source(
    saved: historical_read._Acquired, boundary: dict[str, Any], cap: int | None
) -> None:
    assert [row["packet_count"] for row in saved.flows] == [40, boundary["packet_count"]]
    assert [row["tcp_rst_count"] for row in saved.flows] == [40, boundary["tcp_rst_count"]]
    assert saved.metadata[0]["packet_count"] == (cap or 44)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("cap", "second", "mixed"),
    [(None, 4, False), (40, 4, False), (42, 2, False), (42, 4, True), (42, 4, False)],
)
def test_inline_cut_cannot_credit_a_proven_reset_flood(
    monkeypatch: pytest.MonkeyPatch, version: str, cap: int | None, second: int, mixed: bool
) -> None:
    from c2hunter_controller import c2_discovery_queue as review
    from c2hunter_controller._discovery_storage import read_review

    config = _review_config()
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    boundary = _reset_row(second, 8443)
    if mixed:
        boundary.update(
            tcp_flags={"ack": second, "rst": 0},
            tcp_rst_count=0,
            tcp_ack_count=second,
            tcp_ack_only_count=second,
            transport_payload_packet_count=second,
        )
    with closing(TestClient(create_app(config, repo))) as client:
        key = _inline_root(client, version, [_reset_row(40), boundary], cap)
    saved = read_review(repo, key).acquired
    assert boundary["packet_count"] == second
    _check_reset_source(saved, boundary, cap)
    feed = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "synthetic",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "indicators": [{"kind": "IP", "value": _PEER, "source": "test"}],
        }
    ).encode()
    at = _START + timedelta(hours=1)
    monkeypatch.setattr(review, "datetime", SimpleNamespace(now=lambda _: at))
    monkeypatch.setattr(review, "load_feed", lambda _: (feed, sha256(feed).hexdigest()))
    page = review.manual_review(repo, key, config=config, create=True, page=1)
    assert review.manual_review(repo, key, config=config, create=False, page=1) == page
    assert read_review(repo, key).acquired == saved
    assert page.snapshot.state == "READY"
    assert [(item.peer, item.kinds) for item in page.items] == [(_PEER, ["IP"])] * int(mixed)
    assert (page.observation_count, page.excluded_peers) == (int(mixed), int(not mixed))
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in page.warnings
    assert ("SOURCE_PARTIAL" in page.warnings) is (cap is not None and cap < 40 + second)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("change", "cap", "post_cut", "suppress"),
    [
        pytest.param({}, 31, False, False, id="short"),
        pytest.param({"duration_seconds": 0}, 32, False, False, id="no-rate"),
        pytest.param({"duration_seconds": 6.400001}, 32, False, False, id="slow"),
        pytest.param({"duration_seconds": 6.4}, 32, False, True, id="exact-rate"),
        pytest.param({}, 32, True, False, id="post-cut-only"),
        pytest.param({"tcp_flags": None}, 32, False, True, id="rst-counter"),
        pytest.param(
            {"tcp_flags": {"SYN": 40}, "tcp_syn_count": 40, "tcp_rst_count": 0},
            32,
            False,
            True,
            id="syn",
        ),
        pytest.param({"tcp_flags": {"fin": 40}, "tcp_rst_count": 0}, 32, False, True, id="fin"),
        pytest.param(
            {"tcp_flags": {"syn": 24, "fin": 16}, "tcp_syn_count": 24, "tcp_rst_count": 0},
            32,
            False,
            False,
            id="possible-overlap",
        ),
        pytest.param({"tcp_flags": {"rst": 39}}, 32, False, False, id="map-conflict"),
        pytest.param({"tcp_rst_count": 39}, 32, False, False, id="counter-conflict"),
        pytest.param({"tcp_ack_count": 1}, 32, False, False, id="ack-counter"),
        pytest.param({"tcp_flags": {"rst": 40, "ack": 1}}, 32, False, False, id="ack-map"),
        pytest.param(
            {"tcp_flags_observed": False, "tcp_rst_count": 0, "tcp_syn_only_observations": None},
            32,
            False,
            False,
            id="unobserved",
        ),
    ],
)
def test_cut_control_needs_full_flag_coverage_and_retained_rate(
    version: str, change: dict[str, Any], cap: int, post_cut: bool, suppress: bool
) -> None:
    from c2hunter_controller._discovery_scope import _retained

    saved = _saved(
        [_reset_row(40) | change],
        c2_policy_version=version,
        minimum_candidate_score=100,
        max_packets=cap,
        post_cut=post_cut,
    )
    before = deepcopy(saved)
    (retained,) = _retained(saved)
    assert retained["packet_count"] == cap
    assert retained["tcp_flags_observed"] is False
    assert not retained["tcp_flags"] and retained["tcp_rst_count"] == retained["tcp_syn_count"] == 0
    assert retained["transport_payload_packet_count"] is None
    result = review_scope(saved)
    assert result.observations == (() if suppress else ((_PEER, _START, None, None),))
    assert result.excluded == int(suppress)
    assert ("SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings) is suppress
    assert "SOURCE_PARTIAL" in result.warnings
    assert result.rules == ()
    assert result.behavior == ()
    assert saved == before


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("change", "suppress"),
    [
        pytest.param({"transport_payload_packet_count": None}, False, id="unknown"),
        pytest.param({"transport_payload_packet_count": 1}, False, id="one-payload"),
        pytest.param({"payload_length": 1}, False, id="length"),
        pytest.param({"transport_payload_length": 1}, False, id="transport-length"),
        pytest.param({"payload_hash": "a" * 64}, False, id="hash"),
        pytest.param({"last_payload_hash": "a" * 64}, False, id="last"),
        pytest.param({"payload_prefix_hash": "a" * 64}, False, id="prefix"),
        pytest.param({"payload_simhash": "a" * 16}, False, id="simhash"),
        pytest.param({"payload_sample_hex": "aa"}, False, id="sample"),
        pytest.param(
            {"transport_payload_packet_count": None, "c2_observation": _AGGREGATE},
            True,
            id="tag-zero",
        ),
        pytest.param(
            {
                "transport_payload_packet_count": None,
                "c2_observation": '{"v":1,"kind":"AGGREGATE","state":"COMPLETE",'
                '"payload_packets":1,"bursts":[[0,0,1,1]],"parser":"INCOMPLETE","meta":[]}',
            },
            False,
            id="tag-positive",
        ),
    ],
)
def test_cut_control_requires_uncontradicted_zero_payload(
    version: str, change: dict[str, Any], suppress: bool
) -> None:
    row = _reset_row(40) | change
    saved = _saved([row], max_packets=32, c2_policy_version=version, minimum_candidate_score=100)
    assert saved.flows[0]["transport_payload_packet_count"] == row["transport_payload_packet_count"]
    before = deepcopy(saved)
    result = review_scope(saved)
    assert result.observations == (() if suppress else ((_PEER, _START, None, None),))
    assert result.excluded == int(suppress)
    assert ("SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings) is suppress
    assert saved == before


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("change", "prefix", "times", "suppressed"),
    [
        pytest.param({}, 30, [], True, id="exact-peer-threshold"),
        pytest.param({}, 29, [0, 0], False, id="short-peer"),
        pytest.param({"bidirectional": True}, 30, [0, 0], False, id="mixed"),
        pytest.param({"direction": "BIDIRECTIONAL"}, 30, [0, 0], False, id="two-way"),
        pytest.param(
            {"direction": "INBOUND", "source_ip": "2001:db8::9", "destination_ip": _HOST},
            30,
            [0, 0],
            False,
            id="inbound",
        ),
        pytest.param(
            {
                "protocol": "UDP",
                "tcp_flags_observed": False,
                "tcp_syn_only_observations": None,
                "tcp_rst_count": 0,
                "tcp_flags": None,
            },
            30,
            [0, 0],
            False,
            id="udp",
        ),
        pytest.param({"timestamp": _START + timedelta(seconds=15)}, 40, [15], True, id="late"),
    ],
)
def test_selected_cut_control_respects_peer_and_never_reverses_suppression(
    version: str, change: dict[str, Any], prefix: int, times: list[int], suppressed: bool
) -> None:
    peer = "2001:db8::9"
    rows = [
        _row(destination_port=80),
        dict(_reset_row(prefix), destination_ip=peer),
        dict(_reset_row(4, 8443), destination_ip="2001:0DB8:0:0:0:0:0:9") | change,
        _row(peer, domain="discarded.test"),
    ]
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    with closing(TestClient(create_app(_review_config(), repo))) as client:
        root = _inline_root(client, version, rows, prefix + 2)
        selected = _inline_child(
            client,
            root,
            "subset",
            traffic_selection={"exclude_filters": [{"destination_port": 80}]},
        )
        inherited = _inline_child(client, selected, "copy")
    for key in (selected, inherited):
        saved = _acquire(repo, key)
        job = saved.metadata[0]
        assert job["traffic_selection"]["selected_packet_count"] == prefix + 5
        assert job["capture_limit"]["observed_packets"] == prefix + 5
        assert (job["flow_count"], job["packet_count"]) == (2, prefix + 2)
        assert [row["packet_count"] for row in saved.flows] == [prefix, 4, 1]
        result = review_scope(saved)
        assert result.observations == tuple(
            (peer, _START + timedelta(seconds=t), None, None) for t in times
        )
        assert result.excluded == int(not times)
        assert ("SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings) is suppressed
        assert "SOURCE_PARTIAL" in result.warnings
        assert saved == _acquire(repo, key)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("change", "label"),
    [
        pytest.param({"transport_payload_packet_count": 1}, "kept.test", id="payload"),
        pytest.param({"tcp_ack_count": 1}, None, id="ack-despite-map"),
        pytest.param({"tcp_flags": {"rst": 1, "ack": 1}}, None, id="ack-in-map"),
        pytest.param(
            {"tcp_flags_observed": False, "tcp_rst_count": 0, "tcp_syn_only_observations": None},
            None,
            id="unobserved",
        ),
    ],
)
def test_cut_control_does_not_consume_other_same_peer_evidence(
    version: str, change: dict[str, Any], label: str | None
) -> None:
    rows = [
        _reset_row(30),
        dict(_reset_row(1), domain="kept.test") | change,
        _row(domain="except.test"),
        _row(protocol="UDP"),
        _reset_row(4, 8443),
    ]
    saved = _saved(
        rows,
        c2_policy_version=version,
        minimum_candidate_score=100,
        max_packets=35,
        allowlist=[_entry("DOMAIN_SUFFIX", "except.test")],
    )
    for index, row in enumerate(saved.flows, 1):
        row["timestamp"] = f"2026-01-01T00:00:00.00000000{index}Z"
    before = deepcopy(saved)
    result = review_scope(saved)
    assert set(result.observations) == {
        (_PEER, _START, label, None, 2),
        (_PEER, _START, None, None, 4),
    }
    assert len(result.observations) == 2
    assert result.excluded == 0
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings
    assert saved == before


def _split_control() -> dict[str, Any]:
    return dict(
        _reset_row(4, 8443),
        tcp_syn_count=2,
        tcp_syn_only_count=2,
        tcp_rst_count=2,
        tcp_flags={"syn": 2, "rst": 2, "ack": 0},
        tcp_syn_only_observations=[
            {"offset_us": 0, "sequence": 1},
            {"offset_us": 100_000, "sequence": 2},
        ],
    )


def _inline_review(
    monkeypatch: pytest.MonkeyPatch,
    version: str,
    rows: list[dict[str, Any]],
    cap: int | None,
    labels: list[str | None],
    *,
    suppressed: bool,
) -> None:
    from c2hunter_controller import c2_discovery_queue as review
    from c2hunter_controller._discovery_storage import read_review

    config = _review_config()
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    with closing(TestClient(create_app(config, repo))) as client:
        key = _inline_root(client, version, rows, cap)
    saved = read_review(repo, key).acquired
    packets = [row["packet_count"] for row in rows]
    assert [row["packet_count"] for row in saved.flows] == packets
    assert saved.metadata[0]["packet_count"] == min(cap or sum(packets), sum(packets))
    assert saved.metadata[0]["analysis"].get("c2_policy_version", "legacy") == version
    feed = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "synthetic",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "indicators": [
                {"kind": "IP", "value": _PEER, "source": "test"},
                {"kind": "DOMAIN", "value": "kept.test", "source": "test"},
            ],
        }
    ).encode()
    at = _START + timedelta(hours=1)
    monkeypatch.setattr(review, "datetime", SimpleNamespace(now=lambda _: at))
    monkeypatch.setattr(review, "load_feed", lambda _: (feed, sha256(feed).hexdigest()))
    page = review.manual_review(repo, key, config=config, create=True, page=1)
    assert review.manual_review(repo, key, config=config, create=False, page=1) == page
    assert read_review(repo, key).acquired == saved
    assert (page.snapshot.state, page.snapshot.outside_count) == ("READY", 0)
    assert (page.observation_count, page.excluded_peers) == (len(labels), int(not labels))
    kinds = ["DOMAIN", "IP"] if "kept.test" in labels else ["IP"]
    assert [(item.peer, item.kinds) for item in page.items] == [(_PEER, kinds)] * bool(labels)
    _check_inline_scope(saved, labels, suppressed, cap is not None and cap < sum(packets))


def _check_inline_scope(
    saved: historical_read._Acquired, labels: list[str | None], suppressed: bool, partial: bool
) -> None:
    result = review_scope(saved)
    assert result.observations == tuple((_PEER, _START, label, None) for label in labels)
    assert result.rules == ()
    assert result.behavior == ()
    assert ("SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings) is suppressed
    assert ("SOURCE_PARTIAL" in result.warnings) is partial


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("cap", "split", "suppressed"),
    [(None, True, True), (31, True, False), (32, False, True), (32, True, True)],
)
def test_inline_disjoint_control_uses_only_retained_prefix(
    monkeypatch: pytest.MonkeyPatch, version: str, cap: int | None, split: bool, suppressed: bool
) -> None:
    boundary = _split_control() if split else _reset_row(4, 8443)
    _inline_review(
        monkeypatch,
        version,
        [_reset_row(30), boundary],
        cap,
        [] if suppressed else [None, None],
        suppressed=suppressed,
    )


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("change", "suppress"),
    [
        pytest.param({"tcp_flags": None}, True, id="observed-counters"),
        pytest.param({"tcp_flags": {"syn": 3, "rst": 2}, "tcp_syn_count": 3}, True, id="syn-rst"),
        pytest.param({"tcp_syn_only_count": 0, "tcp_syn_only_observations": []}, False, id="sum"),
        pytest.param(
            {"tcp_flags": {"fin": 2, "rst": 0}, "tcp_rst_count": 0}, False, id="syn-only-fin"
        ),
        pytest.param({"tcp_flags": {"rst": 1}}, False, id="rst-conflict"),
        pytest.param({"tcp_flags": {"syn": 1}}, False, id="syn-conflict"),
        pytest.param({"tcp_flags": {"fin": 5}}, False, id="overcount"),
        pytest.param({"tcp_flags": {"ack": 1}}, False, id="ack-conflict"),
        pytest.param({"transport_payload_packet_count": 1}, False, id="positive"),
        pytest.param({"transport_payload_packet_count": None}, False, id="unknown"),
        pytest.param({"duration_seconds": 6.4}, True, id="rate"),
        pytest.param({"duration_seconds": 6.400001}, False, id="slow"),
    ],
)
def test_disjoint_cut_needs_consistent_observed_coverage(
    version: str, change: dict[str, Any], suppress: bool
) -> None:
    saved = _saved(
        [_reset_row(30), _split_control() | change],
        max_packets=32,
        minimum_candidate_score=100,
        c2_policy_version=version,
    )
    before = deepcopy(saved)
    _check_inline_scope(saved, [] if suppress else [None, None], suppress, True)
    assert saved == before


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("samples", "push", "suppress"), [(1, 4, True), (3, 4, False), (1, 5, False)]
)
def test_disjoint_cut_cannot_use_inconsistent_flag_counts(
    version: str, samples: int, push: int, suppress: bool
) -> None:
    boundary = _split_control()
    boundary["tcp_flags"]["psh"] = push
    boundary["tcp_syn_only_observations_truncated"] = True
    boundary["tcp_syn_only_observations"] = [
        {"offset_us": i, "sequence": i} for i in range(samples)
    ]
    saved = _saved(
        [_reset_row(30), boundary],
        max_packets=32,
        minimum_candidate_score=100,
        c2_policy_version=version,
    )
    _check_inline_scope(saved, [] if suppress else [None, None], suppress, True)


def _mixed_control() -> dict[str, Any]:
    return dict(
        _reset_row(2, 80),
        total_bytes=180,
        tcp_flags={"rst": 1, "ack": 0},
        tcp_rst_count=1,
        transport_payload_packet_count=1,
        domain="kept.test",
    )


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("prefix", "cap", "length"),
    [(40, None, None), (40, 44, None), (40, 44, 60), (30, 34, None), (31, None, None)],
)
def test_inline_retained_transport_count_protects_only_mixed_row(
    monkeypatch: pytest.MonkeyPatch, version: str, prefix: int, cap: int | None, length: int | None
) -> None:
    rows = [_reset_row(prefix), dict(_mixed_control(), payload_length=length)]
    if cap is not None:
        rows.append(_reset_row(4, 8443))
    _inline_review(monkeypatch, version, rows, cap, ["kept.test"], suppressed=True)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("cap", [None, 44, 46, 47])
def test_retained_transport_count_is_bound_after_normalization_not_by_value(
    version: str, cap: int | None
) -> None:
    from c2hunter_analysis.behavior_discovery import BehaviorScope, prepare_behavior_scope

    from c2hunter_controller._discovery_scope import _context

    peer = "2001:db8::9"
    twin = dict(_reset_row(2), destination_ip="2001:0DB8:0:0:0:0:0:9")
    rows = [
        dict(_reset_row(40), destination_ip=peer),
        dict(twin, transport_payload_packet_count=1),
        twin,
        dict(_split_control(), destination_ip=peer),
    ]
    saved = _saved(rows, max_packets=cap, minimum_candidate_score=100, c2_policy_version=version)
    for index, row in enumerate(saved.flows, 1):
        row["timestamp"] = f"2026-01-01T00:00:00.00000000{index}Z"
    before = deepcopy(saved)
    ctx, _, _ = _context(saved)
    assert ctx.flows[1] == ctx.flows[2] and ctx.flows[1] is not ctx.flows[2]
    ordinary = prepare_behavior_scope(ctx, multistream=True)
    assert isinstance(ordinary, BehaviorScope)
    assert all(row.destination_port != 443 for row in ordinary.context.flows)
    result = review_scope(saved)
    assert result.observations == ((peer, _START, None, None, 2),)
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings
    assert saved == before


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("gate", ["none", "domain", "trusted", "target", "sensor", "window"])
def test_retained_transport_count_does_not_override_authorization(version: str, gate: str) -> None:
    data = _mixed_control()
    if gate == "sensor":
        data["sensor_id"] = "s2"
    if gate == "window":
        data["timestamp"] = _START - timedelta(seconds=5)
    exceptions = {
        "domain": [_entry("DOMAIN_SUFFIX", "kept.test")],
        "trusted": [_entry("TRUSTED_DNS", _PEER)],
    }
    saved = _saved(
        [_reset_row(40), data],
        minimum_candidate_score=100,
        c2_policy_version=version,
        allowlist=exceptions.get(gate),
        target_ip="203.0.113.32" if gate == "target" else None,
    )
    result = review_scope(saved)
    assert result.observations == (((_PEER, _START, "kept.test", None),) if gate == "none" else ())
    assert result.excluded == int(gate != "none")


_DATA_TAG = (
    '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,'
    '"bursts":[[0,0,1,60]],"parser":"INCOMPLETE","meta":[]}'
)
_SAMPLED_TAG = (
    '{"v":1,"kind":"AGGREGATE","state":"SAMPLED","payload_packets":1,'
    '"bursts":[],"parser":"INCOMPLETE","meta":[]}'
)
_UNKNOWN_TAG = (
    '{"v":1,"kind":"AGGREGATE","state":"UNSUPPORTED","payload_packets":null,'
    '"bursts":[],"parser":"UNSUPPORTED","meta":[]}'
)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("cap", [None, 44])
@pytest.mark.parametrize(
    ("change", "labels"),
    [
        pytest.param({"c2_observation": _DATA_TAG}, ["kept.test"], id="complete"),
        pytest.param({"c2_observation": _SAMPLED_TAG}, ["kept.test"], id="sampled"),
        pytest.param({"transport_payload_length": 60}, ["kept.test"], id="transport-length"),
        pytest.param({"payload_sample_hex": "aa"}, ["kept.test"], id="sample"),
        pytest.param({"payload_length": 60}, ["kept.test"], id="length"),
        pytest.param({"payload_hash": "a" * 64}, ["kept.test"], id="hash"),
        pytest.param({"c2_observation": _UNKNOWN_TAG}, [], id="unknown-tag"),
        pytest.param({"c2_observation": _AGGREGATE}, [], id="zero-tag"),
        pytest.param({"transport_payload_length": 0}, [], id="zero-length"),
        pytest.param({}, [], id="unknown-count"),
        pytest.param({"transport_payload_packet_count": 0}, [], id="zero-count"),
        pytest.param(
            {"transport_payload_packet_count": 0, "payload_sample_hex": "aa"}, [None], id="veto"
        ),
        pytest.param(
            {"c2_observation": _AGGREGATE, "transport_payload_length": 60}, [None], id="tag-veto"
        ),
    ],
)
def test_retained_payload_witness_without_a_count(
    version: str, cap: int | None, change: dict[str, Any], labels: list[str | None]
) -> None:
    data = dict(_mixed_control(), transport_payload_packet_count=None) | change
    rows = [_reset_row(40), data, _split_control()]
    saved = _saved(rows, max_packets=cap, minimum_candidate_score=100, c2_policy_version=version)
    before = deepcopy(saved)
    _check_inline_scope(saved, labels, True, cap is not None)
    assert saved == before


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("kind", ["PACKET", "AGGREGATE"])
def test_retained_payload_tag_keeps_only_the_first_of_retries(version: str, kind: str) -> None:
    from c2hunter_analysis.behavior_discovery import BehaviorScope, prepare_behavior_scope
    from c2hunter_analysis.tcp_sessions import syn_retry_duplicate_flow_ids

    from c2hunter_controller._discovery_scope import _context, _ControlCut

    rows = [
        _row(
            timestamp=_START + timedelta(seconds=second),
            tcp_flags={"syn": 1},
            tcp_flags_observed=True,
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_syn_only_observations=[{"offset_us": 0, "sequence": 123}],
            c2_observation=_DATA_TAG.replace("AGGREGATE", kind),
            domain="kept.test",
        )
        for second in (0, 2, 6, 12)
    ]
    rows.append(_reset_row(60, 8443))
    saved = _saved(rows, minimum_candidate_score=100, c2_policy_version=version)
    cut = _ControlCut()
    ctx, _, _ = _context(saved, cut=cut)
    assert syn_retry_duplicate_flow_ids(ctx) == {id(row) for row in ctx.flows[1:4]}
    scope = prepare_behavior_scope(
        ctx, multistream=True, _review_protected=frozenset(cut.protected)
    )
    assert isinstance(scope, BehaviorScope)
    assert scope.grouped[_PEER] == [ctx.flows[0]]
    assert scope.context.flows[0].domain == "kept.test"
    # The separate publication gate excludes even that first occurrence.
    assert [item["candidate_kind"] for _, item in saved.candidates] == ["COMMUNICATION_STATUS"]
    _check_inline_scope(saved, [], True, False)
    assert review_scope(saved).excluded == 1


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("cap", [None, 44])
@pytest.mark.parametrize(
    ("count", "mapped", "labels"),
    [(1, 0, [None]), (0, 1, [None]), (1, 1, [None]), (0, 0, [])],
)
def test_inline_retained_ack_in_either_representation_vetoes_only_control_removal(
    monkeypatch: pytest.MonkeyPatch,
    version: str,
    cap: int | None,
    count: int,
    mapped: int,
    labels: list[str | None],
) -> None:
    data = dict(
        _mixed_control(),
        tcp_flags={" ACK ": mapped, "rst": 1},
        tcp_ack_count=count,
        transport_payload_packet_count=0,
    )
    _inline_review(
        monkeypatch, version, [_reset_row(40), data, _split_control()], cap, labels, suppressed=True
    )


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_selected_retained_ack_and_payload_survive_only_on_their_own_rows(version: str) -> None:
    ack = dict(_mixed_control(), tcp_ack_count=1, transport_payload_packet_count=0)
    rows = [
        _row(destination_port=8080),
        _reset_row(40),
        ack,
        _mixed_control(),
        _split_control(),
        _row(domain="discarded.test"),
    ]
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    with closing(TestClient(create_app(_review_config(), repo))) as client:
        root = _inline_root(client, version, rows, 46)
        selected = _inline_child(
            client,
            root,
            "subset",
            traffic_selection={"exclude_filters": [{"destination_port": 8080}]},
        )
        copy = _inline_child(client, selected, "copy")
    for key in (selected, copy):
        saved = _acquire(repo, key)
        assert [row["packet_count"] for row in saved.flows] == [40, 2, 2, 4, 1]
        result = review_scope(saved)
        assert len(result.observations) == 2
        assert set(result.observations) == {
            (_PEER, _START, None, None),
            (_PEER, _START, "kept.test", None),
        }
        assert {"SOURCE_PARTIAL", "SUPPRESSED_CONTROL_OR_RETRY_ROWS"} <= set(result.warnings)
        assert _acquire(repo, key) == saved


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("field", "above"), [("payload_entropy", 8.0001), ("payload_printable_ratio", 1.0001)]
)
def test_review_payload_measurement_rejects_invalid_saved_values(
    version: str, field: str, above: float
) -> None:
    rows = [_reset_row(40), _mixed_control(), _split_control(), _row(domain="discarded.test")]
    saved = _saved(rows, max_packets=44, minimum_candidate_score=100, c2_policy_version=version)
    _check_inline_scope(saved, ["kept.test"], True, True)
    invalid: list[object] = [True, False, "0.5", [], -0.0001, above, float("inf"), float("nan")]
    for index in (1, 2, 3):  # Intact, clipped and fully discarded occurrences.
        for bad in invalid:
            detached = deepcopy(saved)
            detached.flows[index].update(payload_entropy=8, payload_printable_ratio=1)
            detached.flows[index][field] = bad
            with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
                review_scope(detached)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("cap", [None, 44])
@pytest.mark.parametrize(
    ("change", "labels"),
    [
        pytest.param({"payload_entropy": 0.0001}, ["kept.test"], id="entropy"),
        pytest.param({"payload_printable_ratio": 0.0001}, ["kept.test"], id="printable"),
        pytest.param({"payload_entropy": 8}, ["kept.test"], id="max-entropy"),
        pytest.param({"payload_printable_ratio": 1}, ["kept.test"], id="max-printable"),
        pytest.param(
            {"payload_entropy": 1.0, "payload_printable_ratio": 1.0}, ["kept.test"], id="both"
        ),
        pytest.param({"payload_entropy": 0, "payload_printable_ratio": 0.0}, [], id="zeros"),
        pytest.param({"payload_feature_version": "1"}, [], id="version-only"),
        pytest.param({}, [], id="absent"),
        pytest.param(
            {"payload_entropy": 1, "transport_payload_packet_count": 0}, [None], id="count"
        ),
    ],
)
def test_inline_retained_payload_measurement_is_row_local(
    monkeypatch: pytest.MonkeyPatch,
    version: str,
    cap: int | None,
    change: dict[str, Any],
    labels: list[str | None],
) -> None:
    data = dict(_mixed_control(), transport_payload_packet_count=None) | change
    _inline_review(
        monkeypatch, version, [_reset_row(40), data, _split_control()], cap, labels, suppressed=True
    )


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
def test_retained_payload_measurements_respect_exclusions_and_are_review_only(version: str) -> None:
    from c2hunter_analysis.behavior_discovery import BehaviorScope, prepare_behavior_scope
    from c2hunter_analysis.payload_features import extract_payload_features

    from c2hunter_controller._discovery_scope import _context

    features = extract_payload_features(b"AB" * 30)
    assert features is not None
    data = dict(
        _mixed_control(),
        transport_payload_packet_count=None,
        payload_entropy=features.payload_entropy,
        payload_printable_ratio=features.payload_printable_ratio,
    )
    saved = _saved(
        [_reset_row(40), data, dict(data, domain="except.test")],
        c2_policy_version=version,
        minimum_candidate_score=100,
        allowlist=[_entry("DOMAIN_SUFFIX", "except.test")],
    )
    context, _, _ = _context(saved)
    ordinary = prepare_behavior_scope(context, multistream=True)
    assert isinstance(ordinary, BehaviorScope)
    assert not ordinary.context.flows
    _check_inline_scope(saved, ["kept.test"], True, False)
    detached = deepcopy(saved)
    detached.flows[1].update(payload_entropy=8, payload_printable_ratio=0)
    _check_inline_scope(detached, ["kept.test"], True, False)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("cap", [None, 44])
def test_retained_payload_measurement_preserves_tag_veto(version: str, cap: int | None) -> None:
    data = dict(
        _mixed_control(),
        transport_payload_packet_count=None,
        c2_observation=_AGGREGATE,
        payload_printable_ratio=0.5,
    )
    rows = [_reset_row(40), data, _split_control()]
    saved = _saved(rows, max_packets=cap, minimum_candidate_score=100, c2_policy_version=version)
    _check_inline_scope(saved, [None], True, cap is not None)


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("prefix", [30, 40])
@pytest.mark.parametrize(
    ("change", "mixed"),
    [
        pytest.param({"payload_entropy": 8}, True, id="entropy"),
        pytest.param({"payload_printable_ratio": 0.5}, True, id="printable"),
        pytest.param({"payload_entropy": 0.0, "payload_printable_ratio": 0}, False, id="zeros"),
        pytest.param({"payload_feature_version": "1"}, False, id="version-only"),
    ],
)
def test_inline_clipped_payload_measurement_blocks_only_the_control_proof(
    monkeypatch: pytest.MonkeyPatch, version: str, prefix: int, change: dict[str, Any], mixed: bool
) -> None:
    boundary = dict(_split_control(), domain="kept.test") | change
    discarded = dict(_mixed_control(), payload_entropy=1, payload_printable_ratio=1)
    rows = [_reset_row(prefix), boundary, discarded]
    # At 40 the intact sibling qualifies alone; at 30 it needs the boundary.
    labels: list[str | None] = [None] * (2 if prefix == 30 else 1) if mixed else []
    suppressed = not mixed or prefix == 40
    _inline_review(monkeypatch, version, rows, prefix + 2, labels, suppressed=suppressed)
