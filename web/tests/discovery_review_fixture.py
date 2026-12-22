"""Pass the controller's actual response bodies to the Web contract test."""

import json
import sys
from datetime import UTC, datetime, timedelta, tzinfo
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Self
from unittest.mock import patch

from fastapi.testclient import TestClient


class _JobClock(datetime):
    @classmethod
    def now(cls, tz: tzinfo | None = None) -> Self:
        at = cls(2026, 11, 30, tzinfo=UTC)
        return at.astimezone(tz) if tz is not None else at.replace(tzinfo=None)


def _mapped_job(client: TestClient, policy: str) -> str:
    from tests.test_c2_discovery_queue import JOBS, _data

    body = _data(3)
    body["analysis"]["c2_policy_version"] = policy
    body["internal_networks"].append("2001:db8:100::/64")
    ipv4, ipv6, mapped = body["flow_records"]
    ipv4["destination_ip"] = "192.0.2.44"
    ipv6.update(source_ip="2001:db8:100::1", destination_ip="2001:db8::1")
    mapped.update(source_ip="2001:db8:100::1", destination_ip="::ffff:192.0.2.44")
    created = client.post(JOBS, json=body)
    assert created.status_code == 201
    assert created.json()["status"] == "COMPLETED"
    assert created.json()["candidate_count"] == 0
    return f"{JOBS}/{created.json()['id']}"


def _pages(
    *, paged: bool = False, mapped_policy: str | None = None, **window: str
) -> list[bytes]:
    from c2hunter_controller.app import create_app
    from c2hunter_controller.repositories import SQLiteRepository
    from tests.test_c2_discovery_queue import HEADERS, _config, _create

    # The historical rows precede the completed job, which precedes the review.
    with (
        TemporaryDirectory() as directory,
        patch("c2hunter_controller.jobs.datetime", _JobClock),
        patch("c2hunter_controller.app._now", return_value=_JobClock.now(UTC)),
        patch(
            "c2hunter_controller.c2_discovery_queue.datetime", wraps=datetime
        ) as clock,
    ):
        clock.now.return_value = datetime(2026, 12, 1, tzinfo=UTC)
        work = Path(directory)
        repo = SQLiteRepository(work / "synthetic.sqlite")
        repo.upsert_sensor({"sensor_id": "s1"})
        feed = work / "approved.json"
        config = _config(feed)
        if window:
            # Change only the synthetic input window, never the produced review.
            raw = json.dumps({**json.loads(feed.read_bytes()), **window}).encode()
            feed.write_bytes(raw)
            config = config.model_copy(
                update={"c2_review_snapshot_sha256": sha256(raw).hexdigest()}
            )
        app = create_app(config, repo)
        with TestClient(app, headers=HEADERS) as client:
            job = (
                _create(client, 21)
                if mapped_policy is None
                else _mapped_job(client, mapped_policy)
            )
            path = job + "/discovery-queue"
            first = client.post(path)
            assert first.status_code == 200
            pages = [first.content]
            if paged:
                second = client.get(path + "?page=2")
                assert second.status_code == 200
                pages.append(second.content)
            saved = client.get(path)
            assert saved.status_code == 200
            assert saved.content == first.content
            if mapped_policy is not None:
                pages.append(saved.content)
            return pages


def _evidence_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_document import ReviewDocument
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _AT,
        _contested_reservations,
        _mixed_capacity_review,
        _mixed_review,
        _produced,
        _scored_review,
    )

    peers = tuple(f"192.0.2.{n}" for n in (1, 2, 3))
    warnings = ("PRODUCER_COMPLETENESS_UNKNOWN",)
    # These selector fixtures repeat one timestamp for every packet peer.
    # They have a service cohort but no recurrence baseline.
    flat_warnings = (
        "INSUFFICIENT_DISTINCT_TIMESTAMPS",
        "INSUFFICIENT_FEATURE_COHORT",
        *warnings,
    )
    small = _produced(
        ReviewScope((), (), tuple((p, _AT, None, None) for p in peers), warnings, 0),
        peers,
    )
    # Two distinct names, an inbound certificate and an IP need three rows.
    # The rule-only peer can use the one observation outside the interval.
    first, second, cert = "one.example.test", "two.example.test", "a" * 64
    hit, rule, _ = peers
    labels = _produced(
        ReviewScope(
            ((rule, 80),),
            (),
            (
                (hit, _AT, first, None),
                (hit, _AT, second, None),
                (hit, _AT, None, cert),
                (rule, _AT.replace(day=1), None, None),
            ),
            warnings,
            0,
        ),
        (hit,),
        labels=(("DOMAIN", first), ("DOMAIN", second), ("CERT_SHA256", cert)),
    )
    rules = tuple(
        (f"203.0.113.{n}", score) for n, score in enumerate((90, 80, 70, 60, 50, 40), 1)
    )
    cutoff = tuple(
        (f"192.0.2.{n}", score) for n, score in enumerate((90, 90, 90, 90, 80, 81), 1)
    )
    # The selector sees the saved IPv6 literal. Public evidence never does.
    v6 = tuple(f"2001:db8::{n}" for n in range(1, 5))

    def spelling(visible: tuple[str, ...]) -> ReviewDocument:
        cohort = v6 + tuple(f"2001:db8::{n}" for n in range(5, 9))
        return _produced(
            ReviewScope(
                (("2001:0db8::4", 0),),
                tuple((p, 0, False) for p in visible),
                tuple((p, _AT, None, None) for p in cohort) * 8,
                flat_warnings,
                0,
            ),
            visible,
        )

    # Keep one real gain in each non-rule arm for the retained-prefix tests.
    # A neutral eighth peer supplies support without changing the comparison.
    hidden_rules = tuple((f"198.51.100.{n}", 0) for n in range(1, 7))
    support = tuple(ip for ip, _ in hidden_rules) + (peers[2], "192.0.2.4")
    hidden_review = _produced(
        ReviewScope(
            hidden_rules,
            ((peers[2], 0, False),),
            tuple((p, _AT, None, None) for p in support) * 8,
            flat_warnings,
            0,
        ),
        (peers[2],),
    )
    assert all(arm.gained == [peers[2]] for arm in hidden_review.arms[1:])
    reports = {
        "small": small,
        "labels": labels,
        "ranked": ReviewDocument.model_validate(_scored_review(rules, peers)),
        "cutoff": ReviewDocument.model_validate(_scored_review(cutoff, ())),
        "spelling": spelling(v6),
        "ruleOnly": spelling(v6[:-1]),
        "mixed": ReviewDocument.model_validate(_mixed_review()),
        "mixedCapacity": _mixed_capacity_review(),
        "hidden": hidden_review,
        "contested": ReviewDocument.model_validate(_contested_reservations()),
    }
    pages = {name: doc.page(1).model_dump_json() for name, doc in reports.items()}
    return pages | _paged_evidence(rules, flat_warnings, first, cert)


def _paged_evidence(
    rules: tuple[tuple[str, int], ...],
    flat_warnings: tuple[str, ...],
    first: str,
    cert: str,
) -> dict[str, str]:
    from c2hunter_controller._discovery_document import ReviewDocument
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import _AT, _produced, _scored_review

    pages = {}
    # Disjoint lanes versus one low-scoring behavior hit also matching an IP.
    # Keep enough observations for every behavior peer in both scopes.
    anomalies = tuple((f"198.51.100.{i}", 100 - i, False) for i in range(1, 20))
    iocs = ("192.0.2.2", "192.0.2.3")
    leaders = tuple((f"203.0.113.{i}", 100 - i) for i in range(1, 4))
    addresses = (
        tuple(ip for ip, _ in leaders) + iocs + tuple(ip for ip, _, _ in anomalies)
    )
    scope = ReviewScope(
        leaders,
        anomalies,
        tuple((ip, _AT, None, None) for ip in addresses) * 8,
        flat_warnings,
        0,
    )
    for name, hits in (("split", iocs), ("overlap", iocs + addresses[-1:])):
        report = _produced(scope, hits)
        for n in (1, 2):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()
    additions = tuple(f"192.0.2.{n}" for n in range(1, 42))
    hidden = tuple(ip for ip, _ in rules)
    paged = ReviewDocument.model_validate(
        _scored_review(rules, additions, hidden=hidden)
    )
    for n in range(1, 4):
        pages[f"page{n}"] = paged.page(n).model_dump_json()
    # One extra label row on the first page exhausts the observation budget.
    overlap = additions[:21]
    scored = _produced(
        ReviewScope(
            tuple((ip, 90 - i) for i, ip in enumerate(overlap)),
            (),
            ((overlap[0], _AT, first, None), (overlap[0], _AT, None, cert))
            + tuple((p, _AT, None, None) for p in overlap[1:]),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        ),
        overlap,
        labels=(("DOMAIN", first), ("CERT_SHA256", cert)),
    )
    for n in (1, 2):
        pages[f"scored{n}"] = scored.page(n).model_dump_json()
    return pages


def _maximum_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    peers = tuple(f"2001:db8::{i:x}" for i in range(1, 257))
    scope = ReviewScope(
        tuple((ip, i % 81) for i, ip in enumerate(peers) if i % 4 == 0),
        tuple((ip, 30 + i % 31, False) for i, ip in enumerate(peers) if i % 3),
        _cohort_observations(peers),
        ("PRODUCER_COMPLETENESS_UNKNOWN",),
        0,
    )
    report = _produced(scope, peers[::3] + peers[1::3], _COHORT_END)
    return {f"maximum{n}": report.page(n).model_dump_json() for n in range(1, 14)}


def _gap_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    peers = tuple(f"192.0.2.{n}" for n in range(1, 22))
    rules = tuple((peer, 80) for peer in peers)
    behavior = tuple((peer, 35, False) for peer in peers)
    rows = _cohort_observations(peers)
    warnings = ("PRODUCER_COMPLETENESS_UNKNOWN",)
    reports = {
        "allBehavior": _produced(
            ReviewScope(rules, behavior, rows, warnings, 0), (), _COHORT_END
        ),
        "iocRule": _produced(
            ReviewScope(rules, behavior[:-1], rows[:-1], warnings, 0),
            peers[-1:],
            _COHORT_END,
        ),
    }
    leaders = tuple(f"203.0.113.{n}" for n in range(1, 4))
    ranked = tuple((peer, 80) for peer in leaders)
    lane = tuple(f"198.51.100.{n}" for n in range(1, 22))
    promoted = lane[-1:] + lane[:-1] + ("198.51.100.22",)
    for name, hits, candidates, offset in (
        ("filled", peers[:-1], lane, 60),
        ("room", peers[:-2], promoted, 61),
        ("interleaved", peers[:-3], ("198.51.100.23",) + promoted, 62),
    ):
        # A rule overlap can precede either behavior reservation in the display.
        overlap = ((candidates[0], 0),) if name == "interleaved" else ()
        scope = ReviewScope(
            ranked + overlap,
            tuple((ip, offset - i, False) for i, ip in enumerate(candidates)),
            _cohort_observations(leaders + hits + candidates),
            warnings,
            0,
        )
        reports[name] = _produced(scope, hits, _COHORT_END)
    return {
        f"{name}{n}": doc.page(n).model_dump_json()
        for name, doc in reports.items()
        for n in range(1, 14)
    }


def _rank_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_document import ReviewDocument
    from tests.test_discovery_document import _scored_review, _tied_review

    tail = tuple(f"203.0.113.{n}" for n in range(1, 5))
    peers = {
        "ipv4": ("198.51.100.1", "2001:0db8::1"),
        "padded": ("2001:0db8::6", "2001:db8::1", *tail),
        "canonical": ("2001:db8::6", "2001:db8::1", *tail),
        "prefix": ("2001:db8::1", "3fff::1"),
    }
    reports = {
        f"{policy}-{name}": _tied_review(literals, policy)
        for name, literals in peers.items()
        for policy in ("legacy", "service-v1")
    }
    leaders = tuple((f"198.51.100.{n}", 80) for n in range(1, 5))
    cutoff = (*leaders, (tail[0], 80), ("2001:db8::1", 79))
    reports["hiddenCutoff"] = ReviewDocument.model_validate(
        _scored_review(cutoff, (), hidden=tail[:1])
    )
    additions = ("192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2")
    for name, literal in (
        ("zero", "2001:db8::3"),
        ("dotted", "2001:db8::192.0.2.1"),
    ):
        reports[name] = ReviewDocument.model_validate(
            _scored_review(((literal, 0),), additions, hidden=(literal,))
        )
    return {
        f"{name}{n}": doc.page(n).model_dump_json()
        for name, doc in reports.items()
        for n in (1, 2)
    }


def _stream_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import review_scope
    from tests.test_discovery_document import _produced
    from tests.test_discovery_scope_input import _START, _cohort, _saved, _series

    pages: dict[str, str] = {}

    def save(name: str, rows: list[dict[str, Any]]) -> None:
        source = _saved(
            rows, c2_policy_version="service-v1", minimum_candidate_score=100
        )
        report = _produced(review_scope(source), None)
        for n in (1, 2):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()

    rows = _cohort()
    qualifying = rows[:64]
    common = dict(rows[64], destination_port=53)
    save("timed", qualifying)
    save("short", rows[:65])
    save("common", [*qualifying, common])
    save("disjoint", [*rows[:65], common])
    aggregates = [
        dict(row, packet_count=2)
        for n in range(1, 9)
        for row in _series(f"198.51.100.{n}")
    ]
    save("feature", aggregates)
    # A short packet cohort cannot share the aggregate cohort's baseline.
    extra = [
        dict(row, timestamp=_START, destination_port=8443)
        for row in _series("198.51.100.1")
    ]
    save("splitProfiles", [*aggregates, *extra])
    for name, base in (("service", []), ("extraService", qualifying)):
        save(name, [*base, *rows[64:72]])
        save(f"{name}Short", [*base, *rows[64:71]])
    packet = [dict(row, timestamp=_START) for row in rows[64:72]]
    aggregate = [dict(row, packet_count=2) for row in rows[64:72]]
    save("packet", packet)
    save("aggregate", aggregate)
    save("twoProfiles", [*packet, *aggregates[:8]])
    save("timedPacket", [*qualifying, *packet])
    save("timedAggregate", [*qualifying, *aggregate])
    return pages


def _observed_pages(
    name: str,
    rows: list[dict[str, Any]],
    indicators: list[tuple[str, str]],
    *,
    allowlist: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _START, _saved

    saved = _saved(
        rows,
        c2_policy_version="service-v1",
        minimum_candidate_score=100,
        allowlist=allowlist,
    )
    scope = review_scope(saved)
    at = _START + timedelta(hours=2)
    data = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "direct",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "indicators": [
                {"kind": kind, "value": value, "source": "test"}
                for kind, value in indicators
            ],
        }
    ).encode()
    pin = sha256(data).hexdigest()
    hits = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("synthetic", scope, hits, pin, at), "synthetic")
    return {f"{name}{n}": report.page(n).model_dump_json() for n in (1, 2)}


def _direct_pages() -> dict[str, str]:
    from tests.test_discovery_scope_input import _HOST, _PEER, _row, _series

    cert = "ab" * 32
    inbound = _row(
        _HOST,
        source_ip=_PEER,
        source_port=443,
        destination_port=41000,
        direction="INBOUND",
        certificate_fingerprint=cert,
    )
    outbound = [dict(row, packet_count=2) for row in _series()]
    labels = [("CERT_SHA256", cert)]
    pages = _observed_pages("profileCert", [*outbound, inbound], labels)
    pages.update(_observed_pages("shortCert", [inbound], labels))
    pages.update(_observed_pages("profileIP", outbound, [("IP", _PEER)]))
    names = [("DOMAIN", name) for name in ("a.example.test", "b.example.test")]
    named = [_row(domain=name) for _, name in names]
    common = _row(destination_port=53)
    pages.update(_observed_pages("commonDomain", [*named, common], names))
    pages.update(_observed_pages("ordinaryDomain", [*named, _row()], names))
    pages.update(_observed_pages("shortDomain", named, names))
    pages.update(_observed_pages("commonIP", [common], [("IP", _PEER)]))
    shared = _row("198.51.100.1", domain=names[0][1])
    labeled = [dict(row, domain=names[0][1]) for row in outbound]
    for name, extra in (("oneOwner", []), ("twoOwners", [shared])):
        pages.update(
            _observed_pages(
                name, [*labeled, inbound, common, *extra], [names[0], *labels]
            )
        )
    pages.update(
        _observed_pages(
            "sharedMixed",
            [named[0], inbound, shared, common],
            [names[0], *labels, ("IP", _PEER)],
        )
    )
    return pages


def _excluded_pages() -> dict[str, str]:
    from tests.test_discovery_scope_input import _PEER, _entry, _row

    row = _row(domain="allowed.test")
    return {
        **_observed_pages("trusted", [row], [], allowlist=[_entry("IP", _PEER)]),
        **_observed_pages(
            "rowOnly", [row], [], allowlist=[_entry("DOMAIN_SUFFIX", "allowed.test")]
        ),
        **_observed_pages("empty", [], []),
    }


def _ioc_pages() -> dict[str, str]:
    from tests.test_discovery_scope_input import _PEER, _cohort, _row

    pages = {}
    for name, last in (("iocTail", 9), ("iocEarlier", 120)):
        peers = [f"198.51.100.{n}" for n in range(1, 21) if n != 9]
        peers.append(f"198.51.100.{last}")
        rows = _cohort()[:64] + [_row(ip) for ip in peers[7:]]
        pages.update(
            _observed_pages(name, rows, [("IP", ip) for ip in [*peers, _PEER]])
        )
    return pages


def _displaced_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _AT,
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    peers = tuple(f"192.0.2.{n}" for n in range(102, 183, 2))
    # The two displaced rules have evidence in the skipped middle page.
    rules = tuple(
        (ip, 90 if i < 5 else 80 if i in (20, 21) else 70)
        for i, ip in enumerate(peers)
        if i >= 2
    )
    scope = ReviewScope(
        rules, (), _cohort_observations(peers), ("PRODUCER_COMPLETENESS_UNKNOWN",), 0
    )
    report = _produced(scope, peers, _COHORT_END)
    pages = {f"displaced{n}": report.page(n).model_dump_json() for n in (1, 2, 3)}
    single = tuple((ip, _AT, None, None) for ip in peers)
    exact = _produced(ReviewScope(rules, (), single, scope.warnings, 0), peers)
    pages.update({f"singleRow{n}": exact.page(n).model_dump_json() for n in (1, 2, 3)})
    return pages


def _intersection_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    ranked = tuple(f"192.0.2.{n}" for n in range(100, 103))
    reserved = ("203.0.113.1", "203.0.113.2")
    rules = tuple(f"192.0.2.{n}" for n in range(110, 124)) + ("198.51.100.1",)
    behavior = tuple((ip, 90 - i, False) for i, ip in enumerate(reserved + ranked))
    pages = {}
    for name, peer, extra in (
        ("singleLane", "192.0.2.103", ()),
        ("bothLanes", "198.51.100.120", (("198.51.100.120", 30, False),)),
    ):
        scope = ReviewScope(
            tuple((ip, 0) for ip in rules),
            behavior + extra,
            _cohort_observations((*rules, *reserved, *ranked, peer)),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        report = _produced(scope, (*rules, *reserved, ranked[0], peer), _COHORT_END)
        for n in (1, 2):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()
    return pages


def _suppression_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import _AT, _produced
    from tests.test_discovery_scope_input import _PEER, _reset_row, _row

    mixed = [_reset_row(40), _row(destination_port=8443, payload_length=8)]
    pages = _observed_pages("mixedSuppression", mixed, [("IP", _PEER)])
    pages.update(
        _observed_pages(
            "allSuppressed", [_reset_row(40), _reset_row(4, 8443)], [("IP", _PEER)]
        )
    )
    # Compose the raw-row ceilings without building a large saved job.
    rows = ((_PEER, _AT, None, None),) * 8192
    warnings = ("PRODUCER_COMPLETENESS_UNKNOWN",)
    for name, retained, excluded, codes in (
        ("rawMaximum", rows, 0, warnings),
        (
            "excludedMaximum",
            rows[:-1],
            1,
            (*warnings, "SUPPRESSED_CONTROL_OR_RETRY_ROWS"),
        ),
    ):
        report = _produced(ReviewScope((), (), retained, codes, excluded), (_PEER,))
        for n in (1, 2):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()
    return pages


def _untimed_service(at: datetime) -> list[dict[str, Any]]:
    from tests.test_discovery_scope_input import _HOST, _row

    # Same-instant size and direction outliers, not recurrence evidence.
    rows: list[dict[str, Any]] = []
    for i in range(1, 56):
        ip = f"198.51.100.{i + 10}"
        sizes = (100,) * 8 if i <= 27 else (64, 128, 256, 512) * 2
        rows.extend(
            _row(ip, timestamp=at, destination_port=8443, total_bytes=n) for n in sizes
        )
        if i <= 27:
            rows.append(
                _row(
                    _HOST,
                    timestamp=at,
                    source_ip=ip,
                    source_port=8443,
                    destination_port=41000,
                    direction="INBOUND",
                    total_bytes=800,
                )
            )
    return rows


def _narrow_labels(
    rows: list[dict[str, Any]], at: datetime
) -> tuple[tuple[str, list[dict[str, Any]], tuple[tuple[str, str], ...]], ...]:
    from tests.test_discovery_scope_input import _HOST, _PEER, _row

    names = ("a.example.test", "b.example.test")
    cert = "ab" * 32
    cases = []
    for name, ip in (("timingLabels", _PEER), ("referenceLabels", "198.51.100.1")):
        source = [
            dict(row, domain=names[0])
            if row["destination_ip"] == ip and row["timestamp"] == at
            else row
            for row in rows
        ]
        source.append(_row(ip, timestamp=at, domain=names[1]))
        source.append(
            _row(
                _HOST,
                source_ip=ip,
                source_port=443,
                destination_port=41000,
                timestamp=at,
                direction="INBOUND",
                certificate_fingerprint=cert,
            )
        )
        labels = (("DOMAIN", names[0]), ("DOMAIN", names[1]), ("CERT_SHA256", cert))
        cases.append((name, source, (("IP", ip), *labels)))
    return tuple(cases)


def _timing_pages() -> dict[str, str]:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope, review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_document import _AT, _produced, _saved_hits
    from tests.test_discovery_scope_input import _PEER, _cohort, _saved

    rows = _cohort()[:64]
    at = max(row["timestamp"] for row in rows)
    shift = at - rows[-1]["timestamp"]
    for row in rows:
        if row["destination_ip"] == _PEER:
            row["timestamp"] += shift

    def scope(source: list[dict[str, Any]]) -> ReviewScope:
        return review_scope(
            _saved(source, c2_policy_version="service-v1", minimum_candidate_score=100)
        )

    base = scope(rows)
    reports = {
        "wide": _saved_hits(base, (_PEER,)),
        "futureTiming": _produced(base, (), _AT.replace(day=1)),
        "expiredTiming": _produced(base, (), _AT.replace(day=3)),
    }
    peer = (("IP", _PEER),)
    for name, source, indicators in (
        ("singleton", base, peer),
        ("noTimingHit", base, ()),
        ("timingTail", scope(rows + _untimed_service(at)), peer),
        *((key, scope(data), labels) for key, data, labels in _narrow_labels(rows, at)),
    ):
        raw = json.dumps(
            dict(
                version="local-ioc-v1",
                revision="single",
                approved_at=at.isoformat().replace("+00:00", "Z"),
                expires_at="2026-01-02T00:00:00Z",
                indicators=[
                    dict(kind=kind, value=value, source="test")
                    for kind, value in indicators
                ],
            )
        ).encode()
        pin = sha256(raw).hexdigest()
        matches = match_snapshot(
            tuple(Observation(*row) for row in source.observations),
            data=raw,
            approved_sha256=pin,
            reviewed_at=at,
        )
        reports[name] = decode(_assemble("timing", source, matches, pin, at), "timing")
    return {
        f"{name}{n}": report.page(n).model_dump_json()
        for name, report in reports.items()
        for n in (1, 2)
    }


def _reservation_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    leaders = tuple((f"198.51.100.{i}", 90 - i) for i in range(1, 4))
    hits = tuple(f"192.0.2.{i}" for i in range(1, 19))
    x, overlap, hidden, other = (f"203.0.113.{i}" for i in range(1, 5))
    pages: dict[str, str] = {}

    def save(
        name: str,
        both: tuple[tuple[str, int], ...],
        rules: tuple[tuple[str, int], ...],
        extra: tuple[tuple[str, int], ...],
    ) -> None:
        # Rules participate in display order, never in the reservation race.
        ranked = leaders + tuple((ip, 25) for ip, _ in rules)
        behavior = tuple((ip, n, False) for ip, n in both + rules + extra)
        peers = hits + tuple(ip for ip, _ in leaders + both + rules + extra)
        scope = ReviewScope(
            ranked,
            behavior,
            _cohort_observations(peers),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        report = _produced(scope, tuple(ip for ip, _ in both) + hits, _COHORT_END)
        for n in range(1, 5):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()

    for name, bound, score in (
        ("lower", 35, 30),
        ("higher", 35, 55),
        ("equal", 49, 49),
    ):
        save(name, ((x, 49),), ((overlap, bound),), ((hidden, score),))
    save("tieFits", ((hidden, 49),), ((x, 49),), ((overlap, 49),))
    save("floor", ((hidden, 1),), ((overlap, 35),), ((x, 0),))
    save("chain", ((x, 0),), ((overlap, 1),), ((hidden, 1), (other, 1)))
    save("oneMore", ((x, 0),), ((overlap, 2),), ((hidden, 1), (other, 2)))
    for name, ip, score in (("ceiling", "198.51.100.4", 99), ("later", hidden, 100)):
        save(name, ((x, 100), (overlap, 100)), (), ((ip, score),))
    blockers = tuple((f"198.51.100.{100 + i}", 50 - i) for i in range(41))
    save("twoGaps", ((x, 49),), blockers, ((hidden, 50),))
    save("lateGap", ((x, 20),), blockers, ((hidden, 5),))
    return pages


def _cutoff_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    leaders = tuple((f"192.0.2.{i}", 90) for i in range(1, 4))
    winners = ("203.0.113.1", "203.0.113.2")
    others = tuple(f"203.0.113.{i}" for i in range(30, 50))
    pages: dict[str, str] = {}
    for name, count, last, score in (
        ("between", 18, "198.51.100.99", 48),
        ("equalLast", 18, "203.0.113.99", 50),
        ("after", 38, "198.51.100.99", 50),
    ):
        early = tuple(f"198.51.100.{i}" for i in range(1, count + 1))
        ranked = leaders + tuple((ip, 25) for ip in (*early, last))
        behavior = (
            tuple((ip, 50, False) for ip in winners)
            + tuple((ip, 80, False) for ip in early)
            + tuple((ip, 50 if name == "equalLast" else 49, False) for ip in others)
            + ((last, score, False),)
        )
        peers = tuple(ip for ip, _ in ranked) + winners + others
        scope = ReviewScope(
            ranked,
            behavior,
            _cohort_observations(peers),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        for suffix, hits in (("Both", (*early, last, *winners, *others)), ("Solo", ())):
            report = _produced(scope, hits, _COHORT_END)
            for n in range(1, 5):
                pages[f"{name}{suffix}{n}"] = report.page(n).model_dump_json()
    return pages


def _linked_pages() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    leaders = tuple((f"192.0.2.{n}", 90) for n in range(1, 4))
    rules = tuple(f"198.51.100.{n}" for n in range(1, 21))
    shared = tuple(f"203.0.113.{n}" for n in range(1, 21))
    solo = ("203.0.113.21", "203.0.113.22")
    peers = tuple(ip for ip, _ in leaders) + rules + shared + solo
    scope = ReviewScope(
        leaders + tuple((ip, 25) for ip in rules),
        tuple((ip, 50, False) for ip in shared)
        + tuple((ip, 52, False) for ip in solo)
        + ((rules[0], 48, False),)
        + tuple((ip, 55, False) for ip in rules[1:]),
        _cohort_observations(peers),
        ("PRODUCER_COMPLETENESS_UNKNOWN",),
        0,
    )
    report = _produced(scope, (*shared, rules[0]), _COHORT_END)
    return {f"linked{n}": report.page(n).model_dump_json() for n in (1, 2, 3)}


def _placement_source(
    name: str, rows: list[dict[str, Any]], peers: list[str], limit: int
) -> dict[str, str]:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _START, _saved

    scope = review_scope(
        _saved(rows, c2_policy_version="service-v1", max_candidates=limit)
    )
    at = _START + timedelta(hours=2)
    data = json.dumps(
        {
            "version": "local-ioc-v1",
            "revision": "test",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "indicators": [dict(kind="IP", value=ip, source="test") for ip in peers],
        }
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("placement", scope, matches, pin, at), "placement")
    return {f"{name}{n}": report.page(n).model_dump_json() for n in (1, 2, 3)}


def _rule_seats() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )
    from tests.test_discovery_scope_input import _cohort, _row, _series

    def ip(n: int) -> str:
        return f"203.0.113.{n}"

    pages: dict[str, str] = {}
    leaders = (101, 102, 103)

    # Selector compositions: a rule may instead occupy the behavior tail,
    # but then needs its own eight observations instead of an IOC singleton.
    def save(name: str, visible: int, boundary: int, cost: bool, tail: bool) -> None:
        both = (*leaders, visible, 151, 152, 153, 154) if cost else (visible, 151, 152)
        rest = (
            (*range(110, 121), boundary)
            if cost
            else (*leaders, *range(110, 123), boundary, *range(155, 175))
        )
        profiles = (*both, 140) if tail else both
        singles = rest if tail else (140, *rest)
        hits = tuple(map(ip, (*both, *singles)))
        rows = _cohort_observations(tuple(map(ip, profiles))) + tuple(
            (ip(n), _COHORT_END, None, None) for n in singles
        )
        scope = ReviewScope(
            tuple((ip(n), 90 - i) for i, n in enumerate((*leaders, 140, visible))),
            tuple((ip(n), 49, False) for n in profiles),
            rows
            if cost
            else _cohort_observations(tuple(map(ip, (*profiles, *singles)))),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        report = _produced(scope, hits, _COHORT_END)
        for n in (1, 2, 3):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()

    for suffix, boundary in (("", 138), ("Sorted", 142)):
        for visible in (109, 150):
            save(f"cost{visible}{suffix}", visible, boundary, True, False)
            save(f"gap{visible}{suffix}", visible, boundary, False, False)
        group = [f"198.51.100.{n}" for n in (51, 52, 53)] + [ip(140)]
        shared = [ip(n) for n in (150, 151, 152)]
        others = [ip(n) for n in (*range(110, 123), boundary, *range(155, 175))]
        source = _cohort()[:56]
        source.extend(dict(r, destination_port=8443) for p in group for r in _series(p))
        source.extend(r for p in shared for r in _series(p))
        source.extend(_row(p) for p in others)
        pages.update(
            _placement_source(f"rawGap{suffix}", source, group + shared + others, 5)
        )
    save("costTail", 150, 142, True, True)
    save("gapTail", 150, 142, False, True)
    return pages


def _window_seats() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import _COHORT_END, _produced

    # One peer outside the matching window: either a selected rule or a
    # displaced rule in the behavior tail. All other peers have one hit.
    peers = (101, 102, 103, *range(110, 123), 138, 140, 150, 151, 152, *range(155, 175))
    names = {n: f"203.0.113.{n}" for n in peers}
    rules = tuple((names[n], 90 - i) for i, n in enumerate((101, 102, 103, 140, 150)))
    earlier = _COHORT_END - timedelta(days=2)
    pages = {}
    for name, outside in (("windowHead", 140), ("windowEnd", 103)):
        scope = ReviewScope(
            rules,
            tuple((names[n], 49, False) for n in (150, 151, 152, outside)),
            tuple(
                (names[n], earlier if i or n == outside else _COHORT_END, None, None)
                for n in peers
                for i in range(8)
            ),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        report = _produced(scope, tuple(names.values()), _COHORT_END)
        for n in (1, 2, 3):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()
    return pages


def _both_seats() -> dict[str, str]:
    from tests.test_discovery_scope_input import _HOST, _cohort, _row, _series

    def ip(n: int) -> str:
        return f"203.0.113.{n}"

    reference = _cohort()[:8]
    base = [
        dict(row, destination_ip=f"198.51.100.{n}")
        for n in range(1, 46)
        for row in reference
    ]
    pages: dict[str, str] = {}
    peers = [ip(n) for n in range(101, 142)]
    for name, lower in (("rawTie", {104, 105, 141}), ("rawLevel", set())):
        rows = base.copy()
        for n in range(101, 142):
            for i, row in enumerate(_series(ip(n))):
                if n in lower:
                    row["total_bytes"] = (90, 110)[i % 2]
                rows.append(row)
            if n in (110, 111):
                rows.append(
                    _row(
                        _HOST,
                        source_ip=ip(n),
                        source_port=443,
                        destination_port=41000,
                        direction="INBOUND",
                        total_bytes=800,
                    )
                )
        pages.update(_placement_source(name, rows, peers, 3))
    return pages


def _shared_intervals() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    def ip(n: int) -> str:
        return f"203.0.113.{n}"

    leaders = tuple((f"192.0.2.{i}", 90) for i in (1, 2, 3))
    pages = {}

    def save(
        name: str,
        overlaps: tuple[str, ...],
        scores: dict[str, int],
        iocs: tuple[str, ...] = (),
    ) -> None:
        rules = leaders + tuple((p, 10) for p in overlaps)
        hits = (*scores, *iocs)
        scope = ReviewScope(
            rules,
            tuple((p, score, False) for p, score in scores.items()),
            _cohort_observations((*hits, *(p for p, _ in leaders))),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        report = _produced(scope, hits, _COHORT_END)
        for n in (1, 2, 3, 4):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()

    # A single tail seat versus two. Earlier names can only go after
    # the tied interval if they lose at least one integer score point.
    for name, stop, first in (
        ("latePair", 162, 49),
        ("lateSingle", 162, 50),
        ("lateRoom", 163, 49),
    ):
        scores = {ip(n): 50 for n in range(101, stop)}
        scores.update({ip(103): 80, ip(104): 80, ip(102): 49, ip(101): first})
        save(name, (), scores)

    early = tuple(f"198.51.100.{n}" for n in range(101, 119))
    later = tuple(f"198.51.100.{n}" for n in range(160, 180))
    for name, top, bottom, tail in (
        ("lowerInterval", 50, 49, later),
        ("upperInterval", 51, 50, later),
        ("tiedInterval", 50, 50, tuple(map(ip, range(160, 180)))),
    ):
        scores = {ip(180): 80, ip(181): 80, ip(130): 48, ip(131): 48}
        scores.update((ip(n), top) for n in range(132, 152))
        scores.update((p, top) for p in early)
        scores.update((p, bottom) for p in tail)
        save(name, early + tail, scores)

    # Either named gain can take the one BOTH seat, but only the first
    # can take the IOC seat when a rule closes the gap at .120.
    for name, shared, solo, last in (
        ("alternate", 121, 101, 120),
        ("either", 101, 121, 122),
    ):
        scores = {ip(n): 50 for n in range(130, 150)}
        scores[ip(shared)] = 49
        overlaps = (*early, ip(last))
        save(name, overlaps, scores, (*overlaps, ip(solo)))
    return pages


def _ranked_seats() -> dict[str, str]:
    from c2hunter_controller._discovery_scope import ReviewScope
    from tests.test_discovery_document import (
        _COHORT_END,
        _cohort_observations,
        _produced,
    )

    def ip(n: int) -> str:
        return f"203.0.113.{n}"

    pages = {}
    for name, rule in (("rankedShared", 101), ("rankedSolo", 105)):
        rules = (("192.0.2.1", 90), ("192.0.2.2", 90), (ip(rule), 0))
        scores = {ip(n): 80 for n in range(132, 187)}
        scores.update({ip(130): 90, ip(131): 90, ip(rule): 100})
        if rule == 101:
            scores[ip(102)] = scores.pop(ip(132))
        hits = (*scores, ip(100), ip(190 if rule == 101 else 102), ip(199))
        scope = ReviewScope(
            rules,
            tuple((p, score, False) for p, score in scores.items()),
            _cohort_observations((*hits, "192.0.2.1", "192.0.2.2")),
            ("PRODUCER_COMPLETENESS_UNKNOWN",),
            0,
        )
        report = _produced(scope, hits, _COHORT_END)
        for n in (1, 2, 3, 4):
            pages[f"{name}{n}"] = report.page(n).model_dump_json()
    return pages


def _joint_rows(at: datetime, ticks: int, labels: int) -> list[dict[str, Any]]:
    from tests.test_discovery_scope_input import _row

    rows = []
    for i in range(8):
        ip = f"203.0.113.{i + 1}"
        offsets = (
            (28, 24, 20, 16, 12, 8, 4, 0) if not i else (28, 27, 26, 25, 21, 14, 7, 0)
        )
        sizes = (300,) * 8 if not i else (100, 100, 100, 100, 400, 700, 700, 700)
        for j, (seconds, size) in enumerate(zip(offsets, sizes, strict=True)):
            delta = timedelta(seconds=seconds)
            if j >= 8 - ticks:
                delta = timedelta(microseconds=7 - j)
            rows.append(
                _row(
                    ip,
                    timestamp=at - delta,
                    total_bytes=size,
                    domain=f"d{7 - j}.example.test" if j >= 8 - ticks else None,
                )
            )
        if i:
            for j in range(ticks, labels):
                rows.append(
                    _row(ip, timestamp=at, total_bytes=700, domain=f"d{j}.example.test")
                )
    return rows


def _joint_pages() -> dict[str, str]:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _HOST, _START, _row, _saved

    at = _START + timedelta(hours=1)
    names = [("DOMAIN", f"d{i}.example.test") for i in range(8)]
    pages = {}

    def save(
        name: str,
        rows: list[dict[str, Any]],
        ticks: int,
        indicators: list[tuple[str, str]],
    ) -> None:
        scope = review_scope(
            _saved(rows, c2_policy_version="service-v1", minimum_candidate_score=0)
        )
        start = at - timedelta(microseconds=ticks - 1)
        data = json.dumps(
            dict(
                version="local-ioc-v1",
                revision="joint",
                approved_at=start.isoformat().replace("+00:00", "Z"),
                expires_at="2026-01-02T00:00:00Z",
                indicators=[
                    dict(kind=kind, value=value, source="test")
                    for kind, value in indicators
                ],
            )
        ).encode()
        pin = sha256(data).hexdigest()
        matches = match_snapshot(
            tuple(Observation(*row) for row in scope.observations),
            data=data,
            approved_sha256=pin,
            reviewed_at=at,
        )
        report = decode(_assemble("joint", scope, matches, pin, at), "joint")
        pages[name] = report.page(1).model_dump_json()

    def profile(ip: str, start: int, packets: int) -> list[dict[str, Any]]:
        return [
            _row(
                ip,
                destination_port=8443,
                timestamp=at,
                packet_count=packets,
                total_bytes=360,
                domain=names[(i + start) % 8][1],
            )
            for i in range(8)
        ]

    peer = "203.0.113.1"
    aggregate = profile(peer, 1, 2)
    save("joint", _joint_rows(at, 1, 2) + aggregate, 1, names[:2])
    save("rollover", _joint_rows(at, 2, 3) + profile(peer, 2, 1), 2, names[:3])
    save(
        "alternateProfile",
        _joint_rows(at, 1, 1) + profile("203.0.113.9", 0, 2),
        1,
        names,
    )
    mixed = _joint_rows(at, 1, 2) + aggregate + profile("203.0.113.9", 1, 1)
    cert = "ab" * 32
    mixed.append(
        _row(
            _HOST,
            source_ip=peer,
            source_port=9443,
            destination_port=41000,
            timestamp=at,
            direction="INBOUND",
            certificate_fingerprint=cert,
        )
    )
    mixed.append(_row(peer, timestamp=at, destination_port=53))
    keys = [*names[:2], ("IP", peer), ("CERT_SHA256", cert)]
    # The short 9443 stream does not attest to a certificate. Keep that
    # control and move the inbound row to a recognized TLS service in a copy.
    save("jointShort", mixed, 1, keys)
    tls = [
        dict(row, source_port=443) if row["direction"] == "INBOUND" else row
        for row in mixed
    ]
    # The certificate now shares the measured service. Put the separate
    # second name of a reference peer on its own short outbound stream.
    for i, row in enumerate(tls):
        if row["destination_ip"] == "203.0.113.2" and row.get("domain") == names[1][1]:
            tls[i] = dict(row, destination_port=8443)
    save("jointMixed", tls, 1, keys)
    save("jointIP", _joint_rows(at, 1, 1) + aggregate, 1, [("IP", peer)])
    return pages


def _separate_service(ticks: int, timed: int) -> str:
    # Selector composition: supply scores, but match and serialize real rows.
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _START

    at = _START + timedelta(hours=1)
    start = at - timedelta(microseconds=ticks - 1)
    peers = [f"203.0.113.{i + 1}" for i in range(9)]
    names = [f"extra{i}.example.test" for i in range(ticks + 1)]
    rows = [
        (ip, at - timedelta(microseconds=j), names[j] if j < ticks else None, None)
        for ip in peers[:8]
        for j in range(8)
    ]
    rows.append((peers[7], at, names[ticks], None))
    rows.extend((peers[8], at, names[0], None) for _ in range(8))
    scope = ReviewScope(
        (),
        tuple((ip, 60, i < timed) for i, ip in enumerate(peers[:8])),
        tuple(rows),
        (
            "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
            "INSUFFICIENT_SERVICE_COHORT",
            "PRODUCER_COMPLETENESS_UNKNOWN",
        ),
        0,
    )
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="separate",
            approved_at=start.isoformat().replace("+00:00", "Z"),
            expires_at="2026-01-02T00:00:00Z",
            indicators=[dict(kind="DOMAIN", value=v, source="test") for v in names],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("separate", scope, matches, pin, at), "separate")
    return report.page(1).model_dump_json()


def _seat_report(
    name: str, rules: dict[str, int], scores: dict[str, int], hits: list[str]
) -> dict[str, str]:
    # Selector compositions: the scores are inputs; matching, selection,
    # partitioning and serialization are the production implementations.
    from ipaddress import ip_address

    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _START

    at = _START + timedelta(hours=1, microseconds=1)
    peers = {str(ip_address(ip)) for ip in rules} | set(scores) | set(hits)
    scope = ReviewScope(
        tuple(rules.items()),
        tuple((ip, n, False) for ip, n in scores.items()),
        tuple(
            (
                ip,
                at if ip in hits and not i else at - timedelta(seconds=i + 1),
                None,
                None,
            )
            for ip in sorted(peers)
            for i in range(8 if ip in scores else 1)
        ),
        ("PRODUCER_COMPLETENESS_UNKNOWN",),
        0,
    )
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="seats",
            approved_at=at.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            expires_at="2026-01-02T00:00:00Z",
            indicators=[dict(kind="IP", value=p, source="local") for p in sorted(hits)],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("seats", scope, matches, pin, at), "seats")
    assert {x.peer for x in report.items} == set(scores) | set(hits)
    return {
        f"{name}{n}": report.page(n).model_dump_json()
        for n in range(1, (len(report.items) + 19) // 20 + 1)
    }


def _strict_seats() -> dict[str, str]:
    leaders = {f"198.51.100.{i + 10}": 90 - i for i in range(3)}
    hits = ["198.51.100.1", "198.51.100.2"]
    extras = {f"192.0.2.{n}": 50 if n < 102 else 48 for n in range(100, 141)}
    pages = _seat_report("seatPrefix", leaders, extras, hits)
    rules = leaders | {f"203.0.113.{100 + i}": 34 + i for i in range(37)}
    for name, later, first in (
        ("seatEarly", 44, 50),
        ("seatLate", 58, 50),
        ("seatNeighbor", 51, 51),
    ):
        scores = {f"203.0.113.{100 + i}": 58 if i < 17 else later for i in range(37)}
        scores.update(extras)
        scores["192.0.2.100"] = first
        pages.update(_seat_report(name, rules, scores, hits))
    return pages


def _literal_seats() -> dict[str, str]:
    base = "192.0.2."
    left = [*range(100, 105), *range(140, 154), 180, *range(200, 240)]
    right = [*range(100, 140), *range(181, 201)]
    pages = _seat_report("literalLeft", {}, {}, [base + str(n) for n in left])
    pages.update(_seat_report("literalRight", {}, {}, [base + str(n) for n in right]))
    # A sorted test-only token vocabulary, not numeric address order. At
    # the full IPv6 tail all eight groups are present: no further colon fits.
    decimal = sorted(map(str, range(256)))
    hextets = [f"{n:x}" for n in range(0x1000, 0x1100)]
    for name, prefix, keys, lower, lane in (
        ("decimalTie", base, decimal, "180", "IOC"),
        ("shortTie", base, decimal, "17", "BOTH"),
        ("mappedTie", "::ffff:" + base, decimal, "180", "BEHAVIOR"),
        ("hexTie", "2001:db8:1:1:1:1:1:", hextets, "1080", "IOC"),
    ):
        i = keys.index(lower)
        head = keys[i - 59 : i - 40]
        for suffix, rest in (
            ("Exact", keys[i : i + 41]),
            ("Short", keys[i - 21 : i] + keys[i + 20 : i + 40]),
        ):
            peers = [prefix + key for key in head + rest]
            scores = {} if lane == "IOC" else dict.fromkeys(peers, 50)
            hits = [] if lane == "BEHAVIOR" else peers
            rules: dict[str, int] = {}
            if keys is hextets:
                # The shorter word 109 sorts before 1090. Preserve the open
                # interval too; only a separate selected rule spends that key.
                pages.update(_seat_report("hexOpen" + suffix, {}, scores, hits))
                rules["2001:0DB8:1:1:1:1:1:0109"] = 80
            pages.update(_seat_report(name + suffix, rules, scores, hits))
    return pages


def _rule_intervals() -> dict[str, str]:
    keys = sorted(f"192.0.2.{i}" for i in range(256))
    i = keys.index("192.0.2.180")
    pages: dict[str, str] = {}
    for suffix, rest in (
        ("Exact", keys[i : i + 41]),
        ("Short", keys[i - 21 : i] + keys[i + 20 : i + 40]),
    ):
        peers = keys[i - 59 : i - 40] + rest
        rules = dict.fromkeys(peers, 70)
        scores = dict.fromkeys(peers, 50)
        pages.update(_seat_report("ruleIOC" + suffix, rules, {}, peers))
        pages.update(_seat_report("ruleBoth" + suffix, rules, scores, peers))
        pages.update(_seat_report("ruleSolo" + suffix, rules, scores, []))
        mixed = dict.fromkeys(peers[:5] + peers[20:30], 70)
        pages.update(_seat_report("ruleMix" + suffix, mixed, {}, peers))
        # The two displaced rules are optional by pool count, but only
        # their own canonical identities can complete this exact interval.
        displaced = keys[i + 1 : i + 3]
        optional = dict.fromkeys(peers[:3] + displaced, 70)
        optional.update({"203.0.113.81": 50, "203.0.113.82": 50})
        hits = peers if suffix == "Exact" else peers[:38] + displaced + peers[40:]
        pages.update(_seat_report("ruleOptional" + suffix, optional, {}, hits))
    ranked = {f"192.0.2.{n}": 50 for n in (100, 101, *range(140, 198))}
    # At midscale the edited boundary really is reachable: the fifteen
    # predecessors take a point and the reservations take two. Keep both
    # producers and exercise the strict rank cutoff at the score ceiling.
    pages.update(_seat_report("rankedLoose", {}, ranked, []))
    witness = ranked | {f"192.0.2.{n}": 51 for n in range(144, 159)}
    witness.update({"192.0.2.100": 52, "192.0.2.101": 52})
    pages.update(_seat_report("rankedWitness", {}, witness, []))
    ceiling = dict.fromkeys(ranked, 100)
    pages.update(_seat_report("rankedInterval", {}, ceiling, []))
    return pages


def _overlapping_intervals() -> dict[str, str]:
    keys = sorted(f"192.0.2.{i}" for i in range(256))
    i = keys.index("192.0.2.160")
    pages = {}
    for name, first, last in (("twoEarly", i, i + 23), ("twoLate", i - 22, i + 1)):
        both = (
            keys[i - 42 : i - 23]
            + keys[first : first + 21]
            + [keys[i + 22]]
            + keys[i + 65 : i + 83]
        )
        solo = [keys[i - 1]] + keys[last : last + 20]
        solo += [keys[last + 20 if first == i else i + 23]] + keys[i + 84 : i + 103]
        pages.update(_seat_report(name, {}, dict.fromkeys(both + solo, 50), both))
    return pages


def _zero_cutoffs() -> dict[str, str]:
    from ipaddress import ip_address

    pages = {}
    for name, score, mapped in (
        ("zeroRule", 0, False),
        ("higherRule", 1, False),
        ("privateRule", 0, True),
    ):
        prefix = "::ffff:192.0.2." if mapped else "192.0.2."
        leaders = [prefix + str(n) for n in (150, 151, 152)]
        rules = {ip_address(p).exploded.upper(): score for p in leaders}
        both = leaders + [f"192.0.2.{n}" for n in (100, 101, *range(210, 225))]
        start = range(173, 193) if name == "zeroRule" else range(102, 122)
        hits = both + [f"192.0.2.{n}" for n in (*start, *range(153, 173))]
        pages.update(_seat_report(name, rules, dict.fromkeys(both, 50), hits))
    return pages


def _partition_rows(at: datetime) -> list[dict[str, Any]]:
    from tests.test_discovery_scope_input import _HOST, _row

    # Two independent service populations. Eight packet peers have stable
    # recurrence and size. One aggregate has size and directional evidence.
    rows = []
    for i in range(32):
        peer = f"198.51.100.{i + 1}"
        stable = i < 8 or i == 24
        for j, t in enumerate((0, 1, 3, 6, 10, 15, 21, 28)):
            rows.append(
                _row(
                    peer,
                    timestamp=at + timedelta(seconds=4 * j if stable else t),
                    protocol="UDP",
                    destination_port=443 if i < 24 else 8443,
                    packet_count=1 if i < 24 else 2,
                    total_bytes=200 if stable else 100 * (j + 1),
                )
            )
        if i == 24:
            rows.append(
                _row(
                    _HOST,
                    source_ip=peer,
                    timestamp=at + timedelta(seconds=33),
                    protocol="UDP",
                    source_port=8443,
                    destination_port=41000,
                    direction="INBOUND",
                    total_bytes=48000,
                    packet_count=40,
                )
            )
    return rows


def _dual_service(ticks: int, timed: int, *, deficient: bool = False) -> str:
    # Selector composition, not a claim about achievable detector scores.
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope
    from c2hunter_controller.c2_discovery_queue import _assemble

    at = datetime(2025, 1, 2, 2, tzinfo=UTC)
    start = at - timedelta(microseconds=ticks - 1)
    names = [f"label{i}.example.test" for i in range(8)]
    peers = [f"198.51.100.{i}" for i in range(1, 17)]
    # Nonwinning packet peers qualify the measured service. All aggregate
    # winners can use their observations for distinct in-window labels.
    rows: list[tuple[str, datetime, str | None, str | None]] = [
        (ip, at - timedelta(microseconds=j), names[j] if j < ticks else None, None)
        for ip in peers[:8]
        for j in range(8)
    ]
    rows.extend((ip, at, name, None) for ip in peers[8:] for name in names)
    winners = peers[:timed] + peers[8:]
    warnings = [
        "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
        "INSUFFICIENT_FEATURE_COHORT",
        "PRODUCER_COMPLETENESS_UNKNOWN",
    ]
    if deficient:
        # Same peer, another packet stream with only one distinct timestamp.
        warnings.append("INSUFFICIENT_DISTINCT_TIMESTAMPS")
        rows.extend((peers[0], at, names[0], None) for _ in range(8))
    scope = ReviewScope(
        (),
        tuple((ip, 60, i < timed) for i, ip in enumerate(winners)),
        tuple(rows),
        tuple(sorted(warnings)),
        0,
    )
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="dual",
            approved_at=start.isoformat().replace("+00:00", "Z"),
            expires_at="2026-01-01T00:00:00Z",
            indicators=[dict(kind="DOMAIN", value=v, source="test") for v in names],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in rows),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("dual", scope, matches, pin, at), "dual")
    return report.page(1).model_dump_json()


def _partition_pages() -> dict[str, str]:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope, review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _START, _saved

    pages = {}
    at = _START + timedelta(hours=1)

    def save(name: str, scope: ReviewScope) -> None:
        matches = match_snapshot(
            tuple(Observation(*row) for row in scope.observations),
            data=None,
            approved_sha256=None,
            reviewed_at=at,
        )
        raw = _assemble("partition", scope, matches, None, at)
        report = decode(raw, "partition")
        pages[name] = report.page(1).model_dump_json()

    source = _saved(
        _partition_rows(_START),
        c2_policy_version="service-v1",
        minimum_candidate_score=100,
    )
    save("producer", review_scope(source))
    # Selector controls only: all winners may be packet peers accompanied
    # by an extra aggregate, or both full services may supply winners.
    for timed, other, extra in ((8, 1, 1), (8, 8, 0), (9, 7, 1), (9, 8, 0)):
        peers = [f"203.0.113.{i + 1}" for i in range(timed + other)]
        rows = tuple(
            (ip, at - timedelta(seconds=j), None, None)
            for ip in peers + peers[:extra]
            for j in range(8)
        )
        scope = ReviewScope(
            (),
            tuple((ip, 50, i < timed) for i, ip in enumerate(peers)),
            rows,
            (
                "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
                "INSUFFICIENT_FEATURE_COHORT",
                *(("INSUFFICIENT_SERVICE_COHORT",) if extra else ()),
                "PRODUCER_COMPLETENESS_UNKNOWN",
            ),
            0,
        )
        save(f"split-{timed}-{other}", scope)
    return pages


def _interval_report(
    name: str, rules: dict[str, int], scores: dict[str, int], hits: list[str]
) -> dict[str, str]:
    # Selector compositions, not detector outputs. Keep the same observation
    # budget as the middle peers move between evidence tiers.
    from ipaddress import ip_address

    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope
    from c2hunter_controller.c2_discovery_queue import _assemble

    at = datetime.fromisoformat("2025-01-02T02:00:00+00:00")
    peers = {str(ip_address(ip)) for ip in rules} | set(scores) | set(hits)
    rows = tuple(
        (ip, at - timedelta(seconds=j), None, None)
        for ip in sorted(peers)
        for j in range(8)
    )
    scope = ReviewScope(
        tuple(rules.items()),
        tuple((ip, score, False) for ip, score in scores.items()),
        rows,
        ("PRODUCER_COMPLETENESS_UNKNOWN",),
        0,
    )
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="interval",
            approved_at="2025-01-01T00:00:00Z",
            expires_at="2026-01-01T00:00:00Z",
            indicators=[dict(kind="IP", value=ip, source="local") for ip in hits],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in rows),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("interval", scope, matches, pin, at), "interval")
    assert report.arms[0].pool == len(rules)
    assert report.arms[3].pool == len(peers)
    return {f"{name}{n}": report.page(n).model_dump_json() for n in (1, 2, 3)}


def _rank_ip(n: int) -> str:
    return f"192.0.2.{n}"


def _rank_leaders() -> dict[str, int]:
    return {f"198.51.100.10{i}": 100 - i for i in range(1, 4)}


def _rank_gap(
    name: str,
    last: str,
    middle: list[str],
    lane: str,
    *,
    fourth: str = "192.0.2.170",
    hidden: bool = False,
    additions: int = 0,
) -> dict[str, str]:
    normal = [_rank_ip(n) for n in (*range(100, 120), 149)]
    late = middle[:additions] + [_rank_ip(n) for n in range(180 + additions, 200)]
    pages = {}
    for suffix, score, group in (("Head", 1, middle), ("Tail", 0, late)):
        rules = _rank_leaders() | {fourth: score if hidden else 2, last: score}
        rules.update(dict.fromkeys(group[additions:], 0))
        scores = {fourth: 45}
        if not hidden:
            scores[last] = 30
        if lane != "IOC":
            scores.update(dict.fromkeys(normal, 50))
        if lane != "IOC" or not score:
            scores.update(dict.fromkeys(group[additions:], 50 if score else 60))
        hits = [] if lane == "BEHAVIOR" else normal + group
        pages.update(_interval_report(name + suffix, rules, scores, hits))
    return pages


def _rank_thresholds() -> dict[str, str]:
    space = sorted(
        ip for ip in map(_rank_ip, range(256)) if _rank_ip(119) < ip < _rank_ip(149)
    )
    pages = {}
    for capacity in (0, 1, 18, 19, 20, 21):
        last = space[-1 - capacity]
        later = [ip for ip in space if ip > last]
        assert len(later) == capacity
        middle = (later + [ip for ip in space if ip < last])[:20]
        pages.update(_rank_gap(f"free{capacity}", last, middle, "IOC"))
    for lane in ("BOTH", "BEHAVIOR"):
        pages.update(_rank_gap(lane, space[-20], space[:1] + space[-19:], lane))
    pages.update(
        _rank_gap(
            "occupied", space[-21], space[:1] + space[-20:-1], "IOC", fourth=space[-1]
        )
    )
    pages.update(
        _rank_gap(
            "indirect", _rank_ip(171), space[1:21], "IOC", fourth=space[0], hidden=True
        )
    )
    for free in (9, 10):
        group = space[:10] + space[-10:]
        if free == 9:
            group[10] = space[10]
        pages.update(
            _rank_gap(f"mixed{free}", space[-1 - free], group, "IOC", additions=10)
        )
    return pages


def _rank_reordered() -> dict[str, str]:
    normal = [_rank_ip(n) for n in (*range(100, 120), 149, 170, 171)]
    pages = {}
    for name, start, score in (("sorted", 172, 0), ("both", 172, 0), ("point", 120, 1)):
        group = [_rank_ip(n) for n in range(start, start + 20)]
        rules = _rank_leaders() | {_rank_ip(170): 1, _rank_ip(171): score}
        rules.update(dict.fromkeys(group, 0))
        scores = dict.fromkeys(group, 40) if name == "both" else {}
        pages.update(_interval_report("ordered" + name, rules, scores, normal + group))
    return pages


def _rank_private() -> dict[str, str]:
    from ipaddress import ip_address

    pages = {}
    for name, prefix, raw in (
        ("mapped", "::ffff:192.0.2.", "::ffff:192.0.2.171"),
        ("hex", "2001:db8:0:1:1:1:1:1", "2001:db8:1::1"),
    ):
        normal = [prefix + str(n) for n in (*range(100, 120), 149)]
        middle = [prefix + str(n) for n in range(120, 140)]
        rules = _rank_leaders() | {_rank_ip(170): 1, raw: 0}
        for ip in middle:
            if name == "mapped":
                rules[f"::ffff:c000:{int(ip_address(ip)) & 65535:x}"] = 0
            else:
                rules[ip.replace(":0:", "::")] = 0
        scores = {_rank_ip(170): 45, raw: 30}
        pages.update(_interval_report("private" + name, rules, scores, normal + middle))
    return pages


def _rank_families() -> dict[str, str]:
    # A private spelling can reverse some ties, not arbitrary first words.
    pages = {}
    for name, prefix, last in (
        ("winner", "192.0.2.", "2001:db8::1"),
        ("loser", "2001:db8:1:1:1:1:1:1", "203.0.113.171"),
    ):
        normal = [prefix + str(n) for n in (*range(100, 120), 149)]
        early = [prefix + str(n) for n in range(120, 140)]
        late = [f"203.0.113.{n}" for n in range(180, 200)]
        for suffix, score, group in (("Head", 1, early), ("Tail", 0, late)):
            rules = _rank_leaders() | {_rank_ip(170): 2, last: score}
            rules.update(dict.fromkeys(group, 0))
            scores = {_rank_ip(170): 45, last: 30}
            if not score:
                scores.update(dict.fromkeys(group, 50))
            pages.update(_interval_report(name + suffix, rules, scores, normal + group))
    return pages


def _cohort_rows(
    packets: int, aggregates: int, deficient: bool
) -> list[dict[str, Any]]:
    from tests.test_discovery_scope_input import _START, _row

    # Reuse the same peers on two services; only the first packet peer has
    # both regular recurrence and constant sizes against the other seven.
    rows = []
    for aggregate, count in ((False, packets), (True, aggregates)):
        for i in range(count):
            regular = not aggregate and i == 0
            for j, t in enumerate((0, 1, 3, 6, 10, 15, 21, 28)):
                offset = 4 * j if regular else t
                rows.append(
                    _row(
                        f"198.51.100.{i + 1}",
                        timestamp=_START
                        + timedelta(seconds=0 if deficient else offset),
                        protocol="UDP",
                        destination_port=8443 if aggregate else 443,
                        packet_count=2 if aggregate else 1,
                        total_bytes=200 if regular else 100 * (j + 1),
                    )
                )
    return rows


def _cohort_pages() -> dict[str, str]:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _START, _saved

    at = _START + timedelta(hours=1)
    pages = {}
    for policy in ("legacy", "service-v1"):
        cases = [(str(n), 8, n, False) for n in (0, 1, 2, 7, 8)]
        cases.extend([("aggregate", 0, 8, False), ("deficient", 8, 8, True)])
        cases.append(("short", 8, 1, False))
        cases.extend((f"packet-{n}", n, 0, False) for n in (8, 9))
        for name, packets, aggregates, deficient in cases:
            rows = _cohort_rows(packets, aggregates, deficient)
            if name == "short":
                rows.extend(_cohort_rows(0, 2, False)[8:15])
            if name.startswith("packet-"):
                for i, row in enumerate(rows):
                    row["total_bytes"] = 100
                    if i < 8:
                        row["timestamp"] = _START
            source = _saved(
                rows,
                c2_policy_version=policy,
                minimum_candidate_score=100,
            )
            scope = review_scope(source)
            matches = match_snapshot(
                tuple(Observation(*row) for row in scope.observations),
                data=None,
                approved_sha256=None,
                reviewed_at=at,
            )
            report = decode(_assemble("cohort", scope, matches, None, at), "cohort")
            pages[f"{policy}-{name}"] = report.page(1).model_dump_json()
    return pages


def _anonymous_pages(
    name: str,
    leaders: list[str],
    additions: list[str],
    hidden: list[str],
    upper: str,
    *,
    both: bool = False,
    displaced: bool = False,
) -> dict[str, str]:
    # Selector composition. The two positive scores precede a ranked IOC
    # gain. All other rules tie at zero; the fifth can remain rule-only.
    from ipaddress import ip_address

    rules = dict.fromkeys(leaders[:2], 80) | dict.fromkeys(leaders[2:] + hidden, 0)
    middle = [str(ip_address(ip)) for ip in hidden]
    matches = [leaders[4], *middle[:-1]] if displaced else middle
    hits = additions + leaders[2:4] + matches + [upper]
    scores = dict.fromkeys(middle, 60) if both else {}
    return _interval_report(name, rules, scores, hits)


def _displaced_pages_v4() -> dict[str, str]:
    leaders = list(map(_rank_ip, [100, 101, 140, 145, 180]))
    additions = list(map(_rank_ip, [110, 111, *range(120, 136)]))
    later = sorted(ip for ip in map(_rank_ip, range(256)) if ip > leaders[4])
    short = later[:19] + [later[20]]
    return (
        _anonymous_pages("v4Head", leaders, additions, later[:20], later[20])
        | _anonymous_pages("v4Tail", leaders, additions, short, later[19], both=True)
        | _anonymous_pages(
            "v4Exact", leaders, additions, short, later[19], displaced=True
        )
    )


def _dotted_losers() -> dict[str, str]:
    # Hex 4100 sorts before 5000. The same tail beginning with decimal 65
    # sorts after it, so all twenty private spellings genuinely lose.
    prefix = "2001:db8:1:1:1:1:"
    leaders = [
        prefix + s for s in ("1:1", "1:2", "4000:8050", "4100:8100", "5000:9500")
    ]
    additions = [prefix + "4000:" + s for s in ("7000", "7001", "8000")]
    additions.extend(prefix + f"4000:{n:x}" for n in range(0x8010, 0x801F))
    hidden = [prefix + f"65.0.129.{n}" for n in range(1, 21)]
    return _anonymous_pages("dotted", leaders, additions, hidden, prefix + "4100:8115")


def _compressed_pages() -> dict[str, str]:
    pages = _displaced_pages_v4() | _dotted_losers()
    hits = ["192.0.2.1", "192.0.2.2", "::ffff:203.0.113.7", "::ffff:192.0.2.5"]
    for tag, rule in (("hexTail", "::ffff:c000:205"), ("decimalTail", hits[-1])):
        pages.update(_interval_report(tag, {rule: 0}, {}, hits))
    for name, prefix in (("six", "2001:db8::"), ("nested", "2001:db8:4::")):
        leaders = [prefix + s for s in ("5000", "5001", "8050", "8100", "9500")]
        additions = [prefix + s for s in ("7000", "7001", "8000")]
        additions.extend(prefix + f"{n:x}" for n in range(0x8010, 0x801F))
        hidden = [prefix + f"{n:x}" for n in range(0x9600, 0x9614)]
        for label, end, both in (
            ("Head", "9800", False),
            ("Tail", "8200", True),
            ("Wide", "96ff", True),
            ("Exact", "96ff", False),
        ):
            pages.update(
                _anonymous_pages(
                    name + label, leaders, additions, hidden, prefix + end, both=both
                )
            )
    return pages


def _coverage_page(
    policy: str, rows: list[dict[str, Any]], names: list[str], at: datetime
) -> str:
    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_scope_input import _saved

    scope = review_scope(
        _saved(rows, c2_policy_version=policy, minimum_candidate_score=100)
    )
    assert not scope.behavior
    assert len(scope.observations) == len(rows)
    start = rows[0]["timestamp"]
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="coverage",
            approved_at=start.isoformat().replace("+00:00", "Z"),
            expires_at="2026-01-02T00:00:00Z",
            indicators=[dict(kind="DOMAIN", value=v, source="test") for v in names],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    report = decode(_assemble("coverage", scope, matches, pin, at), "coverage")
    return report.page(1).model_dump_json()


def _measured_pages(policy: str) -> dict[str, str]:
    from tests.test_discovery_document import (
        _produced,
        _uniform_profiles,
        _winnerless_scope,
    )
    from tests.test_discovery_scope_input import _START

    pages = {}
    for peers, flat, ticks in (
        (1, 0, 1),
        (8, 0, 1),
        (9, 1, 1),
        (8, 1, 1),
        (8, 8, 1),
        (8, 0, 2),
        (8, 0, 8),
    ):
        rows = _uniform_profiles(peers, flat)
        at = _START + timedelta(microseconds=ticks - 1)
        pages[f"{policy}-window-{peers}-{flat}-{ticks}"] = _coverage_page(
            policy, rows, [], at
        )
    pages[f"{policy}-aggregate"] = _coverage_page(
        policy, _uniform_profiles(8, 8, aggregate=True), [], _START
    )
    measured = _winnerless_scope(policy, _uniform_profiles(8, 0))
    pages[f"{policy}-missing"] = _produced(measured, None).page(1).model_dump_json()
    names = ["first.example.test", "second.example.test"]
    for flat in (0, 1):
        rows = _uniform_profiles(8 + flat, flat)
        if flat:
            rows[0]["domain"], rows[1]["domain"] = names
        target = rows[8 * flat]
        target["domain"] = names[0]
        rows.append(dict(target, domain=names[1]))
        pages[f"{policy}-labels-{flat}"] = _coverage_page(policy, rows, names, _START)
    return pages


def _joint_service_rows(many: bool) -> tuple[list[dict[str, Any]], list[str]]:
    from tests import test_discovery_scope_input as f

    rows = list(f._cohort()[:64])
    assert len(rows) == 64
    assert len({row["destination_ip"] for row in rows}) == 8

    def group(peer: str, port: int, special: bool = False) -> None:
        for j in range(8):
            rows.append(
                f._row(
                    peer,
                    source_port=54002,
                    destination_port=port,
                    packet_count=2,
                    total_bytes=240 if special or not many else 240 * (j + 1),
                    timestamp=f._START,
                )
            )
        if special and many:
            rows.append(
                f._row(
                    f._HOST,
                    source_ip=peer,
                    source_port=port,
                    destination_port=54002,
                    direction="INBOUND",
                    packet_count=10,
                    total_bytes=60000,
                    timestamp=f._START,
                )
            )

    group("203.0.113.180", 9443)
    others = []
    for h in range(8 if many else 1):
        for j in range(8):
            peer = f"203.0.113.{90 + 8 * h + j}"
            group(peer, 8500 + h, j == 0)
            others.append(peer)
    return rows, others


def _joint_service_observations(
    packets: tuple[str, ...], aggregates: tuple[str, ...], names: tuple[str, ...]
) -> tuple[tuple[str, datetime, str | None, None], ...]:
    from tests.test_discovery_scope_input import _START

    # Concentrate all names on a single timing winner. One packet tick,
    # one aggregate position (if present) and the small service can overlap.
    first = packets[0]
    labels = iter(names)
    rows = [
        (
            peer,
            _START + timedelta(microseconds=j),
            next(labels, None) if peer == first and j == 0 else None,
            None,
        )
        for peer in packets
        for j in range(8)
    ]
    rows.extend(
        (peer, _START, next(labels, None) if peer == first else None, None)
        for peer in (*aggregates, first)
        for _ in range(8)
    )
    rows.extend((first, _START, name, None) for name in labels)
    return tuple(rows)


def _joint_service_pages(policy: str) -> dict[str, str]:
    from dataclasses import replace

    from c2hunter_analysis.intelligence_matching import Observation, match_snapshot
    from c2hunter_controller._discovery_document import decode
    from c2hunter_controller._discovery_scope import ReviewScope, review_scope
    from c2hunter_controller.c2_discovery_queue import _assemble
    from tests.test_discovery_document import _produced
    from tests.test_discovery_scope_input import _START, _saved

    def wire(scope: ReviewScope, ticks: int = 1, names: tuple[str, ...] = ()) -> str:
        at = _START + timedelta(microseconds=ticks - 1)
        expires = _START + timedelta(days=1)
        data = json.dumps(
            dict(
                version="local-ioc-v1",
                revision="joint",
                approved_at=_START.isoformat().replace("+00:00", "Z"),
                expires_at=expires.isoformat().replace("+00:00", "Z"),
                indicators=[dict(kind="DOMAIN", value=v, source="test") for v in names],
            )
        ).encode()
        pin = sha256(data).hexdigest()
        matches = match_snapshot(
            tuple(Observation(*row) for row in scope.observations),
            data=data,
            approved_sha256=pin,
            reviewed_at=at,
        )
        report = decode(_assemble("joint", scope, matches, pin, at), "joint")
        return report.page(1).model_dump_json()

    def source(many: bool) -> tuple[ReviewScope, list[str]]:
        rows, others = _joint_service_rows(many)
        saved = _saved(rows, minimum_candidate_score=100, c2_policy_version=policy)
        scope = review_scope(saved)
        assert saved.metadata[0]["status"] == "COMPLETED"
        assert len(rows) == len(scope.observations) == (592 if many else 136)
        assert len(scope.behavior) == (9 if many else 1)
        assert sum(entry[2] for entry in scope.behavior) == 1
        assert not scope.excluded
        return scope, others

    full, _ = source(True)
    small, others = source(False)
    pages = {f"{policy}-joint-full": wire(full), f"{policy}-joint-one": wire(small)}

    # Selector compositions below test support, not detector scores.
    winners = small.behavior + tuple((peer, 32, False) for peer in others)
    selected = replace(small, behavior=winners)
    pages[f"{policy}-joint-selected"] = wire(selected)
    missing = _produced(selected, None)
    pages[f"{policy}-joint-missing"] = missing.page(1).model_dump_json()
    peers = tuple(f"198.51.100.{i}" for i in range(1, 19))
    shared = peers[:1] + peers[2:9]
    for key, count, timed, packets, aggregates, ticks, labels in (
        ("packet", 9, 1, 9, (), 1, 0),
        ("two", 9, 1, 9, (), 2, 0),
        ("packet-labels", 9, 1, 9, (), 1, 18),
        ("dual-labels", 9, 1, 8, shared, 1, 18),
        ("timed", 10, 9, 9, peers[2:10], 1, 0),
        ("large", 18, 9, 9, peers[9:], 1, 0),
    ):
        names = tuple(f"joint{i}.example.test" for i in range(labels))
        scope = replace(
            small,
            behavior=tuple((p, 60, i < timed) for i, p in enumerate(peers[:count])),
            observations=_joint_service_observations(
                peers[:packets], aggregates, names
            ),
        )
        pages[f"{policy}-joint-{key}"] = wire(scope, ticks, names)
    return pages


def _coverage_pages() -> dict[str, str]:
    pages = {}
    for policy in ("legacy", "service-v1"):
        pages.update(_measured_pages(policy))
        pages.update(_joint_service_pages(policy))
        for count in (16, 17, 24):
            rows = _cohort_rows(8, 8, True)
            names = [f"entry{i}.example.test" for i in range(count)]
            for row in rows:
                row.update(protocol="TCP", total_bytes=200)
            first = rows[0]["destination_ip"]
            shared = [row for row in rows if row["destination_ip"] == first]
            for row, name in zip(shared, names[:16], strict=True):
                row["domain"] = name
            rows.extend(dict(shared[-1], domain=name) for name in names[16:])
            at = rows[0]["timestamp"] + timedelta(seconds=1)
            pages[f"{policy}-dual-{count}"] = _coverage_page(policy, rows, names, at)
    return pages


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    sources = ("controller", "controller/src", "analysis/src")
    sys.path[:0] = [str(root / p) for p in sources]
    if sys.argv[1:] == ["coverage"]:
        print(json.dumps(_coverage_pages()))
        return
    if sys.argv[1:] == ["compressed"]:
        print(json.dumps(_compressed_pages()))
        return
    if sys.argv[1:] == ["cohort"]:
        print(json.dumps(_cohort_pages()))
        return
    if sys.argv[1:] == ["rank-gap"]:
        intervals = _rank_thresholds() | _rank_reordered() | _rank_private()
        print(json.dumps(intervals | _rank_families()))
        return
    if sys.argv[1:] == ["partition"]:
        partitions = _partition_pages()
        for ticks in (1, 2, 4, 7, 8):
            for timed in (1, 7):
                partitions[f"dual-{ticks}-{timed}"] = _dual_service(ticks, timed)
            partitions[f"deficient-{ticks}"] = _dual_service(ticks, 8, deficient=True)
        print(json.dumps(partitions))
        return
    if sys.argv[1:] == ["seats"]:
        seats = _strict_seats() | _literal_seats() | _zero_cutoffs()
        print(json.dumps(seats | _rule_intervals() | _overlapping_intervals()))
        return
    if sys.argv[1:] == ["joint"]:
        joint = _joint_pages()
        for ticks in (1, 2, 4, 7):
            for timed in (1, 7):
                joint[f"separate-{ticks}-{timed}"] = _separate_service(ticks, timed)
        print(json.dumps(joint))
        return
    if sys.argv[1:] == ["evidence"]:
        evidence = _evidence_pages()
        evidence.update(_gap_pages())
        evidence.update(_maximum_pages())
        evidence.update(_rank_pages())
        evidence.update(_stream_pages())
        evidence.update(_direct_pages())
        evidence.update(_excluded_pages())
        evidence.update(_ioc_pages())
        evidence.update(_displaced_pages())
        evidence.update(_intersection_pages())
        evidence.update(_suppression_pages())
        evidence.update(_timing_pages())
        evidence.update(_reservation_pages())
        evidence.update(_cutoff_pages())
        evidence.update(_linked_pages())
        evidence.update(_rule_seats())
        evidence.update(_window_seats())
        evidence.update(_both_seats())
        evidence.update(_shared_intervals())
        evidence.update(_ranked_seats())
        print(json.dumps(evidence))
        return
    pages = _pages(paged=True)
    pages.extend(_pages(expires_at="2026-12-01T00:00:00Z"))
    pages.extend(_pages(approved_at="2026-12-01T00:00:00.000001Z"))
    for policy in ("legacy", "service-v1"):
        pages.extend(_pages(mapped_policy=policy))
    sys.stdout.buffer.write(b"\n".join(pages))


if __name__ == "__main__":
    main()
