"""Offline shadow comparison. Run with controller/src:analysis/src on PYTHONPATH.

Both paths start with grouped synthetic rows and an indexed workflow. Timings
exclude input preparation, workflow indexing, comparison and any storage I/O.
The full dashboard_data result is authoritative; no projection is served.

Versions here are supplied by the fixture. A real source would need an ordered,
consistent snapshot and transactional, non-reused revisions covering every
affected job on replacement, deletion/reanalysis, exclusion and verdict/action
changes (including shared candidate IDs). A missed bump cannot be detected by
the fence alone. An unchanged group can be reused only up to its first time
boundary. No persistence, concurrency or write-cost claims.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from heapq import nlargest
from time import perf_counter

from c2hunter_controller import dashboard_read as dashboard
from c2hunter_controller.candidate_read import _candidate_workflow_index_from_records
from c2hunter_controller.dashboard_read import CandidateRow, Row

NOW = datetime(2026, 8, 13, 12, 30, tzinfo=UTC)
SIZES = (1_000, 10_000, 100_000)


def _fetch(top: list[CandidateRow]) -> list[Row]:
    return [row for _, _, row in top]


@dataclass
class Source:
    jobs: list[Row]
    groups: dict[str, list[Row]]
    workflow: dict[str, Row]
    versions: dict[str, int]

    def fence(self) -> tuple[dict[str, int], tuple[str, ...], tuple[str, ...]]:
        ids = tuple(str(job["id"]) for job in self.jobs)
        if len(ids) != len(self.versions) or set(ids) != self.versions.keys():
            raise ValueError("incomplete version manifest")
        if any(type(v) is not int or v <= 0 for v in self.versions.values()):
            raise ValueError("invalid version")
        return self.versions.copy(), ids, tuple(self.groups)

    def full(self, now: datetime) -> Row:
        rows = ((key, "", row) for key, group in self.groups.items() for row in group)
        return dashboard.dashboard_data(self.jobs, rows, self.workflow, now, _fetch)


@dataclass(frozen=True)
class Part:
    counts: Counter[str]
    hours: tuple[int, ...]
    positions: tuple[int, ...]
    expires: datetime


def _summarize(source: Source, key: str, job: Row, now: datetime) -> Part:
    counts: Counter[str] = Counter()
    hours = dashboard._trend_hours(now)
    day = timedelta(days=1)
    cutoff = now - day
    expires = max(hours) + timedelta(hours=1)

    def rows() -> Iterator[CandidateRow]:
        nonlocal expires
        for i, row in enumerate(source.groups[key]):
            # Include even suppressed rows for a conservative lower bound.
            # A future record enters its hour at equality; the rolling day
            # still includes a record at equality, until the next microsecond.
            first = dashboard._utc_datetime(row.get("first_seen")) or dashboard._MIN_UTC
            if first > now:
                expires = min(expires, first)
            elif cutoff <= first < expires - day:
                expires = first + day + timedelta.resolution
            yield key, str(i), row

    eligible = dashboard._priority_rows(
        rows(), {key: job}, source.workflow, now, counts, hours
    )
    top = nlargest(5, eligible, key=lambda item: str(item[2].get("last_seen", "")))
    positions = tuple(int(position) for _, position, _ in top)
    return Part(counts, tuple(hours.values()), positions, expires)


def _merge(source: Source, parts: dict[str, Part], now: datetime) -> Row:
    # A sixth local item cannot win globally. Preserve group order and stable
    # local ties; let the real dashboard project just the global five.
    rows = (
        (key, "", source.groups[key][i])
        for key, part in parts.items()
        for i in part.positions
    )
    data = dashboard.dashboard_data(source.jobs, rows, source.workflow, now, _fetch)
    for name in data["candidates"]:
        data["candidates"][name] = sum(p.counts[name] for p in parts.values())
    for i, bucket in enumerate(data["candidate_trend"]):
        bucket["count"] = sum(p.hours[i] for p in parts.values())
    return data


class Shadow:
    def __init__(self, source: Source):
        self.source = source
        self.versions: dict[str, int] = {}
        self.parts: dict[str, Part] = {}
        self.rebuilt: tuple[str, ...] = ()
        self.fallback: str | None = None
        self.at: datetime | None = None

    def read(self, now: datetime) -> Row:
        self.fallback = None
        try:
            return self._refresh(now)
        except Exception as exc:
            # Keep the last successful version floor but no partial summaries.
            self.parts.clear()
            self.rebuilt = ()
            self.fallback = type(exc).__name__
            return self.source.full(now)  # Original read errors propagate.

    def _refresh(self, now: datetime) -> Row:
        if now.tzinfo is not UTC:
            raise ValueError("shadow hours require the dashboard's UTC clock")
        source = self.source
        before = source.fence()
        versions = before[0]
        if any(v < self.versions.get(key, 0) for key, v in versions.items()):
            raise ValueError("regressed version")
        parents = {str(job["id"]): job for job in source.jobs}
        parts = {}
        rebuilt = []
        for key in source.groups:
            part = self.parts.get(key)
            # Even sub-hour changes move the inclusive day and future cutoffs.
            if (
                part is None
                or self.versions[key] != versions[key]
                or self.at is None
                or not self.at <= now < part.expires
            ):
                part = _summarize(source, key, parents[key], now)
                rebuilt.append(key)
            parts[key] = part
        data = _merge(source, parts, now)
        if before != source.fence():
            raise ValueError("source changed during refresh")
        self.versions = versions
        self.parts, self.at, self.rebuilt = parts, now, tuple(rebuilt)
        return data


def _synthetic(size: int) -> Source:
    if size not in SIZES:
        raise ValueError(f"expected one of {SIZES}")
    stamp = NOW.isoformat()
    edge = NOW - timedelta(days=1)
    times = (
        stamp,
        edge.isoformat(),
        (edge - timedelta(microseconds=1)).isoformat(),
        (NOW + timedelta(microseconds=1)).isoformat(),
        "2026-08-12T22:00:00+09:00",
        "bad",
        None,
        (NOW - timedelta(days=7)).isoformat(),
    )
    statuses = ("COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "ANALYZING")
    jobs: list[Row] = [
        {
            "id": f"job-{i}",
            "created_at": stamp,
            "completed_at": edge.isoformat(),
            "status": statuses[i % len(statuses)],
        }
        for i in range(10)
    ]
    groups: dict[str, list[Row]] = {}
    decisions, actions = [], []
    per_job = size // len(jobs)
    earlier = (NOW - timedelta(seconds=1)).isoformat()
    reviews = (
        ("UNDER_REVIEW", None),
        ("FALSE_POSITIVE", None),
        ("CONFIRMED_C2", None),
        ("CONFIRMED_C2", "COMPLETED"),
        ("CONFIRMED_C2", "IN_PROGRESS"),
    )
    for job in reversed(jobs):
        key = job["id"]
        groups[key] = [
            {
                "id": f"{key}:{i}",
                "candidate_ip": f"192.0.2.{1 + i % 16}",
                "severity": ("LOW", "MEDIUM", "HIGH", "CRITICAL")[i % 4],
                "first_seen": times[i % len(times)],
                "last_seen": stamp if i in (0, per_job - 1) else earlier,
                "excluded": i % 17 == 16,
                "candidate_kind": "COMMUNICATION_STATUS" if i % 19 == 18 else "C2",
                "evidence": [{"type": "sample"}],
            }
            for i in range(per_job)
        ]
        for i, (verdict, status) in enumerate(reviews):
            cid = f"{key}:{i}"
            event = dict(candidate_id=cid, created_at=stamp)
            decisions.append(
                dict(
                    event,
                    id=cid,
                    verdict=verdict,
                    confidence="HIGH",
                    note="sample",
                    created_by="fixture",
                )
            )
            if status:
                actions.append(dict(event, verdict_id=cid, status=status))
    workflow = _candidate_workflow_index_from_records(
        {"decisions": decisions, "actions": actions, "lookups": [], "misp_actions": []}
    )
    return Source(jobs, groups, workflow, dict.fromkeys(groups, 1))


def compare(
    shadow: Shadow,
    phase: str,
    rebuilt: tuple[str, ...],
    fallback: str | None = None,
    *,
    now: datetime = NOW,
) -> Row:
    start = perf_counter()
    original = shadow.source.full(now)
    middle = perf_counter()
    candidate = shadow.read(now)
    end = perf_counter()
    # Only object key order is immaterial. Keep types, multiplicity and array order.
    equal = json.dumps(original, sort_keys=True, allow_nan=False) == json.dumps(
        candidate, sort_keys=True, allow_nan=False
    )
    if not equal:
        shadow.parts.clear()
        raise AssertionError(f"{phase}: dashboard mismatch")
    if shadow.fallback != fallback or shadow.rebuilt != rebuilt:
        raise AssertionError(
            f"{phase}: unexpected path {shadow.fallback=}, {shadow.rebuilt=}"
        )
    return {
        "phase": phase,
        "as_of": now.isoformat(),
        "equal": equal,
        "fallback": shadow.fallback,
        "rebuilt_jobs": len(shadow.rebuilt),
        "full_ms": round((middle - start) * 1000, 3),
        "shadow_ms": round((end - middle) * 1000, 3),
    }


def run(size: int) -> Row:
    source = _synthetic(size)
    shadow = Shadow(source)
    keys = tuple(source.groups)
    samples = [compare(shadow, "backfill", keys), compare(shadow, "unchanged", ())]
    key = keys[0]
    source.groups[key][0]["excluded"] = True  # Displace the first tied winner.
    source.versions[key] += 1
    samples.append(compare(shadow, "one_job", (key,)))
    revision = source.versions.pop(key)
    samples.append(compare(shadow, "missing_version", (), "ValueError"))
    source.versions[key] = revision
    samples.append(compare(shadow, "recovery", keys))
    samples.append(compare(shadow, "clock_edge", keys, now=NOW + timedelta(seconds=30)))
    samples.append(compare(shadow, "poll_30s", (), now=NOW + timedelta(seconds=60)))
    return {
        "now": NOW.isoformat(),
        "jobs": len(keys),
        "rows": sum(map(len, source.groups.values())),
        "samples": samples,
    }


if __name__ == "__main__":
    for size in SIZES:
        print(json.dumps(run(size)))
