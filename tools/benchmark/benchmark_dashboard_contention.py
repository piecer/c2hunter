"""Offline SQLite dashboard/bulk review probe. From a clean checkout environment:

PYTHONPATH=controller/src:analysis/src:controller/tests:tools/benchmark \
    python -B tools/benchmark/benchmark_dashboard_contention.py

Requires no C2HUNTER_* settings. Uses the controller test login fixture, one
ASGI lifespan and a test clock advanced 6 s per wave to trigger session touch.
Each pair sends a dashboard GET and a 25-item UNDER_REVIEW POST.
Instrumentation is instance-local. Times overlap: native commit (successful
connection context exit) is part of _sqlite_write, which excludes lock entry.
Pool acquire includes semaphore overhead, not connection creation or SQL.
Queue depth is post-insert, excluding service; wait ends at dequeue. This small
trial cannot fill the default queue. No latency threshold or deployment claim.
"""

import argparse
import hashlib
import json
import os
import sqlite3
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from math import ceil
from pathlib import Path
from queue import Full
from statistics import median
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter_ns
from unittest.mock import patch

BULK = "/api/v1/candidate-bulk-operations"
DASHBOARD = "/api/v1/dashboard"
IDS = [f"candidate-{i}" for i in range(25)]


def _ms(samples):
    if not samples:
        return {"n": 0, "p50": None, "p95": None, "max": None}
    values = sorted(ns / 1_000_000 for ns in samples)
    return {
        "n": len(values),
        "p50": median(values),
        "p95": values[ceil(0.95 * len(values)) - 1],
        "max": values[-1],
    }


@contextmanager
def observe_queue(queue):
    """Queue._put and _get hold the same mutex: no racy post-submit qsize."""
    put, get, submit = queue._put, queue._get, queue.put_nowait
    timestamps = deque()
    waits, depths = [], []
    metrics = {}
    rejected = 0

    def enqueue(item):
        put(item)
        if item is not None:
            timestamps.append(perf_counter_ns())
            depths.append(queue._qsize())

    def dequeue():
        item = get()
        if item is not None:
            waits.append(perf_counter_ns() - timestamps.popleft())
        return item

    def attempt(item):
        nonlocal rejected
        try:
            submit(item)
        except Full:
            # The worker serializes put_nowait under its enqueue lock.
            rejected += 1
            raise

    with (
        patch.object(queue, "_put", enqueue),
        patch.object(queue, "_get", dequeue),
        patch.object(queue, "put_nowait", attempt),
    ):
        yield metrics
    attempts = len(depths) + rejected
    metrics.update(
        capacity=queue.maxsize,
        attempts=attempts,
        rejected=rejected,
        rejection_rate=rejected / attempts if attempts else None,
        peak_depth=max(depths, default=0),
        wait_ms=_ms(waits),
    )


@contextmanager
def _observe_databases(repo, slots):
    write, acquire = repo._sqlite_write, slots.acquire
    transactions, commits, leases = [], [], []
    metrics = {}

    @contextmanager
    def timed_write(**kwargs):
        owner = write(**kwargs)
        start = perf_counter_ns()
        with owner as value:
            yield value
            active = repo.connection.in_transaction
            before_exit = perf_counter_ns()
        end = perf_counter_ns()
        if owner is repo.connection and active and not owner.in_transaction:
            transactions.append(end - start)
            commits.append(end - before_exit)

    def timed_acquire(*args, **kwargs):
        start = perf_counter_ns()
        acquired = acquire(*args, **kwargs)
        leases.append((perf_counter_ns() - start, acquired))
        return acquired

    with (
        patch.object(repo, "_sqlite_write", timed_write),
        patch.object(slots, "acquire", timed_acquire),
    ):
        yield metrics
    metrics["sqlite"] = {"transaction_ms": _ms(transactions), "commit_ms": _ms(commits)}
    metrics["auth_pool"] = {
        "acquire_ms": _ms([ns for ns, _ in leases]),
        "timeouts": sum(not ok for _, ok in leases),
    }


def _wave(client, executor, pairs, index):
    gate = Barrier(2 * pairs, timeout=10)

    def request(i):
        gate.wait()
        if i % 2 == 0:
            return client.get(DASHBOARD)
        return client.post(
            BULK,
            json={
                "command": "UNDER_REVIEW",
                "candidate_ids": IDS,
                "note": f"review-{index * pairs + i // 2}",
            },
        )

    return list(executor.map(request, range(2 * pairs), timeout=30))


def _outcomes(responses):
    reads, posts = responses[::2], responses[1::2]
    expected = {
        "status": "COMPLETED",
        "total": len(IDS),
        "succeeded": len(IDS),
        "failed": 0,
        "results": [{"candidate_id": key, "status": "SUCCEEDED"} for key in IDS],
    }
    http = {
        "dashboard_200": sum(r.status_code == 200 for r in reads),
        "bulk_200": sum(r.status_code == 200 for r in posts),
    }
    valid = (
        all(r.status_code == 200 for r in responses)
        and all(r.json()["candidates"]["total"] == len(IDS) for r in reads)
        and all(r.json() == expected for r in posts)
    )
    return http, valid, [r.headers.get("x-request-id", "") for r in posts]


def _readback(domain, auth, request_ids, now, report):
    with closing(sqlite3.connect(domain.as_uri() + "?mode=ro", uri=True)) as db:
        decisions = sorted(
            db.execute(
                "SELECT json_extract(data,'$.candidate_id'),json_extract(data,'$.note'),"
                "json_extract(data,'$.verdict') FROM objects WHERE kind='candidate-decision'"
            )
        )
    with closing(sqlite3.connect(auth.as_uri() + "?mode=ro", uri=True)) as db:
        events = db.execute(
            "SELECT request_id,target,outcome,status FROM auth_audit "
            "WHERE action='http.operation' ORDER BY request_id,rowid"
        ).fetchall()
        touches = db.execute("SELECT last_seen_at FROM auth_sessions").fetchall()
    report["durable"] = {"decisions": len(decisions), "audit_events": len(events)}
    # Compare actual IDs internally, omit volatile identities and timings from the digest.
    stable = [report["http"], decisions, [row[1:] for row in events]]
    report["outcome_sha256"] = hashlib.sha256(json.dumps(stable).encode()).hexdigest()
    expected = sorted(
        (key, f"review-{i}", "UNDER_REVIEW")
        for i in range(len(request_ids))
        for key in IDS
    )
    pairs = [
        (key, BULK, outcome, status)
        for key in sorted(request_ids)
        for outcome, status in (("started", None), ("succeeded", 200))
    ]
    return (
        len(set(request_ids)) == len(request_ids)
        and decisions == expected
        and events == pairs
        and touches == [(now,)]
    )


def _trial(domain, auth, rounds, pairs):
    from fastapi.testclient import TestClient
    from test_account_auth_http import ORIGIN, PASSWORD, login

    from c2hunter_controller.app import create_app
    from c2hunter_controller.auth_store import AuthStore
    from c2hunter_controller.config import Settings
    from c2hunter_controller.repositories import SQLiteRepository

    now = 100000.0
    settings = Settings(
        environment="test",
        account_auth_enabled=True,
        api_auth_required=True,
        auth_database_path=str(auth),
        auth_public_origin=ORIGIN,
    )
    with (
        closing(SQLiteRepository(domain)) as repo,
        closing(AuthStore(sqlite_path=auth, clock=lambda: now)) as store,
    ):
        repo.save_job({"id": "job", "status": "COMPLETED"})
        repo.save_candidates(
            "job", [{"id": k, "candidate_ip": "192.0.2.1"} for k in IDS]
        )
        store.initialize()
        store.bootstrap("admin", PASSWORD)
        app = create_app(settings, repo, auth_store=store)
        worker = app.state.http_audit
        responses = []
        with TestClient(app, base_url=ORIGIN) as client:
            try:
                login(client)
            except AssertionError:
                raise RuntimeError("synthetic login failed") from None
            with (
                _observe_databases(repo, store.db.pool._slots) as report,
                observe_queue(worker._queue) as audit,
                ThreadPoolExecutor(2 * pairs) as executor,
            ):
                for index in range(rounds):
                    now += 6
                    responses.extend(_wave(client, executor, pairs, index))
        report["http_audit_queue"] = audit
        drained = worker._thread is None and worker._queue.empty()
    http, valid, request_ids = _outcomes(responses)
    report["http"] = http
    durable = _readback(domain, auth, request_ids, now, report)
    report["verified"] = (
        valid
        and durable
        and drained
        and audit["rejected"] == report["auth_pool"]["timeouts"] == 0
        and audit["attempts"] == audit["wait_ms"]["n"] == 2 * pairs * rounds
        and report["sqlite"]["commit_ms"]["n"] == len(IDS) * pairs * rounds
        and report["auth_pool"]["acquire_ms"]["n"] >= (4 * pairs + 1) * rounds
    )
    return report


def run(*, rounds=3, pairs=8):
    if type(rounds) is not int or not 1 <= rounds <= 5:
        raise ValueError("rounds must be 1..5")
    if type(pairs) is not int or not 1 <= pairs <= 8:
        raise ValueError("pairs must be 1..8")
    # app.py also constructs a default app at import, before explicit injection.
    if any(key.upper().startswith("C2HUNTER_") for key in os.environ):
        raise ValueError("run without inherited C2HUNTER_* settings")
    with TemporaryDirectory(prefix="dashboard-contention-") as directory:
        root = Path(directory).resolve()
        report = _trial(root / "domain.db", root / "private/auth.db", rounds, pairs)
    report["workload"] = {"rounds": rounds, "pairs": pairs, "items_per_post": len(IDS)}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Offline dashboard and bulk review trial"
    )
    parser.add_argument("--rounds", type=int, default=3, choices=range(1, 6))
    parser.add_argument("--pairs", type=int, default=8, choices=range(1, 9))
    result = run(**vars(parser.parse_args()))
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(0 if result["verified"] else 1)
