"""Offline regressions for the dashboard comparison, not a runtime read path."""

import unittest
from datetime import UTC, datetime, timedelta, timezone

import benchmark_dashboard_shadow as pilot
from c2hunter_controller.candidate_read import _candidate_workflow_index_from_records

NOW = datetime(2026, 8, 13, 12, 30, tzinfo=UTC)


class DashboardShadowTest(unittest.TestCase):
    def test_ties_use_group_then_occurrence_order_not_job_or_id_order(self):
        jobs = [{"id": key, "created_at": "tie"} for key in "abcdef"]
        groups = {
            key: [
                {"id": cid, "candidate_ip": "192.0.2.1", "last_seen": "tie"}
                for cid in ids
            ]
            for key, ids in [("f", "zf"), ("b", "baxydct"), ("a", "q")]
        }
        source = pilot.Source(jobs, groups, {}, dict.fromkeys("abcdef", 1))
        shadow = pilot.Shadow(source)
        for rebuilt in [("f", "b", "a"), ()]:
            data = shadow.read(NOW)
            self.assertIsNone(shadow.fallback)
            self.assertEqual(shadow.rebuilt, rebuilt)
            self.assertEqual(data, source.full(NOW))
            self.assertEqual(data["candidates"]["total"], 10)
            self.assertEqual(
                [r["id"] for r in data["priority_candidates"]], list("zfbax")
            )
            self.assertEqual([r["id"] for r in data["recent_analyses"]], list("abcde"))
        self.assertEqual(len(shadow.parts["b"].positions), 5)
        self.assertEqual(len(shadow.parts["b"].hours), 24)

    def test_only_changed_groups_rescan_and_deleted_groups_leave_no_counts(self):
        class Rows(list):
            scans = 0

            def __iter__(self):
                self.scans += 1
                return super().__iter__()

        fixed = Rows(
            [{"id": "c"}, {"id": "d", "candidate_kind": "COMMUNICATION_STATUS"}]
        )
        source = pilot.Source(
            [{"id": "a"}, {"id": "b"}],
            {"a": [{"id": "x"}, {"id": "y"}, {"id": "z"}], "b": fixed},
            {},
            {"a": 1, "b": 1},
        )
        shadow = pilot.Shadow(source)
        shadow.read(NOW)
        decision = dict(
            candidate_id="x",
            confidence="HIGH",
            note="ok",
            created_by="u",
            created_at=NOW.isoformat(),
        )
        action = dict(candidate_id="x", status="COMPLETED", created_at=NOW.isoformat())
        records = {
            "decisions": [
                dict(decision, id="old", verdict="FALSE_POSITIVE"),
                dict(decision, id="new", verdict="CONFIRMED_C2"),
            ],
            "actions": [dict(action, verdict_id="old")],
            "lookups": [],
            "misp_actions": [],
        }
        source.workflow = _candidate_workflow_index_from_records(records)
        source.groups["a"][1]["excluded"] = True
        source.versions["a"] += 1
        data = shadow.read(NOW)
        self.assertEqual(shadow.rebuilt, ("a",))
        self.assertEqual(fixed.scans, 1)
        self.assertEqual(data, source.full(NOW))
        self.assertEqual(data["candidates"]["action_required"], 1)
        self.assertEqual(data["candidates"]["communication_status"], 1)
        self.assertEqual(data["candidates"]["total"], 3)
        records["actions"].append(dict(action, verdict_id="new"))
        source.workflow = _candidate_workflow_index_from_records(records)
        source.versions["a"] += 1
        data = shadow.read(NOW)
        self.assertEqual(data, source.full(NOW))
        self.assertEqual(data["candidates"]["done"], 1)
        self.assertEqual([r["id"] for r in data["priority_candidates"]], ["z", "c"])
        source.groups["a"] = source.groups.pop("a")
        self.assertEqual(shadow.read(NOW), source.full(NOW))
        self.assertEqual(shadow.rebuilt, ())
        source.jobs[0] = {"id": "new"}
        del source.groups["a"], source.versions["a"]
        source.groups["new"] = [{"id": "replacement"}]
        source.versions["new"] = 1
        self.assertEqual(shadow.read(NOW), source.full(NOW))
        self.assertEqual(shadow.rebuilt, ("new",))
        self.assertNotIn("a", shadow.parts)

    def test_moving_day_and_future_edges_rebuild_even_within_hour(self):
        edge = NOW - timedelta(days=1)
        tick = timedelta(microseconds=1)
        rows = [
            {"id": str(i), "first_seen": value}
            for i, value in enumerate(
                [
                    (edge - tick).isoformat(),
                    edge.isoformat(),
                    "2026-08-12T22:00:00+09:00",
                    NOW.isoformat(),
                    (NOW + tick).isoformat(),
                    "bad",
                    None,
                ]
            )
        ]
        source = pilot.Source(
            [{"id": "a", "status": "COMPLETED", "completed_at": edge.isoformat()}],
            {"a": rows},
            {},
            {"a": 1},
        )
        shadow = pilot.Shadow(source)
        for instant, recent, observed in [(NOW, 4, 2), (NOW + tick, 3, 3), (NOW, 4, 2)]:
            data = shadow.read(instant)
            self.assertEqual(data, source.full(instant))
            self.assertEqual(shadow.rebuilt, ("a",))
            self.assertEqual(data["candidates"]["new_24h"], recent)
            self.assertEqual(sum(b["count"] for b in data["candidate_trend"]), observed)

    def test_polling_reuses_only_groups_clear_of_time_boundaries(self):
        tick = timedelta(microseconds=1)
        later = NOW + timedelta(seconds=30)
        groups = {
            "old": [{"id": "x", "first_seen": NOW.isoformat()}],
            "future": [{"id": "y", "first_seen": later.isoformat()}],
            "day": [{"id": "z", "first_seen": (later - timedelta(days=1)).isoformat()}],
        }
        source = pilot.Source(
            [{"id": k} for k in groups], groups, {}, dict.fromkeys(groups, 1)
        )
        shadow = pilot.Shadow(source)
        for instant, rebuilt in (
            (NOW, tuple(groups)),
            (later - tick, ()),
            (later, ("future",)),
            (later + tick, ("day",)),
            (later + timedelta(seconds=30), ()),
            (NOW.replace(hour=13, minute=0), tuple(groups)),
            (NOW, tuple(groups)),
        ):
            self.assertEqual(shadow.read(instant), source.full(instant))
            self.assertIsNone(shadow.fallback)
            self.assertEqual(shadow.rebuilt, rebuilt)

    def test_invalid_or_late_version_uses_original_then_recovers(self):
        source = pilot.Source([{"id": "a"}], {"a": [{"id": "x"}]}, {}, {"a": 2})
        shadow = pilot.Shadow(source)
        shadow.read(NOW)
        source.groups["a"][0]["excluded"] = True
        invalid: list[dict[str, int]] = [{}, {"a": True}, {"a": 0}, {"a": 1}]
        for versions in invalid:
            source.versions = versions
            self.assertEqual(shadow.read(NOW), source.full(NOW))
            self.assertIsNotNone(shadow.fallback)
            self.assertEqual(shadow.parts, {})
        source.versions = {"a": 3}
        self.assertEqual(shadow.read(NOW), source.full(NOW))
        self.assertIsNone(shadow.fallback)
        self.assertEqual(shadow.rebuilt, ("a",))

    def test_different_hour_grid_at_same_instant_never_reuses_utc_counts(self):
        row = {"id": "x", "first_seen": "2026-08-13T12:00:00Z"}
        source = pilot.Source([{"id": "a"}], {"a": [row]}, {}, {"a": 1})
        shadow = pilot.Shadow(source)
        shadow.read(NOW)
        shifted = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
        self.assertEqual(shadow.read(shifted), source.full(shifted))

    def test_change_during_refresh_discards_entire_generation(self):
        class ChangingRows(list):
            def __iter__(self):
                yield from super().__iter__()
                source.groups["a"][0]["severity"] = "HIGH"
                source.versions["a"] = 2

        source = pilot.Source(
            [{"id": "a"}, {"id": "b"}],
            {"a": [{"id": "x"}], "b": ChangingRows([{"id": "y"}])},
            {},
            {"a": 1, "b": 1},
        )
        shadow = pilot.Shadow(source)
        self.assertEqual(shadow.read(NOW), source.full(NOW))
        self.assertIsNotNone(shadow.fallback)
        self.assertEqual(shadow.parts, {})
        self.assertEqual(shadow.read(NOW), source.full(NOW))
        self.assertEqual(shadow.rebuilt, ("a", "b"))

    def test_corrupt_nonwinner_preserves_original_exception(self):
        rows = [{"id": str(i)} for i in range(6)]
        source = pilot.Source([{"id": "a"}], {"a": rows}, {}, {"a": 1})
        shadow = pilot.Shadow(source)
        shadow.read(NOW)
        for invalid in ({}, {"id": "y", "packet_count": "bad"}):
            rows[-1] = invalid
            source.versions["a"] += 1
            with self.assertRaises((KeyError, ValueError)) as expected:
                source.full(NOW)
            with self.assertRaises(type(expected.exception)) as actual:
                shadow.read(NOW)
            self.assertEqual(expected.exception.args, actual.exception.args)
            self.assertIsNotNone(shadow.fallback)
            self.assertEqual(shadow.parts, {})

    def test_benchmark_exercises_real_shadow_and_separate_original_fallback(self):
        report = pilot.run(1_000)
        self.assertEqual((report["jobs"], report["rows"]), (10, 1_000))
        samples = report["samples"]
        self.assertEqual(
            [s["phase"] for s in samples],
            [
                "backfill",
                "unchanged",
                "one_job",
                "missing_version",
                "recovery",
                "clock_edge",
                "poll_30s",
            ],
        )
        self.assertEqual([s["rebuilt_jobs"] for s in samples], [10, 0, 1, 0, 10, 10, 0])
        self.assertEqual(
            [s["fallback"] for s in samples],
            [None, None, None, "ValueError", None, None, None],
        )
        self.assertTrue(all(s["equal"] for s in samples))
        with self.assertRaises(ValueError):
            pilot.run(100_001)

    def test_comparison_rejects_a_missed_invalidation(self):
        source = pilot.Source([{"id": "a"}], {"a": [{"id": "x"}]}, {}, {"a": 1})
        shadow = pilot.Shadow(source)
        shadow.read(NOW)
        source.groups["a"][0]["severity"] = "HIGH"  # No version bump.
        with self.assertRaisesRegex(AssertionError, "mismatch"):
            pilot.compare(shadow, "unchanged", ())
        self.assertEqual(shadow.parts, {})


if __name__ == "__main__":
    unittest.main()
