"""Run with the same PYTHONPATH as benchmark_dashboard_contention.py."""

import json
import unittest
from queue import Full, Queue
from unittest.mock import patch

import benchmark_dashboard_contention as bench


class ContentionTest(unittest.TestCase):
    def test_only_bounded_clean_runs_reach_controller_setup(self):
        with patch.object(bench, "_trial", side_effect=AssertionError("setup")):
            for rounds, pairs in ((0, 1), (6, 1), (1, 0), (1, 9)):
                with self.assertRaises(ValueError):
                    bench.run(rounds=rounds, pairs=pairs)
            with patch.dict("os.environ", {"c2hunter_environment": "test"}):
                with self.assertRaises(ValueError):
                    bench.run()

    def test_queue_counts_full_without_withdrawing_or_timing_sentinel(self):
        queue = Queue(1)
        first = object()
        with bench.observe_queue(queue) as metrics:
            queue.put_nowait(first)
            with self.assertRaises(Full):
                queue.put_nowait(object())
            self.assertIs(queue.get_nowait(), first)
            queue.put(None)
            self.assertIsNone(queue.get_nowait())
        self.assertEqual(metrics["attempts"], 2)
        self.assertEqual(metrics["rejected"], 1)
        self.assertEqual(metrics["rejection_rate"], 0.5)
        self.assertEqual(metrics["peak_depth"], 1)
        self.assertEqual(metrics["wait_ms"]["n"], 1)
        self.assertNotIn("_put", vars(queue))
        self.assertNotIn("_get", vars(queue))
        self.assertNotIn("put_nowait", vars(queue))

    def test_mixed_wave_matches_reopened_decisions_and_ordered_audits(self):
        result = bench.run(rounds=1, pairs=2)
        self.assertTrue(result["verified"])
        self.assertEqual(result["http"], {"dashboard_200": 2, "bulk_200": 2})
        self.assertEqual(result["durable"], {"decisions": 50, "audit_events": 4})
        for key in ("transaction_ms", "commit_ms"):
            self.assertEqual(result["sqlite"][key]["n"], 50)
        pool = result["auth_pool"]
        self.assertGreaterEqual(pool["acquire_ms"]["n"], 9)
        self.assertEqual(pool["timeouts"], 0)
        audit = result["http_audit_queue"]
        self.assertEqual(audit["capacity"], 64)
        self.assertEqual(audit["attempts"], 4)
        self.assertEqual(audit["wait_ms"]["n"], 4)
        self.assertGreaterEqual(audit["peak_depth"], 1)
        self.assertLessEqual(audit["peak_depth"], 2)
        self.assertEqual(audit["rejected"], 0)
        self.assertEqual(audit["rejection_rate"], 0)
        for metric in (
            *result["sqlite"].values(),
            pool["acquire_ms"],
            audit["wait_ms"],
        ):
            self.assertGreater(metric["p50"], 0)
            self.assertLessEqual(metric["p50"], metric["p95"])
            self.assertLessEqual(metric["p95"], metric["max"])
        self.assertRegex(result["outcome_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotRegex(
            json.dumps(result), "csrf|token|password|request_id|review-"
        )
        repeat = bench.run(rounds=1, pairs=2)
        self.assertTrue(repeat["verified"])
        self.assertEqual(result["outcome_sha256"], repeat["outcome_sha256"])


if __name__ == "__main__":
    unittest.main()
