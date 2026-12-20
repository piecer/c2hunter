"""Exact lexicographic SYN tie behavior without whole-map copies."""

import tracemalloc
from dataclasses import replace
from itertools import product

from test_service_retry_refusal import syn

from c2hunter_analysis.tcp_sessions import compare_service_rows


def test_flag_order_matches_sorted_items_for_prefixes_gaps_and_counters():
    flags = [
        {k: v for k, v in zip("cab", values, strict=True) if v is not None}
        for values in product((None, 0, 1.5), repeat=3)
    ]
    base = syn(0)
    for left, right in product(flags, repeat=2):
        a = sorted(left.items())
        b = sorted(right.items())
        assert compare_service_rows(
            replace(base, tcp_flags=left), replace(base, tcp_flags=dict(reversed(right.items())))
        ) == (a > b) - (a < b)


def test_service_order_is_bounded_even_if_only_the_last_counter_differs():
    left = replace(syn(0), tcp_flags={f"k{i:06d}": 0 for i in range(16384)})
    right = replace(left, tcp_flags={**left.tcp_flags, "k016383": 1})
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        assert compare_service_rows(left, right) == -1
        assert compare_service_rows(right, left) == 1
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    if not tracing:
        assert peak < 64 * 1024
