"""Measure the final job-local consumer, after selection and input preparation."""

import gc
import tracemalloc
from datetime import timedelta
from ipaddress import ip_address

import pytest
from test_c2_multistream_shadow import START, series
from test_c2_shadow_scope import saved_job

from c2hunter_controller import ai_analysis as ai

ALIASES = (
    "2001:0DB8:0:0:0:0:0:42",
    "2001:db8::42",
    "2001:DB8::42",
    "2001:0db8::42",
    "2001:db8:0:0:0:0:0:42",
    "2001:db8::0042",
    "2001:DB8::0042",
    "2001:0db8::0042",
)


def alias_winner(size, fields):
    assert len(set(ALIASES)) == 8 and len(set(map(ip_address, ALIASES))) == 1
    rows = [row for n in range(1, 13) for row in series(f"198.51.100.{n}")]
    seed = series(ALIASES[0], polling=True)[0]
    rows.extend(
        dict(
            seed,
            timestamp=(START + timedelta(milliseconds=200 * i)).isoformat(),
            destination_ip=ALIASES[i % 8],
            **fields(i),
        )
        for i in range(size)
    )
    raw = saved_job(rows)
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert len(inventory) == 13
    assert summary["reserved_discovery_slots"] == 1
    winner = selected[0]
    assert winner["candidate_ip"] == "2001:db8::42" and winner["discovery_origin"] == "BEHAVIOR"
    assert winner["evidence"][1]["metrics"]["record_count"] == size
    return raw, winner


def measured(call, *, refuse=False):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        gc.collect()
        tracemalloc.start()
    try:
        if refuse:
            with pytest.raises(ai.AIAnalysisError, match="cannot be reduced below the token limit"):
                call()
            result = None
        else:
            result = call()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    if not tracing:
        assert peak <= 12 * 1024 * 1024
    return result


def test_alias_expansion_keeps_small_sorted_context_without_materializing_all_long_slices():
    def fields(i):
        # Late short values displace all the distinct, wide 512-character prefixes.
        value = f"a{i:05}" if i >= 5900 else f"z{i:05}\U0001f7e0" + "t" * 506
        return {"certificate_fingerprint": value, "tls_fingerprint": value, "domain": value}

    raw, winner = alias_winner(6000, fields)
    bundle = measured(lambda: ai.build_evidence_bundle(winner, job=raw))
    assert bundle.candidate_flow_summary.flow_count == 6000
    assert bundle.all_flow_summary.flow_count == 6096
    assert bundle.metadata is not None and not bundle.metadata.reduced
    expected = [f"a{i:05}" for i in range(5900, 6000)]
    assert bundle.protocol_context.domains == expected
    assert bundle.protocol_context.tls_fingerprints == expected
    assert bundle.protocol_context.certificate_fingerprints == expected
    _, peer_rows = ai._bundle_rows(raw, winner, True)
    assert measured(lambda: ai._protocol_context(peer_rows)) == bundle.protocol_context


def test_alias_flag_union_refuses_irreducible_bundle_inside_working_budget():
    raw, winner = alias_winner(6800, lambda i: {"tcp_flags": {f"k{i}_{j}": 1 for j in range(16)}})
    measured(lambda: ai.build_evidence_bundle(winner, job=raw), refuse=True)


def test_escaped_protocol_census_refuses_irreducible_bundle_inside_working_budget():
    seed = series(ALIASES[0])[0]
    raw = saved_job(
        [
            dict(seed, destination_ip=ALIASES[i % 8], protocol=f"{i:04}" + "\x01" * 252)
            for i in range(6000)
        ]
    )
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert summary["reserved_discovery_slots"] == 0 and len(inventory) == 1
    assert selected[0]["discovery_origin"] == "PREFILTER"
    measured(lambda: ai.build_evidence_bundle(selected[0], job=raw), refuse=True)


def test_fitting_flag_union_and_duplicate_truncated_labels_preserve_exact_summary():
    prefix = "a" * 511 + "\U0001f7e0"

    def fields(i):
        return {
            "domain": prefix + str(i) if i % 2 else f"a{i % 22}",
            "tcp_flags": {"ack": 1, "rst_ratio": i % 2, f'k"{i % 250}': 3},
        }

    raw, winner = alias_winner(500, fields)
    bundle = ai.build_evidence_bundle(winner, job=raw)
    expected = {f'k"{i}': 6 for i in range(250)} | {"ack": 500, "rst_ratio": 0.5}
    assert bundle.protocol_context.tcp_flags == expected
    assert bundle.protocol_context.domains == sorted([prefix, *(f"a{i}" for i in range(0, 22, 2))])
    assert bundle.metadata is not None and not bundle.metadata.reduced
    raw["flow_records"].reverse()
    assert ai.build_evidence_bundle(winner, job=raw) == bundle


def test_flag_union_preserves_last_fitting_byte_and_rejects_one_more():
    def source(padding):
        def fields(i):
            width, extra = divmod(padding, 8)
            return {
                "tcp_flags": {f"{i * 8 + j:04}": 1 for j in range(8)},
                "domain": f"d{i % 8}" + "a" * (width + (i % 8 < extra)),
            }

        return alias_winner(300, fields)

    # Only the short coverage description survives maximal reduction. Measure
    # this irreducible wire once, then feed fresh observations through selection.
    raw, winner = source(0)
    minimum = ai.build_unfinalized_evidence_bundle(winner, job=raw)
    minimum.evidence = minimum.evidence[:1]
    minimum.evidence[0].metrics = {}
    remaining = 3 * 8192 - len(ai.canonical_bundle_json(minimum).encode())
    assert 0 < remaining < 8 * 510
    raw, winner = source(remaining)
    bundle = ai.build_evidence_bundle(winner, job=raw)
    assert bundle.metadata is not None and bundle.metadata.reduced
    assert bundle.metadata.estimated_tokens == 8192 and bundle.metadata.byte_size == 3 * 8192
    assert bundle.protocol_context.tcp_flags == {f"{i:04}": 1 for i in range(2400)}
    raw, winner = source(remaining + 1)
    with pytest.raises(ai.AIAnalysisError, match="cannot be reduced below the token limit"):
        ai.build_evidence_bundle(winner, job=raw)


@pytest.mark.parametrize("count", [99, 100, 101, 300])
def test_label_selection_exactly_matches_legacy_sort_after_slicing(count):
    values = [f"{i:03}" + "\U0001f7e0" * 509 + suffix for i in range(count) for suffix in "AB"]
    expected = sorted({value[:512] for value in values})[:100]
    rows = [{"domain": value} for value in reversed(values)] + [{}, {"domain": ""}]
    assert ai._protocol_context(rows).domains == expected
    assert ai._protocol_context(rows, service_shadow=True).domains == expected
