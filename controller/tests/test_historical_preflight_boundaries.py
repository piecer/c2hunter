"""First rejection and accounting at the two independent raw admission gates."""

from datetime import datetime
from typing import Annotated

import pytest
from pydantic import Field

from c2hunter_controller import historical_generation as g
from tests.test_historical_generation import producer_args

LIMIT = "^BASELINE_GENERATION_LIMIT$"
MISMATCH = "^BASELINE_GENERATION_MISMATCH$"


@pytest.mark.parametrize("kind", [str, datetime])
@pytest.mark.parametrize(
    "admit,cap,error",
    [(g._preflight, 2 * 1024 * 1024, LIMIT), (g._snapshot_preflight, 8 * 1024 * 1024, MISMATCH)],
)
def test_independent_text_envelopes(kind, admit, cap, error):
    text = "x" * cap
    admit(text, kind)
    with pytest.raises(ValueError, match=error):
        admit(text + "x", kind)


def test_generation_union_revisits_same_depth_but_charges_shared_meter():
    kind = Annotated[str | None, Field(max_length=3)]
    nodes = [262142]
    g._preflight("abc", kind, nodes=nodes, depth=16)
    assert nodes == [262144]
    nodes = [262143]
    with pytest.raises(ValueError, match=LIMIT):
        g._preflight(False, kind, nodes=nodes, depth=16)
    assert nodes == [262145]
    with pytest.raises(ValueError, match=LIMIT):
        g._preflight("abcd", kind)


def test_receipt_discriminator_precedes_recursive_node_charge():
    receipt = g.ApprovalReceipt | g.ControlReceipt
    nodes = [262143]
    with pytest.raises(ValueError, match=MISMATCH):
        g._preflight({"action": "UNKNOWN"}, receipt, nodes=nodes)
    assert nodes == [262144]
    nodes = [262143]
    with pytest.raises(ValueError, match=LIMIT):
        g._preflight({"action": "APPROVE"}, receipt, nodes=nodes)
    assert nodes == [262145]


def test_width_and_closed_keys_precede_recursive_scalar_validation():
    nodes = [262142]
    with pytest.raises(ValueError, match=LIMIT):
        g._preflight([False, False], tuple[str, ...], nodes=nodes)
    assert nodes == [262143]
    with pytest.raises(ValueError, match=MISMATCH):
        g._preflight({"source_receipt_id": "x" * 37, "unknown": 1}, g.SourceReceipt, nodes=nodes)
    assert nodes == [262144]


def test_snapshot_flow_width_precedes_bad_scalar_and_member_depth():
    class UnreadableFlags(dict):
        def items(self):
            pytest.fail("oversized packet list must reject before flag iteration")

    flow = producer_args()["snapshot"].source.strict_flows[0]
    g._snapshot_preflight(flow, g.Flow, depth=16)
    raw = dict(vars(flow), packet_sizes=[0] * 129, tcp_flags=UnreadableFlags(SYN=True))
    with pytest.raises(ValueError, match=MISMATCH):
        g._snapshot_preflight(raw, g.Flow, depth=16)
    with pytest.raises(ValueError, match=LIMIT):
        g._snapshot_preflight(raw, g.Flow, depth=17)
