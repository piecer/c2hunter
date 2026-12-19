"""Synthetic first-payload claims, independent of the legacy payload_length field."""

import pytest
from c2hunter_analysis import protocol_observations as contract
from c2hunter_analysis.c2_input import normalize_flows
from test_c2_observation_contract import observation
from test_durable_pipeline import flow

from c2hunter_controller.schemas import FlowRecord


def _check(row, accepted):
    if accepted:
        assert FlowRecord.model_validate(row).c2_observation == row["c2_observation"]
        flows = normalize_flows([row], require_timestamp=True)
        assert flows[0].c2_observation == row["c2_observation"]
        summary = contract.summarize_records([row])
        assert summary and summary == contract.summarize_observations(flows)
        assert summary["headers"] + summary["opaque"] + summary["incomplete"] == 1
        return
    with pytest.raises(ValueError):
        contract.summarize_records([row])
    with pytest.raises(ValueError):
        FlowRecord.model_validate(row)
    with pytest.raises(ValueError):
        normalize_flows([row], require_timestamp=True)


@pytest.mark.parametrize("kind", ["PACKET", "AGGREGATE"])
@pytest.mark.parametrize("upper_bound", [False, True], ids=["minimum", "maximum"])
@pytest.mark.parametrize(
    "protocol,port,meta,minimum",
    [
        ("UDP", 53, ["DNS_QUERY", 1, 0], 17),
        ("UDP", 53, ["DNS_RESPONSE", 65535, 15], 17),
        ("TCP", 80, ["HTTP_REQUEST", 1, 0], 16),
        ("TCP", 8000, ["HTTP_REQUEST", 2, 0], 17),
        ("TCP", 8080, ["HTTP_REQUEST", 3, 0], 17),
        ("TCP", 80, ["HTTP_REQUEST", 4, 0], 16),
        ("TCP", 80, ["HTTP_REQUEST", 5, 0], 19),
        ("TCP", 80, ["HTTP_REQUEST", 6, 0], 20),
        ("TCP", 80, ["HTTP_REQUEST", 7, 0], 18),
        ("TCP", 80, ["HTTP_RESPONSE", 599, 0], 14),
        ("TCP", 443, ["TLS_CLIENT_HELLO", 0, 0], 43),
        ("TCP", 8443, ["TLS_SERVER_HELLO", 4, 0], 43),
    ],
)
def test_header_requires_a_possible_first_length(kind, upper_bound, protocol, port, meta, minimum):
    row = {**flow(), "protocol": protocol, "destination_port": port, "total_bytes": 16450}
    sizes = (16384, 16385) if upper_bound else (minimum, minimum - 1)
    for size in sizes:
        row["c2_observation"] = observation(
            kind=kind, payload_packets=1, bursts=[[0, 0, 1, size]], parser="HEADER", meta=meta
        )
        _check(row, minimum <= size <= 16384)


@pytest.mark.parametrize(
    "state,count,bursts,accepted",
    [
        ("COMPLETE", 2, [[0, 0, 2, 43]], False),
        ("COMPLETE", 2, [[0, 0, 2, 44]], True),
        ("COMPLETE", 2, [[0, 0, 2, 81919]], True),
        ("COMPLETE", 2, [[0, 0, 2, 81920]], False),
        ("COMPLETE", 2, [[0, 0, 1, 42], [50001, 50001, 1, 43]], False),
        ("COMPLETE", 2, [[0, 0, 1, 43], [50001, 50001, 1, 65535]], True),
        ("SAMPLED", 3, [[0, 0, 2, 43]], False),
        ("SAMPLED", 1, [], True),
    ],
)
def test_only_the_retained_first_burst_constrains_header_length(state, count, bursts, accepted):
    row = {
        **flow(),
        "source_port": 8443,
        "destination_port": 9000,
        "packet_count": count,
        "duration_seconds": 1,
        "total_bytes": 100000,
        "c2_observation": observation(
            state=state,
            payload_packets=count,
            bursts=bursts,
            parser="HEADER",
            meta=["TLS_CLIENT_HELLO", 3, 0],
        ),
    }
    _check(row, accepted)


@pytest.mark.parametrize(
    "protocol,src,dst,eligible",
    [
        ("TCP", 9000, 80, True),
        ("TCP", 8000, 9000, True),
        ("TCP", 8080, 443, True),
        ("TCP", 9000, 443, True),
        ("TCP", 8443, 9000, True),
        ("UDP", 53, 9000, True),
        ("TCP", 53, 9000, False),
        ("UDP", 443, 80, False),
    ],
)
@pytest.mark.parametrize("parser", ["INCOMPLETE", "UNSUPPORTED"])
@pytest.mark.parametrize("state,bursts", [("COMPLETE", [[0, 0, 1, 1]]), ("SAMPLED", [])])
def test_known_positive_parser_matches_transport_and_either_port(
    protocol, src, dst, eligible, parser, state, bursts
):
    row = {**flow(), "protocol": protocol, "source_port": src, "destination_port": dst}
    row["c2_observation"] = observation(
        state=state, payload_packets=1, bursts=bursts, parser=parser
    )
    _check(row, (parser == "INCOMPLETE") == eligible)
