"""Capture-local network observations, independent of C2 suspicion scoring.

Consumes existing parser packet records before aggregation. See NETWORK_ANOMALY.md.
Never infer packet loss, route bypass or host RTT from capture visibility alone.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime
from ipaddress import ip_address
from statistics import pstdev
from typing import Any

from .network_tcp import TCPClosure, TCPSequenceSpace

_COUNTERS = (
    "syn_retransmissions",
    "data_retransmissions",
    "duplicate_acks",
    "matched_resets",
    "udp_duplicate_candidates",
    "icmp_errors",
)
_DIRECTIONS = ("a_to_b", "b_to_a")


def _stats(values: list[float]) -> dict[str, Any]:
    return {
        "count": len(values),
        "min": min(values) if values else None,
        "max": max(values) if values else None,
        "mean": round(sum(values) / len(values), 6) if values else None,
    }


def _acknowledge_segments(
    reverse: dict[tuple[int, int, str], dict[str, Any]],
    ack_position: int | None,
    control: bool,
    time: float,
    state: dict[str, Any],
) -> None:
    covered = [
        (k, v)
        for k, v in reverse.items()
        if ack_position is not None
        and not v["acked"]
        and v["position"] is not None
        and v["position"] + k[1] <= ack_position
    ]
    if len(covered) == 1 and not control:
        k, v = covered[0]
        if v["position"] + k[1] == ack_position and not v["ambiguous"] and time > v["time"]:
            state["rtt"].append(round((time - v["time"]) * 1000, 6))
    for _, value in covered:
        value["acked"] = True


def _observe_payload(
    own: dict[tuple[int, int, str], dict[str, Any]],
    identity: tuple[int, int, str],
    state: dict[str, Any],
    metrics: dict[str, Any],
    direction: int,
    time: float,
) -> None:
    seq, length, _ = identity
    if identity in own:
        metrics["data_retransmissions"] += 1
        own[identity]["ambiguous"] = True
    else:
        position = state["sequence"][direction].observe(seq, length)
        overlapping = [
            v
            for k, v in own.items()
            if position is not None
            and v["position"] is not None
            and position < v["position"] + k[1]
            and position + length > v["position"]
        ]
        for value in overlapping:
            value["ambiguous"] = True
        own[identity] = {
            "position": position,
            "time": time,
            "acked": False,
            "ambiguous": position is None or bool(overlapping) or seq + length >= 2**32,
        }


def _tcp_data(
    record: Mapping[str, Any],
    state: dict[str, Any],
    metrics: dict[str, Any],
    direction: int,
    time: float,
) -> None:
    flags = record.get("tcp_flags") or {}
    seq, ack = record["tcp_sequence"], record["tcp_acknowledgment"]
    length = record.get("transport_payload_length")
    if not isinstance(length, int):
        state["warnings"].add("INCOMPLETE_PACKET_EVIDENCE")
        return
    own, reverse = state["data"][direction], state["data"][1 - direction]
    control = any(flags.get(f) for f in ("syn", "fin", "rst", "urg"))
    if flags.get("syn") and not flags.get("rst"):
        state["sequence"][direction].observe((seq + 1) % 2**32, length)
    if flags.get("fin") and not flags.get("syn") and not flags.get("rst"):
        state["sequence"][direction].observe(seq, length + 1)
    if flags.get("ack") and not any(flags.get(f) for f in ("rst", "urg")):
        signature = (seq, ack, record.get("tcp_window"))
        ack_position = state["sequence"][1 - direction].acknowledge(ack)
        outstanding = ack_position is not None and any(
            not v["acked"] and v["position"] is not None and v["position"] >= ack_position
            for v in reverse.values()
        )
        if (
            not control
            and length == 0
            and isinstance(signature[2], int)
            and signature[2] > 0
            and outstanding
            and state["last_ack"][direction] == signature
        ):
            metrics["duplicate_acks"] += 1
        state["last_ack"][direction] = signature if length == 0 and not control else None
        _acknowledge_segments(reverse, ack_position, control, time, state)
    else:
        state["last_ack"][direction] = None
    if length > 0 and not control and record.get("payload_hash"):
        identity = (seq, length, record["payload_hash"])
        _observe_payload(own, identity, state, metrics, direction, time)


_Endpoint = tuple[str, int | None]
_FlowKey = tuple[str, int | None, str, _Endpoint, _Endpoint]
_QuotedError = tuple[_FlowKey, dict[str, Any]]


def _validate_endpoints(source: _Endpoint, destination: _Endpoint) -> None:
    for endpoint in (source, destination):
        ip_address(endpoint[0])
        if endpoint[1] is not None and (
            type(endpoint[1]) is not int or not 0 <= endpoint[1] <= 65535
        ):
            raise ValueError("invalid port")


def _packet_identity(
    record: Mapping[str, Any],
) -> tuple[_FlowKey, _Endpoint, int, int, float]:
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    sensor = str(record["sensor_id"])
    source = (str(record["source_ip"]), record.get("source_port"))
    destination = (str(record["destination_ip"]), record.get("destination_port"))
    protocol = str(record["protocol"]).upper()
    if not sensor or len(sensor) > 256 or len(protocol) > 32:
        raise ValueError("invalid identifier")
    _validate_endpoints(source, destination)
    packet_count, byte_count = record.get("packet_count", 1), record.get("total_bytes", 0)
    if any(type(v) is not int or not 0 <= v <= 2**63 - 1 for v in (packet_count, byte_count)):
        raise ValueError("invalid counters")
    timestamp = record["timestamp"]
    if not isinstance(timestamp, datetime):
        timestamp = datetime.fromisoformat(timestamp)
    time = timestamp.timestamp()
    a, b = sorted((source, destination), key=lambda e: (e[0], e[1] or 0))
    interface = record.get("capture_interface_id")
    if interface is not None and (type(interface) is not int or not 0 <= interface <= 2**32 - 1):
        raise ValueError("invalid interface")
    key = (sensor, interface, protocol, a, b)
    hash(key)
    return key, source, packet_count, byte_count, time


def _new_flow(key: _FlowKey) -> tuple[dict[str, Any], dict[str, Any]]:
    sensor, interface, protocol, a, b = key
    flow: dict[str, Any] = {
        "sensor_id": sensor,
        "interface_id": interface,
        "protocol": protocol,
        "endpoint_a": {"ip": a[0], "port": a[1]},
        "endpoint_b": {"ip": b[0], "port": b[1]},
        "observed_directions": {d: {"packets": 0, "bytes": 0} for d in _DIRECTIONS},
        "metrics": {**dict.fromkeys(_COUNTERS, 0), "icmp_error_details": []},
        "warnings": [],
    }
    state = {
        "syn": {},
        "rtt": [],
        "warnings": set(),
        "data": [{}, {}],
        "sequence": [TCPSequenceSpace(), TCPSequenceSpace()],
        "closure": TCPClosure(),
        "last_ack": [None, None],
        "udp": set(),
        "last_time": [None, None],
        "intervals": [[], []],
        "ttl": [[], []],
    }
    return flow, state


def _reset_tcp(state: dict[str, Any]) -> None:
    state["data"] = [{}, {}]
    state["sequence"] = [TCPSequenceSpace(), TCPSequenceSpace()]
    state["closure"] = TCPClosure()
    state["syn"].clear()
    state["last_ack"] = [None, None]


def _observe_time(
    record: Mapping[str, Any],
    state: dict[str, Any],
    direction: int,
    time: float,
) -> bool:
    if any(t is not None and time < t for t in state["last_time"]):
        state["warnings"].add("NON_MONOTONIC_TIMESTAMPS")
    if "NON_MONOTONIC_TIMESTAMPS" in state["warnings"]:
        return False
    previous = state["last_time"][direction]
    latest = max((t for t in state["last_time"] if t is not None), default=time)
    if time - latest > 60:
        _reset_tcp(state)
        state["udp"].clear()
    if previous is not None and time >= previous:
        state["intervals"][direction].append(round((time - previous) * 1000, 6))
    state["last_time"][direction] = time
    ttl = record.get("ip_ttl")
    if isinstance(ttl, int) and 0 <= ttl <= 255:
        state["ttl"][direction].append(ttl)
    if (len(state["syn"]) + len(state["udp"]) + sum(len(d) for d in state["data"])) >= 256:
        state["warnings"].add("FLOW_STATE_LIMIT_REACHED")
    return "FLOW_STATE_LIMIT_REACHED" not in state["warnings"]


def _tcp_fields(record: Mapping[str, Any]) -> tuple[Mapping[str, Any], int, int, int] | None:
    flags = record.get("tcp_flags") or {}
    seq, ack = record.get("tcp_sequence"), record.get("tcp_acknowledgment")
    window, length = record.get("tcp_window"), record.get("transport_payload_length")
    if (
        not isinstance(flags, Mapping)
        or type(seq) is not int
        or not 0 <= seq < 2**32
        or type(ack) is not int
        or not 0 <= ack < 2**32
        or type(window) is not int
        or not 0 <= window <= 65535
        or type(length) is not int
        or not 0 <= length <= 65535
    ):
        return None
    return flags, seq, ack, length


def _observe_handshake(
    state: dict[str, Any],
    metrics: dict[str, Any],
    direction: int,
    time: float,
    flags: Mapping[str, Any],
    seq: int,
    ack: int,
) -> None:
    syns = state["syn"]
    if flags.get("syn") and not flags.get("ack") and not flags.get("rst"):
        identity = (direction, seq)
        if identity in syns:
            metrics["syn_retransmissions"] += 1
            syns[identity][1] = True
        else:
            syns[identity] = [time, False]
    if flags.get("ack") and (flags.get("syn") or flags.get("rst")):
        match = syns.pop((1 - direction, (ack - 1) % (2**32)), None)
        if match is not None:
            if flags.get("rst"):
                metrics["matched_resets"] += 1
            elif not match[1] and time > match[0]:
                state["rtt"].append(round((time - match[0]) * 1000, 6))


def _observe_tcp(
    record: Mapping[str, Any],
    state: dict[str, Any],
    metrics: dict[str, Any],
    direction: int,
    time: float,
) -> None:
    fields = _tcp_fields(record)
    if fields is None:
        state["warnings"].add("INCOMPLETE_PACKET_EVIDENCE")
        _reset_tcp(state)
        return
    flags, seq, ack, length = fields
    if flags.get("syn") and not flags.get("ack") and (direction, seq) not in state["syn"]:
        _reset_tcp(state)
    _observe_handshake(state, metrics, direction, time, flags, seq, ack)
    _tcp_data(record, state, metrics, direction, time)
    closed = state["closure"].observe(
        direction, seq, ack, length, fin=bool(flags.get("fin")), ack=bool(flags.get("ack"))
    )
    if flags.get("rst") or closed:
        _reset_tcp(state)


def _add_icmp_error(metrics: dict[str, Any], detail: dict[str, Any]) -> None:
    metrics["icmp_errors"] += 1
    if len(metrics["icmp_error_details"]) < 16:
        metrics["icmp_error_details"].append(detail)


def _observe_icmp(
    record: Mapping[str, Any],
    metrics: dict[str, Any],
    key: _FlowKey,
    source: _Endpoint,
    quoted_errors: list[_QuotedError],
    max_packets: int,
) -> None:
    sensor, interface = key[:2]
    detail = {
        "type": record.get("icmp_type"),
        "code": record.get("icmp_code"),
        "reporter_ip": source[0],
        "quoted_flow": record.get("icmp_quoted_flow"),
    }
    _add_icmp_error(metrics, detail)
    quote = record.get("icmp_quoted_flow")
    if quote and len(quoted_errors) < max_packets:
        qa, qb = sorted(
            (
                (quote["source_ip"], quote["source_port"]),
                (quote["destination_ip"], quote["destination_port"]),
            )
        )
        quoted_errors.append(((sensor, interface, quote["protocol"], qa, qb), detail))


def _finish_flow(flow: dict[str, Any], state: dict[str, Any]) -> None:
    flow["metrics"]["observed_rtt_ms"] = _stats(state["rtt"])
    flow["metrics"]["interarrival_variation_ms"] = {
        d: {
            **_stats(state["intervals"][i]),
            "stddev": round(pstdev(state["intervals"][i]), 6)
            if len(state["intervals"][i]) >= 2
            else None,
        }
        for i, d in enumerate(_DIRECTIONS)
    }
    flow["metrics"]["ttl_observed"] = {
        d: {
            "min": min(state["ttl"][i]) if state["ttl"][i] else None,
            "max": max(state["ttl"][i]) if state["ttl"][i] else None,
        }
        for i, d in enumerate(_DIRECTIONS)
    }
    if any(v["packets"] == 0 for v in flow["observed_directions"].values()):
        state["warnings"].add("ONE_DIRECTION_OBSERVED")
    flow["warnings"] = sorted(state["warnings"])


def analyze_network_anomalies(
    records: Iterable[Mapping[str, Any]],
    *,
    max_packets: int = 100_000,
    max_flows: int = 1000,
) -> dict[str, Any]:
    """Return bounded, JSON-safe per-bidirectional-flow observations.

    Limits may be lowered by the caller but cannot exceed the parser's two-million
    packet ceiling or 1000 output flows. Ordering follows capture order.
    """
    if type(max_packets) is not int or not 1 <= max_packets <= 2_000_000:
        raise ValueError("max_packets must be between 1 and 2000000")
    if type(max_flows) is not int or not 1 <= max_flows <= 1000:
        raise ValueError("max_flows must be between 1 and 1000")
    groups: dict[_FlowKey, dict[str, Any]] = {}
    states: dict[_FlowKey, dict[str, Any]] = {}
    warnings: set[str] = set()
    quoted_errors: list[_QuotedError] = []
    scanned = skipped = 0
    for record in records:
        if scanned >= max_packets:
            warnings.add("PACKET_LIMIT_REACHED")
            break
        scanned += 1
        try:
            key, source, packet_count, byte_count, time = _packet_identity(record)
        except (KeyError, TypeError, ValueError, OverflowError):
            skipped += 1
            warnings.add("INCOMPLETE_RECORDS")
            continue
        if key not in groups:
            if len(groups) >= max_flows:
                skipped += 1
                warnings.add("FLOW_LIMIT_REACHED")
                continue
            groups[key], states[key] = _new_flow(key)
        flow, state = groups[key], states[key]
        protocol = key[2]
        direction = 0 if source == key[3] else 1
        counts = flow["observed_directions"][_DIRECTIONS[direction]]
        counts["packets"] += packet_count
        counts["bytes"] += byte_count
        if record.get("packet_evidence_complete") is not True or packet_count != 1:
            state["warnings"].add("INCOMPLETE_PACKET_EVIDENCE")
            state["last_time"][direction] = None
            _reset_tcp(state)
            state["udp"].clear()
            continue
        if not _observe_time(record, state, direction, time):
            continue
        if protocol == "TCP":
            _observe_tcp(record, state, flow["metrics"], direction, time)
        elif protocol == "UDP" and record.get("payload_hash"):
            udp_identity = (
                direction,
                record.get("transport_payload_length"),
                record["payload_hash"],
            )
            if udp_identity in state["udp"]:
                flow["metrics"]["udp_duplicate_candidates"] += 1
            state["udp"].add(udp_identity)
        elif protocol in {"ICMP", "ICMPV6"} and record.get("icmp_error"):
            _observe_icmp(record, flow["metrics"], key, source, quoted_errors, max_packets)
    for target, detail in quoted_errors:
        if target in groups:
            _add_icmp_error(groups[target]["metrics"], detail)
    for key, flow in groups.items():
        _finish_flow(flow, states[key])
    return {
        "version": "network-anomaly-v1",
        "summary": {
            "scanned_records": scanned,
            "skipped_records": skipped,
            "flow_count": len(groups),
            "truncated": bool(warnings & {"PACKET_LIMIT_REACHED", "FLOW_LIMIT_REACHED"}),
        },
        "flows": list(groups.values()),
        "warnings": sorted(warnings),
        "limitations": [
            "Single-vantage observations do not prove loss or asymmetric routing.",
            "Duplicate capture can mimic retransmissions.",
            "Observed RTT includes peer response delay; not host end-to-end RTT.",
            "Interarrival variation is not one-way jitter.",
            "UDP duplicates are candidates, not transport retransmissions.",
        ],
    }
