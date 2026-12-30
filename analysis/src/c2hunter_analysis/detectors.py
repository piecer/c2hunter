from __future__ import annotations

import math
import statistics
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import partial
from itertools import chain, islice

from ._detector_common import (
    _DIRECTIONAL_BEACON_DETECTORS as _DIRECTIONAL_BEACON_DETECTORS,
)
from ._detector_common import (
    _TCP_CONTROL_SUPPRESSION_DETECTORS as _TCP_CONTROL_SUPPRESSION_DETECTORS,
)

# Explicit re-exports retain the registry import surface. Detectors defined here
# intentionally resolve _groups here too, preserving the existing monkeypatch seam.
from ._detector_common import (
    ANALYST_SIGNATURE_VERSION as ANALYST_SIGNATURE_VERSION,
)
from ._detector_common import (
    DIRECTIONAL_BEACON_DETECTOR_VERSION as DIRECTIONAL_BEACON_DETECTOR_VERSION,
)
from ._detector_common import (
    SINGLE_HOST_BEACON_DETECTOR_VERSION as SINGLE_HOST_BEACON_DETECTOR_VERSION,
)
from ._detector_common import (
    TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION as TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION,
)
from ._detector_common import (
    _active_sources,
    _bound_sources,
    _BuiltinContext,
    _CaptureLimit,
    _detector_scope,
    _EvidenceSources,
    _independent_services,
    _observation_matches,
    _policy_views,
    _sources,
)
from ._detector_common import (
    _base_evidence as _base_evidence,
)
from ._detector_common import (
    _candidate_host as _candidate_host,
)
from ._detector_common import (
    _groups as _groups,
)
from ._detector_common import (
    _service_port as _service_port,
)
from .detector_beacons import (
    PeriodicBeaconDetector as PeriodicBeaconDetector,
)
from .detector_beacons import (
    SingleHostCompositeBeaconDetector as SingleHostCompositeBeaconDetector,
)
from .detector_beacons import (
    _BeaconStream as _BeaconStream,
)
from .detector_beacons import (
    _packet_beacon_events as _packet_beacon_events,
)
from .detector_beacons import (
    _regular_beacon_streams as _regular_beacon_streams,
)
from .domain import AnalysisContext, Detector, Evidence, Flow
from .payload_features import simhash_hamming_distance
from .scoring import CAPS, DEFAULT_SIGNATURE_WEIGHTS
from .service_scoring import evidence_addresses
from .tcp_sessions import (
    MAX_SYN_RETRY_EPISODES_PER_CONNECTION,
    MAX_SYN_RETRY_EVIDENCE_PER_ANALYSIS,
    MAX_SYN_RETRY_EVIDENCE_PER_CANDIDATE,
    MAX_SYN_RETRY_OBSERVATIONS_PER_CONNECTION,
    MAX_SYN_RETRY_RESPONSE_ROWS,
    FlowRow,
    TCPConnectionKey,
    TCPConnectionProfile,
    TCPSYNRetrySelection,
    bounded_syn_retry_selections,
    control_filtered_tcp_profiles,
    qualified_tcp_flow_ids,
    scan_suppressed_keys,
)


def _corroboration_groups(
    context: AnalysisContext, minimum: int, groups: dict[str, list[FlowRow]] | None = None
) -> Iterator[tuple[str, list[FlowRow], set[str]]]:
    if groups is None:
        groups = _groups(context, pre_policy=True)
    for peer, qualified in groups.items():
        for rows in _policy_views(context, qualified):
            hosts = {host for host, _ in rows}
            if len(hosts) < minimum:
                continue
            # Keep genuine aggregate evidence in its own, fully penalized IP lane.
            yield peer, rows, hosts
            for part in _independent_services(context, rows):
                hosts = {host for host, _ in part}
                if len(hosts) >= minimum:
                    yield peer, part, hosts
            break


@dataclass(frozen=True)
class CommonDestinationDetector:
    name: str = "common_destination"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        from .domain_suffix import common_domain_suffix

        minimum = int(context.parameters.get("minimum_distinct_clients", 3))
        result: list[Evidence] = []
        for candidate, rows, hosts in _corroboration_groups(context, minimum):
            ports = Counter(_service_port(context, flow) for _, flow in rows)
            hashes = Counter(flow.payload_hash for _, flow in rows if flow.payload_hash)
            duration = (
                max(flow.timestamp for _, flow in rows) - min(flow.timestamp for _, flow in rows)
            ).total_seconds()
            legacy_dns_ntp_servers = {
                str(value) for value in context.parameters.get("public_dns_ntp_servers", ())
            }
            trusted_dns_servers = legacy_dns_ntp_servers | {
                str(value) for value in context.parameters.get("trusted_dns_servers", ())
            }
            trusted_ntp_servers = legacy_dns_ntp_servers | {
                str(value) for value in context.parameters.get("trusted_ntp_servers", ())
            }
            service_ports = {port for port in ports if port is not None}
            public_dns_ntp = (
                (candidate in trusted_dns_servers and service_ports == {53})
                or (candidate in trusted_ntp_servers and service_ports == {123})
            ) and all(flow.protocol.upper() == "UDP" for _, flow in rows)
            distinct_domains, trusted_cdn_suffix = common_domain_suffix(
                (flow.domain for _, flow in rows), context.parameters.get("cdn_domain_suffixes", ())
            )
            infrastructure_ips = {
                str(value) for value in context.parameters.get("trusted_infrastructure_ips", ())
            }
            cdn_cloud = trusted_cdn_suffix is not None or candidate in infrastructure_ips
            metrics = {
                "distinct_hosts": len(hosts),
                "connections": len(rows),
                "distinct_sensors": len({flow.sensor_id for _, flow in rows}),
                "duration_seconds": duration,
                "connections_per_host": len(rows) / len(hosts),
                "dominant_port_ratio": max(ports.values()) / len(rows),
                "fingerprint_ratio": max(hashes.values()) / len(rows) if hashes else 0.0,
                "sample_count": len(rows),
                "public_dns_ntp": public_dns_ntp,
                "service_ports": tuple(sorted(service_ports)),
                "cdn_cloud": cdn_cloud,
                "distinct_domains": distinct_domains,
            }
            if trusted_cdn_suffix is not None:
                metrics["trusted_cdn_suffix"] = trusted_cdn_suffix
            contribution = min(20.0, 10 + 10 * min(1.0, len(hosts) / minimum))
            result.append(
                _base_evidence(
                    candidate,
                    "COMMON_DESTINATION",
                    self.name,
                    contribution,
                    rows,
                    metrics,
                    "다수 내부 호스트가 같은 외부 목적지와 통신",
                    context=context,
                )
            )
        return result


def _port_groups(
    context: AnalysisContext, maximum: int, excluded: set[int], minimum: int, minimum_ratio: float
) -> Iterator[tuple[str, list[tuple[str, Flow, int]], int]]:
    def measure(rows: list[FlowRow]) -> tuple[list[tuple[str, Flow, int]], int]:
        inspected = 0
        suspicious = []
        for host, flow in rows:
            port = _service_port(context, flow)
            if port is not None:
                inspected += 1
                if port > maximum and port not in excluded:
                    suspicious.append((host, flow, port))
        if len(suspicious) < minimum or len(suspicious) / inspected < minimum_ratio:
            return [], inspected
        return suspicious, inspected

    for candidate, qualified in _groups(context, pre_policy=True).items():
        for rows in _policy_views(context, qualified):
            suspicious, inspected = measure(rows)
            found = False
            for part in _independent_services(context, rows):
                support, count = measure(part)
                if support:
                    found = True
                    yield candidate, support, count
                    # Identical contributors cannot earn a second, peer-wide bonus.
                    if len(support) == len(suspicious):
                        suspicious = []
            if suspicious:
                yield candidate, suspicious, inspected
            if suspicious or found:
                break


@dataclass(frozen=True)
class NonWellKnownPortDetector:
    """Add a bounded hunting signal when the external service port is non-standard.

    The detector always derives the service-side port from the internal/external role.
    It therefore does not accidentally score an internal client's ephemeral source port.
    """

    name: str = "non_well_known_port"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        maximum = max(
            0,
            min(65535, int(context.parameters.get("well_known_port_max", 1023))),
        )
        minimum_ratio = max(
            0.0,
            min(1.0, float(context.parameters.get("non_well_known_port_min_ratio", 0.75))),
        )
        minimum_observations = max(
            1,
            int(context.parameters.get("non_well_known_port_min_observations", 2)),
        )
        excluded = {
            int(value)
            for value in context.parameters.get("non_well_known_port_exclusions", ())
            if isinstance(value, int | str) and str(value).isdigit() and 0 <= int(value) <= 65535
        }
        result: list[Evidence] = []
        for candidate, suspicious, inspected in _port_groups(
            context, maximum, excluded, minimum_observations, minimum_ratio
        ):
            ratio = len(suspicious) / inspected
            counts = Counter(port for _, _, port in suspicious)
            dominant_port, dominant_count = counts.most_common(1)[0]
            selected = [(host, flow) for host, flow, _ in suspicious]
            contribution = min(25.0, 15.0 + 10.0 * ratio)
            result.append(
                _base_evidence(
                    candidate,
                    "NON_WELL_KNOWN_PORT",
                    self.name,
                    contribution,
                    selected,
                    {
                        "well_known_port_max": maximum,
                        "non_well_known_ratio": round(ratio, 4),
                        "observed_flow_count": inspected,
                        "sample_count": len(suspicious),
                        "service_ports": tuple(sorted(counts)),
                        "dominant_port": dominant_port,
                        "dominant_port_ratio": dominant_count / len(suspicious),
                    },
                    "외부 endpoint가 well-known 범위 밖의 service port를 반복 사용",
                    context=context,
                    confidence=0.6,
                    warnings=("port_heuristic_only",),
                )
            )
        return result


_SignatureRow = tuple[str, Flow, str, dict[str, object], Mapping[str, object], float]
_SIGNATURE_MODES: dict[str, tuple[int, float, str, tuple[str, ...]]] = {
    "EXACT": (3, 1.0, "분석가가 승인한 Payload signature와 정확히 일치", ()),
    "STRUCTURAL": (
        2,
        0.7,
        "분석가가 승인한 Payload signature의 구조 특징과 일치",
        ("structural_match_review",),
    ),
    "PAYLOAD_ONLY": (
        1,
        0.2,
        "페이로드는 동일하지만 등록한 서비스 포트와의 일치는 확인되지 않음",
        ("payload_only_match_review",),
    ),
}


def _enabled_signatures(
    items: Iterable[object],
) -> list[tuple[str, Mapping[str, object]]]:
    return [
        (str(item["id"]), item)
        for item in items
        if isinstance(item, Mapping) and item.get("enabled") and item.get("id")
    ]


def _signature_weight(
    signature: Mapping[str, object], mode: str, comparison: Mapping[str, object]
) -> float:
    # The prefix-only rule must not silently revive a disabled SimHash hit.
    if mode == "EXACT":
        key = "exact_match_weight"
    elif mode == "PAYLOAD_ONLY":
        key = "payload_only_weight"
    elif comparison["similarity_basis"] == "PREFIX":
        key = "prefix_only_weight"
    else:
        key = "simhash_weight"
    value = signature.get(key, DEFAULT_SIGNATURE_WEIGHTS[key])
    if not isinstance(value, int | float) or isinstance(value, bool) or not 0 <= value <= 1:
        raise ValueError("invalid payload signature weight")
    return float(value)


def _signature_rank(row: _SignatureRow) -> tuple[float, int]:
    return row[5], _SIGNATURE_MODES[row[2]][0]


@dataclass(frozen=True)
class AnalystPayloadSignatureDetector:
    name: str = "analyst_payload_signature"
    version: str = ANALYST_SIGNATURE_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        raw_signatures = context.parameters.get("payload_signatures", ())
        if not isinstance(raw_signatures, list | tuple):
            return []
        signatures = _enabled_signatures(raw_signatures)
        matched: dict[tuple[str, str], list[_SignatureRow]] = defaultdict(list)
        addresses = context._service_addresses()
        for flow in context.scoped_flows():
            role = _candidate_host(context, flow, addresses)
            if role is None:
                continue
            candidate, host = role
            for signature_id, signature in signatures:
                comparison = self._match(context, flow, signature)
                if comparison is None:
                    continue
                mode, metrics = comparison
                weight = _signature_weight(signature, mode, metrics)
                if not weight:
                    continue
                matched[(candidate, signature_id)].append(
                    (host, flow, mode, metrics, signature, weight)
                )

        result: list[Evidence] = []
        for (candidate, _signature_id), values in matched.items():
            selected = _signature_support(context, values)
            mode = selected[0][2]
            weight = selected[0][5]
            _, confidence, description, warnings = _SIGNATURE_MODES[mode]
            rows = [(host, flow) for host, flow, *_rest in selected]
            result.append(
                _base_evidence(
                    candidate,
                    "ANALYST_PAYLOAD_SIGNATURE",
                    self.name,
                    float(CAPS["ANALYST_PAYLOAD_SIGNATURE"] * Decimal(str(weight))),
                    rows,
                    _signature_metrics(selected, mode, weight),
                    description,
                    context=context,
                    confidence=confidence,
                    warnings=warnings,
                )
            )
            _note_signature_scope(context, result[-1], values)
        return result

    @staticmethod
    def _match(
        context: AnalysisContext, flow: Flow, signature: Mapping[str, object]
    ) -> tuple[str, dict[str, object]] | None:
        protocol = str(signature.get("protocol", "")).upper()
        if protocol and flow.protocol.upper() != protocol:
            return None
        direction = str(signature.get("direction", "")).upper()
        if direction and flow.direction.upper() != direction:
            return None
        signature_hash = str(signature.get("payload_hash") or "")
        port = _service_port(context, flow)
        expected = signature.get("service_port")
        # A signature with no port constraint remains a wildcard, not a mismatch.
        port_ok = expected is None or port == int(expected)  # type: ignore[call-overload]
        if signature_hash and signature_hash in (flow.payload_hash, flow.last_payload_hash):
            flow_hashes = {value for value in (flow.payload_hash, flow.last_payload_hash) if value}
            return (
                "EXACT" if port_ok else "PAYLOAD_ONLY",
                {
                    "matched_payload_hash": signature_hash,
                    "matched_payload_position": (
                        "FIRST" if flow.payload_hash == signature_hash else "LAST"
                    ),
                    "flow_payload_hashes": tuple(sorted(flow_hashes)),
                    "service_port": port,
                },
            )
        if not port_ok:
            return None
        return _structural_match(flow, signature, port)


def _signature_metrics(
    selected: list[_SignatureRow], mode: str, weight: float
) -> dict[str, object]:
    signature = selected[0][4]
    raw_version = signature.get("version", 1)
    if not isinstance(raw_version, int | float | str):
        raw_version = 1
    metrics: dict[str, object] = {
        "signature_name": str(signature.get("name", signature["id"])),
        "match_mode": mode,
        "match_weight": weight,
        "signature_service_port": signature.get("service_port"),
        "signature_id": str(signature["id"]),
        "signature_version": int(raw_version),
        "matched_flow_count": len(selected),
        "sample_count": len(selected),
        "action": "alert" if mode == "EXACT" else "monitor",
        "comparisons": [value[3] for value in selected[:20]],
        "analyst_confirmed": mode == "EXACT",
    }
    if mode == "STRUCTURAL":
        # Count every contributing observation, not just the displayed examples.
        metrics["similarity_basis_counts"] = dict(
            Counter(row[3]["similarity_basis"] for row in selected)
        )
    return metrics


def _similarity_basis(flow: Flow, signature: Mapping[str, object]) -> dict[str, object] | None:
    version = signature.get("payload_feature_version")
    if version and flow.payload_feature_version != str(version):
        return None
    prefix = bool(
        signature.get("payload_prefix_hash")
        and flow.payload_prefix_hash == str(signature["payload_prefix_hash"])
    )
    distance = None
    if signature.get("payload_simhash") and flow.payload_simhash:
        try:
            distance = simhash_hamming_distance(
                str(signature["payload_simhash"]), flow.payload_simhash
            )
        except ValueError:
            return None
    threshold = int(str(signature.get("simhash_max_distance", 8)))
    similar = distance is not None and distance <= threshold
    if not (prefix or similar):
        return None
    basis = "PREFIX_AND_SIMHASH" if prefix and similar else "PREFIX" if prefix else "SIMHASH"
    return {
        "similarity_basis": basis,
        "prefix_match": prefix,
        "simhash_distance": distance,
        "simhash_max_distance": threshold,
    }


def _structural_match(
    flow: Flow, signature: Mapping[str, object], port: int | None
) -> tuple[str, dict[str, object]] | None:
    content = _similarity_basis(flow, signature)
    if content is None:
        return None
    raw_length = signature.get("payload_length")
    raw_entropy = signature.get("payload_entropy")
    if (
        raw_length is None
        or flow.payload_length is None
        or raw_entropy is None
        or flow.payload_entropy is None
    ):
        return None
    source_length = int(str(raw_length))
    length_difference = abs(flow.payload_length - source_length)
    length_ratio = float(str(signature.get("length_tolerance_ratio", 0.15)))
    length_tolerance = max(16, round(source_length * length_ratio))
    entropy_difference = abs(flow.payload_entropy - float(str(raw_entropy)))
    entropy_tolerance = float(str(signature.get("entropy_tolerance", 0.75)))
    if length_difference > length_tolerance or entropy_difference > entropy_tolerance:
        return None
    printable = (
        flow.payload_printable_ratio is not None
        and signature.get("payload_printable_ratio") is not None
    )
    return (
        "STRUCTURAL",
        {
            **content,
            "length_difference": length_difference,
            "length_tolerance": length_tolerance,
            "entropy_difference": round(entropy_difference, 4),
            "entropy_tolerance": entropy_tolerance,
            "comparable_features": 3
            + int(content["simhash_distance"] is not None)
            + int(printable),
            "service_port": port,
        },
    )


def _note_signature_scope(
    context: AnalysisContext,
    item: Evidence,
    values: list[_SignatureRow],
) -> None:
    # Filtering a cross-service match may retain the signature but cannot turn it
    # into independent TCP corroboration. Keep this fact off the public evidence.
    sources = _active_sources(context)
    if sources and sources.excluded:
        keys = {
            sources.service_keys.get(id(flow))
            for _, flow, mode, _, _, weight in values
            if (mode, weight) == (item.metrics["match_mode"], item.metrics["match_weight"])
        }
        if len(keys) > 1:
            sources.mixed_signatures.add(id(item))


def _signature_support(
    context: AnalysisContext,
    values: list[_SignatureRow],
) -> list[_SignatureRow]:
    excluded = _observation_matches(context)
    # Preserve a wholly matched group so the post-gate trace can record its
    # suppression. Rank only surviving rows; weaker modes cannot lend samples.
    if excluded:
        values = [value for value in values if id(value[1]) not in excluded] or values
    strongest = max(map(_signature_rank, values))
    return [row for row in values if _signature_rank(row) == strongest]


def _synchronized_groups(
    context: AnalysisContext, window: float, minimum: int
) -> Iterator[tuple[str, list[list[FlowRow]]]]:
    def events(rows: list[FlowRow]) -> list[list[FlowRow]]:
        buckets: dict[int, list[FlowRow]] = defaultdict(list)
        for row in rows:
            corrected = row[1].timestamp - timedelta(
                milliseconds=context.clock_offsets_ms.get(row[1].sensor_id, 0)
            )
            buckets[int(corrected.timestamp() // window)].append(row)
        return [items for items in buckets.values() if len({host for host, _ in items}) >= minimum]

    for candidate, rows in _groups(context).items():
        repeated = events(rows)
        if len(repeated) < 2:
            continue
        yield candidate, repeated
        # Split only contributing buckets: a single-service result is never repeated.
        for part in _independent_services(context, [row for items in repeated for row in items]):
            scoped = events(part)
            if len(scoped) >= 2:
                yield candidate, scoped


@dataclass(frozen=True)
class SynchronizedCommunicationDetector:
    name: str = "synchronized_communication"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        window = float(context.parameters.get("synchronization_window_seconds", 2.0))
        minimum = int(context.parameters.get("minimum_distinct_clients", 3))
        result: list[Evidence] = []
        for candidate, repeated in _synchronized_groups(context, window, minimum):
            chosen = [row for items in repeated for row in items]
            max_hosts = max(len({host for host, _ in items}) for items in repeated)
            spread = max(
                (
                    max(f.timestamp for _, f in items) - min(f.timestamp for _, f in items)
                ).total_seconds()
                for items in repeated
            )
            metrics = {
                "window_seconds": window,
                "synchronized_hosts": max_hosts,
                "event_count": len(chosen),
                "repetition_count": len(repeated),
                "distinct_sensors": len({f.sensor_id for _, f in chosen}),
                "observed_spread": spread,
                "sample_count": len(chosen),
            }
            skewed = any(
                abs(context.clock_offsets_ms.get(f.sensor_id, 0)) > 2000 for _, f in chosen
            )
            result.append(
                _base_evidence(
                    candidate,
                    "SYNCHRONIZED_COMMUNICATION",
                    self.name,
                    15,
                    chosen,
                    metrics,
                    "다중 호스트 동기 통신 반복",
                    context=context,
                    confidence=0.7 if skewed else 1.0,
                    warnings=("clock_skew",) if skewed else (),
                )
            )
        return result


class _CommandWindows:
    """Index scoped outbound positions, keeping even repeated instances distinct."""

    def __init__(self, flows: list[Flow], hosts: set[str], address: Callable[[str], str]) -> None:
        self.flows = flows
        self.address = address
        self.positions: dict[str, list[int]] = defaultdict(list)
        # Python uses wall time for identical tzinfo objects but absolute time
        # across zones. Split variable zones by identity and offset so both
        # comparisons stay monotone within each run, even during a clock fold.
        variable: dict[tuple[str, int, timedelta | None], list[int]] = defaultdict(list)
        for index, flow in enumerate(flows):
            host = address(flow.source_ip)
            if flow.direction != "OUTBOUND" or host not in hosts:
                continue
            zone = flow.timestamp.tzinfo
            if zone is None or type(zone) is timezone:
                self.positions[host].append(index)
            else:
                variable[host, id(zone), flow.timestamp.utcoffset()].append(index)
        self.variable_runs: dict[str, list[list[int]]] = defaultdict(list)
        for (host, _, _), positions in variable.items():
            positions.sort(key=self._timestamp)
            self.variable_runs[host].append(positions)
        for positions in self.positions.values():
            positions.sort(key=self._timestamp)

    def _runs(self, hosts: set[str]) -> Iterator[list[int]]:
        for host in hosts:
            if host in self.positions:
                yield self.positions[host]
            yield from self.variable_runs.get(host, ())

    def _timestamp(self, index: int) -> datetime:
        return self.flows[index].timestamp

    def attacks(self, hosts: set[str], candidate: str, seed: datetime) -> list[Flow]:
        # Search by elapsed time: adding 30 seconds to a near-max seed can overflow.
        def elapsed(index: int) -> float:
            return (self._timestamp(index) - seed).total_seconds()

        matches: list[int] = []
        for positions in self._runs(hosts):
            start = bisect_left(positions, 1.0, key=elapsed)
            stop = bisect_right(positions, 30.0, lo=start, key=elapsed)
            matches.extend(
                i
                for i in positions[start:stop]
                if self.address(self.flows[i].destination_ip) != candidate
            )
        # Counter.most_common breaks ties by encounter order, not timestamp or host.
        return [self.flows[i] for i in sorted(matches)]

    def baseline_packets(self, hosts: set[str], target: str, seed: datetime) -> int:
        lower = seed - timedelta(seconds=30)
        packets = 0
        for positions in self._runs(hosts):
            start = bisect_left(positions, lower, key=self._timestamp)
            stop = bisect_left(positions, seed, lo=start, key=self._timestamp)
            for i in range(start, stop):
                flow = self.flows[positions[i]]
                if self.address(flow.destination_ip) == target:
                    packets += flow.packet_count
        return packets


@dataclass(frozen=True)
class CommandAttackDetector:
    name: str = "command_attack_correlation"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    @staticmethod
    def _legacy_commands(
        all_flows: list[Flow], qualified_tcp: set[int], address: Callable[[str], str]
    ) -> dict[str, list[tuple[str, Flow]]]:
        inbound: dict[str, list[tuple[str, Flow]]] = defaultdict(list)
        for flow in all_flows:
            if flow.direction.upper() == "INBOUND":
                if flow.protocol.upper() == "TCP" and id(flow) not in qualified_tcp:
                    continue
                inbound[address(flow.source_ip)].append((address(flow.destination_ip), flow))
        return inbound

    def _service_commands(
        self, context: AnalysisContext, flows: list[Flow], qualified: set[int], minimum: int
    ) -> list[Evidence] | None:
        from .command_episodes import command_episodes

        sources = _bound_sources(context)
        if sources and sources.overflow:
            # A service command must never join unrelated evidence in the IP fallback.
            sources.fallback_warnings.add("COMMAND_LEGACY_FALLBACK")
            return None
        return command_episodes(context, flows, qualified, minimum, self.name)

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        minimum = int(context.parameters.get("minimum_distinct_clients", 3))
        all_flows = context.scoped_flows()
        qualified_tcp = qualified_tcp_flow_ids(context)
        address: Callable[[str], str] = str
        addresses = context._service_addresses()
        if addresses is not None:
            matches = self._service_commands(context, all_flows, qualified_tcp, minimum)
            if matches is not None:
                return matches
            # Fall back to the legacy time window, not to distinct IPv6 spellings.
            address = addresses.admit
        inbound = self._legacy_commands(all_flows, qualified_tcp, address)
        eligible = {}
        active_hosts: set[str] = set()
        for candidate, commands in inbound.items():
            hosts = {host for host, _ in commands}
            if len(hosts) >= minimum:
                eligible[candidate] = hosts
                active_hosts.update(hosts)
        if not eligible:
            return []
        windows = _CommandWindows(all_flows, active_hosts, address)
        result: list[Evidence] = []
        for candidate, hosts in eligible.items():
            commands = inbound[candidate]
            seed = min(flow.timestamp for _, flow in commands)
            attacks = windows.attacks(hosts, candidate, seed)
            if not attacks:
                continue
            targets = Counter(
                (address(flow.destination_ip), flow.destination_port, flow.protocol)
                for flow in attacks
            )
            target, _ = targets.most_common(1)[0]
            attack_packets = sum(
                flow.packet_count
                for flow in attacks
                if (address(flow.destination_ip), flow.destination_port, flow.protocol) == target
            )
            baseline_packets = windows.baseline_packets(hosts, target[0], seed)
            ratio = attack_packets / max(1, baseline_packets)
            affected = len(
                {address(f.source_ip) for f in attacks if address(f.destination_ip) == target[0]}
            )
            if affected < minimum or ratio < 3:
                continue
            metrics = {
                "command_size": sum(flow.total_bytes for _, flow in commands),
                "affected_hosts": affected,
                "increase_ratio": ratio,
                "attack_target": target[0],
                "target_port": target[1],
                "target_protocol": target[2],
                "sample_count": len(commands) + len(attacks),
            }
            result.append(
                _base_evidence(
                    candidate,
                    "COMMAND_ATTACK_CORRELATION",
                    self.name,
                    25,
                    commands,
                    metrics,
                    "작은 inbound 명령 직후 공통 target 공격 증가",
                    context=context,
                )
            )
        return result


@dataclass(frozen=True)
class PersistenceRarityDetector:
    name: str = "persistence_rarity"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        minimum = int(context.parameters.get("minimum_distinct_clients", 3))
        result: list[Evidence] = []
        groups = (
            _groups(context, pre_policy=True) if _observation_matches(context) else _groups(context)
        )
        candidate_count = len(groups)
        for candidate, rows, _hosts in _corroboration_groups(context, minimum, groups):
            duration = (
                max(f.timestamp for _, f in rows) - min(f.timestamp for _, f in rows)
            ).total_seconds()
            avg_packets = statistics.fmean(f.packet_count for _, f in rows)
            if duration < 300 or avg_packets > 10:
                continue
            metrics = {
                "duration_seconds": duration,
                "average_packets": avg_packets,
                "destination_stability": 1.0,
                "rarity": 1 / max(1, candidate_count),
                "sample_count": len(rows),
            }
            result.append(
                _base_evidence(
                    candidate,
                    "LOW_VOLUME_PERSISTENCE_RARITY",
                    self.name,
                    5,
                    rows,
                    metrics,
                    "저용량 연결이 장기간 안정적으로 지속",
                    context=context,
                )
            )
        return result


@dataclass(frozen=True)
class ProtocolSimilarityDetector:
    name: str = "protocol_similarity"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        minimum = int(context.parameters.get("minimum_distinct_clients", 3))
        result: list[Evidence] = []
        for candidate, rows, hosts in _corroboration_groups(context, minimum):
            features = Counter(
                (
                    f.protocol,
                    _service_port(context, f),
                    f.payload_hash,
                    f.tls_fingerprint,
                    f.certificate_fingerprint,
                    f.domain,
                    f.packet_sizes,
                )
                for _, f in rows
            )
            ratio = max(features.values()) / len(rows)
            domains = {f.domain for _, f in rows if f.domain}
            if ratio < 0.6 or len(domains) > max(3, len(hosts)):
                continue
            metrics = {
                "dominant_feature_ratio": ratio,
                "domain_diversity": len(domains),
                "sample_count": len(rows),
                "payload_hash": features.most_common(1)[0][0][2],
            }
            result.append(
                _base_evidence(
                    candidate,
                    "PROTOCOL_PAYLOAD_SIMILARITY",
                    self.name,
                    10 * ratio,
                    rows,
                    metrics,
                    "여러 호스트의 protocol/payload 통계가 유사",
                    context=context,
                )
            )
        return result


_C2_ANOMALY_DIRECTIONS: dict[str, str] = {
    "interval_cv": "LOW",
    "size_cv": "LOW",
    "payload_stability": "HIGH",
    "port_stability": "HIGH",
    "fingerprint_stability": "HIGH",
    "domain_diversity_ratio": "LOW",
}


def _candidate_feature_vector(
    context: AnalysisContext, rows: list[tuple[str, Flow]]
) -> dict[str, float | None]:
    """Build auditable C2-oriented features without external ML dependencies.

    Missing telemetry remains ``None`` and is excluded from the population
    baseline. This prevents absent payload/TLS/domain metadata from being treated
    as a meaningful zero value.
    """
    by_host: dict[str, list[Flow]] = defaultdict(list)
    for host, flow in rows:
        by_host[host].append(flow)

    interval_cvs: list[float] = []
    for flows in by_host.values():
        if len(flows) < 4:
            continue
        times = sorted(flow.timestamp.timestamp() for flow in flows)
        intervals = [right - left for left, right in zip(times, times[1:], strict=False)]
        mean = statistics.fmean(intervals)
        if mean > 0:
            interval_cvs.append(statistics.pstdev(intervals) / mean)

    sizes = [size for _, flow in rows for size in flow.packet_sizes if size > 0] or [
        flow.total_bytes for _, flow in rows if flow.total_bytes > 0
    ]
    mean_size = statistics.fmean(sizes) if sizes else 0.0

    payload_hashes = [flow.payload_hash for _, flow in rows if flow.payload_hash]
    ports = [port for _, flow in rows if (port := _service_port(context, flow)) is not None]
    fingerprints = [
        (flow.tls_fingerprint, flow.certificate_fingerprint)
        for _, flow in rows
        if flow.tls_fingerprint or flow.certificate_fingerprint
    ]
    domains = [flow.domain.lower().rstrip(".") for _, flow in rows if flow.domain]

    return {
        "interval_cv": statistics.fmean(interval_cvs) if interval_cvs else None,
        "size_cv": statistics.pstdev(sizes) / mean_size if sizes and mean_size else None,
        "payload_stability": (
            max(Counter(payload_hashes).values()) / len(payload_hashes) if payload_hashes else None
        ),
        "port_stability": max(Counter(ports).values()) / len(ports) if ports else None,
        "fingerprint_stability": (
            max(Counter(fingerprints).values()) / len(fingerprints) if fingerprints else None
        ),
        "domain_diversity_ratio": len(set(domains)) / len(domains) if domains else None,
    }


def _robust_center_scale(values: list[float]) -> tuple[float, float]:
    """Return median and robust scale, falling back to population stdev.

    Median/MAD keeps one extreme candidate from defining its own baseline. The
    standard-deviation fallback still permits useful scoring when most candidates
    share exactly the same value and one candidate differs.
    """
    center = statistics.median(values)
    mad = statistics.median(abs(value - center) for value in values)
    if mad > 1e-9:
        return center, 1.4826 * mad
    stdev = statistics.pstdev(values)
    return center, stdev


_Vector = dict[str, float | None]
_Baselines = dict[str, tuple[float, float, int]]


def _population_baselines(vectors: dict[str, _Vector], minimum: int) -> _Baselines:
    baselines: _Baselines = {}
    for feature in _C2_ANOMALY_DIRECTIONS:
        values = [
            value
            for vector in vectors.values()
            if (value := vector.get(feature)) is not None and math.isfinite(value)
        ]
        if len(values) < minimum:
            continue
        center, scale = _robust_center_scale(values)
        if scale > 1e-9:
            baselines[feature] = (center, scale, len(values))
    return baselines


def _population_inputs(
    context: AnalysisContext,
    minimum_samples: int,
    minimum_population: int,
    minimum_feature_population: int,
) -> Iterator[tuple[str, list[FlowRow], _Vector, _Baselines, int]]:
    # Preserve the retained cohort for ordinary enrichment. Only standalone mode
    # needs a second, pre-exception population for otherwise lost gate facts.
    standalone = context.parameters.get("ml_anomaly_allow_standalone")
    excluded = _observation_matches(context) if standalone else None
    for pre_policy in (False, True) if excluded else (False,):
        groups = {
            peer: rows
            for peer, rows in _groups(context, pre_policy=pre_policy).items()
            if len(rows) >= minimum_samples
        }
        if len(groups) < minimum_population:
            continue
        vectors = {peer: _candidate_feature_vector(context, rows) for peer, rows in groups.items()}
        baselines = _population_baselines(vectors, minimum_feature_population)
        for peer, rows in groups.items():
            # Pre-policy rows must actually include an excluded contributor, so
            # these facts can never earn points or change another peer's score.
            if excluded and any(id(flow) in excluded for _, flow in rows) != pre_policy:
                continue
            yield peer, rows, vectors[peer], baselines, len(groups)


@dataclass(frozen=True)
class PopulationAnomalyDetector:
    """Optional population-relative C2 hunting signal.

    The detector is disabled by default. It only counts deviations in a
    C2-consistent direction: lower interval/size variation, higher payload/port/
    fingerprint stability, and lower domain diversity. Generic outliers in the
    opposite direction do not receive positive evidence.
    """

    name: str = "ml_population_anomaly"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        if not bool(context.parameters.get("ml_anomaly_enabled", False)):
            return []

        minimum_population = max(8, int(context.parameters.get("ml_anomaly_min_population", 30)))
        minimum_samples = max(3, int(context.parameters.get("ml_anomaly_min_candidate_samples", 5)))
        z_threshold = max(2.0, float(context.parameters.get("ml_anomaly_z_threshold", 3.5)))
        feature_z_floor = max(0.0, float(context.parameters.get("ml_anomaly_feature_z_floor", 1.0)))
        minimum_directional_features = max(
            1,
            min(
                len(_C2_ANOMALY_DIRECTIONS),
                int(context.parameters.get("ml_anomaly_min_directional_features", 2)),
            ),
        )
        contribution_cap = max(
            0.0,
            min(5.0, float(context.parameters.get("ml_anomaly_contribution_cap", 5.0))),
        )

        minimum_feature_population = max(8, minimum_population // 2)
        emitted: set[str] = set()
        result: list[Evidence] = []
        for candidate, rows, vector, baselines, population_size in _population_inputs(
            context, minimum_samples, minimum_population, minimum_feature_population
        ):
            if candidate in emitted or len(baselines) < minimum_directional_features:
                continue
            raw_z_scores: dict[str, float] = {}
            directional_z_scores: dict[str, float] = {}
            contributors: list[tuple[str, float]] = []
            for feature, direction in _C2_ANOMALY_DIRECTIONS.items():
                value = vector.get(feature)
                baseline = baselines.get(feature)
                if value is None or baseline is None:
                    continue
                center, scale, _population = baseline
                raw_z = (value - center) / scale
                directional_z = -raw_z if direction == "LOW" else raw_z
                raw_z_scores[feature] = raw_z
                directional_z_scores[feature] = max(0.0, directional_z)
                if directional_z >= feature_z_floor:
                    contributors.append((feature, directional_z))

            if len(contributors) < minimum_directional_features:
                continue
            anomaly_score = math.sqrt(sum(z_score * z_score for _, z_score in contributors))
            if anomaly_score < z_threshold:
                continue

            top_features = sorted(contributors, key=lambda item: item[1], reverse=True)[:3]
            contribution = min(
                contribution_cap,
                max(0.0, 1.0 + 2.0 * (anomaly_score - z_threshold)),
            )
            metrics = {
                "anomaly_score": round(anomaly_score, 4),
                "z_threshold": z_threshold,
                "feature_z_floor": feature_z_floor,
                "population_size": population_size,
                "minimum_feature_population": minimum_feature_population,
                "available_feature_count": len(raw_z_scores),
                "directional_feature_count": len(contributors),
                "feature_vector": {
                    key: round(value, 4) if value is not None else None
                    for key, value in vector.items()
                },
                "raw_z_scores": {key: round(value, 4) for key, value in raw_z_scores.items()},
                "directional_z_scores": {
                    key: round(value, 4) for key, value in directional_z_scores.items()
                },
                "baseline_population": {
                    key: population for key, (_center, _scale, population) in baselines.items()
                },
                "top_contributing_features": [
                    {"feature": name, "directional_z_score": round(z_score, 4)}
                    for name, z_score in top_features
                ],
                "sample_count": len(rows),
            }
            result.append(
                _base_evidence(
                    candidate,
                    "ML_POPULATION_ANOMALY",
                    self.name,
                    contribution,
                    rows,
                    metrics,
                    "동일 분석의 외부 후보군 대비 C2형 feature 조합이 이례적",
                    context=context,
                    confidence=min(0.7, 0.45 + 0.05 * len(contributors)),
                    warnings=(
                        "unsupervised_no_ground_truth",
                        "population_relative_signal",
                    ),
                )
            )
            emitted.add(candidate)
        return result


@dataclass(frozen=True)
class MultiSensorDetector:
    name: str = "multi_sensor_context"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        minimum = int(context.parameters.get("minimum_distinct_clients", 3))
        result: list[Evidence] = []
        for candidate, rows, _hosts in _corroboration_groups(context, minimum):
            sensor_hosts: dict[str, set[str]] = defaultdict(set)
            for host, flow in rows:
                sensor_hosts[flow.sensor_id].add(host)
            sensors = [sensor for sensor, hosts in sensor_hosts.items() if len(hosts) >= minimum]
            # Independent reproduction does not require the same client IPs at every site.
            independent_hosts = min((len(sensor_hosts[sensor]) for sensor in sensors), default=0)
            if len(sensors) < 2 or independent_hosts < minimum:
                continue
            metrics = {
                "distinct_sensors": len(sensors),
                "independent_hosts": independent_hosts,
                "observation_count": len(rows),
                "timestamp_tolerance_seconds": 2,
                "sample_count": len(rows),
            }
            result.append(
                _base_evidence(
                    candidate,
                    "MULTI_SENSOR_CONTEXT",
                    self.name,
                    10,
                    rows,
                    metrics,
                    "복수 센서에서 독립 호스트 패턴 재현",
                    context=context,
                )
            )
        return result


def _attempt_selections(context: AnalysisContext) -> Iterator[TCPSYNRetrySelection]:
    if not isinstance(context, _BuiltinContext):
        yield from bounded_syn_retry_selections(context)
        return
    # This is the last raw retry consumer in the trusted prefix. Release each
    # profile (including its response-time indexes) after its last episode.
    pending = deque(bounded_syn_retry_selections(context))
    del context.retry_selections
    while pending:
        yield pending.popleft()


@dataclass(frozen=True)
class TCPCommunicationAttemptDetector:
    """Classify periodic outbound SYN retries without scoring them as C2."""

    name: str = "tcp_communication_attempt"
    version: str = "1.1.0"

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        result: list[Evidence] = []
        for selection in _attempt_selections(context):
            candidate = selection.candidate
            key = selection.key
            profile = selection.profile
            if selection.incomplete_reason:
                result.append(
                    _base_evidence(
                        candidate,
                        "TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE",
                        self.name,
                        0,
                        profile.rows[:1],
                        {
                            "reason": selection.incomplete_reason,
                            "observations_examined": profile.syn_retry_observations_examined,
                            "observation_limit": MAX_SYN_RETRY_OBSERVATIONS_PER_CONNECTION,
                            "episodes_examined": profile.syn_retry_episodes_examined,
                            "episode_limit": MAX_SYN_RETRY_EPISODES_PER_CONNECTION,
                            "candidate_evidence_limit": MAX_SYN_RETRY_EVIDENCE_PER_CANDIDATE,
                            "analysis_evidence_limit": MAX_SYN_RETRY_EVIDENCE_PER_ANALYSIS,
                            "internal_host": key[2],
                            "internal_port": key[3],
                            "service_port": key[4],
                            "sample_count": 1,
                        },
                        "SYN 재시도 분석 예산을 초과하여 기존 C2 입력을 보존함",
                        context=context,
                        confidence=0.0,
                        warnings=("retry_analysis_incomplete",),
                    )
                )
                continue
            episode = selection.episode
            if episode is None:
                continue
            outcome = profile.syn_retry_outcome(context, episode)
            metrics = {
                "semantics": "SYN_TRANSMISSION_OBSERVATIONS",
                "outcome": outcome,
                "syn_transmission_count": len(episode.intervals_ms) + 1,
                "distinct_initial_sequence_count": 1,
                "retransmission_count": len(episode.intervals_ms),
                "retry_intervals_ms": list(episode.intervals_ms[:15]),
                "retry_intervals_truncated": len(episode.intervals_ms) > 15,
                "response_rows_truncated": profile.syn_retry_response_rows_truncated,
                "response_timing_approximate": profile.syn_retry_response_timing_approximate,
                "response_row_limit": MAX_SYN_RETRY_RESPONSE_ROWS,
                "base_interval_ms": min(episode.intervals_ms),
                "timing_complete": True,
                "timing_resolution_us": 1,
                "internal_host": key[2],
                "internal_port": key[3],
                "service_port": key[4],
                "sample_count": 1,
            }
            warnings: tuple[str, ...]
            if outcome == "NO_COMPLETION_OBSERVED":
                confidence = 0.65
                warnings = (
                    "no_response_is_not_host_unavailable",
                    "capture_loss_or_asymmetry_possible",
                )
                description = "주기적 outbound SYN 재전송에서 세션 성립이 관찰되지 않음"
            elif outcome == "REFUSED_OR_RESET_OBSERVED":
                confidence = 0.95
                warnings = ()
                description = "주기적 outbound SYN 재전송 후 TCP RST 응답이 관찰됨"
            elif outcome == "ESTABLISHED_OBSERVED":
                confidence = 0.95
                warnings = ()
                description = "주기적 outbound SYN 재전송 후 TCP 세션 성립이 관찰됨"
            elif outcome == "LOCAL_ACK_OBSERVED":
                confidence = 0.7
                warnings = ("peer_response_not_observed",)
                description = "주기적 outbound SYN 재전송 후 local ACK가 관찰됨"
            else:
                confidence = 0.8
                warnings = ("handshake_completion_not_observed",)
                description = "주기적 outbound SYN 재전송 후 peer 응답이 관찰됨"
            if profile.syn_retry_response_rows_truncated:
                confidence = min(confidence, 0.5)
                warnings = (*warnings, "response_correlation_truncated")
            if profile.syn_retry_response_timing_approximate:
                confidence = min(confidence, 0.7)
                warnings = (*warnings, "aggregate_response_timing_approximate")
            evidence = _base_evidence(
                candidate,
                "TCP_COMMUNICATION_ATTEMPT_PATTERN",
                self.name,
                0,
                [(key[2], flow) for flow in episode.rows],
                metrics,
                description,
                context=context,
                confidence=confidence,
                warnings=warnings,
            )
            result.append(
                replace(
                    evidence,
                    first_seen=episode.first_seen,
                    last_seen=episode.last_seen,
                )
            )
        return result


def _quality_groups(
    context: AnalysisContext,
    profiles: Mapping[str, dict[TCPConnectionKey, TCPConnectionProfile]],
) -> Iterator[tuple[str, dict[TCPConnectionKey, TCPConnectionProfile], set[TCPConnectionKey]]]:
    sources = _active_sources(context)
    for candidate, connections in profiles.items():
        # Scan ratios and targets must be evaluated before splitting connections.
        suppressed = scan_suppressed_keys(context, connections)
        if not sources:
            yield candidate, connections, suppressed
            continue
        by_port: dict[int | None, dict[TCPConnectionKey, TCPConnectionProfile]] = defaultdict(dict)
        for key, profile in connections.items():
            by_port[key[4]][key] = profile
        for group in by_port.values():
            yield candidate, group, suppressed


def _quality_support(
    context: AnalysisContext, qualified: list[TCPConnectionProfile]
) -> list[TCPConnectionProfile]:
    # Do not split the handshake or borrow an excepted row to establish a new
    # session. Only independently qualified whole connections can survive.
    excluded = _observation_matches(context)
    if not excluded:
        return qualified
    return [
        profile
        for profile in qualified
        if not any(id(flow) in excluded for _, flow in profile.rows)
    ] or qualified


@dataclass(frozen=True)
class TCPSessionQualityDetector:
    """Add connection-state context only to candidates supported by another detector."""

    name: str = "tcp_session_quality"
    version: str = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        if not bool(context.parameters.get("tcp_session_gating_enabled", True)):
            return []
        initiated_points = max(
            0.0,
            min(15.0, float(context.parameters.get("tcp_outbound_initiated_contribution", 5))),
        )
        established_points = max(
            0.0,
            min(15.0, float(context.parameters.get("tcp_established_contribution", 10))),
        )
        _raw, profiles = control_filtered_tcp_profiles(context)
        require_established = bool(
            context.parameters.get("tcp_require_established_outbound", False)
        )
        result: list[Evidence] = []
        for candidate, connections, suppressed in _quality_groups(context, profiles):
            # Outbound SYN without a SYN-ACK or ACK means the connection never
            # completed (drop, firewall, or scan retry). Excluding it from the
            # initiation bonus prevents pure connect-retry traffic from being
            # treated as active C2 when the operator requires established
            # sessions.
            unanswered_keys = {
                key
                for key, profile in connections.items()
                if require_established and profile.outbound_syn_unanswered
            }
            qualified = [
                profile
                for key, profile in connections.items()
                if key not in suppressed
                and key not in unanswered_keys
                and profile.metadata_available
                and profile.qualified
            ]
            qualified = _quality_support(context, qualified)
            initiated = sum(profile.internally_initiated for profile in qualified)
            established = sum(profile.established for profile in qualified)
            contribution = min(
                15.0,
                (initiated_points if initiated else 0.0)
                + (established_points if established else 0.0),
            )
            if contribution <= 0:
                continue
            rows = [row for profile in qualified for row in profile.rows]
            result.append(
                _base_evidence(
                    candidate,
                    "TCP_SESSION_QUALITY",
                    self.name,
                    contribution,
                    rows,
                    {
                        "outbound_initiated_connections": initiated,
                        "established_connections": established,
                        "qualified_tcp_connections": len(qualified),
                        "syn_unanswered_connections": len(unanswered_keys),
                        "scan_suppressed_connections": sum(
                            profile.scan_like or key in suppressed
                            for key, profile in connections.items()
                        ),
                        "sample_count": len(rows),
                    },
                    "내부 SYN 시작 또는 양방향 ACK/Payload로 TCP 세션 신뢰도 확인",
                    context=context,
                )
            )
        return result


DEFAULT_DETECTORS: tuple[Detector, ...] = (
    CommonDestinationDetector(),
    NonWellKnownPortDetector(),
    PeriodicBeaconDetector(),
    SingleHostCompositeBeaconDetector(),
    AnalystPayloadSignatureDetector(),
    SynchronizedCommunicationDetector(),
    CommandAttackDetector(),
    PersistenceRarityDetector(),
    ProtocolSimilarityDetector(),
    MultiSensorDetector(),
    PopulationAnomalyDetector(),
    TCPCommunicationAttemptDetector(),
    TCPSessionQualityDetector(),
)
_BUILTIN_PREFIX = DEFAULT_DETECTORS
_BUILTIN_TYPES = frozenset(type(item) for item in _BUILTIN_PREFIX)
_Output = tuple[str, list[Evidence]]


def _detector_inputs(
    context: AnalysisContext, detectors: Iterable[Detector]
) -> Iterator[tuple[Detector, AnalysisContext]]:
    # Only the original built-in prefix is known not to mutate its inputs.
    # Do not advance arbitrary iterables or replace custom context implementations.
    count = len(_BUILTIN_PREFIX)
    current = context
    if (
        type(context) is AnalysisContext
        and type(detectors) is tuple
        and len(detectors) >= count
        and all(detectors[i] is builtin for i, builtin in enumerate(_BUILTIN_PREFIX))
    ):
        current = _BuiltinContext(**{f.name: getattr(context, f.name) for f in fields(context)})
    for index, detector in enumerate(detectors):
        if index == count:
            current = context  # Release the shared groups before the first plugin runs.
        yield detector, current


def _outputs(context: AnalysisContext, detectors: Iterable[Detector]) -> Iterator[_Output]:
    for detector, current in _detector_inputs(context, detectors):
        produced = detector.analyze(current)
        yield detector.name, produced


def _replayable_prefix(detectors: Iterable[Detector]) -> tuple[Detector, ...] | None:
    # Only an immutable, uninterrupted run of concrete built-ins can be retried.
    # Don't advance an arbitrary iterator or trust a plugin's name/subclass.
    if type(detectors) is not tuple:
        return None
    count = 0
    for index, detector in enumerate(detectors):
        if type(detector) in _BUILTIN_TYPES:
            if index != count or count >= len(_BUILTIN_PREFIX):
                return None
            count += 1
    return detectors[:count]


def _pending_plugins(plugins: Iterator[_Output], sources: _EvidenceSources) -> list[_Output]:
    """Budget plugin results before merging; never call a plugin to reconstruct them."""
    pending: list[_Output] = []
    count = len(sources.items)
    links = sources.links
    for name, items in plugins:
        count += len(items)
        if not sources.overflow and count <= sources.MAX_ITEMS:
            # A detector can return repeated references to the same supported item.
            links += sum(len(sources.support(item)) for item in items)
        if sources.overflow or count > sources.MAX_ITEMS or links > sources.MAX_LINKS:
            sources.abandon()
            pending.append((name, items))  # Hand off intact, without an over-limit copy.
            break
        if items:
            pending.append((name, items.copy()))
    return pending


def _fallback_outputs(
    original: AnalysisContext, prefix: tuple[Detector, ...], warnings: set[str]
) -> Iterator[_Output]:
    # Bind the same refusal to the snapshot, retaining numeric working keys.
    refused = _EvidenceSources(original)
    refused.fallback_warnings = warnings
    refused.abandon()
    token = _sources.set(refused)
    try:
        yield from _outputs(original, prefix)
    finally:
        _sources.reset(token)


def _fallback_gate(
    original: AnalysisContext,
    prefix: tuple[Detector, ...],
    pending: list[_Output],
    warnings: set[str],
) -> list[Evidence]:
    return _gate_outputs(original, chain(_fallback_outputs(original, prefix, warnings), pending))


def _scoped_outputs(
    context: AnalysisContext, detectors: Iterable[Detector], sources: _EvidenceSources
) -> Iterator[_Output]:
    prefix = _replayable_prefix(detectors)
    if prefix is None:
        sources.abandon()
        yield from _outputs(context, detectors)
        return
    # Release partial outputs and the shared TCP view before any retry. A plugin
    # may change the original input containers, so preserve the prefix's view.
    original = replace(context, parameters=dict(context.parameters), flows=list(context.flows))
    sources.abort_on_limit = True
    try:
        builtins = list(_outputs(context, prefix))
    except _CaptureLimit:
        builtins = []
    finally:
        sources.abort_on_limit = False

    plugins = _outputs(context, islice(detectors, len(prefix), None))
    pending = [] if sources.overflow else _pending_plugins(plugins, sources)
    if sources.overflow:
        builtins.clear()
        yield from _fallback_outputs(original, prefix, sources.fallback_warnings)
    else:
        # Direct scorers may supply their rule budget only after detection.
        # Keep the bounded snapshot and plugin results, never the plugins.
        sources.replay = partial(
            _fallback_gate, original, prefix, pending, sources.fallback_warnings
        )
        yield from builtins
    yield from pending
    yield from plugins


def run_detectors(
    context: AnalysisContext, detectors: Iterable[Detector] = DEFAULT_DETECTORS
) -> list[Evidence]:
    sources = _active_sources(context)
    if not sources:
        # Cover the complete lazy iteration, not just construction of _outputs.
        with _detector_scope(context):
            return _gate_outputs(context, _outputs(context, detectors))
    gate = _gate_outputs(context, _scoped_outputs(context, detectors, sources))
    if sources.replay is not None:
        sources.gate = gate
        sources.gated_items = tuple(gate)
    return gate


def _gate_outputs(context: AnalysisContext, outputs: Iterator[_Output]) -> list[Evidence]:
    primary: list[Evidence] = []
    tcp_enrichment: list[Evidence] = []
    anomaly: list[Evidence] = []
    operational: list[Evidence] = []
    addresses = evidence_addresses(context)
    lanes = {
        "ml_population_anomaly": anomaly,
        "tcp_communication_attempt": operational,
        "tcp_session_quality": tcp_enrichment,
    }
    for name, produced in outputs:
        lane = lanes.get(name, primary)
        lane.extend(map(addresses.keyed, produced) if addresses else produced)

    supported_candidates = {evidence.candidate_ip for evidence in primary}
    tcp_enrichment = [
        evidence for evidence in tcp_enrichment if evidence.candidate_ip in supported_candidates
    ]

    # Safe default: population anomaly enriches candidates supported by another
    # detector. Standalone anomaly-only hunting must be enabled explicitly.
    if anomaly and not bool(context.parameters.get("ml_anomaly_allow_standalone", False)):
        anomaly = [
            evidence for evidence in anomaly if evidence.candidate_ip in supported_candidates
        ]
    return primary + tcp_enrichment + anomaly + operational
