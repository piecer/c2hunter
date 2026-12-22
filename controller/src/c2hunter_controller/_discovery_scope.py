"""Project saved observations for manual review, independently of rule admission."""

import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from ipaddress import ip_address, ip_network
from itertools import combinations
from typing import Any

from c2hunter_analysis import behavior_discovery as discovery
from c2hunter_analysis import c2_input
from c2hunter_analysis.domain import AllowlistEntry, AnalysisContext, Flow
from c2hunter_analysis.domain_suffix import valid_domain_suffix
from c2hunter_analysis.policy_trace import peer_key
from c2hunter_analysis.protocol_observations import (
    Observation,
    record_observation,
    summarize_records,
)
from c2hunter_analysis.traffic_suppression import outbound_control_flood_flow_ids

from . import ai_analysis as shadow
from . import ai_job_investigation_behavior as measurements
from . import (
    capture_limits,
    capture_snapshot,
    flow_review,
    historical_read,
    historical_source,
    observation_publication,
    policy_publication,
    reanalysis_selection,
    reanalysis_service,
)
from . import historical_baseline as history
from ._capture_time import instant, submicrosecond_ns, within_window
from .api_errors import ApiError
from .capture_census import _sequence_limit
from .capture_ingress import _timestamp
from .flow_batch_delivery import _uuid
from .live_capture_policy import capture_participant_sensor_ids
from .live_capture_scope import CaptureScope
from .schemas import CaptureParameters, ReanalysisRequest

WARNING_CODES = frozenset(
    {
        "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
        "CAPTURE_CLOCK_UNCERTAINTY",
        "CAPTURE_CLOCK_UNOBSERVED",
        "CAPTURE_COMPLETENESS_UNVERIFIED",
        "COMMON_SERVICES_EXCLUDED",
        "INSUFFICIENT_DISTINCT_TIMESTAMPS",
        "INSUFFICIENT_FEATURE_COHORT",
        "INSUFFICIENT_SERVICE_COHORT",
        "INSUFFICIENT_STREAM_SAMPLES",
        "MULTISTREAM_BEST_ONLY",
        "PCAP_ORIGINAL_UNAVAILABLE",
        "PRODUCER_COMPLETENESS_UNKNOWN",
        "SOURCE_PARTIAL",
        "SUPPRESSED_CONTROL_OR_RETRY_ROWS",
        "TRUSTED_PEERS_EXCLUDED",
    }
)
_INFRASTRUCTURE = (
    "trusted_dns_servers",
    "trusted_ntp_servers",
    "public_dns_ntp_servers",
    "trusted_infrastructure_ips",
)
_CERT_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_PAYLOAD_MEASUREMENTS = {"payload_entropy": 8, "payload_printable_ratio": 1}


class _Limit(ValueError):
    pass


type _ReviewRows = tuple[list[Flow], set[str], dict[int, int]]
type _Row = tuple[str, datetime, str | None, str | None]
type _Occurrence = _Row | tuple[str, datetime, str | None, str | None, int]


@dataclass(frozen=True, slots=True)
class ReviewScope:
    rules: tuple[tuple[str, int], ...]
    behavior: tuple[tuple[str, int, bool], ...]
    observations: tuple[_Occurrence, ...]
    warnings: tuple[str, ...]
    excluded: int


def review_scope(acquired: historical_read._Acquired) -> ReviewScope:
    """Only static error codes may cross the saved-data boundary."""
    try:
        return _project(acquired)
    except _Limit:
        raise ValueError("REVIEW_LIMIT") from None
    except ValueError as exc:
        if exc.args in (
            ("BASELINE_SOURCE_LIMIT",),
            ("C2 observation budget exceeded",),
            ("C2 observation count budget exceeded",),
        ):
            raise ValueError("REVIEW_LIMIT") from None
        raise ValueError("REVIEW_SOURCE") from None
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError):
        raise ValueError("REVIEW_SOURCE") from None


def _candidates(acquired: historical_read._Acquired) -> list[dict[str, Any]]:
    rows = []
    previous = -1
    selected = acquired.metadata[0]["candidate_selection"]["selected_count"]
    for position, row in acquired.candidates:
        if type(position) is not int or not previous < position < selected:
            raise ValueError
        if type(row.get("excluded", False)) is not bool:
            raise ValueError
        previous = position
        rows.append(row)
    return rows


def _validate_payload_measurements(flow: Flow) -> None:
    for name, maximum in _PAYLOAD_MEASUREMENTS.items():
        value = getattr(flow, name)
        if value is not None and (type(value) not in (int, float) or not 0 <= value <= maximum):
            raise ValueError


def _validate_flow(flow: Flow) -> None:
    if not discovery._valid_row(flow) or not flow.protocol.isascii():
        raise ValueError
    if flow.direction not in {"UNKNOWN", "BIDIRECTIONAL", "INBOUND", "OUTBOUND"}:
        raise ValueError
    if any(type(getattr(flow, name)) is not bool for name in measurements.BOOLS):
        raise ValueError
    if any(type(getattr(flow, name)) is not int for name in measurements.COUNTERS):
        raise ValueError
    labels = (*measurements.PAYLOADS, "domain", "tls_fingerprint", "certificate_fingerprint")
    for name in labels:
        value = getattr(flow, name)
        if value is not None and type(value) is not str:
            raise ValueError
    if flow.payload_length is not None:
        history._integer(flow.payload_length)
    _validate_payload_measurements(flow)
    measurements._validate_tcp_counters(flow)
    measurements._validate_syn_observations(flow)


class _NoCertPacket(discovery.ShadowFlow):
    __slots__ = ()


class _NoCertAggregate(discovery.AggregateShadowFlow):
    __slots__ = ()


class _NoPayloadPacket(discovery.ShadowFlow):
    __slots__ = ()


class _NoPayloadAggregate(discovery.AggregateShadowFlow):
    __slots__ = ()


def _payload_facts(flow: Flow, record: dict[str, Any]) -> tuple[Observation | None, bool]:
    # Normalization drops the transport counter. Check it on the same raw
    # occurrence, including rows that will not survive the scope filter.
    count = record.get("transport_payload_packet_count")
    if count is not None:
        history._integer(count, maximum=flow.packet_count)
    tag = record_observation(record) if isinstance(flow, c2_input.ObservedFlow) else None
    return tag, count == 0 or (tag is not None and tag.payload_packets == 0)


def _working_row(flow: Flow, tag: Observation | None, no_payload: bool) -> Flow:
    aggregate = tag is not None and tag.kind == "AGGREGATE"
    # Keep contrary evidence without erasing the labels needed for exclusions.
    factory: type[Flow]
    if no_payload and (flow.domain is not None or flow.certificate_fingerprint is not None):
        factory = _NoPayloadAggregate if aggregate else _NoPayloadPacket
    elif tag is not None and flow.certificate_fingerprint and tag.parser != "INCOMPLETE":
        # Only TLS hellos, not Certificate, are recognized first-payload headers.
        factory = _NoCertAggregate if aggregate else _NoCertPacket
    elif aggregate:
        factory = discovery.AggregateShadowFlow
    else:
        return flow
    return factory(**{k: v for k, v in vars(flow).items() if k != "c2_observation"})


@dataclass(slots=True)
class _ControlCut:
    """Retained row exceptions and at most one verified boundary witness."""

    row: Flow | None = None
    covered: bool = False
    confirmed: set[int] = field(default_factory=set)
    protected: set[int] = field(default_factory=set)

    def suppressed(self, context: AnalysisContext) -> set[int]:
        row = self.row
        if row is None or not self.covered:
            return set()
        rows = discovery._peer_rows(context, multistream=True).get(row.destination_ip, [])
        if not any(other is row for other in rows):
            return set()
        # Only the flood policy sees this copy. Encode the proven control total
        # in one slot; the prefix's actual flag mix is unknown. Never use this
        # copy for retries or ranking, or count discarded packets.
        witness = replace(row, tcp_flags={"rst": row.packet_count})
        suppressed = outbound_control_flood_flow_ids(
            context, (witness if other is row else other for other in rows)
        )
        if id(witness) not in suppressed:
            return set()
        # The normal gate has already run. Newly suppress a sibling only on
        # its own proof, not on the loss of its transport counter in Flow.
        return ((suppressed & self.confirmed) | {id(row)}) - self.protected


def _control_counts(original: dict[str, Any]) -> dict[str, int] | None:
    if original.get("tcp_flags_observed") is not True:
        return None
    packets = original["packet_count"]
    counts = {
        name: original[f"tcp_{name}_count"]
        for name in ("syn", "rst", "ack")
        if f"tcp_{name}_count" in original
    }
    for key, value in (original.get("tcp_flags") or {}).items():
        name = key.strip().lower()
        if name not in {"syn", "fin", "rst", "ack", "psh", "urg", "ece", "cwr"}:
            continue
        if type(value) is not int or value > packets or counts.setdefault(name, value) != value:
            return None
    if counts.get("ack") != 0:
        return None
    return counts


def _control_coverage(original: dict[str, Any]) -> bool:
    counts = _control_counts(original)
    if counts is None:
        return False
    packets: int = original["packet_count"]
    syn_only: int = original.get("tcp_syn_only_count", 0)
    if len(original.get("tcp_syn_only_observations") or ()) > syn_only:
        return False  # Even a truncated sample cannot exceed the observed total.
    if any(counts.get(name) == packets for name in ("syn", "fin", "rst")):
        return True
    # Unlike generic flag counts, the observed SYN-only combination excludes
    # RST (but not FIN). The raw TCP relations were checked before clipping.
    return syn_only + counts.get("rst", 0) == packets


def _confirmed_control(record: dict[str, Any], no_payload: bool) -> bool:
    # The quota projection also clears the original two-way indicator.
    if (
        not no_payload
        or record.get("bidirectional")
        or record["direction"] in {"BIDIRECTIONAL", "INBOUND"}
    ):
        return False
    evidence = (
        *measurements.PAYLOADS,
        *_PAYLOAD_MEASUREMENTS,
        "payload_length",
        "transport_payload_length",
        "payload_sample_hex",
    )
    if any(record.get(name) for name in evidence):
        return False
    return _control_coverage(record)


def _control_boundary(
    cut: _ControlCut | None, raw: list[dict[str, Any]], retained: list[dict[str, Any]]
) -> None:
    if cut is None:
        return
    # The quota replay creates fresh occurrences, even for unmodified rows.
    # Never carry raw object IDs (including those of discarded rows) across.
    cut.protected.clear()
    # Only a verified local cut has this preimage. A whole-row boundary has
    # lost no fields; the ordinary policy already sees all retained facts.
    original = raw[len(retained) - 1]
    if retained[-1]["packet_count"] >= original["packet_count"]:
        return
    # The raw population passed _payload_facts before the cut. Only a zero
    # for the whole row proves absence in an arbitrary retained prefix.
    empty = original.get("transport_payload_packet_count") == 0
    if not empty and "c2_observation" in original:
        empty = record_observation(original).payload_packets == 0
    cut.covered = _confirmed_control(original, empty)


def _packet_payload(record: dict[str, Any]) -> bool:
    length = record.get("transport_payload_length")
    sample = record.get("payload_sample_hex")
    return bool(
        (type(length) is int and length > 0)
        or (type(sample) is str and re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,256}", sample))
    )


def _extra_payload(record: dict[str, Any], tag: Observation | None) -> bool:
    # The shared gate checks lengths and hashes, not the validated measurements.
    # None of these witnesses changes the separate zero-count label veto.
    return bool(
        record.get("transport_payload_packet_count")
        or (tag is not None and tag.payload_packets)
        or any(record.get(name) for name in _PAYLOAD_MEASUREMENTS)
        or _packet_payload(record)
    )


def _bind_control_evidence(
    cut: _ControlCut | None,
    record: dict[str, Any],
    final: bool,
    row: Flow,
    no_payload: bool,
    tag: Observation | None,
) -> None:
    if cut is None:
        return
    # The shared gate already protects positive flag-map ACKs, but gives the
    # map precedence even when its zero contradicts a positive typed count.
    if row.tcp_ack_count > 0 or _extra_payload(record, tag):
        cut.protected.add(id(row))
    if not cut.covered:
        return
    if final:
        cut.row = row
    elif _confirmed_control(record, no_payload):
        cut.confirmed.add(id(row))


def _external_rows(
    records: list[dict[str, Any]],
    cidrs: tuple[str, ...],
    *,
    cut: _ControlCut | None = None,
) -> _ReviewRows:
    flows = c2_input.normalize_flows(records, require_timestamp=True, service_v1=True)
    networks = tuple(ip_network(value, strict=False) for value in cidrs)
    external: list[Flow] = []
    tails: dict[int, int] = {}
    streams: dict[str, set[tuple[str, str, str, int | None]]] = {}
    total = 0
    for flow, record in zip(flows, records, strict=True):
        _validate_flow(flow)
        tag, no_payload = _payload_facts(flow, record)
        source = ip_address(flow.source_ip)
        destination = ip_address(flow.destination_ip)
        outbound = any(source in network for network in networks)
        inbound = any(destination in network for network in networks)
        if outbound == inbound:
            continue
        if flow.direction == ("INBOUND" if outbound else "OUTBOUND"):
            raise ValueError
        peer = flow.destination_ip if outbound else flow.source_ip
        host = flow.source_ip if outbound else flow.destination_ip
        port = flow.destination_port if outbound else flow.source_port
        keys = streams.setdefault(peer, set())
        key = host, flow.sensor_id, flow.protocol.upper(), port
        if key not in keys:
            keys.add(key)
            total += 1
            if (
                len(streams) > discovery.MAX_PEERS
                or len(keys) > discovery.MAX_STREAMS_PER_PEER
                or total > discovery.MAX_JOB_STREAMS
            ):
                raise _Limit
        # Bind only after the last possible IPv6 row copy. Equal rows can have
        # distinct tails; discovery sorts and filters these same objects.
        row = discovery._numeric_row(_working_row(flow, tag, no_payload))
        _bind_control_evidence(cut, record, record is records[-1], row, no_payload, tag)
        external.append(row)
        tails[id(row)] = submicrosecond_ns(record["timestamp"])
    return external, set(streams), tails


def _check_collections(job: dict[str, Any]) -> None:
    values = [job["allowlist"], job["internal_networks"], job["sensor_ids"]]
    values.extend(job["analysis"].get(name, []) for name in _INFRASTRUCTURE)
    if any(type(items) is not list for items in values):
        raise ValueError
    if any(len(items) > discovery.MAX_CONTEXT_ITEMS for items in values):
        raise _Limit
    if not job["sensor_ids"] or not job["internal_networks"]:
        raise ValueError
    if any(type(v) is not str for items in values[1:] for v in items):
        raise ValueError


def _preflight(acquired: historical_read._Acquired) -> None:
    job = acquired.metadata[0]
    if job["status"] != "COMPLETED" or job["analysis"]["module"] != "c2":
        raise ValueError
    policy_publication.require_policy_pin(job)
    if job["source_type"] not in {"SENSOR_CAPTURE", "PCAP_UPLOAD"}:
        raise ValueError
    if len(acquired.metadata) > 16 or len(acquired.candidates) > discovery.MAX_PEERS:
        raise _Limit
    _check_collections(job)
    raw = dict(job, flow_records=acquired.flows)
    if shadow._service_input_warning(raw) is not None:
        raise _Limit
    measurements._validate_suppression(job["analysis"])
    shadow._check_shadow_observations(raw)
    version = observation_publication.VERSION
    if job.get("c2_observation_version", version) != version:
        raise ValueError
    for record in acquired.flows:
        historical_source._strict_syn(record.get("tcp_syn_only_observations"))


def _check_legacy_scores(job: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    # Legacy edits overwrite (and may clamp) the only saved score. Even a
    # non-score edit leaves the same marker; only service-v1 has a bound trace.
    if job["analysis"].get("c2_policy_version", "legacy") == "legacy" and any(
        row["candidate_kind"] == "C2" and not row.get("excluded") and "updated_at" in row
        for row in rows
    ):
        raise ValueError


def _publication_job(job: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    if job["analysis"].get("c2_policy_version", "legacy") != "legacy":
        return job
    suppressed = 0
    for row in rows:
        if "suppressed_by_allowlist_id" not in row and "suppressed_at" not in row:
            continue
        if not row.get("excluded"):
            raise ValueError
        _uuid(row["suppressed_by_allowlist_id"])
        history._utc(row["suppressed_at"])
        suppressed += 1
    if not suppressed:
        return job
    excluded = [row for row in rows if row.get("excluded")]
    for row in excluded:
        history._utc(row["updated_at"])
        if type(row["exclude_reason"]) is not str or not row["exclude_reason"]:
            raise ValueError
    # Only allowlisting recounts. Later manual exclusions may still be counted;
    # their last edit time does not establish when exclusion first happened.
    history._integer(
        job["candidate_count"], minimum=len(rows) - len(excluded), maximum=len(rows) - suppressed
    )
    # Validate all retained rows against the original selection, not the
    # retrospective display count. Never rewrite the acquired source.
    return dict(job, candidate_count=len(rows))


def _selection(acquired: historical_read._Acquired) -> tuple[tuple[tuple[str, int], ...], set[str]]:
    job = acquired.metadata[0]
    rows = _candidates(acquired)
    winners, peers = policy_publication._saved_selection(_publication_job(job, rows), rows)
    _check_legacy_scores(job, rows)
    if peers is None and job["candidate_selection"]["truncated"]:
        # Without the trace, omitted communication-status identities are unknown.
        raise ValueError
    retained = {peer_key(row["candidate_ip"]) for row in rows if not row.get("excluded", False)}
    blocked = {peer_key(ip) for ip, _, _ in winners} - retained
    blocked.update(peer_key(ip) for ip, kind, _ in winners if kind == "COMMUNICATION_STATUS")
    if peers is not None:
        blocked.update(
            peer_key(ip)
            for ip, fact in peers.items()
            if fact is not None and fact["kind"] == "COMMUNICATION_STATUS"
        )
    # The shadow selector breaks score ties by the original saved spelling.
    rules = tuple((ip, score) for ip, kind, score in winners if kind == "C2")
    return rules, blocked


def _entry(row: dict[str, Any]) -> AllowlistEntry:
    # from_mapping intentionally treats malformed expiry as inactive. That is
    # not evidence of permission to review a saved observation.
    kind, value = row["type"].upper(), row["value"]
    if type(value) is not str or not value.strip() or type(row.get("enabled", True)) is not bool:
        raise ValueError
    if row.get("expires_at") is not None:
        historical_source._utc(row["expires_at"])
    if kind in {"IP", "TRUSTED_DNS", "TRUSTED_NTP"}:
        ip_address(value)
    elif kind == "CIDR":
        ip_network(value, strict=False)
    elif kind == "DOMAIN_SUFFIX":
        if not valid_domain_suffix(value):
            raise ValueError
    elif kind not in {"TLS_FINGERPRINT", "CERT_FINGERPRINT"}:
        raise ValueError
    return AllowlistEntry.from_mapping(row)


def _check_counts(job: dict[str, Any], records: list[dict[str, Any]]) -> None:
    if type(job["flow_count"]) is not int or type(job["packet_count"]) is not int:
        raise ValueError
    packets = sum(r["packet_count"] for r in records)
    if len(records) != job["flow_count"] or packets != job["packet_count"]:
        raise ValueError


def _quota(job: dict[str, Any]) -> tuple[int | None, int | None]:
    cap = job["capture"].get("max_packets")
    if cap is not None:
        cap = history._integer(cap, minimum=1)
    if "capture_limit" not in job:
        return cap, None
    cut = job["capture_limit"]
    fields = {"configured_max_packets", "observed_packets", "retained_packets", "discarded_packets"}
    if type(cut) is not dict or cut.keys() != fields:
        raise ValueError
    for value in cut.values():
        history._integer(value, minimum=1)
    if cap is None or cut["configured_max_packets"] != cap or cut["retained_packets"] != cap:
        raise ValueError
    if cut["observed_packets"] != cap + cut["discarded_packets"]:
        raise ValueError
    return cap, cut["observed_packets"]


def _inline(job: dict[str, Any]) -> bool:
    return (
        "processing" not in job
        and "capture_delivery" not in job
        and job["source_type"] == "SENSOR_CAPTURE"
        and job["mode"] in {"HISTORICAL", "LIVE", "REANALYSIS"}
    )


def _check_publication(job: dict[str, Any], flows: int, packets: int) -> None:
    # Selection counts describe the saved parts. A worker stores the cut;
    # inline jobs can store all parts and publish only their capped prefix.
    published = history._integer(job["flow_count"], minimum=1)
    retained = history._integer(job["packet_count"], minimum=published)
    cap, observed = _quota(job)
    if cap is None or packets <= cap:
        if (published, retained) != (flows, packets):
            raise ValueError
        return
    if observed != packets or retained != cap or not _inline(job):
        raise ValueError
    # Every removed row costs at least one discarded packet. A cut inside
    # the final row need not remove a whole row at all.
    if not published <= flows <= published + packets - retained:
        raise ValueError


def _selection_quota(
    ancestors: list[dict[str, Any]], selection: dict[str, Any]
) -> tuple[int | None, int | None]:
    source = ancestors[0]
    cap, observed = _quota(source)
    if (
        source["dataset_id"] != selection["source_dataset_id"]
        or source["id"] != selection["source_job_id"]
        or source["status"] not in {"COMPLETED", "PARTIALLY_COMPLETED"}
        or (observed is not None and source["packet_count"] != cap)
        or (cap is not None and source["packet_count"] > cap)
    ):
        raise ValueError
    for node in ancestors:
        if node["dataset_id"] != source["dataset_id"]:
            break  # _quality already verified the sole permitted refresh edge.
        if "traffic_selection" in node or node["analysis"]["module"] != "c2":
            raise ValueError
        _same_snapshot(node, source)
        _check_publication(node, selection["source_flow_count"], selection["source_packet_count"])
    return cap, observed


def _selected_packets(
    node: dict[str, Any], source: dict[str, Any], selection: dict[str, Any]
) -> int:
    # Ancestor parts aren't acquired. Check their strict saved metadata and
    # conservation, not a fabricated set of raw rows or a new storage read.
    raw = node["traffic_selection"]
    saved = reanalysis_selection.SavedTrafficSelection.model_validate(raw)
    identity = ("source_job_id", "source_dataset_id", "source_flow_count", "source_packet_count")
    if (
        saved.model_dump(mode="json", exclude_none=True) != raw
        or any(raw[k] != selection[k] for k in identity)
        or node["mode"] != "REANALYSIS"
        or node["analysis"]["module"] != "c2"
        or node["status"] not in {"COMPLETED", "PARTIALLY_COMPLETED"}
        or node["internal_networks"] != source["internal_networks"]
    ):
        raise ValueError
    _check_selection_counts(node, source, saved)
    return saved.selected_packet_count


def _check_selection_counts(
    node: dict[str, Any], source: dict[str, Any], saved: reanalysis_selection.SavedTrafficSelection
) -> None:
    omitted = saved.source_flow_count - saved.selected_flow_count
    lost = saved.source_packet_count - saved.selected_packet_count
    if not 0 <= omitted <= lost or saved.selected_packet_count < saved.selected_flow_count:
        raise ValueError
    if not omitted and (lost or node["flow_count"] != source["flow_count"]):
        raise ValueError
    if omitted and not (saved.include_filters or saved.exclude_filters):
        raise ValueError
    _check_publication(node, saved.selected_flow_count, saved.selected_packet_count)


def _check_filter(acquired: historical_read._Acquired, selection: dict[str, Any]) -> None:
    includes, excludes = flow_review.compile_packet_filter_groups(
        selection["include_filters"], selection["exclude_filters"]
    )
    if not includes and not excludes:
        return
    for row in acquired.flows:
        if not flow_review.matches_compiled_packet_groups(
            row,
            internal_networks=acquired.metadata[0]["internal_networks"],
            include_filters=includes,
            exclude_filters=excludes,
        ):
            raise ValueError


def _check_subset(acquired: historical_read._Acquired) -> None:
    metadata = acquired.metadata
    try:
        selection = reanalysis_selection.saved_selection(
            dict(metadata[0], flow_records=acquired.flows)
        )
    except ApiError:
        raise ValueError from None
    # A replacement always selects from the same unselected source, while
    # coverage propagates from the immediate parent, not that source.
    index = next((i for i, node in enumerate(metadata) if "traffic_selection" not in node), None)
    if selection is None or index is None:
        raise ValueError
    cap, observed = _selection_quota(metadata[index:], selection)
    source = parent = metadata[index]
    for node in reversed(metadata[:index]):
        packets = _selected_packets(node, source, selection)
        if cap is not None and packets > cap:
            observed = packets  # Only a local cut replaces inherited loss.
        if node["parent_job_id"] != parent["id"] or _quota(node) != (cap, observed):
            raise ValueError
        parent = node
    _check_filter(acquired, selection)


def _retained(acquired: historical_read._Acquired) -> list[dict[str, Any]]:
    job, records = acquired.metadata[0], acquired.flows
    cap, observed = _quota(job)
    if "traffic_selection" in job:
        _check_subset(acquired)
    elif any("traffic_selection" in node for node in acquired.metadata[1:]):
        raise ValueError  # Even an explicit reset keeps its selection metadata.
    elif observed is not None:
        if history._integer(job["packet_count"]) != cap:
            raise ValueError
        # An ordinary inline copy cannot acquire a different cut on its own.
        if len(acquired.metadata) > 1 and _inline(job):
            _same_snapshot(acquired.metadata[1], job)
    packets = sum(r["packet_count"] for r in records)
    if cap is None or packets <= cap:
        return records  # Already cut, uncapped, or only inherited loss.
    # Inline completion can publish counts and summaries over a cut without
    # replacing the original parts. Never infer a cut from a count mismatch.
    if packets != observed or not _inline(job):
        raise ValueError
    limited, summary = capture_limits.limit_flow_records(records, cap)
    if job["capture_limit"] != summary:
        raise ValueError
    return limited


def _review_rows(
    acquired: historical_read._Acquired, cidrs: tuple[str, ...], *, cut: _ControlCut | None = None
) -> _ReviewRows:
    job, raw = acquired.metadata[0], acquired.flows
    # Charge and validate the entire raw population, including discarded rows.
    attached = summarize_records(raw)
    if attached is not None and "c2_observation_version" not in job:
        raise ValueError
    external = _external_rows(raw, cidrs, cut=cut)
    records = _retained(acquired)
    _check_counts(job, records)
    if "revision" in job.get("capture_delivery", {}):
        _frozen_parts(job, records)
    if records is not raw:
        del external
        attached = summarize_records(records)
        _control_boundary(cut, raw, records)
        external = _external_rows(records, cidrs, cut=cut)
    # Both exact-typed summaries bind the published population before filters.
    published = observation_publication.admit_observations(job, result=job)
    if published.get("c2_observations") != attached:
        raise ValueError
    return external


def _context(
    acquired: historical_read._Acquired,
    *,
    cut: _ControlCut | None = None,
) -> tuple[AnalysisContext, set[str], dict[int, int]]:
    job = acquired.metadata[0]
    cidrs = tuple(job["internal_networks"])
    external, universe, tails = _review_rows(acquired, cidrs, cut=cut)
    context = c2_input.build_context(
        dataset_id=job["dataset_id"],
        start=datetime.fromisoformat(job["start_time"]),
        end=datetime.fromisoformat(job["end_time"]),
        flows=external,
        selected_sensors=tuple(job["sensor_ids"]),
        internal_cidrs=cidrs,
        parameters=job["analysis"],
        allowlist=[_entry(row) for row in job["allowlist"]],
        now=datetime.fromisoformat(job["created_at"]),
    )
    if len(context.parameters) > discovery.MAX_CONTEXT_ITEMS:
        raise _Limit
    return context, universe, tails


def _authorized(
    job: dict[str, Any], context: AnalysisContext, blocked: set[str], protected: set[int]
) -> discovery.BehaviorScope:
    policy = shadow._saved_exclusions(job)
    # Use the same identity as the IOC matcher, only for active SHA-256
    # certificate exceptions. Custom labels and TLS fingerprints stay literal.
    certs = {value.lower() for value in policy.observations.certs if _CERT_SHA256.fullmatch(value)}

    def exclude_row(flow: Flow) -> bool:
        if flow.source_ip in blocked or flow.destination_ip in blocked or policy.excludes_row(flow):
            return True
        value = flow.certificate_fingerprint
        return (
            value is not None
            and _CERT_SHA256.fullmatch(value) is not None
            and value.lower() in certs
        )

    trusted = {
        peer_key(ip)
        for parameters in (job["analysis"], context.parameters)
        for name in _INFRASTRUCTURE
        for ip in parameters.get(name, ())
    }
    scope = discovery.prepare_behavior_scope(
        context,
        multistream=True,
        _review_protected=frozenset(protected),
        exclude_peer=lambda ip: ip in trusted or policy.excludes_peer(ip),
        # Exclude operational/removed identities from both the grouped rows and
        # the retained context without relabeling them as trusted infrastructure.
        exclude_row=exclude_row,
    )
    if isinstance(scope, discovery.BehaviorDiscoveryResult):
        raise ValueError("REVIEW_SOURCE")
    return scope


def _apply_cut(scope: discovery.BehaviorScope, suppressed: set[int]) -> discovery.BehaviorScope:
    # Suppression is additive: a longer span in the second policy evaluation
    # must not undo any of the original suppressions or exceptions.
    if not suppressed:
        return scope
    grouped = {
        peer: [row for row in rows if id(row) not in suppressed]
        for peer, rows in scope.grouped.items()
    }
    retained = [row for rows in grouped.values() for row in rows]
    return replace(
        scope,
        grouped=grouped,
        context=replace(scope.context, flows=retained),
        warnings=scope.warnings | {"SUPPRESSED_CONTROL_OR_RETRY_ROWS"},
    )


def _occurrence(peer: str, flow: Flow, pcap: bool, tail: int) -> _Occurrence:
    row = (peer, flow.timestamp, None, None) if pcap else _observation(peer, flow)
    return (*row, tail) if tail else row


def _observation(peer: str, flow: Flow) -> _Row:
    # DNS questions (including a local resolver's answer) describe another
    # endpoint. Do not infer name ownership from an address or a reverse flow.
    direct = (
        not flow.bidirectional
        and not isinstance(flow, _NoPayloadPacket | _NoPayloadAggregate)
        and flow.protocol.upper() == "TCP"
        and flow.source_port not in {None, 0, 53, 123}
        and flow.destination_port not in {None, 0, 53, 123}
    )
    named = direct and flow.direction == "OUTBOUND" and flow.destination_ip == peer
    cert = _presented_certificate(peer, flow, direct)
    return peer, flow.timestamp, flow.domain if named else None, cert


def _presented_certificate(peer: str, flow: Flow, direct: bool) -> str | None:
    # The sensor parses a recognized destination service before the source.
    # TLS.CertificateSHA256 belongs to the sender, never the hello or recipient.
    presenter = (
        direct
        and flow.direction == "INBOUND"
        and flow.source_ip == peer
        and not flow.tls_fingerprint
        and not isinstance(flow, _NoCertPacket | _NoCertAggregate)
        and flow.destination_port not in {80, 8000, 8080}
        and (flow.source_port in {443, 8443} or flow.destination_port in {443, 8443})
    )
    cert = flow.certificate_fingerprint if presenter else None
    if not isinstance(cert, str) or not _CERT_SHA256.fullmatch(cert):
        return None
    return cert


def _refresh_binding(parent: dict[str, Any], child: dict[str, Any]) -> None:
    # An ordinary reanalysis also has a digest. Require the producer's exact
    # refresh intent, including this parent, child key and any changed policy.
    binding = child["reanalysis_request_binding"]
    if type(binding) is not str or not re.fullmatch(r"[0-9a-f]{64}", binding):
        raise ValueError
    fields: tuple[str, ...] = (
        "c2_policy_version",
        "target_ip",
        "minimum_candidate_score",
        "minimum_distinct_clients",
        "max_candidates",
        "single_host_detection_enabled",
        "detector_weights",
    )
    # AnalysisParameters.omit_legacy_defaults drops exactly these two values.
    omitted = {"c2_policy_version": "legacy", "target_ip": None}
    policy = {**omitted, **child["analysis"]}
    prior = {**omitted, **parent["analysis"]}
    if policy["c2_policy_version"] == "service-v1":
        fields += ("command_correlation_window_seconds",)
    changes = {k: policy[k] for k in fields if policy[k] != prior[k]}
    # Explicitly restating an inherited value leaves no field-set marker.
    # There are at most eight such options, all with known saved values.
    same = [k for k in fields if k not in changes]
    for size in range(len(same) + 1):
        for explicit in combinations(same, size):
            payload = ReanalysisRequest.model_validate(
                {
                    "idempotency_key": child["idempotency_key"],
                    "refresh_live_delivery": True,
                    **changes,
                    **{k: policy[k] for k in explicit},
                }
            )
            if reanalysis_service._identity(parent["id"], payload).reanalysis_binding == binding:
                return
    raise ValueError


def _delivery(job: dict[str, Any]) -> dict[str, Any]:
    delivery = history._mapping(job["capture_delivery"])
    if (
        delivery["version"] != "capture-delivery-v1"
        or delivery["scope"] != "FLOW_DATASET"
        or delivery["dataset_id"] != _uuid(job["dataset_id"])
        or delivery["status"] not in {"COMPLETE", "UNCONFIRMED", "PARTIAL"}
        or type(delivery["timed_out"]) is not bool
        or (delivery["timed_out"] and delivery["status"] == "COMPLETE")
    ):
        raise ValueError
    history._integer(delivery["revision"], minimum=1)
    sensors = history._array(delivery["sensors"])
    if [s["sensor_id"] for s in sensors] != sorted(capture_participant_sensor_ids(job)):
        raise ValueError
    return delivery


def _check_census(stream: dict[str, Any]) -> None:
    observed = history._integer(stream["observed_slots"])
    verified = history._integer(stream["verified_slots"])
    reserved = history._integer(stream["reserved_slots"])
    total = history._integer(stream["verified_records"])
    excluded = history._integer(stream["excluded_records"])
    unavailable = history._integer(stream["unavailable_records"])
    final = stream["final_sequence"]
    if (
        observed != verified + reserved
        or observed > _sequence_limit(final)
        or not verified <= total <= 100_000 * verified
        or excluded + unavailable > total
        or type(stream["conflict"]) is not bool
        or stream["declared_range_verified"] is not (not stream["conflict"] and verified == final)
    ):
        raise ValueError
    missing = None if final is None else final - observed
    reported = stream["missing_sequences"]
    if missing != reported or type(missing) is not type(reported):
        raise ValueError
    if missing:
        history._integer(stream["first_missing_sequence"], minimum=1, maximum=observed + 1)
    elif stream["first_missing_sequence"] is not None:
        raise ValueError


def _check_stream(stream: dict[str, Any], start: datetime, end: datetime) -> None:
    _uuid(stream["boot_id"])
    _uuid(stream["stream_epoch"])
    history._integer(stream["config_version"], minimum=1)
    if type(stream["interface"]) is not str or not 1 <= len(stream["interface"]) <= 15:
        raise ValueError
    opened = _timestamp(stream["started_at"])
    closed = stream["ended_at"]
    losses = [stream[k] for k in capture_snapshot.LOSSES]
    if closed is None:
        if stream["stop_reason"] is not None or any(v is not None for v in losses):
            raise ValueError
    else:
        if stream["final_sequence"] is None or instant(_timestamp(closed)) < instant(opened):
            raise ValueError
        reasons = {"END_TIME", "MAX_PACKETS", "MAX_BYTES", "CANCELLED", "ERROR"}
        if stream["stop_reason"] not in reasons:
            raise ValueError
        for value in losses:
            if value is not None:
                history._integer(value)
    _check_census(stream)
    if stream["status"] != capture_snapshot._stream_status(stream, start, end):
        raise ValueError


def _check_sensor(sensor: dict[str, Any], streams: list[dict[str, Any]]) -> None:
    missing = history._array(sensor["missing_interfaces"])
    interfaces = {stream["interface"] for stream in streams}
    if (
        type(sensor["legacy_overlap"]) is not bool
        or missing != sorted(set(missing))
        or not interfaces.isdisjoint(missing)
    ):
        raise ValueError
    statuses = [stream["status"] for stream in streams]
    if missing:
        statuses.append("UNCONFIRMED")
    if len(interfaces) != len(streams):
        statuses.append("PARTIAL")
    # Assignment changes can also make an otherwise settled sensor partial.
    if sensor["status"] not in {"PARTIAL", capture_snapshot._combine(statuses)}:
        raise ValueError
    if streams:
        total = sum(stream["verified_records"] for stream in streams)
        if history._integer(sensor["verified_records"]) != total:
            raise ValueError
    elif sensor["verified_records"] is not None:
        raise ValueError


def _delivery_rows(job: dict[str, Any], exact: int, legacy: bool) -> None:
    count = history._integer(job["flow_count"])
    packets = history._integer(job["packet_count"], minimum=count)
    cap, observed = _quota(job)
    if cap is not None and packets > cap:
        raise ValueError
    if observed is not None and packets != cap:
        raise ValueError
    # A cut can discard at most one whole row per discarded packet. Legacy
    # sensors have no stream count, but cannot erase verified contributions.
    if exact > count + (observed or packets) - packets or (not legacy and count > exact):
        raise ValueError


def _available_records(streams: list[dict[str, Any]]) -> int:
    return sum(
        s["verified_records"] - s["excluded_records"] - s["unavailable_records"] for s in streams
    )


def _streams(
    job: dict[str, Any], delivery: dict[str, Any]
) -> dict[str, tuple[str, dict[str, Any]]]:
    start = history._utc(job["start_time"])
    end = history._utc(job["end_time"])
    result = {}
    exact = 0
    legacy = False
    for sensor in delivery["sensors"]:
        streams = history._array(sensor["streams"])
        for stream in streams:
            _check_stream(stream, start, end)
            epoch = stream["stream_epoch"]
            if epoch in result:
                raise ValueError
            result[epoch] = sensor["sensor_id"], stream
        _check_sensor(sensor, streams)
        exact += _available_records(streams)
        legacy |= not streams and not sensor["missing_interfaces"]
    if delivery["status"] != capture_snapshot._combine([s["status"] for s in delivery["sensors"]]):
        raise ValueError
    _delivery_rows(job, exact, legacy)
    return result


def _late_records(prior: dict[str, Any], stream: dict[str, Any]) -> int:
    fixed: tuple[str, ...] = ("boot_id", "interface", "config_version", "started_at")
    if prior["final_sequence"] is not None:
        fixed += ("final_sequence", "ended_at", "stop_reason", *capture_snapshot.LOSSES)
    slots = stream["verified_slots"] - prior["verified_slots"]
    records: int = stream["verified_records"] - prior["verified_records"]
    if (
        any(stream[k] != prior[k] for k in fixed)
        or stream["unavailable_records"]
        or stream["observed_slots"] < prior["observed_slots"]
        or stream["excluded_records"] < prior["excluded_records"]
        or (prior["conflict"] and not stream["conflict"])
        or slots < 0
        or not slots <= records <= 100_000 * slots
    ):
        raise ValueError
    return records


def _verify_growth(parent: dict[str, Any], child: dict[str, Any]) -> None:
    old, new = _delivery(parent), _delivery(child)
    if new["revision"] <= old["revision"]:
        raise ValueError
    if child["capture_incomplete"] is not (new["status"] != "COMPLETE" or "capture_limit" in child):
        raise ValueError
    before, after = _streams(parent, old), _streams(child, new)
    if before.keys() != after.keys():
        raise ValueError
    late = 0
    for epoch, (sensor, stream) in after.items():
        previous, prior = before[epoch]
        if sensor != previous:
            raise ValueError
        late += _late_records(prior, stream)
    if not late:
        raise ValueError


def _refresh_edge(parent: dict[str, Any], child: dict[str, Any]) -> None:
    if (
        parent["mode"] != "LIVE"
        or parent["status"] not in {"COMPLETED", "PARTIALLY_COMPLETED"}
        or parent["parent_job_id"] is not None
        or "traffic_selection" in child
        or "traffic_selection" in parent
        or child["dataset_id"] == parent["dataset_id"]
    ):
        raise ValueError
    _refresh_binding(parent, child)
    _verify_growth(parent, child)


def _frozen_parts(job: dict[str, Any], records: list[dict[str, Any]]) -> None:
    start = history._utc(job["start_time"])
    end = history._utc(job["end_time"])
    scope = CaptureScope.from_capture(job["capture"])
    remaining = {}
    legacy = set()
    for sensor in job["capture_delivery"]["sensors"]:
        remaining[sensor["sensor_id"]] = _available_records(sensor["streams"])
        if not sensor["streams"] and not sensor["missing_interfaces"]:
            legacy.add(sensor["sensor_id"])
    # The producer appends legacy rows after all exact rows, before the cap.
    # A selection can retain at most that suffix of the original frozen parts.
    total = job.get("traffic_selection", {}).get("source_flow_count", job["flow_count"])
    legacy_left = max(0, total - sum(remaining.values()))
    for row in records:
        sensor_id = row["sensor_id"]
        if sensor_id in legacy:
            legacy_left -= 1
        else:
            remaining[sensor_id] -= 1
        if (
            legacy_left < 0
            or remaining[sensor_id] < 0
            or not scope.matches(row)
            or not within_window(row["timestamp"], start, end, row["duration_seconds"])
        ):
            raise ValueError


def _same_snapshot(job: dict[str, Any], refreshed: dict[str, Any]) -> None:
    if job["dataset_id"] != refreshed["dataset_id"] or _quota(job) != _quota(refreshed):
        raise ValueError
    if "traffic_selection" not in job and (
        history._integer(job["flow_count"]) != refreshed["flow_count"]
        or history._integer(job["packet_count"]) != refreshed["packet_count"]
    ):
        raise ValueError


def _frozen_chain(metadata: list[dict[str, Any]], snapshot: dict[str, Any]) -> None:
    parent = metadata[-1]
    if len({job["id"] for job in metadata}) != len(metadata):
        raise ValueError
    capture = {k: parent["capture"][k] for k in CaptureParameters.model_fields}
    checked = CaptureParameters.model_validate(capture).model_dump(mode="json")
    if history.canonical_json(checked) != history.canonical_json(capture):
        raise ValueError
    delivery = history.canonical_json(snapshot["capture_delivery"])
    shared = ("sensor_ids", "internal_networks", "start_time", "end_time")
    for index, node in enumerate(metadata):
        if node["source_type"] != "SENSOR_CAPTURE" or node["analysis"]["module"] != "c2":
            raise ValueError
        if node is parent:
            continue
        _same_snapshot(node, snapshot)
        if (
            node["mode"] != "REANALYSIS"
            or node["parent_job_id"] != metadata[index + 1]["id"]
            or history.canonical_json(node["capture_delivery"]) != delivery
            or history.canonical_json(node["capture"]) != history.canonical_json(capture)
            or any(node[k] != parent[k] for k in shared)
        ):
            raise ValueError


def _refresh_chain(metadata: list[dict[str, Any]]) -> None:
    parent, refreshed = metadata[-1], metadata[-2]
    _frozen_chain(metadata, refreshed)
    _refresh_edge(parent, refreshed)


def _same_delivery(metadata: list[dict[str, Any]]) -> None:
    root = metadata[-1]
    if "capture_delivery" not in root:
        if any("capture_delivery" in node for node in metadata):
            raise ValueError
        return
    # Only the legacy receipt from attach_live_capture_delivery lacks a census.
    if root["capture_delivery"] == {
        "version": "capture-delivery-v1",
        "scope": "FLOW_DATASET",
        "status": "UNCONFIRMED",
        "reason": "TERMINAL_RECEIPT_UNAVAILABLE",
        "dataset_id": root["dataset_id"],
    }:
        if any(node.get("capture_delivery") != root["capture_delivery"] for node in metadata):
            raise ValueError
        return
    # The frozen census covers the original dataset, not a descendant's
    # filtered population or its smaller inherited packet count.
    if root["mode"] != "LIVE":
        raise ValueError
    _frozen_chain(metadata, root)
    _streams(root, _delivery(root))


def _lineage_quality(
    metadata: list[dict[str, Any]], lineage: tuple[history.LineageNode, ...]
) -> history.SourceObservationQuality:
    if all(node.dataset_id == lineage[0].dataset_id for node in lineage):
        _same_delivery(metadata)
        return history.aggregate_lineage_quality(lineage, selected_job_id=lineage[0].id)
    _refresh_chain(metadata)
    # A verified refresh changes the dataset, not the capture's ancestry.
    # Preserve each envelope and every inherited veto without rewriting IDs.
    root = lineage[-1]
    quality = history.aggregate_lineage_quality((root,), selected_job_id=root.id)
    facts = [root.quality]
    for node in reversed(lineage[:-1]):
        facts.append(node.quality)
        inherited = [quality]
        if isinstance(node.inherited_quality, history.Present):
            inherited.append(node.inherited_quality.value)
        quality = history.merge_source_quality(
            original_start=quality.original_start,
            original_end=quality.original_end,
            effective_start=node.start_time,
            effective_end=node.end_time,
            facts=tuple(facts),
            inherited=tuple(inherited),
            partial_status=node.status == "PARTIALLY_COMPLETED",
        )
    return quality


def _quality(metadata: list[dict[str, Any]]) -> tuple[set[str], dict[str, float]]:
    lineage = tuple(history.project_lineage_node(node) for node in metadata)
    quality = _lineage_quality(metadata, lineage)
    warnings = ["PRODUCER_COMPLETENESS_UNKNOWN"]
    if quality.known_partial:
        warnings.append("SOURCE_PARTIAL")
    if quality.clock_uncertain:
        warnings.append("CAPTURE_CLOCK_UNCERTAINTY")
    for node in metadata:
        shadow._shadow_warnings(node, True, warnings)
        if node.get("capture_delivery", {}).get("status") in {"PARTIAL", "UNCONFIRMED"}:
            warnings.append("SOURCE_PARTIAL")
    # Only observed sensor offsets of this job affect the existing detector.
    # An ancestor can veto timing credit, not create a sensor measurement.
    offsets = {v.sensor_id: float(v.clock_offset_ms) for v in lineage[0].quality.sensor_offsets}
    return set(warnings), offsets


def _behavior(
    ranked: discovery.BehaviorDiscoveryResult,
    allowed: set[str],
) -> tuple[tuple[str, int, bool], ...]:
    if len(ranked.candidates) > discovery.MAX_PEERS:
        raise _Limit
    seen: set[str] = set()
    result = []
    for item in ranked.candidates:
        peer = item.candidate_ip
        score = item.anomaly_score
        if peer not in allowed or peer in seen or not 0 <= score <= 100:
            raise ValueError
        seen.add(peer)
        recurrence = any(factor.name == "RELATIVE_RECURRENCE" for factor in item.factors)
        result.append((peer, round(score), recurrence))
    return tuple(result)


def _project(acquired: historical_read._Acquired) -> ReviewScope:
    _preflight(acquired)
    quality, offsets = _quality(acquired.metadata)
    rules, blocked = _selection(acquired)
    cut = _ControlCut()
    context, universe, tails = _context(acquired, cut=cut)
    context = replace(context, clock_offsets_ms=offsets)
    scope = _authorized(acquired.metadata[0], context, blocked, cut.protected)
    scope = _apply_cut(scope, cut.suppressed(context))
    allowed = {peer for peer, records in scope.grouped.items() if records}
    rules = tuple(rule for rule in rules if peer_key(rule[0]) in allowed)
    pcap = any(
        node["source_type"] == "PCAP_UPLOAD" or node["mode"] == "PCAP_UPLOAD"
        for node in acquired.metadata
    )
    if pcap:
        scope.warnings.add("PCAP_ORIGINAL_UNAVAILABLE")
    observations = tuple(
        _occurrence(peer, flow, pcap, tails[id(flow)])
        for peer, rows in scope.grouped.items()
        for flow in rows
    )
    omit = not quality.isdisjoint({"SOURCE_PARTIAL", "CAPTURE_CLOCK_UNCERTAINTY"})
    ranked = replace(scope, omit_recurrence=omit).rank()
    behavior = _behavior(ranked, allowed)
    if len(ranked.warnings) > 32 or "STREAM_BUDGET_PARTIAL" in ranked.warnings:
        raise _Limit
    codes = set(ranked.warnings) | quality
    if not codes <= WARNING_CODES:
        raise ValueError
    warnings = tuple(sorted(codes))
    return ReviewScope(rules, behavior, observations, warnings, len(universe - allowed))
