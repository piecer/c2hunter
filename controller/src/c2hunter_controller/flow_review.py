from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator
from datetime import datetime
from ipaddress import ip_address, ip_network
from typing import Any, NamedTuple, TypedDict, Unpack

from ._capture_time import flow_timestamp_key, instant

_FLOW_ID_FIELDS = (
    "sensor_id",
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "direction",
    "payload_hash",
    "packet_count",
    "total_bytes",
)
_SNAPSHOT_FIELDS = _FLOW_ID_FIELDS + (
    "last_payload_hash",
    "payload_prefix_hash",
    "payload_length",
    "payload_entropy",
    "payload_printable_ratio",
    "payload_simhash",
    "payload_feature_version",
    "tls_fingerprint",
    "certificate_fingerprint",
    "domain",
    "packet_sizes",
)


def flow_id(job_id: str, record: dict[str, Any]) -> str:
    canonical = {
        "job_id": job_id,
        **{
            field: _canonical_timestamp(record.get(field))
            if field == "timestamp"
            else _json_value(record.get(field))
            for field in _FLOW_ID_FIELDS
        },
    }
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()
    return hashlib.sha256(encoded).hexdigest()[:24]


def latest_flow_label(labels: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Resolve one flow's verdict only when its latest instant is unambiguous."""
    latest = None
    current = None
    for label in labels:
        try:
            stamp = instant(label["created_at"])
        except (KeyError, TypeError, ValueError):
            return None
        if stamp[0].utcoffset() is None:
            return None
        if latest is None or stamp > latest:
            latest, current = stamp, label
        elif stamp == latest and current is not None:
            if label.get("verdict") != current.get("verdict"):
                current = None  # Only a strictly later instant can clear the conflict.
            elif str(label.get("id")) > str(current.get("id")):
                current = label  # Stable representative of an agreed verdict.
    if current is None or current.get("verdict") not in ("C2", "BENIGN", "UNKNOWN"):
        return None
    return current


def _apply_public_labels(
    items: list[dict[str, Any]], labels: Iterable[dict[str, Any] | None]
) -> None:
    """Project only on-page histories; no history and unresolved are distinct."""
    histories: dict[str, list[dict[str, Any]]] = {item["flow_id"]: [] for item in items}
    for label in labels:
        if label is not None and (key := str(label.get("flow_id"))) in histories:
            histories[key].append(label)
    resolved = {key: latest_flow_label(rows) for key, rows in histories.items() if rows}
    for item in items:
        key = item["flow_id"]
        if key in resolved:
            item["current_label"] = resolved[key]
            if resolved[key] is None:
                item["current_label_unresolved"] = True


def decorate_flow(
    job_id: str,
    record: dict[str, Any],
    internal_networks: list[str],
    current_label: dict[str, Any] | None = None,
) -> dict[str, Any]:
    roles = _flow_roles(record, internal_networks)
    item = _decorate_flow(job_id, record, roles, None, identifier=None)
    _apply_public_labels([item], [current_label])
    return item


class _Roles(NamedTuple):
    internal_ip: str | None
    external_ip: str | None
    service_port: int | None
    role_source: str | None


def _flow_roles(record: dict[str, Any], internal_networks: list[str]) -> _Roles:
    source_ip = str(record["source_ip"])
    destination_ip = str(record["destination_ip"])
    direction = str(record.get("direction", "UNKNOWN")).upper()
    external_ip = None
    internal_ip = None
    service_port = None
    role_source = None
    if direction == "OUTBOUND":
        internal_ip = source_ip
        external_ip = destination_ip
        service_port = record.get("destination_port")
        role_source = "DIRECTION"
    elif direction == "INBOUND":
        internal_ip = destination_ip
        external_ip = source_ip
        service_port = record.get("source_port")
        role_source = "DIRECTION"
    else:
        source_internal = _is_internal(source_ip, internal_networks)
        destination_internal = _is_internal(destination_ip, internal_networks)
        if source_internal and not destination_internal:
            internal_ip = source_ip
            external_ip = destination_ip
            service_port = record.get("destination_port")
            role_source = "CIDR_FALLBACK"
        elif destination_internal and not source_internal:
            internal_ip = destination_ip
            external_ip = source_ip
            service_port = record.get("source_port")
            role_source = "CIDR_FALLBACK"
    return _Roles(internal_ip, external_ip, service_port, role_source)


def _decorate_flow(
    job_id: str,
    record: dict[str, Any],
    roles: _Roles,
    current_label: dict[str, Any] | None,
    *,
    identifier: str | None,
) -> dict[str, Any]:
    result = {
        field: _json_value(record.get(field))
        for field in _SNAPSHOT_FIELDS
        if record.get(field) is not None
    }
    result.update(
        {
            "flow_id": flow_id(job_id, record) if identifier is None else identifier,
            "job_id": job_id,
            "internal_ip": roles.internal_ip,
            "external_ip": roles.external_ip,
            "service_port": roles.service_port,
            "role_source": roles.role_source,
            "has_payload": bool(record.get("payload_hash")),
            "current_label": current_label,
        }
    )
    return result


class _FlowFilters(TypedDict, total=False):
    candidate_ip: str | None
    direction: str | None
    protocol: str | None
    port: int | None
    source_port: int | None
    destination_port: int | None
    has_payload: bool | None
    exclude_matches: bool
    include_filters: list[dict[str, Any]] | None
    exclude_filters: list[dict[str, Any]] | None


def _flow_filters(
    *,
    candidate_ip: str | None = None,
    direction: str | None = None,
    protocol: str | None = None,
    port: int | None = None,
    source_port: int | None = None,
    destination_port: int | None = None,
    has_payload: bool | None = None,
    exclude_matches: bool = False,
    include_filters: list[dict[str, Any]] | None = None,
    exclude_filters: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    def active(value: str | None) -> str | None:
        return (value or "").strip() or None

    legacy_filter = {
        "candidate_ip": active(candidate_ip),
        "direction": active(direction),
        "protocol": active(protocol),
        "port": port,
        "source_port": source_port,
        "destination_port": destination_port,
        "has_payload": has_payload,
    }
    legacy_filter = {key: value for key, value in legacy_filter.items() if value is not None}
    if exclude_matches and not legacy_filter:
        raise ValueError("at least one exclusion condition is required")
    normalized_includes = [_normalize_filter(item) for item in include_filters or []]
    normalized_excludes = [_normalize_filter(item) for item in exclude_filters or []]
    if legacy_filter:
        (normalized_excludes if exclude_matches else normalized_includes).append(
            _normalize_filter(legacy_filter)
        )
    return normalized_includes, normalized_excludes


_FILTER_FIELDS = (
    "source_ip",
    "destination_ip",
    "direction",
    "protocol",
    "source_port",
    "destination_port",
)


def _matching_flows(
    job: dict[str, Any], includes: list[dict[str, Any]], excludes: list[dict[str, Any]]
) -> Iterator[tuple[str, str, dict[str, Any], _Roles]]:
    for raw in job.get("flow_records", []):
        record = raw if type(raw) is dict else dict(raw)
        # Preserve ID and endpoint validation order even for off-page rows.
        identifier = flow_id(str(job["id"]), record)
        roles = _flow_roles(record, list(job["internal_networks"]))
        if includes or excludes:
            view = {
                field: _json_value(record[field])
                for field in _FILTER_FIELDS
                if record.get(field) is not None
            }
            view["service_port"] = roles.service_port
            view["has_payload"] = bool(record.get("payload_hash"))
            included = not includes or any(_matches_filter(view, **f) for f in includes)
            excluded = any(_matches_filter(view, **f) for f in excludes)
            if not included or excluded:
                continue
        # Displayed timestamps can differ even when the canonical IDs are identical.
        timestamp = record.get("timestamp")
        stamp = "" if timestamp is None else str(_json_value(timestamp))
        yield stamp, identifier, record, roles


def _time_order(stamp: str) -> tuple[int, datetime, int, str]:
    # Never compare a naive legacy timestamp to an aware instant. Keep missing
    # and malformed values displayable without fabricating their time zone.
    if not stamp:
        return 0, datetime.min, 0, ""
    try:
        at, tail = instant(stamp)
    except ValueError:
        return 3, datetime.min, 0, stamp
    return (1 if at.tzinfo is not None else 2), at, tail, ""


def _review_rows(
    job: dict[str, Any],
    latest_labels: dict[str, dict[str, Any]],
    window: slice | None,
    filters: _FlowFilters,
) -> tuple[list[dict[str, Any]], int]:
    includes, excludes = _flow_filters(**filters)
    matches = _matching_flows(job, includes, excludes)
    total = None
    if window is not None:
        ordered = sorted(matches, key=lambda row: (_time_order(row[0]), row[1]))
        total = len(ordered)
        matches = iter(ordered[window])
    items = [
        _decorate_flow(str(job["id"]), record, roles, latest_labels.get(key), identifier=key)
        for _, key, record, roles in matches
    ]
    if total is None:
        # Label and guidance callers need every row. Sort the final list itself
        # rather than retaining a second list of all the intermediate matches.
        items.sort(key=lambda item: (_time_order(str(item.get("timestamp", ""))), item["flow_id"]))
        total = len(items)
    return items, total


def _legacy_labels(labels: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    # Generic, unpaged callers accept date-only labels and the last row on ties.
    ordered = sorted(labels or [], key=lambda item: str(item.get("created_at", "")))
    return {str(label["flow_id"]): label for label in ordered}


def filter_flows(
    job: dict[str, Any],
    *,
    labels: list[dict[str, Any]] | None = None,
    **filters: Unpack[_FlowFilters],
) -> list[dict[str, Any]]:
    items, _ = _review_rows(job, _legacy_labels(labels), None, filters)
    return items


def flow_page(
    job: dict[str, Any],
    *,
    labels: list[dict[str, Any]],
    page: int,
    page_size: int,
    **filters: Unpack[_FlowFilters],
) -> dict[str, Any]:
    start = (page - 1) * page_size
    items, total = _review_rows(job, {}, slice(start, start + page_size), filters)
    _apply_public_labels(items, labels)
    return {"items": items, "page": page, "page_size": page_size, "total": total}


def compile_packet_filter_groups(
    include_filters: list[dict[str, Any]] | None,
    exclude_filters: list[dict[str, Any]] | None,
) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...]]:
    """Normalize request-local packet groups once for incremental matching."""
    return (
        tuple(_normalize_filter(item) for item in include_filters or []),
        tuple(_normalize_filter(item) for item in exclude_filters or []),
    )


def matches_compiled_packet_groups(
    record: dict[str, Any],
    *,
    internal_networks: list[str],
    include_filters: tuple[dict[str, Any], ...],
    exclude_filters: tuple[dict[str, Any], ...],
) -> bool:
    """Match normalized groups without flow IDs, payload hashes, or feature extraction."""
    source_ip = str(record["source_ip"])
    destination_ip = str(record["destination_ip"])
    direction = str(record.get("direction") or "UNKNOWN").upper()
    service_port = None
    if direction == "OUTBOUND":
        service_port = record.get("destination_port")
    elif direction == "INBOUND":
        service_port = record.get("source_port")
    else:
        source_internal = _is_internal(source_ip, internal_networks)
        destination_internal = _is_internal(destination_ip, internal_networks)
        if source_internal != destination_internal:
            service_port = record.get("destination_port" if source_internal else "source_port")
    view = {
        **record,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "direction": direction,
        "service_port": service_port,
        "has_payload": bool(record.get("has_payload", record.get("payload_hash"))),
    }
    include_match = not include_filters or any(
        _matches_filter(view, **packet_filter) for packet_filter in include_filters
    )
    exclude_match = any(_matches_filter(view, **packet_filter) for packet_filter in exclude_filters)
    return include_match and not exclude_match


def filter_packet_records(
    records: list[dict[str, Any]],
    *,
    internal_networks: list[str],
    include_filters: list[dict[str, Any]] | None = None,
    exclude_filters: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Apply flow-review groups to decoded packets while returning raw records."""
    normalized_includes = [_normalize_filter(item) for item in include_filters or []]
    normalized_excludes = [_normalize_filter(item) for item in exclude_filters or []]
    result: list[dict[str, Any]] = []
    for raw in records:
        decorated = decorate_flow("packet-export", raw, internal_networks)
        include_match = not normalized_includes or any(
            _matches_filter(decorated, **packet_filter) for packet_filter in normalized_includes
        )
        exclude_match = any(
            _matches_filter(decorated, **packet_filter) for packet_filter in normalized_excludes
        )
        if include_match and not exclude_match:
            result.append(raw)
    return result


def _normalize_filter(flow_filter: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "candidate_ip",
        "direction",
        "protocol",
        "port",
        "source_port",
        "destination_port",
        "has_payload",
    }
    if not flow_filter or set(flow_filter) - allowed:
        raise ValueError("flow filter must contain supported conditions")
    candidate_ip = str(flow_filter.get("candidate_ip", "")).strip() or None
    direction = str(flow_filter.get("direction", "")).strip() or None
    protocol = str(flow_filter.get("protocol", "")).strip() or None
    ports = {key: flow_filter.get(key) for key in ("port", "source_port", "destination_port")}
    if direction and direction.upper() not in {
        "INBOUND",
        "OUTBOUND",
        "BIDIRECTIONAL",
        "UNKNOWN",
    }:
        raise ValueError("unsupported flow direction")
    if protocol and len(protocol) > 32:
        raise ValueError("flow protocol is too long")
    if any(
        value is not None
        and (not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535)
        for value in ports.values()
    ):
        raise ValueError("flow port must be between 0 and 65535")
    has_payload = flow_filter.get("has_payload")
    if has_payload is not None and not isinstance(has_payload, bool):
        raise ValueError("has_payload must be boolean")
    normalized = {
        "endpoint_network": ip_network(candidate_ip, strict=False) if candidate_ip else None,
        "direction": direction,
        "protocol": protocol,
        **ports,
        "has_payload": has_payload,
    }
    if all(value is None for value in normalized.values()):
        raise ValueError("flow filter must contain an active condition")
    return normalized


def _matches_filter(
    flow: dict[str, Any],
    *,
    endpoint_network: Any,
    direction: str | None,
    protocol: str | None,
    port: int | None,
    source_port: int | None,
    destination_port: int | None,
    has_payload: bool | None,
) -> bool:
    if endpoint_network and not any(
        ip_address(str(flow[field])) in endpoint_network
        for field in ("source_ip", "destination_ip")
    ):
        return False
    if direction and str(flow.get("direction", "")).upper() != direction.upper():
        return False
    if protocol and str(flow.get("protocol", "")).upper() != protocol.upper():
        return False
    if port is not None and flow.get("service_port") != port:
        return False
    if source_port is not None and flow.get("source_port") != source_port:
        return False
    if destination_port is not None and flow.get("destination_port") != destination_port:
        return False
    return has_payload is None or flow["has_payload"] is has_payload


def label_snapshot(flow: dict[str, Any]) -> dict[str, Any]:
    return {
        field: flow[field]
        for field in _SNAPSHOT_FIELDS
        if field in flow and flow[field] is not None
    } | {
        "external_ip": flow.get("external_ip"),
        "internal_ip": flow.get("internal_ip"),
        "service_port": flow.get("service_port"),
    }


def payload_ascii(payload_hex: str) -> str:
    payload = bytes.fromhex(payload_hex)
    return "".join(
        chr(value)
        if 0x20 <= value <= 0x7E
        else "\\r"
        if value == 13
        else "\\n"
        if value == 10
        else "\\t"
        if value == 9
        else "."
        for value in payload
    )


def _is_internal(value: str, networks: list[str]) -> bool:
    address = ip_address(value)
    return any(address in ip_network(network, strict=False) for network in networks)


def _json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, tuple):
        return list(value)
    return value


def _canonical_timestamp(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        try:
            return flow_timestamp_key(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    return value
