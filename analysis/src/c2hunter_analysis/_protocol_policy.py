"""Strict caller-supplied policy for a single passive protocol review."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network

from .behavior_discovery import MAX_CONTEXT_ITEMS, MAX_FIELD_CHARS
from .domain import AllowlistEntry
from .domain_suffix import suffix_matcher, valid_domain_suffix
from .protocol_types import Policy


@dataclass(frozen=True, slots=True, repr=False)
class Rules:
    active: tuple[AllowlistEntry, ...]
    instant: datetime
    policy: Policy


def _text(value: object, limit: int = MAX_FIELD_CHARS) -> bool:
    return type(value) is str and 0 < len(value) <= limit and value.isprintable()


def _network(value: str) -> None:
    if not _text(value) or "%" in value:
        raise ValueError
    ip_network(value, strict=False)


def _validate_value(entry: AllowlistEntry) -> None:
    kind, value = entry.type, entry.value
    if not _text(value, 500) or not _text(kind, 32):
        raise ValueError
    if kind in ("IP", "TRUSTED_DNS", "TRUSTED_NTP"):
        if "%" in value:
            raise ValueError
        ip_address(value)
    elif kind == "CIDR":
        _network(value)
    elif kind == "DOMAIN_SUFFIX":
        if not valid_domain_suffix(value):
            raise ValueError
    elif kind not in ("TLS_FINGERPRINT", "CERT_FINGERPRINT") or not value.strip():
        raise ValueError


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError
    return value.astimezone(UTC)


def _active(entry: AllowlistEntry, at: datetime) -> bool:
    if type(entry) is not AllowlistEntry or type(entry.enabled) is not bool:
        raise ValueError
    if type(entry.description) is not str or not 1 <= len(entry.description) <= 1000:
        raise ValueError
    _validate_value(entry)
    if entry.expires_at is not None:
        _utc(entry.expires_at)
    return entry.is_active(at)


def _check_source(sensor: str, networks: tuple[str, ...], complete: bool | None) -> None:
    if not _text(sensor) or not sensor.strip():
        raise ValueError
    if complete is not None and type(complete) is not bool:
        raise ValueError
    if type(networks) is not tuple or not 1 <= len(networks) <= MAX_CONTEXT_ITEMS:
        raise ValueError
    for network in networks:
        _network(network)


def review_rules(
    sensor: str,
    networks: tuple[str, ...],
    allowlist: tuple[AllowlistEntry, ...],
    as_of: datetime,
    complete: bool | None,
) -> Rules:
    """No ambient time, current settings, DNS resolution or implicit source trust."""
    try:
        if type(allowlist) is not tuple or len(allowlist) > MAX_CONTEXT_ITEMS:
            raise ValueError
        _check_source(sensor, networks, complete)
        instant = _utc(as_of)
        active = tuple(entry for entry in allowlist if _active(entry, instant))
    except (ValueError, OverflowError, TypeError):
        raise ValueError("PROTOCOL_INVALID_POLICY") from None
    suffixes = [entry.value for entry in active if entry.type == "DOMAIN_SUFFIX"]
    tls = any(entry.type in ("TLS_FINGERPRINT", "CERT_FINGERPRINT") for entry in active)
    return Rules(active, instant, Policy(suffix_matcher(suffixes), bool(suffixes), tls))
