"""Exact local matches for manual review of already authorized observations."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address

from .domain_suffix import _domain_key

_INVALID = "SNAPSHOT_INVALID"
_LIMIT = "SNAPSHOT_LIMIT"
_FIELDS = {"version", "revision", "approved_at", "expires_at", "indicators"}
_UTC_STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", re.ASCII)


@dataclass(frozen=True, slots=True)
class Observation:
    peer: str
    at: datetime
    domain: str | None = None
    cert_sha256: str | None = None
    submicrosecond_ns: int = 0


@dataclass(frozen=True, slots=True)
class Hit:
    """Count distinct normalized indicators, not sightings or independent votes."""

    peer: str
    kinds: tuple[str, ...]
    distinct: int


@dataclass(frozen=True, slots=True)
class Matches:
    state: str
    revision: str | None
    approved_at: datetime | None
    expires_at: datetime | None
    hits: tuple[Hit, ...]
    outside_count: int


type _Key = tuple[str, str]
type _Row = tuple[str, datetime, Observation]


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError(_INVALID)
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(_INVALID)


def _token(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value):
        raise ValueError(_INVALID)
    return value


def _instant(value: object) -> datetime:
    if not isinstance(value, str) or not _UTC_STAMP.fullmatch(value):
        raise ValueError(_INVALID)
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        pass
    raise ValueError(_INVALID)


def _document(data: bytes | None, approved_sha256: str | None) -> dict[str, object]:
    if type(data) is not bytes or type(approved_sha256) is not str:
        raise ValueError(_INVALID)
    if len(data) > 512 * 1024:
        raise ValueError(_LIMIT)
    # Equality with hexdigest also enforces the exact lowercase ASCII spelling.
    if approved_sha256 != sha256(data).hexdigest():
        raise ValueError(_INVALID)
    try:
        doc = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError):
        # Do not retain decoder exceptions containing input bytes or text.
        doc = None
    if not isinstance(doc, dict) or doc.keys() != _FIELDS or doc["version"] != "local-ioc-v1":
        raise ValueError(_INVALID)
    return doc


def _peer(value: object) -> str:
    if type(value) is not str or len(value) > 45 or "%" in value:
        raise ValueError(_INVALID)
    try:
        return str(ip_address(value))
    except ValueError:
        pass
    raise ValueError(_INVALID)


def _domain(value: object) -> str | None:
    key = _domain_key(value, policy=False)
    return key if key is not None and "." in key else None


def _certificate(value: object) -> str | None:
    if type(value) is not str or not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
        return None
    return value.lower()


def _index(entries: object) -> set[_Key]:
    if not isinstance(entries, list):
        raise ValueError(_INVALID)
    if len(entries) > 2048:
        raise ValueError(_LIMIT)
    index: set[_Key] = set()
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {"kind", "value", "source"}:
            raise ValueError(_INVALID)
        _token(entry["source"])
        kind, value = entry["kind"], entry["value"]
        if kind == "IP":
            index.add((kind, _peer(value)))
        elif kind == "DOMAIN" and (name := _domain(value)) is not None:
            index.add((kind, name))
        elif kind == "CERT_SHA256" and (digest := _certificate(value)) is not None:
            index.add((kind, digest))
        else:
            raise ValueError(_INVALID)
    return index


def _utc(value: datetime) -> datetime:
    try:
        if isinstance(value, datetime) and value.utcoffset() is not None:
            return value.astimezone(UTC)
    except (NotImplementedError, OverflowError, TypeError, ValueError):
        pass
    raise ValueError(_INVALID)


def _validate_observation(row: Observation) -> None:
    if not isinstance(row, Observation):
        raise ValueError(_INVALID)
    if type(row.submicrosecond_ns) is not int or not 0 <= row.submicrosecond_ns < 1000:
        raise ValueError(_INVALID)


def _validate_rows(observations: tuple[Observation, ...]) -> list[_Row]:
    if type(observations) is not tuple:
        raise ValueError(_INVALID)
    if len(observations) > 8192:
        raise ValueError(_LIMIT)
    peers: set[str] = set()
    rows = []
    for row in observations:
        _validate_observation(row)
        peer = _peer(row.peer)
        peers.add(peer)
        if len(peers) > 256:
            raise ValueError(_LIMIT)
        rows.append((peer, _utc(row.at), row))
    return rows


def _match_rows(
    rows: list[_Row], index: set[_Key], approved: datetime, reviewed: datetime
) -> tuple[tuple[Hit, ...], int]:
    outside = 0
    found: defaultdict[str, set[_Key]] = defaultdict(set)
    start, end = (approved, 0), (reviewed, 0)
    for peer, at, row in rows:
        if not start <= (at, row.submicrosecond_ns) <= end:
            outside += 1
            continue
        for kind, value in (
            ("IP", peer),
            ("DOMAIN", _domain(row.domain)),
            ("CERT_SHA256", _certificate(row.cert_sha256)),
        ):
            if value is not None and (kind, value) in index:
                found[peer].add((kind, value))
    hits = tuple(
        Hit(peer, tuple(sorted({kind for kind, _ in keys})), len(keys))
        for peer, keys in sorted(found.items())
    )
    return hits, outside


def match_snapshot(
    observations: tuple[Observation, ...],
    *,
    data: bytes | None,
    approved_sha256: str | None,
    reviewed_at: datetime,
) -> Matches:
    """Validate the entire input; only READY snapshots count out-of-window rows."""
    reviewed = _utc(reviewed_at)
    rows = _validate_rows(observations)
    if data is None and approved_sha256 is None:
        return Matches("MISSING", None, None, None, (), 0)
    doc = _document(data, approved_sha256)
    revision = _token(doc["revision"])
    approved = _instant(doc["approved_at"])
    expires = _instant(doc["expires_at"])
    if approved >= expires:
        raise ValueError(_INVALID)
    index = _index(doc["indicators"])
    del doc
    if reviewed < approved:
        return Matches("FUTURE", revision, approved, expires, (), 0)
    if reviewed >= expires:
        return Matches("EXPIRED", revision, approved, expires, (), 0)
    # At this point at <= reviewed also guarantees at < expires.
    hits, outside = _match_rows(rows, index, approved, reviewed)
    return Matches("READY", revision, approved, expires, hits, outside)
