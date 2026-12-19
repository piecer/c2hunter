"""Keep Go's sub-microsecond remainder through capture storage and selection."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .schemas import FlowRecord

# Extract only after validation. Never use a wire string in place of the model's
# calendar, time, or offset. The datetime part is truncated, not rounded.
_FRACTION = re.compile(r"^\d{4}-\d\d-\d\d.\d\d:\d\d:\d\d[.,]\d{6}(\d{1,3})")
_MICROSECOND = timedelta(microseconds=1)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def submicrosecond_ns(value: object) -> int:
    match = _FRACTION.match(value) if isinstance(value, str) else None
    return int(match[1].ljust(3, "0")) if match else 0


def _restore_time(row: dict[str, Any], record: FlowRecord, tail: int) -> None:
    if tail:
        # isoformat always emits the six microsecond digits requested here.
        stamp = record.timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z")
        row["timestamp"] = f"{stamp[:26]}{tail:03d}{stamp[26:]}"


def capture_record(record: FlowRecord, tail: int) -> dict[str, Any]:
    row = record.model_dump(mode="json")
    _restore_time(row, record, tail)
    return row


def restore_capture_times(
    selected: list[dict[str, Any]], validated: list[FlowRecord], rows: list[dict[str, Any]]
) -> None:
    """Restore only the missing digits on the child's already sanitized rows."""
    for source, record, row in zip(selected, validated, rows, strict=True):
        _restore_time(row, record, submicrosecond_ns(source["timestamp"]))


def instant(value: str | datetime) -> tuple[datetime, int]:
    if isinstance(value, datetime):
        return value, 0
    return datetime.fromisoformat(value), submicrosecond_ns(value)


def flow_timestamp_key(value: str) -> str | tuple[int | str, int]:
    stamp, tail = instant(value)
    if not tail:
        return stamp.isoformat()  # Preserve the exact input to existing microsecond IDs.
    if stamp.tzinfo is None:
        return stamp.isoformat(), tail
    # Offset-equivalent instants share a key, without floating-point Unix time.
    return (stamp - _EPOCH) // _MICROSECOND, tail


def _remaining_ns(edge: datetime, stamp: datetime, tail: int) -> int:
    # Subtract first: floating point Unix seconds lose even whole nanoseconds.
    return (edge - stamp) // _MICROSECOND * 1000 - tail


def within_window(
    value: str | datetime, start: datetime, end: datetime, duration: float = 0
) -> bool:
    stamp, tail = instant(value)
    if (stamp.tzinfo is None) != (start.tzinfo is None) or not start <= stamp <= end:
        return False
    if not duration:
        return stamp != end or not tail
    return Decimal(str(duration)) * 1_000_000_000 <= _remaining_ns(end, stamp, tail)


def crosses_start(value: str | datetime, start: datetime, duration: float) -> bool:
    stamp, tail = instant(value)
    if (stamp.tzinfo is None) != (start.tzinfo is None) or stamp >= start:
        return False
    return _remaining_ns(start, stamp, tail) <= Decimal(str(duration)) * 1_000_000_000
