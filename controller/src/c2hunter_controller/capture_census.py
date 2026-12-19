"""Private accounting of reviewed batch commitments for one declared stream.

A verified range says nothing about capture coverage, membership or durability.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from .flow_batch_delivery import BatchCommitment, _uuid

_MAX_SEQUENCE = 9_007_199_254_740_991


@dataclass(frozen=True, slots=True)
class StreamIdentity:
    sensor_id: str
    capture_id: str
    boot_id: str
    stream_epoch: str

    def __post_init__(self) -> None:
        if type(self.sensor_id) is not str or not self.sensor_id:
            raise ValueError("stream sensor must be nonempty text")
        for value in (self.capture_id, self.boot_id, self.stream_epoch):
            if type(value) is not str:
                raise ValueError("stream ID must be text")
            _uuid(value)


@dataclass(frozen=True, slots=True)
class CensusSlot:
    commitment: BatchCommitment
    state: Literal["RESERVED", "VERIFIED"]

    def __post_init__(self) -> None:
        if type(self.commitment) is not BatchCommitment:
            raise ValueError("invalid batch commitment")
        if type(self.state) is not str or self.state not in ("RESERVED", "VERIFIED"):
            raise ValueError("invalid census slot state")


@dataclass(frozen=True, slots=True)
class StreamCensus:
    """Reserved slots are observed, not missing; only verified slots contribute records."""

    observed_slots: int
    reserved_slots: int
    verified_slots: int
    verified_records: int
    missing_sequences: int | None
    first_missing_sequence: int | None
    declared_range_verified: bool


def _sequence_limit(final_sequence: int | None) -> int:
    if final_sequence is None:
        return _MAX_SEQUENCE
    if type(final_sequence) is not int or not 0 <= final_sequence <= _MAX_SEQUENCE:
        raise ValueError("final sequence must be a nonnegative safe integer")
    return final_sequence


def _sequence_in_stream(stream: StreamIdentity, slot: CensusSlot) -> int:
    if type(slot) is not CensusSlot:
        raise ValueError("invalid census slot")
    ref = slot.commitment
    origin = ref.origin
    identity = StreamIdentity(ref.sensor_id, origin.capture_id, origin.boot_id, origin.stream_epoch)
    if identity != stream:
        raise ValueError("slot belongs to a different stream")
    return origin.sequence


def summarize_stream(
    stream: StreamIdentity,
    slots: Iterable[CensusSlot],
    *,
    final_sequence: int | None,
    conflicted: bool,
) -> StreamCensus:
    """Count one ordered snapshot in a single pass with constant extra space.

    The caller supplies slot states, any declared end and the sticky conflict flag.
    Without a declaration both missing fields stay unknown, even for a visible gap.
    """
    if type(stream) is not StreamIdentity:
        raise ValueError("invalid stream identity")
    if isinstance(slots, str | bytes | bytearray | memoryview):
        raise ValueError("expected census slots, not text or bytes")
    if type(conflicted) is not bool:
        raise ValueError("conflicted must be a boolean")
    limit = _sequence_limit(final_sequence)
    observed = verified = verified_records = 0
    previous = prefix = 0
    for slot in slots:
        sequence = _sequence_in_stream(stream, slot)
        if type(sequence) is not int or not previous < sequence <= limit:
            raise ValueError("slot sequence must increase strictly within the stream range")
        previous = sequence
        # With ordered rows the prefix stops growing permanently at the first gap.
        if sequence == prefix + 1:
            prefix = sequence
        observed += 1
        if slot.state == "VERIFIED":
            verified += 1
            verified_records += slot.commitment.record_count

    # Distinct slots in 1..final make subtraction exact, including the unseen tail.
    missing = None if final_sequence is None else final_sequence - observed
    return StreamCensus(
        observed_slots=observed,
        reserved_slots=observed - verified,
        verified_slots=verified,
        verified_records=verified_records,
        missing_sequences=missing,
        first_missing_sequence=prefix + 1 if missing else None,
        declared_range_verified=not conflicted and verified == final_sequence,
    )
