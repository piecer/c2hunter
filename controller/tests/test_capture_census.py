"""Private stream census over commitments, not capture or durability claims."""

import hashlib
import json
from collections.abc import Iterator
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any

import pytest

from c2hunter_controller.capture_census import (
    CensusSlot,
    StreamCensus,
    StreamIdentity,
    summarize_stream,
)
from c2hunter_controller.flow_batch_delivery import BatchCommitment, decode_delivery_batch

FIXTURE = Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json"
MAX_SEQUENCE = 9_007_199_254_740_991
STREAM = StreamIdentity(
    sensor_id="sensor-a",
    capture_id="01234567-89ab-1cde-8123-456789abcdef",
    boot_id="12345678-9abc-2def-9234-56789abcdef0",
    stream_epoch="23456789-abcd-3ef0-a345-6789abcdef01",
)


def _decode(body: bytes, sensor_id: str = "sensor-a") -> BatchCommitment:
    return decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id=sensor_id,
        max_body_bytes=len(body),
    ).commitment()


def _commitment(
    sequence: int, *, stream: StreamIdentity = STREAM, copies: int = 1
) -> BatchCommitment:
    """Synthetic wire mutations; only the real v1 decoder supplies commitments."""
    raw = json.loads(FIXTURE.read_bytes())
    raw["delivery"].update(
        sequence=sequence,
        capture_id=stream.capture_id,
        boot_id=stream.boot_id,
        stream_epoch=stream.stream_epoch,
    )
    raw["records"][0]["sensor_id"] = stream.sensor_id
    raw["records"] *= copies
    return _decode(json.dumps(raw).encode(), stream.sensor_id)


def test_max_observed_sequence_does_not_supply_a_final_sequence() -> None:
    ref = _decode(FIXTURE.read_bytes())
    assert ref.origin.sequence == MAX_SEQUENCE
    result = summarize_stream(
        STREAM, iter([CensusSlot(ref, "VERIFIED")]), final_sequence=None, conflicted=False
    )
    assert result.observed_slots == result.verified_slots == result.verified_records == 1
    assert result.reserved_slots == 0
    assert result.missing_sequences is None
    assert result.first_missing_sequence is None
    assert result.declared_range_verified is False


def test_missing_middle_counts_slots_not_records_or_distinct_batch_ids() -> None:
    one = CensusSlot(_commitment(1, copies=2), "VERIFIED")
    three = CensusSlot(_commitment(3), "VERIFIED")
    assert one.commitment.batch_id == three.commitment.batch_id
    pages = ((one,), (three,))
    rows = (slot for page in pages for slot in page)
    result = summarize_stream(STREAM, rows, final_sequence=3, conflicted=False)
    assert result.observed_slots == result.verified_slots == 2
    assert result.verified_records == 3
    assert result.reserved_slots == 0
    assert result.missing_sequences == 1
    assert result.first_missing_sequence == 2
    assert result.declared_range_verified is False


def test_reserved_prefix_is_observed_but_does_not_hide_a_later_gap() -> None:
    rows = (
        CensusSlot(_commitment(1, copies=3), "RESERVED"),
        CensusSlot(_commitment(3), "VERIFIED"),
    )
    result = summarize_stream(STREAM, rows, final_sequence=3, conflicted=False)
    assert result == StreamCensus(2, 1, 1, 1, 1, 2, False)


def test_late_middle_reservation_then_verification_give_independent_snapshots() -> None:
    one = CensusSlot(_commitment(1), "VERIFIED")
    two = CensusSlot(_commitment(2, copies=3), "RESERVED")
    three = CensusSlot(_commitment(3), "VERIFIED")
    before = summarize_stream(STREAM, (one, three), final_sequence=3, conflicted=False)
    pending = summarize_stream(STREAM, (one, two, three), final_sequence=3, conflicted=False)
    after = summarize_stream(
        STREAM, (one, replace(two, state="VERIFIED"), three), final_sequence=3, conflicted=False
    )

    assert before == StreamCensus(2, 0, 2, 2, 1, 2, False)
    assert pending == StreamCensus(3, 1, 2, 2, 0, None, False)
    assert after == StreamCensus(3, 0, 3, 5, 0, None, True)
    assert two.state == "RESERVED"


@pytest.mark.parametrize(
    "other",
    [
        replace(STREAM, boot_id=STREAM.capture_id),
        replace(STREAM, sensor_id="sensor-b"),
        replace(STREAM, capture_id=STREAM.stream_epoch),
        replace(STREAM, stream_epoch=STREAM.boot_id),
    ],
    ids=["changed-boot", "changed-sensor", "changed-capture", "changed-epoch"],
)
def test_foreign_stream_cannot_fill_the_missing_middle(other: StreamIdentity) -> None:
    one = CensusSlot(_commitment(1), "VERIFIED")
    foreign = CensusSlot(_commitment(2, stream=other), "VERIFIED")
    three = CensusSlot(_commitment(3), "VERIFIED")
    with pytest.raises(ValueError, match="stream"):
        summarize_stream(STREAM, (one, foreign, three), final_sequence=3, conflicted=False)
    with pytest.raises(ValueError, match="stream"):
        summarize_stream(
            STREAM, [replace(foreign, state="RESERVED")], final_sequence=None, conflicted=True
        )
    own = summarize_stream(other, [foreign], final_sequence=2, conflicted=False)
    assert own.first_missing_sequence == 1


@pytest.mark.parametrize(
    "sequences, final, missing, first",
    [
        ((), 7, 7, 1),
        ((1, 2), 5, 3, 3),
        ((2, 4), 6, 4, 1),
        ((1, 3, 5), 7, 4, 2),
        ((1, MAX_SEQUENCE), MAX_SEQUENCE, MAX_SEQUENCE - 2, 2),
        ((1,), MAX_SEQUENCE, MAX_SEQUENCE - 1, 2),
        ((1, 3), None, None, None),
        ((1, 2), None, None, None),
        ((), None, None, None),
    ],
)
def test_absences_include_prefix_interior_and_tail_only_with_a_declaration(
    sequences: tuple[int, ...], final: int | None, missing: int | None, first: int | None
) -> None:
    rows = (CensusSlot(_commitment(n), "VERIFIED") for n in sequences)
    result = summarize_stream(STREAM, rows, final_sequence=final, conflicted=False)
    assert result.missing_sequences == missing
    assert result.first_missing_sequence == first
    assert result.declared_range_verified is False


@pytest.mark.parametrize(
    "sequences, final",
    [
        ((1, 1), 2),
        ((1, 3, 3), None),
        ((2, 1), 2),
        ((1, 3, 2), None),
        ((1, 2), 1),
        ((1,), 0),
    ],
)
def test_reject_invalid_sequence_before_fetching_another_page(
    sequences: tuple[int, ...], final: int | None
) -> None:
    def rows() -> Iterator[CensusSlot]:
        for sequence in sequences:
            yield CensusSlot(_commitment(sequence), "VERIFIED")
        pytest.fail("read past invalid sequence")

    with pytest.raises(ValueError, match="sequence"):
        summarize_stream(STREAM, rows(), final_sequence=final, conflicted=False)


def test_failed_page_after_the_declared_last_row_propagates() -> None:
    failure = OSError("page unavailable")

    def rows() -> Iterator[CensusSlot]:
        yield CensusSlot(_commitment(1), "VERIFIED")
        raise failure

    with pytest.raises(OSError) as caught:
        summarize_stream(STREAM, rows(), final_sequence=1, conflicted=False)
    assert caught.value is failure


@pytest.mark.parametrize("sequences", [(), (1, 2)])
def test_conflict_vetoes_even_a_verified_or_explicitly_empty_range(
    sequences: tuple[int, ...],
) -> None:
    rows = tuple(CensusSlot(_commitment(n), "VERIFIED") for n in sequences)
    final = len(rows)
    clean = summarize_stream(STREAM, rows, final_sequence=final, conflicted=False)
    assert clean == StreamCensus(final, 0, final, final, 0, None, True)
    conflict = summarize_stream(STREAM, rows, final_sequence=final, conflicted=True)
    assert conflict == replace(clean, declared_range_verified=False)


@pytest.mark.parametrize("bad", [False, True, -1, MAX_SEQUENCE + 1, 0.0, "1"])
def test_invalid_final_sequence_rejected_even_for_empty_input(bad: Any) -> None:
    with pytest.raises(ValueError, match="final sequence"):
        summarize_stream(STREAM, (), final_sequence=bad, conflicted=False)


@pytest.mark.parametrize("bad", [0, 1, None, "false"])
def test_conflict_flag_requires_a_boolean(bad: Any) -> None:
    with pytest.raises(ValueError, match="conflict"):
        summarize_stream(STREAM, (), final_sequence=0, conflicted=bad)


class _Text(str):
    pass


@pytest.mark.parametrize(
    "field, bad",
    [
        ("sensor_id", ""),
        ("sensor_id", None),
        ("sensor_id", 23),
        ("sensor_id", _Text(STREAM.sensor_id)),
        ("capture_id", STREAM.capture_id.upper()),
        ("capture_id", _Text(STREAM.capture_id)),
        ("boot_id", STREAM.boot_id + "\n"),
        ("boot_id", b"not-text"),
        ("stream_epoch", STREAM.stream_epoch.replace("-", "")),
        ("stream_epoch", None),
    ],
)
def test_stream_requires_exact_nonempty_sensor_and_v1_ids(field: str, bad: Any) -> None:
    with pytest.raises(ValueError):
        replace(STREAM, **{field: bad})


def test_empty_range_still_requires_a_typed_stream() -> None:
    invalid: Any = STREAM.sensor_id
    with pytest.raises(ValueError, match="stream"):
        summarize_stream(invalid, (), final_sequence=0, conflicted=False)


@pytest.mark.parametrize("bad", ["verified", "PENDING", "", None, True, _Text("VERIFIED")])
def test_slot_state_is_a_closed_set_of_exact_strings(bad: Any) -> None:
    ref = _commitment(1)
    with pytest.raises(ValueError, match="state"):
        CensusSlot(ref, bad)


def test_slot_requires_a_commitment() -> None:
    bad_ref: Any = {"sequence": 1}
    with pytest.raises(ValueError, match="commitment"):
        CensusSlot(bad_ref, "VERIFIED")


def test_bare_commitment_cannot_be_counted_as_a_slot() -> None:
    bad_row: Any = _commitment(2)
    first = CensusSlot(_commitment(1), "VERIFIED")
    with pytest.raises(ValueError, match="slot"):
        summarize_stream(STREAM, (first, bad_row), final_sequence=2, conflicted=False)


@pytest.mark.parametrize("bad", [None, 0, "", b""])
def test_invalid_row_source_cannot_verify_an_empty_range(bad: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        summarize_stream(STREAM, bad, final_sequence=0, conflicted=False)


@pytest.mark.parametrize("bad", [True, 1.0, 0, -1, MAX_SEQUENCE + 1])
def test_out_of_domain_sequence_cannot_enter_a_commitment(bad: Any) -> None:
    ref = _commitment(1)
    with pytest.raises(ValueError, match="origin"):
        replace(ref, origin=replace(ref.origin, sequence=bad))


def test_state_transition_is_not_a_second_slot_in_the_same_snapshot() -> None:
    reserved = CensusSlot(_commitment(1), "RESERVED")
    verified = replace(reserved, state="VERIFIED")
    with pytest.raises(ValueError, match="sequence"):
        summarize_stream(STREAM, (reserved, verified), final_sequence=1, conflicted=False)


def test_single_pass_and_frozen_domain_values() -> None:
    slot = CensusSlot(_commitment(1), "RESERVED")

    class Rows:
        used = False

        def __iter__(self) -> Iterator[CensusSlot]:
            assert not self.used
            self.used = True
            return iter((slot,))

    stream = replace(STREAM)
    result = summarize_stream(stream, Rows(), final_sequence=None, conflicted=False)
    assert result == StreamCensus(1, 1, 0, 0, None, None, False)
    for value, field in ((stream, "boot_id"), (slot, "state"), (result, "verified_slots")):
        with pytest.raises(FrozenInstanceError):
            setattr(value, field, None)
