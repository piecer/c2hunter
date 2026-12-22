"""Synthetic observations and pinned, in-memory snapshots only."""

import json
from dataclasses import astuple
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from hashlib import sha256

import pytest

from c2hunter_analysis.intelligence_matching import Hit, Matches, Observation, match_snapshot

_APPROVAL = datetime(2026, 1, 1, microsecond=100000, tzinfo=UTC)
_REVIEW = datetime(2026, 1, 2, tzinfo=UTC)
_EXPIRY = datetime(2026, 1, 3, tzinfo=UTC)
_TICK = timedelta(microseconds=1)
_PEER = "192.0.2.10"
_IP = {"kind": "IP", "value": _PEER, "source": "test-1"}
_DOMAIN = {"kind": "DOMAIN", "value": "Example.TEST.", "source": "test-1"}


def _snapshot(*entries: object, **changes: object) -> bytes:
    doc: dict[str, object] = {
        "version": "local-ioc-v1",
        "revision": "r1.0_test-1",
        "approved_at": "2026-01-01T00:00:00.1Z",
        "expires_at": "2026-01-03T00:00:00Z",
        "indicators": entries,
    }
    return json.dumps(doc | changes).encode()


def _match(data: bytes, *rows: Observation, reviewed_at: datetime = _REVIEW) -> Matches:
    return match_snapshot(
        rows, data=data, approved_sha256=sha256(data).hexdigest(), reviewed_at=reviewed_at
    )


def test_missing_snapshot_is_not_an_empty_approved_snapshot() -> None:
    result = match_snapshot(
        (Observation(_PEER, _REVIEW),), data=None, approved_sha256=None, reviewed_at=_REVIEW
    )
    assert result == Matches("MISSING", None, None, None, (), 0)


def test_empty_approved_snapshot_retains_utc_header() -> None:
    assert _match(_snapshot(), Observation(_PEER, _REVIEW)) == Matches(
        "READY", "r1.0_test-1", _APPROVAL, _EXPIRY, (), 0
    )


def test_only_an_exact_external_pin_admits_bytes_for_decoding() -> None:
    data = _snapshot()
    pin = sha256(data).hexdigest()
    for body, supplied in (
        (data, None),
        (None, pin),
        (data, pin.upper()),
        (data, pin + "\n"),
        (data + b" ", pin),
        (b"\xff", pin),
    ):
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$") as exc:
            match_snapshot((), data=body, approved_sha256=supplied, reviewed_at=_REVIEW)
        assert exc.value.__context__ is None


def test_snapshot_limits_apply_before_pin_check_and_indicator_deduplication() -> None:
    exact = _snapshot(*([_IP] * 2048)).ljust(512 * 1024)
    assert _match(exact).state == "READY"
    with pytest.raises(ValueError, match="^SNAPSHOT_LIMIT$"):
        match_snapshot(
            (), data=exact + b" ", approved_sha256=sha256(exact).hexdigest(), reviewed_at=_REVIEW
        )
    with pytest.raises(ValueError, match="^SNAPSHOT_LIMIT$"):
        _match(_snapshot(*([_IP] * 2049)))


def test_ambiguous_or_undecodable_json_has_only_a_closed_error() -> None:
    data = _snapshot(_IP)
    for bad in (
        b'{"revis\\u0069on": "other",' + data[1:],
        data.replace(b'"kind":', b'"kind":"IP","kind":'),
        data.replace(b'"IP"', b"NaN"),
        data.replace(b'"IP"', b"Infinity"),
        data.replace(b'"IP"', b"-Infinity"),
        data + b"{}",
        data.decode().encode("utf-16"),
        b"\xff",
        b"[" * 5000 + b"]" * 5000,
    ):
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$") as exc:
            _match(bad)
        assert exc.value.__context__ is None


def test_only_closed_v1_documents_with_ascii_revisions_are_admitted() -> None:
    assert _match(_snapshot(revision="9" * 64)).revision == "9" * 64
    for data in (
        _snapshot(version="local-ioc-v2"),
        _snapshot(extra="unexpected"),
        _snapshot(indicators={}),
        _snapshot(indicators=None),
        _snapshot(indicators="[]"),
        b"{}",
        _snapshot(revision=None),
        _snapshot(revision="_start"),
        _snapshot(revision="9" * 65),
        _snapshot(revision="v\n"),
        _snapshot(revision="révision"),
        _snapshot(revision=""),
    ):
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
            _match(data)


def test_snapshot_requires_ordered_strict_utc_instants() -> None:
    precise = _snapshot(approved_at="2026-01-01T00:00:00.123456Z")
    assert _match(precise).approved_at == _APPROVAL.replace(microsecond=123456)
    for bad in (
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:00:00",
        "2026-01-01 00:00:00Z",
        "2026-01-01T00:00Z",
        "20260101T000000Z",
        "2026-01-01T00:00:00.0000001Z",
        "2026-01-01T00:00:00,01Z",
        "2026-01-01T00:00:00.１Z",
        "2025-02-29T00:00:00Z",
        "2026-01-01T00:00:60Z",
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        None,
    ):
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$") as exc:
            _match(_snapshot(approved_at=bad))
        assert exc.value.__context__ is None
    with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
        _match(_snapshot(expires_at="2026-01-03T01:00:00+01:00"))


def test_observation_identity_and_clocks_are_required_even_without_a_snapshot() -> None:
    naive = _REVIEW.replace(tzinfo=None)
    for peer, at, review in (
        ("2001:db8::1%zone", _REVIEW, _REVIEW),
        ("192.0.2.0/24", _REVIEW, _REVIEW),
        ("example.test", _REVIEW, _REVIEW),
        ("192.0.2.10 ", _REVIEW, _REVIEW),
        (_PEER, naive, _REVIEW),
        (_PEER, _REVIEW, naive),
    ):
        rows = (Observation(_PEER, _REVIEW), Observation(peer, at))
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$") as exc:
            match_snapshot(rows, data=None, approved_sha256=None, reviewed_at=review)
        assert exc.value.__context__ is None
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
            _match(_snapshot(_IP), *rows, reviewed_at=review)


@pytest.mark.parametrize("tail", [-1, 1000, True, 0.0])
def test_observation_submicrosecond_clock_is_bounded_even_without_a_snapshot(tail: int) -> None:
    assert astuple(Observation(_PEER, _REVIEW, None, None)) == (_PEER, _REVIEW, None, None, 0)
    row = Observation(_PEER, _REVIEW, None, None, tail)
    with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
        match_snapshot((row,), data=None, approved_sha256=None, reviewed_at=_REVIEW)


def test_unusable_timezone_is_a_closed_clock_rejection() -> None:
    class UnknownZone(tzinfo):
        def utcoffset(self, dt: datetime | None) -> timedelta:
            raise NotImplementedError("unavailable zone")

        def dst(self, dt: datetime | None) -> None:
            return None

        def tzname(self, dt: datetime | None) -> None:
            return None

    bad = _REVIEW.replace(tzinfo=UnknownZone())
    with pytest.raises((ValueError, NotImplementedError)) as exc:
        _match(_snapshot(), Observation(_PEER, bad))
    assert type(exc.value) is ValueError
    assert exc.value.args == ("SNAPSHOT_INVALID",)
    assert exc.value.__context__ is None


@pytest.mark.parametrize("excess", ["rows", "peers"])
def test_pre_filter_caps_count_raw_rows_but_only_numeric_peers(excess: str) -> None:
    rows = tuple(Observation(f"2001:db8::{n:x}", _EXPIRY) for n in range(1, 257))
    alias = Observation("2001:0DB8:0:0:0:0:0:1", _EXPIRY)
    full = rows + (alias,) * (8192 - len(rows))
    assert _match(_snapshot(), *full).state == "READY"
    overflow = full + (alias,) if excess == "rows" else rows + (Observation(_PEER, _EXPIRY),)
    with pytest.raises(ValueError, match="^SNAPSHOT_LIMIT$"):
        _match(_snapshot(_IP), *overflow)
    with pytest.raises(ValueError, match="^SNAPSHOT_LIMIT$"):
        match_snapshot(overflow, data=None, approved_sha256=None, reviewed_at=_REVIEW)


def test_exact_ip_hit_is_unique_per_numeric_peer_and_stable_across_orders() -> None:
    v6 = "2001:db8::b"
    aliases = (_IP | {"value": "2001:0DB8::B"}, _IP | {"value": v6, "source": "test-2"})
    rows = (
        Observation(v6, _REVIEW),
        Observation("2001:db8::000b", _REVIEW),
        Observation("192.0.2.11", _REVIEW),
        Observation(_PEER, _REVIEW),
    )
    expected = (Hit(_PEER, ("IP",), 1), Hit(v6, ("IP",), 1))
    assert _match(_snapshot(*aliases, _IP, _IP), *rows, *rows).hits == expected
    assert _match(_snapshot(_IP, *reversed(aliases)), *reversed(rows)).hits == expected


def test_invalid_entry_after_valid_hit_rejects_the_whole_snapshot() -> None:
    invalid: tuple[object, ...] = (
        _IP | {"extra": "ignored"},
        _IP | {"source": "a/b"},
        _IP | {"source": "a" * 65},
        _IP | {"source": 1},
        {"kind": "IP", "value": _PEER},
        _IP | {"kind": "JA3", "value": "a" * 32},
        _IP | {"kind": []},
        _IP | {"kind": "ip"},
        _IP | {"value": 1},
        _IP | {"value": "2001:db8::1%zone"},
        _IP | {"value": "192.0.2.0/24"},
        _IP | {"value": "example.test"},
        None,
    )
    for entry in invalid:
        data = _snapshot(_IP, entry)
        for when in (_REVIEW, _EXPIRY):
            with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$") as exc:
                _match(data, Observation(_PEER, _REVIEW), reviewed_at=when)
            assert exc.value.__context__ is None


@pytest.mark.parametrize(
    ("when", "state"),
    [(_APPROVAL - _TICK, "FUTURE"), (_EXPIRY, "EXPIRED"), (_EXPIRY + _TICK, "EXPIRED")],
)
def test_non_ready_snapshot_never_grants_a_hit(when: datetime, state: str) -> None:
    data = _snapshot(_IP)
    row = Observation(_PEER, _APPROVAL)
    assert _match(data, row, reviewed_at=_APPROVAL).hits == (Hit(_PEER, ("IP",), 1),)
    result = _match(data, row, reviewed_at=when.astimezone(timezone(timedelta(hours=9))))
    assert result == Matches(state, "r1.0_test-1", _APPROVAL, _EXPIRY, (), 0)


def test_ready_counts_every_outside_row_without_retrospective_or_future_credit() -> None:
    other = "192.0.2.11"
    data = _snapshot(_IP, _IP | {"value": other})
    early = Observation(_PEER, _APPROVAL - _TICK)
    rows = (
        early,
        early,
        Observation(_PEER, _REVIEW + _TICK),
        Observation(_PEER, _EXPIRY),
        Observation("192.0.2.12", _EXPIRY),
        Observation(other, _REVIEW.astimezone(timezone(timedelta(hours=-5)))),
    )
    result = _match(data, *rows)
    assert result.hits == (Hit(other, ("IP",), 1),)
    assert result.outside_count == 5
    assert _match(_snapshot(), *rows).outside_count == 5


def _accepted_hits(data: bytes, *rows: Observation) -> tuple[Hit, ...]:
    try:
        return _match(data, *rows).hits
    except ValueError as error:
        pytest.fail(f"valid indicator rejected: {error}")


def test_exact_multilabel_domain_hits_include_only_safe_canonical_aliases() -> None:
    data = _snapshot(
        _IP,
        _DOMAIN,
        _DOMAIN | {"value": "example.test", "source": "test-2"},
        _DOMAIN | {"value": "Bücher.test"},
        _DOMAIN | {"value": "strasse.test"},
    )
    rows = (
        Observation(_PEER, _APPROVAL, "example.test"),
        Observation(_PEER, _REVIEW, "EXAMPLE.test."),
        Observation(_PEER, _REVIEW, "xn--bcher-kva.test."),
        Observation(_PEER, _EXPIRY, "strasse.test"),
        Observation("192.0.2.11", _REVIEW, "bücher.test"),
        Observation("192.0.2.12", _REVIEW, "sub.example.test"),
        Observation("192.0.2.12", _REVIEW, ".example.test"),
        Observation("192.0.2.12", _REVIEW, "straße.test"),
    )
    assert _accepted_hits(data, *rows) == (
        Hit(_PEER, ("DOMAIN", "IP"), 3),
        Hit("192.0.2.11", ("DOMAIN",), 1),
    )
    for name in ("test", "test.", ".example.test", "*.example.test", _PEER, "straße.test", ""):
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
            _match(_snapshot(_DOMAIN | {"value": name}))


def test_only_explicit_sha256_certificates_contribute_distinct_exact_hits() -> None:
    digest = "Ab01" * 16
    cert = {"kind": "CERT_SHA256", "value": digest, "source": "test-1"}
    data = _snapshot(
        _IP,
        _DOMAIN,
        cert,
        cert | {"value": digest.upper(), "source": "test-2"},
        cert | {"value": "f" * 64},
    )
    rows = (
        Observation(_PEER, _APPROVAL, "example.test", digest.lower()),
        Observation(_PEER, _REVIEW, cert_sha256=digest.upper()),
        Observation(_PEER, _REVIEW, cert_sha256="F" * 64),
        Observation("192.0.2.11", _REVIEW, "unsupported", digest),
        Observation("192.0.2.12", _APPROVAL - _TICK, cert_sha256=digest),
    )
    assert _accepted_hits(data, *rows, *rows) == (
        Hit(_PEER, ("CERT_SHA256", "DOMAIN", "IP"), 4),
        Hit("192.0.2.11", ("CERT_SHA256",), 1),
    )
    for bad in (
        digest[:32],
        digest[:-1],
        digest + "a",
        "x" * 64,
        "sha256:" + digest,
        digest + "\n",
    ):
        row = Observation("192.0.2.12", _REVIEW, cert_sha256=bad)
        assert _match(data, row).hits == ()
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
            _match(_snapshot(cert | {"value": bad}))
