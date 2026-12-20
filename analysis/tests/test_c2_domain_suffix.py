"""Synthetic DOMAIN_SUFFIX decisions at the evidence and scoring boundaries."""

from datetime import UTC, datetime

import pytest

from c2hunter_analysis import domain_suffix
from c2hunter_analysis.domain import AllowlistEntry, Evidence
from c2hunter_analysis.domain_suffix import domain_matches_suffix, valid_domain_suffix
from c2hunter_analysis.scoring import score_candidates

NOW = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "203.0.113.9"


@pytest.mark.parametrize(
    ("domain", "suffix", "excluded"),
    [
        ("evilExample.test", "Example.test", False),
        ("NOTexample.test.", ".example.test", False),
        ("example.test.other", "example.test", False),
        ("EXAMPLE.test", ".Example.Test.", True),
        ("a.b.eXample.test.", "Example.Test.", True),
        ("example.test.", "EXAMPLE.TEST", True),
    ],
)
def test_only_complete_labels_suppress_scored_evidence(
    domain: str, suffix: str, excluded: bool
) -> None:
    policy = AllowlistEntry("DOMAIN_SUFFIX", suffix, "synthetic")
    item = Evidence(
        PEER, "COMMON_DESTINATION", "synthetic", "1", 20, 20, "fixture", metrics={"domain": domain}
    )
    baseline = score_candidates([item], now=NOW)
    assert len(baseline) == 1
    assert score_candidates([item], allowlist=[policy], now=NOW) == ([] if excluded else baseline)


@pytest.mark.parametrize(
    "token",
    [
        "",
        ".",
        "..example.test",
        "example.test..",
        "a..example.test",
        " example.test",
        "example.test\n",
        "a\x00.example.test",
        "*.example.test",
        "a_b.example.test",
        "-a.example.test",
        "a-.example.test",
        "ab--cd.example.test",
        "https://example.test",
        "example.test:443",
        "203.0.113.9",
        "0203.0.113.009",
        "2001:db8::1",
        "[2001:db8::1]",
        "a" * 64 + ".example.test",
    ],
)
def test_malformed_stored_suffix_and_observation_are_inert(token: str) -> None:
    entry = AllowlistEntry("DOMAIN_SUFFIX", token, "synthetic")
    assert not entry.matches_metrics(PEER, [{"domain": token}, {"domain": "example.test"}], NOW)
    assert not domain_matches_suffix(token, "example.test")


def test_observation_is_not_policy_and_cannot_be_coerced() -> None:
    for value in (None, False, 42, b"test", ["test"], ".example.test", "..example.test."):
        assert not domain_matches_suffix(value, "test")
        assert not domain_matches_suffix("test", value)
    assert not domain_matches_suffix("203.0.113.9.", "113.9")


def test_name_limit_applies_after_optional_dots_but_before_matching() -> None:
    name = ".".join(["a" * 63] * 3 + ["b" * 61])
    assert len(name) == 253
    assert domain_matches_suffix(name + ".", "." + name + ".")
    assert not domain_matches_suffix(name + "b", name + "b")
    assert not domain_matches_suffix("a." + name, name)
    assert domain_matches_suffix("a-b.123.example.test.", ".example.test")


@pytest.mark.parametrize("token", [None, False, True, 3.14, ["test"]])
def test_historical_policy_does_not_turn_a_non_string_into_a_label(token: object) -> None:
    record = {"type": "domain_suffix", "value": token, "description": "legacy"}
    policy = AllowlistEntry.from_mapping(record)
    assert not policy.matches_metrics(PEER, [{"domain": f"host.{token}"}], NOW)
    assert record["value"] is token
    assert AllowlistEntry.from_mapping({**record, "type": "TLS_FINGERPRINT"}).value == str(token)


@pytest.mark.parametrize(
    ("literal", "ascii_label"),
    [("BÜCHER", "XN--BCHER-KVA"), ("例子", "xn--fsqu00a"), ("한국", "xn--3e0b707e")],
)
def test_idn_round_trips_in_both_directions(literal: str, ascii_label: str) -> None:
    policy = AllowlistEntry("DOMAIN_SUFFIX", f".{literal}.Test.", "synthetic")
    assert policy.matches_metrics(PEER, [{"domain": f"a.{ascii_label}.test"}], NOW)
    assert domain_matches_suffix(f"{literal}.test.", f"{ascii_label}.TEST")
    assert not domain_matches_suffix(f"not{literal}.test", f"{ascii_label}.test")
    assert not domain_matches_suffix(f"not{ascii_label}.test", f"{literal}.test")


@pytest.mark.parametrize(
    "label",
    [
        "faß",
        "faẞ",
        "K",
        "İ",
        "Ａ",
        "a\u00adb",
        "a\u200db",
        "bu\u0308cher",
        "a\u3002b",
        "a\uff0eb",
        "a\uff61b",
        "a\ud800",
        "☃",
        "\u0301a",
        "a_ü",
        "a/ü",
        "-ü",
        "ü-",
        "ab--é",
        "xn--ü",
        "xn--",
        "xn--a",
        "xn--abc-",
        "xn--fa-hia",
        "xn--n3h",
        "xn--a-wbb",
        "xn----zfa",
        "xn--ab---epa",
        "xn--a-qib",
        "xn--" + "z" * 59,
        "ü" * 58,
    ],
)
def test_malformed_or_lossy_idn_cannot_inherit_a_valid_parent(label: str) -> None:
    token = f"{label}.test"
    assert not domain_matches_suffix(token, "test")
    assert not domain_matches_suffix(token, token)
    assert not domain_matches_suffix("fass.test", token)


def test_idn_limits_count_encoded_octets_and_reject_unbounded_text() -> None:
    longest = "ü" * 57
    name = ".".join([longest] * 3 + ["ü" * 55])
    assert len(name.encode("idna")) == 253
    assert domain_matches_suffix(name, "." + name.encode("idna").decode("ascii") + ".")
    assert not domain_matches_suffix(name + "ü", name + "ü")
    oversized = "ü" * 100_000 + ".test"
    assert not domain_matches_suffix(oversized, "test")
    assert not domain_matches_suffix("a.test", oversized)


@pytest.mark.parametrize("address", ["0x7f.0.0.1", "0xc0000201", "0XCB.0X0.0X71.0X09"])
def test_ip_shorthand_is_not_a_domain(address: str) -> None:
    assert not valid_domain_suffix(f".{address}.")
    assert not domain_matches_suffix(address, address)
    assert domain_matches_suffix(f"{address}.test", "test")


@pytest.mark.parametrize("label", ["\u115f", "\u1160", "\u1100", "\u0640", "a١", "aא"])
def test_idn_rejects_fillers_uncombined_jamo_and_ambiguous_direction(label: str) -> None:
    for token in (label, "xn--" + label.encode("punycode").decode("ascii")):
        assert not valid_domain_suffix(token)
        assert not domain_matches_suffix(f"{token}.test", "test")
    assert domain_matches_suffix("مثال.test", "xn--mgbh0fb.test")


@pytest.mark.parametrize("suffix", ["xn--" + "z" * 59, "BÜCHER.test"])
def test_idn_policy_work_is_not_multiplied_by_metric_count(
    suffix: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0
    original = domain_suffix._domain_key

    def measured(value: object, *, policy: bool) -> str | None:
        nonlocal calls
        if policy:
            calls += 1
        return original(value, policy=policy)

    monkeypatch.setattr(domain_suffix, "_domain_key", measured)
    entry = AllowlistEntry("DOMAIN_SUFFIX", suffix, "fixture")
    metrics = [{}, {"domain": "other.test"}] * 64 + [{"domain": "a.xn--bcher-kva.test"}]
    assert entry.matches_metrics(PEER, metrics, NOW) is (suffix == "BÜCHER.test")
    assert calls == 1
