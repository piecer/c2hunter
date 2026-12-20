"""Synthetic allowlist admission must not edit the submitted domain literal."""

from datetime import UTC, datetime

import pytest
from c2hunter_analysis.domain import AllowlistEntry
from c2hunter_analysis.domain_suffix import valid_domain_suffix
from pydantic import ValidationError

from c2hunter_controller.c2_evaluation_manifest import EvaluationAllowlist
from c2hunter_controller.schemas import AllowlistCreate

VALID = (".Example.Test.", "BÜCHER.test", ".XN--BCHER-KVA.Test.")
INVALID = (
    " ",
    ".",
    "..example.test",
    "example.test..",
    "a..test",
    " example.test ",
    "203.0.113.1.",
    "2001:db8::1",
    "*.test",
    "https://test",
    "e\x00.test",
    "faß.test",
    "xn--a.test",
    "xn--n3h.test",
    "xn--fa-hia.test",
    "ü" * 58 + ".test",
    ".".join(["a" * 63] * 4),
    b"example.test",
)


def _record(value: object) -> dict[str, object]:
    return {"type": "DOMAIN_SUFFIX", "value": value, "description": "synthetic"}


@pytest.mark.parametrize("value", VALID)
def test_allowlist_retains_policy_text_through_saved_mapping(value: str) -> None:
    saved = AllowlistCreate.model_validate(_record(value)).model_dump(mode="json")
    assert saved == {**_record(value), "enabled": True, "expires_at": None}
    policy = AllowlistEntry.from_mapping(saved)
    assert policy.value == value
    name = "example.test" if value == VALID[0] else "bücher.test"
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert policy.matches_metrics("203.0.113.2", [{"domain": name}], now)


@pytest.mark.parametrize("value", INVALID)
def test_allowlist_rejects_invalid_suffix_before_storage(value: object) -> None:
    with pytest.raises(ValidationError):
        AllowlistCreate.model_validate(_record(value))


@pytest.mark.parametrize("value", VALID)
def test_evaluation_uses_the_same_literal_as_new_settings(value: str) -> None:
    assert valid_domain_suffix(value)
    payload = AllowlistCreate.model_validate(_record(value)).model_dump_json()
    assert EvaluationAllowlist.model_validate_json(payload).value == value


@pytest.mark.parametrize("value", INVALID)
def test_evaluation_refuses_malformed_suffix_even_if_disabled(value: object) -> None:
    assert not valid_domain_suffix(value)
    with pytest.raises(ValidationError):
        EvaluationAllowlist.model_validate({**_record(value), "enabled": False})


def test_non_domain_rules_keep_their_normalization() -> None:
    for kind, supplied, normalized in (
        ("CIDR", "203.0.113.9/24", "203.0.113.0/24"),
        ("TRUSTED_DNS", "2001:0db8::1", "2001:db8::1"),
        ("TLS_FINGERPRINT", "  Ab:C  ", "ab:c"),
        ("CERT_FINGERPRINT", "  AABB  ", "aabb"),
    ):
        assert AllowlistCreate(type=kind, value=supplied, description="fixture").value == normalized
