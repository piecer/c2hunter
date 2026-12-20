"""Local domain policy matching; never resolve observed names."""

import re
import unicodedata
from collections.abc import Callable, Iterable

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_NUMERIC_PART = re.compile(r"[0-9]+|0x[0-9a-f]+")


def _idn_character(char: str) -> bool:
    if char.isascii():
        return char.isalnum() or char == "-"
    # Only letters known to the stdlib IDNA codec's Unicode tables. Exclude
    # standalone Hangul Jamo (including invisible fillers), not composed syllables.
    return not "\u1100" <= char <= "\u11ff" and unicodedata.ucd_3_2_0.category(char) in {"Ll", "Lo"}


def _idn_key(label: str) -> str | None:
    # Deliberately narrow: normalized letters, ASCII digits and internal
    # hyphens. The stdlib codec alone admits symbols and maps e.g. ß to ss.
    if (
        label.isascii()
        or label.startswith("-")
        or label.endswith("-")
        or label[2:4] == "--"
        or not unicodedata.is_normalized("NFKC", label)
        or not all(_idn_character(c) for c in label)
    ):
        return None
    encoded = label.encode("idna")
    if len(encoded) > 63 or encoded.decode("idna") != label:
        return None
    return encoded.decode("ascii")


def _label_key(label: str) -> str | None:
    if not 1 <= len(label) <= 63:
        return None
    lower = label.lower()
    try:
        if not label.isascii():
            if len(lower) != len(label) or not unicodedata.is_normalized("NFKC", label):
                return None
            return _idn_key(lower)
        if not _LABEL.fullmatch(lower):
            return None
        if lower.startswith("xn--"):
            decoded = lower.encode("ascii").decode("idna")
            return lower if _idn_key(decoded) == lower else None
        return lower if lower[2:4] != "--" else None
    except UnicodeError:
        return None


def _domain_key(value: object, *, policy: bool) -> str | None:
    # Bound the raw text before splitting, case conversion or label validation.
    if not isinstance(value, str) or len(value) > 255:
        return None
    if policy:
        value = value.removeprefix(".")
    name = value.removesuffix(".")
    if len(name) > 253:
        return None
    labels = []
    for label in name.split("."):
        key = _label_key(label)
        if key is None:
            return None
        labels.append(key)
    # Reject numeric hosts, including short, octal and hexadecimal IPv4 forms.
    if all(_NUMERIC_PART.fullmatch(label) for label in labels):
        return None
    result = ".".join(labels)
    return result if len(result) <= 253 else None


def valid_domain_suffix(value: object) -> bool:
    """Validate the literal without changing the representation stored by callers."""
    return _domain_key(value, policy=True) is not None


def _matches_key(name: str, policy: str) -> bool:
    return name == policy or name.endswith("." + policy)


def domain_matches_suffix(domain: object, suffix: object) -> bool:
    return any_domain_matches_suffix((domain,), suffix)


def suffix_matcher(suffixes: Iterable[str]) -> Callable[[object], bool]:
    """Compile one admitted policy locally. Never cache private names between jobs."""
    keys = {key for suffix in suffixes if (key := _domain_key(suffix, policy=True))}
    endings = tuple("." + key for key in keys)

    def matches(domain: object) -> bool:
        if not keys or not isinstance(domain, str):
            return False
        name = _domain_key(domain, policy=False)
        return name is not None and (name in keys or name.endswith(endings))

    return matches


def any_domain_matches_suffix(domains: Iterable[object], suffix: object) -> bool:
    """Prepare a suffix at most once, and not at all for absent domain metrics."""
    policy = None
    for domain in domains:
        if not isinstance(domain, str):
            continue
        if policy is None:
            policy = _domain_key(suffix, policy=True)
            if policy is None:
                return False
        name = _domain_key(domain, policy=False)
        if name is not None and _matches_key(name, policy):
            return True
    return False


def common_domain_suffix(domains: Iterable[object], suffixes: object) -> tuple[int, str | None]:
    """Count distinct valid domains, but require complete coverage for CDN trust."""
    names: set[str] = set()
    complete = True
    for domain in domains:
        key = _domain_key(domain, policy=False)
        if key is None:
            complete = False
        else:
            names.add(key)
    if not complete or not names or not isinstance(suffixes, list | tuple | set | frozenset):
        return len(names), None
    matches = (
        policy
        for suffix in suffixes
        if (policy := _domain_key(suffix, policy=True)) is not None
        and all(_matches_key(name, policy) for name in names)
    )
    return len(names), min(matches, default=None)
