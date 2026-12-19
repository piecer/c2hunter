"""Literal LIVE capture selectors and their bounded projection onto Go packet labels."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .schemas import Direction

# packet.Protocol as encoded by flowbatch.protocolName. An unsupported selector
# must never become a wildcard just because it cannot occur on this sensor.
_PROTOCOLS = frozenset({"TCP", "UDP", "ICMP", "UNKNOWN"})
_MAX_PROTOCOL_LENGTH = max(map(len, _PROTOCOLS))
_DIRECTIONS = frozenset(d.value for d in Direction)


@dataclass(frozen=True, slots=True)
class CaptureScope:
    directions: frozenset[str]
    protocols: frozenset[str]
    requested_protocols: Sequence[str]

    @classmethod
    def from_capture(cls, capture: dict[str, Any]) -> CaptureScope:
        directions = capture.get("directions", [])
        protocols = capture.get("protocols", [])
        return cls(
            _DIRECTIONS.intersection(directions) if directions else _DIRECTIONS,
            _PROTOCOLS.intersection(p.upper() for p in protocols if len(p) <= _MAX_PROTOCOL_LENGTH)
            if protocols
            else _PROTOCOLS,
            protocols,
        )

    def assignment(self) -> dict[str, list[str]]:
        # Explicit allowlists: an empty wire dimension matches nothing. An empty
        # request, in contrast, expands to all packet labels for that dimension.
        return {"directions": sorted(self.directions), "protocols": sorted(self.protocols)}

    def matches(self, row: dict[str, Any]) -> bool:
        if row["direction"] not in self.directions:
            return False
        if not self.requested_protocols:
            return True
        protocol = row["protocol"].upper()
        if protocol in _PROTOCOLS:
            return protocol in self.protocols
        # Other producers can report additional literal protocol names. Consult
        # the original request only for those, without copying it into each job.
        return any(p.upper() == protocol for p in self.requested_protocols)
