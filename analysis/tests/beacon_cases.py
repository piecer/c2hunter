"""Synthetic numeric observations for offline validation; no packets or connections."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import accumulate, product

START = datetime(2025, 4, 8, tzinfo=UTC)
# Fixed variations in recorded intervals, independent of scoring and feature selection.
VARIATION = (10, -6, 3, -10, 8, -5, 1, 6, -7)
MISSING = {0: (), 10: (4,), 30: (1, 4, 7)}


@dataclass(frozen=True)
class Case:
    family: int
    persistent: bool
    jitter: int
    loss: int
    minutes: int
    sensor: str = "validation"
    start: datetime = START

    @property
    def key(self):
        return self.family, self.persistent, self.jitter, self.loss, self.minutes

    @property
    def host(self):
        return "10.77.0.4" if self.family == 4 else "fd00:77::4"

    @property
    def peer(self):
        return "203.0.113.88" if self.family == 4 else "2001:db8:1::88"

    @property
    def seconds(self):
        gaps = (self.minutes * 60 * (1000 + self.jitter * n) // 1000 for n in VARIATION)
        return [t for i, t in enumerate(accumulate(gaps, initial=0)) if i not in MISSING[self.loss]]

    @property
    def retained(self):
        return len(self.seconds)

    @property
    def end(self):
        return self.start + timedelta(seconds=self.seconds[-1] + 2)

    def records(self, role="reference"):
        assert role in ("reference", "polling", "monitoring", "updater", "unsupported")
        times = self.seconds
        groups = [times] if self.persistent else [[t] for t in times]
        rows = []
        for index, group in enumerate(groups):
            rows.append(self._row(group, index, False, role))
            if role != "monitoring":
                rows.append(self._row(group, index, True, role))
        return rows

    def _row(self, times, index, inbound, role):
        offset = 50_000 if inbound else 0
        first_payload_us = 1_100_000 if inbound else 150_000
        sizes = [96 if inbound else 48] * len(times)
        if inbound and role == "updater":
            sizes = [80 + 320 * ((i + index) % 4) for i in range(len(times))]
        # Connection metadata qualifies the stream but adds no payload observations.
        packets = len(times) + (1 if inbound else 2)
        us = [(t - times[0]) * 1_000_000 + first_payload_us for t in times]
        unknown = role == "unsupported"
        observation = {
            "v": 1,
            "kind": "AGGREGATE",
            "state": "UNSUPPORTED" if unknown else "COMPLETE",
            "payload_packets": None if unknown else len(times),
            "bursts": [] if unknown else [[u, u, 1, b] for u, b in zip(us, sizes, strict=True)],
            "parser": "UNSUPPORTED" if unknown else "INCOMPLETE",
            "meta": [],
        }
        stamp = self.start + timedelta(seconds=times[0], microseconds=offset)
        return {
            "sensor_id": self.sensor,
            "timestamp": stamp.isoformat(),
            "source_ip": self.peer if inbound else self.host,
            "destination_ip": self.host if inbound else self.peer,
            "source_port": 8443 if inbound else 51000 + index,
            "destination_port": 51000 + index if inbound else 8443,
            "protocol": "TCP",
            "direction": "INBOUND" if inbound else "OUTBOUND",
            "packet_count": packets,
            "total_bytes": sum(sizes) + 60 * packets,
            "duration_seconds": us[-1] / 1_000_000,
            "payload_length": sizes[0],
            "tcp_flags_observed": True,
            "tcp_ack_count": len(times) + 1,
            "tcp_ack_only_count": int(not inbound),
            "tcp_syn_count": 1,
            "tcp_syn_only_count": int(not inbound),
            "tcp_syn_ack_count": int(inbound),
            "c2_observation": json.dumps(observation, separators=(",", ":")),
        }


def validation_cases():
    for key in product((4, 6), (False, True), (10, 30, 50), (0, 10, 30), (5, 30, 120)):
        yield Case(*key)
