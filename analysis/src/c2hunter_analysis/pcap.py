from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Any

from .c2_packet_observation import PacketObservationBudget
from .ddos_packets import packet_sample
from .payload_features import extract_payload_features


class PcapParseError(ValueError):
    def __init__(self, message: str, code: str = "INVALID_PCAP") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class PcapParseResult:
    records: tuple[dict[str, Any], ...]
    capture_format: str
    captured_packet_count: int
    parsed_packet_count: int
    skipped_packet_count: int
    link_types: tuple[int, ...]
    start_time: datetime
    end_time: datetime
    truncated: bool


@dataclass(frozen=True)
class PcapBytePrefix:
    content: bytes
    scanned_bytes: int
    packet_count: int
    byte_limited: bool
    packet_limited: bool

    @property
    def truncated(self) -> bool:
        return self.byte_limited or self.packet_limited


@dataclass(frozen=True)
class _CapturedPacket:
    timestamp: datetime
    link_type: int
    data: bytes
    original_length: int
    packet_index: int
    interface_id: int


@dataclass(frozen=True)
class _PcapNgInterface:
    interface_id: int
    link_type: int
    snaplen: int
    timestamp_resolution: float = 0.000001
    timestamp_offset: int = 0


Network = IPv4Network | IPv6Network

_CLASSIC_MAGIC: dict[bytes, tuple[str, float]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_PCAPNG_SECTION = b"\x0a\x0d\x0d\x0a"
_MAX_CAPTURED_PACKET_BYTES = 16 * 1024 * 1024
_MAX_SLL2_INTERFACES = 65_536


def bounded_pcap_prefix(
    content: bytes, max_bytes: int, *, max_packets: int | None = None
) -> PcapBytePrefix:
    """Return the largest complete capture prefix within inclusive limits."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    if max_packets is not None and max_packets < 1:
        raise ValueError("max_packets must be positive")
    if content[:4] in _CLASSIC_MAGIC:
        if len(content) < 24:
            raise PcapParseError("classic PCAP global header is truncated")
        if max_bytes < 24:
            return PcapBytePrefix(
                content=b"",
                scanned_bytes=0,
                packet_count=0,
                byte_limited=True,
                packet_limited=False,
            )
        endian, _resolution = _CLASSIC_MAGIC[content[:4]]
        offset = 24
        packet_count = 0
        byte_limited = False
        packet_limited = False
        source_exceeds_limit = len(content) > max_bytes
        while offset < len(content):
            if source_exceeds_limit and max_bytes - offset < 16:
                byte_limited = True
                break
            packet_limited = max_packets is not None and packet_count >= max_packets
            if packet_limited:
                break
            if len(content) - offset < 16:
                raise PcapParseError("classic PCAP packet header is truncated")
            captured_length = struct.unpack_from(f"{endian}I", content, offset + 8)[0]
            packet_end = offset + 16 + captured_length
            if source_exceeds_limit and packet_end > max_bytes:
                byte_limited = True
                break
            if captured_length > _MAX_CAPTURED_PACKET_BYTES or packet_end > len(content):
                raise PcapParseError("classic PCAP packet data is truncated or oversized")
            packet_count += 1
            offset = packet_end
        scanned_bytes = min(offset, len(content))
        return PcapBytePrefix(
            content=content[:scanned_bytes],
            scanned_bytes=scanned_bytes,
            packet_count=packet_count,
            byte_limited=byte_limited,
            packet_limited=packet_limited,
        )
    if content[:4] == _PCAPNG_SECTION:
        offset = 0
        endian = "<"
        packet_count = 0
        byte_limited = False
        packet_limited = False
        source_exceeds_limit = len(content) > max_bytes
        while offset < len(content):
            if source_exceeds_limit and max_bytes - offset < 12:
                byte_limited = True
                break
            if len(content) - offset < 12:
                raise PcapParseError("PCAPNG block header is truncated")
            is_section = content[offset : offset + 4] == _PCAPNG_SECTION
            if is_section:
                endian = _pcapng_endian(content, offset)
            block_type, block_length = struct.unpack_from(f"{endian}II", content, offset)
            is_packet = block_type in {2, 6}
            packet_limited = is_packet and max_packets is not None and packet_count >= max_packets
            if packet_limited:
                break
            if block_length < 12 or block_length % 4:
                raise PcapParseError("PCAPNG block length is invalid")
            block_end = offset + block_length
            if source_exceeds_limit and block_end > max_bytes:
                byte_limited = True
                break
            if block_end > len(content):
                raise PcapParseError("PCAPNG block length is invalid")
            trailing_length = struct.unpack_from(f"{endian}I", content, block_end - 4)[0]
            if trailing_length != block_length:
                raise PcapParseError("PCAPNG block length trailer does not match")
            if is_packet:
                packet_count += 1
            offset = block_end
        scanned_bytes = min(offset, len(content))
        return PcapBytePrefix(
            content=content[:scanned_bytes],
            scanned_bytes=scanned_bytes,
            packet_count=packet_count,
            byte_limited=byte_limited,
            packet_limited=packet_limited,
        )
    raise PcapParseError("file is not a classic PCAP or PCAPNG capture")


def _capture_packets(content: bytes, max_packets: int) -> tuple[str, Iterator[_CapturedPacket]]:
    if content[:4] in _CLASSIC_MAGIC:
        return "PCAP", _iter_classic_pcap(content, max_packets)
    if content[:4] == _PCAPNG_SECTION:
        return "PCAPNG", _iter_pcapng(content, max_packets)
    raise PcapParseError("file is not a classic PCAP or PCAPNG capture")


def parse_pcap(
    content: bytes,
    *,
    sensor_id: str,
    internal_networks: Sequence[str],
    max_packets: int = 2_000_000,
    retain_packet_bytes: bool = True,
    retain_packet_bytes_as_bytes: bool = False,
    retain_payload_sample_bytes: int = 0,
    allow_no_supported_packets: bool = False,
    truncate_at_max_packets: bool = False,
    retain_network_evidence: bool = False,
    retain_c2_observations: bool = False,
) -> PcapParseResult:
    """Parse bounded PCAP/PCAPNG bytes into the existing flow-analysis contract."""
    if max_packets < 1:
        raise ValueError("max_packets must be positive")
    if not 0 <= retain_payload_sample_bytes <= 256:
        raise ValueError("retain_payload_sample_bytes must be between 0 and 256")
    networks = _networks(internal_networks)
    iterator_max_packets = max_packets + 1 if truncate_at_max_packets else max_packets
    capture_format, packets = _capture_packets(content, iterator_max_packets)
    observations = PacketObservationBudget() if retain_c2_observations else None
    records: list[dict[str, Any]] = []
    captured_packet_count = 0
    captured_timestamps: list[datetime] = []
    link_types: set[int] = set()
    truncated = False
    # Every PCAPNG IDB occupies at least 20 bytes, including IDBs not yet
    # encountered and those in later sections. Reserve their entire possible
    # ordinal range without a second scan or an unbounded container-ID set.
    container_interface_bound = len(content) // 20 if capture_format == "PCAPNG" else 1
    capture_interfaces: dict[tuple[int, int], int] = {}
    for packet in packets:
        if truncate_at_max_packets and captured_packet_count >= max_packets:
            truncated = True
            break
        captured_packet_count += 1
        captured_timestamps.append(packet.timestamp)
        link_types.add(packet.link_type)
        decoded = _decode_packet(
            packet,
            sensor_id,
            networks,
            retain_packet_bytes,
            retain_packet_bytes_as_bytes,
            retain_payload_sample_bytes,
            retain_network_evidence,
            observations,
        )
        if decoded is not None:
            if retain_network_evidence:
                interface_id = _capture_interface_id(
                    packet, capture_interfaces, container_interface_bound
                )
                decoded["capture_interface_id"] = interface_id
                if interface_id is None:
                    # Unknown/exhausted provenance cannot support correlation.
                    # Raw bytes and packet-local DDoS samples remain intact.
                    decoded["packet_evidence_complete"] = False
            records.append(decoded)
    if captured_packet_count == 0:
        raise PcapParseError("capture does not contain timestamped packets", "EMPTY_PCAP")
    if not records and not allow_no_supported_packets:
        raise PcapParseError(
            "capture contains no supported IPv4 or IPv6 packets",
            "NO_SUPPORTED_IP_PACKETS",
        )
    return PcapParseResult(
        tuple(records),
        capture_format,
        captured_packet_count,
        len(records),
        captured_packet_count - len(records),
        tuple(sorted(link_types)),
        min(captured_timestamps),
        max(captured_timestamps),
        truncated,
    )


def _capture_interface_id(
    packet: _CapturedPacket,
    interfaces: dict[tuple[int, int], int],
    container_interface_bound: int,
) -> int | None:
    """Return a capture-local opaque uint32, NOT an original OS ifindex.

    Non-SLL2 IDs and raw export container ordinals are unchanged. SLL2
    identities include the globally numbered IDB (which spans sections),
    while sensor_id remains the caller-owned source namespace. Allocation is
    deterministic in packet order, collision-free, and capped independently
    of the caller's packet limit. Never recycle an exhausted identity.
    """
    if packet.link_type != 276:
        return packet.interface_id
    if len(packet.data) < 20:
        return None
    ifindex = int.from_bytes(packet.data[4:8], "big")
    if ifindex == 0:  # SLL2 specifies a 1-based interface index.
        return None
    key = packet.interface_id, ifindex
    if key in interfaces:
        return interfaces[key]
    identity = (2**32 - 1) - len(interfaces)
    if len(interfaces) >= _MAX_SLL2_INTERFACES or identity < container_interface_bound:
        return None
    interfaces[key] = identity
    return identity


def find_pcap_record(
    content: bytes,
    *,
    sensor_id: str,
    internal_networks: Sequence[str],
    predicate: Callable[[dict[str, Any]], bool],
    max_packets: int = 2_000_000,
    retain_payload_sample_bytes: int = 0,
) -> dict[str, Any] | None:
    """Decode until a target record is found without materializing the full capture."""
    if max_packets < 1:
        raise ValueError("max_packets must be positive")
    if not 0 <= retain_payload_sample_bytes <= 256:
        raise ValueError("retain_payload_sample_bytes must be between 0 and 256")
    networks = _networks(internal_networks)
    if content[:4] in _CLASSIC_MAGIC:
        packets = _iter_classic_pcap(content, max_packets)
    elif content[:4] == _PCAPNG_SECTION:
        packets = _iter_pcapng(content, max_packets)
    else:
        raise PcapParseError("file is not a classic PCAP or PCAPNG capture")
    captured_packet_count = 0
    for packet in packets:
        captured_packet_count += 1
        decoded = _decode_packet(
            packet,
            sensor_id,
            networks,
            False,
            False,
            retain_payload_sample_bytes,
        )
        if decoded is not None and predicate(decoded):
            return decoded
    if captured_packet_count == 0:
        raise PcapParseError("capture does not contain timestamped packets", "EMPTY_PCAP")
    return None


def _networks(values: Sequence[str]) -> tuple[Network, ...]:
    try:
        networks = tuple(ip_network(value, strict=False) for value in values)
    except ValueError as exc:
        raise PcapParseError(
            f"invalid internal network: {exc}", "INVALID_INTERNAL_NETWORK"
        ) from exc
    if not networks:
        raise PcapParseError(
            "at least one internal network is required", "INVALID_INTERNAL_NETWORK"
        )
    return networks


def _timestamp(seconds: float) -> datetime:
    try:
        return datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise PcapParseError("capture contains an invalid packet timestamp") from exc


def _iter_classic_pcap(content: bytes, max_packets: int) -> Iterator[_CapturedPacket]:
    if len(content) < 24:
        raise PcapParseError("classic PCAP global header is truncated")
    endian, resolution = _CLASSIC_MAGIC[content[:4]]
    major, minor, _zone, _accuracy, snaplen, link_type = struct.unpack_from(
        f"{endian}HHIIII", content, 4
    )
    if major != 2 or minor != 4:
        raise PcapParseError(f"unsupported classic PCAP version {major}.{minor}")
    if snaplen < 1 or snaplen > _MAX_CAPTURED_PACKET_BYTES:
        raise PcapParseError("classic PCAP snap length is invalid")
    offset = 24
    count = 0
    while offset < len(content):
        if len(content) - offset < 16:
            raise PcapParseError("classic PCAP packet header is truncated")
        seconds, fraction, captured_length, original_length = struct.unpack_from(
            f"{endian}IIII", content, offset
        )
        offset += 16
        if captured_length > _MAX_CAPTURED_PACKET_BYTES or captured_length > len(content) - offset:
            raise PcapParseError("classic PCAP packet data is truncated or oversized")
        if captured_length > original_length or captured_length > snaplen:
            raise PcapParseError(
                "classic PCAP packet length exceeds original length or snap length"
            )
        count += 1
        if count > max_packets:
            raise PcapParseError(
                f"capture exceeds the {max_packets} packet limit", "PCAP_PACKET_LIMIT_EXCEEDED"
            )
        packet = content[offset : offset + captured_length]
        offset += captured_length
        yield _CapturedPacket(
            _timestamp(seconds + fraction / resolution),
            int(link_type & 0xFFFF),
            packet,
            original_length,
            count - 1,
            0,
        )


def _pcapng_endian(content: bytes, offset: int) -> str:
    if len(content) - offset < 12:
        raise PcapParseError("PCAPNG section header is truncated")
    byte_order_magic = content[offset + 8 : offset + 12]
    if byte_order_magic == b"\x4d\x3c\x2b\x1a":
        return "<"
    if byte_order_magic == b"\x1a\x2b\x3c\x4d":
        return ">"
    raise PcapParseError("PCAPNG section has an invalid byte-order magic")


def _iter_pcapng(content: bytes, max_packets: int) -> Iterator[_CapturedPacket]:
    offset = 0
    endian = "<"
    interfaces: list[_PcapNgInterface] = []
    count = 0
    next_interface_id = 0
    saw_section = False
    while offset < len(content):
        if len(content) - offset < 12:
            raise PcapParseError("PCAPNG block header is truncated")
        is_section = content[offset : offset + 4] == _PCAPNG_SECTION
        if is_section:
            endian = _pcapng_endian(content, offset)
        block_type, block_length = struct.unpack_from(f"{endian}II", content, offset)
        if block_length < 12 or block_length % 4 or block_length > len(content) - offset:
            raise PcapParseError("PCAPNG block length is invalid")
        trailing_length = struct.unpack_from(f"{endian}I", content, offset + block_length - 4)[0]
        if trailing_length != block_length:
            raise PcapParseError("PCAPNG block length trailer does not match")

        if is_section:
            saw_section = True
            interfaces = []
        elif not saw_section:
            raise PcapParseError("PCAPNG data appears before a section header")
        elif block_type == 1:
            if block_length < 20:
                raise PcapParseError("PCAPNG interface block is truncated")
            link_type = struct.unpack_from(f"{endian}H", content, offset + 8)[0]
            snaplen = struct.unpack_from(f"{endian}I", content, offset + 12)[0]
            if snaplen < 1 or snaplen > _MAX_CAPTURED_PACKET_BYTES:
                raise PcapParseError("PCAPNG interface snap length is invalid")
            resolution, timestamp_offset = _pcapng_interface_options(
                content, offset + 16, offset + block_length - 4, endian
            )
            interfaces.append(
                _PcapNgInterface(
                    next_interface_id,
                    link_type,
                    snaplen,
                    resolution,
                    timestamp_offset,
                )
            )
            next_interface_id += 1
        elif block_type in {2, 6}:
            minimum = 28 if block_type == 6 else 28
            if block_length < minimum + 4:
                raise PcapParseError("PCAPNG packet block is truncated")
            if block_type == 6:
                interface_id, high, low, captured_length, original_length = struct.unpack_from(
                    f"{endian}IIIII", content, offset + 8
                )
                packet_offset = offset + 28
            else:
                interface_id, _drops, high, low, captured_length, original_length = (
                    struct.unpack_from(f"{endian}HHIIII", content, offset + 8)
                )
                packet_offset = offset + 28
            if interface_id >= len(interfaces):
                raise PcapParseError("PCAPNG packet references an unknown interface")
            padded_length = (captured_length + 3) & ~3
            if (
                captured_length > _MAX_CAPTURED_PACKET_BYTES
                or packet_offset + padded_length > offset + block_length - 4
            ):
                raise PcapParseError("PCAPNG packet data is truncated or oversized")
            count += 1
            if count > max_packets:
                raise PcapParseError(
                    f"capture exceeds the {max_packets} packet limit",
                    "PCAP_PACKET_LIMIT_EXCEEDED",
                )
            interface = interfaces[interface_id]
            if captured_length > original_length or captured_length > interface.snaplen:
                raise PcapParseError(
                    "PCAPNG packet length exceeds original length or interface snap length"
                )
            raw_timestamp = (high << 32) | low
            timestamp = raw_timestamp * interface.timestamp_resolution + interface.timestamp_offset
            yield _CapturedPacket(
                _timestamp(timestamp),
                interface.link_type,
                content[packet_offset : packet_offset + captured_length],
                original_length,
                count - 1,
                interface.interface_id,
            )
        elif block_type == 3:
            raise PcapParseError(
                "PCAPNG simple packet blocks have no timestamp and are not supported",
                "UNSUPPORTED_PCAPNG_BLOCK",
            )
        offset += block_length


def _pcapng_interface_options(
    content: bytes, start: int, end: int, endian: str
) -> tuple[float, int]:
    resolution = 0.000001
    timestamp_offset = 0
    offset = start
    while offset + 4 <= end:
        code, length = struct.unpack_from(f"{endian}HH", content, offset)
        offset += 4
        if code == 0:
            break
        padded = (length + 3) & ~3
        if offset + padded > end:
            raise PcapParseError("PCAPNG interface option is truncated")
        value = content[offset : offset + length]
        if code == 9 and length == 1:
            exponent = value[0]
            resolution = 2.0 ** -(exponent & 0x7F) if exponent & 0x80 else 10.0**-exponent
        elif code == 14 and length == 8:
            timestamp_offset = int(struct.unpack(f"{endian}q", value)[0])
        offset += padded
    return resolution, timestamp_offset


def _decode_packet(
    captured: _CapturedPacket,
    sensor_id: str,
    networks: tuple[Network, ...],
    retain_packet_bytes: bool,
    retain_packet_bytes_as_bytes: bool,
    retain_payload_sample_bytes: int,
    retain_network_evidence: bool = False,
    observations: PacketObservationBudget | None = None,
) -> dict[str, Any] | None:
    network = _network_packet(captured.data, captured.link_type)
    if network is None:
        return None
    version, packet = network
    decoded = _decode_ipv4(packet) if version == 4 else _decode_ipv6(packet, observations)
    if decoded is None:
        return None
    source_ip = str(decoded["source_ip"])
    destination_ip = str(decoded["destination_ip"])
    payload = bytes(decoded.pop("payload"))
    source_port = decoded.get("source_port")
    destination_port = decoded.get("destination_port")
    protocol = str(decoded["protocol"])
    features = extract_payload_features(payload)
    payload_hash = hashlib.sha256(payload).hexdigest() if payload else None
    record: dict[str, Any] = {
        "sensor_id": sensor_id,
        "timestamp": captured.timestamp,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "direction": _direction(source_ip, destination_ip, networks),
        "packet_count": 1,
        "total_bytes": len(captured.data),
        "payload_hash": payload_hash,
        "last_payload_hash": payload_hash,
        "domain": _application_domain(protocol, source_port, destination_port, payload),
        "packet_sizes": (len(captured.data),),
    }
    tcp_flags = decoded.pop("tcp_flags", None)
    tcp_sequence = decoded.pop("tcp_sequence", None)
    if observations is not None:
        observations.attach(
            record, payload, complete=_complete_transport(captured, decoded, payload)
        )
    if retain_network_evidence:
        record.update(decoded.pop("packet_evidence", {}))
        record["tcp_sequence"] = tcp_sequence
        record["capture_interface_id"] = captured.interface_id
        record["packet_evidence_complete"] = bool(
            record.get("packet_evidence_complete")
            and len(captured.data) == captured.original_length
        )
        flags_value = sum(
            (1 << index) * int(bool((tcp_flags or {}).get(name)))
            for index, name in enumerate(("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"))
        )
        sample = (
            packet_sample(
                captured.timestamp,
                protocol,
                decoded["ip_length"],
                flags_value,
                payload,
                source_port,
                destination_port,
            )
            if record["packet_evidence_complete"]
            else None
        )
        record["ddos_packet_evidence"] = {
            "version": 1,
            "omitted_samples": int(record["packet_evidence_complete"] and sample is None),
            "samples": [sample] if sample is not None else [],
        }
    if features is not None:
        record.update(features.as_dict())
    if tcp_flags:
        record["tcp_flags"] = tcp_flags
    if protocol == "TCP":
        flags = tcp_flags or {}
        syn = int(flags.get("syn", 0))
        ack = int(flags.get("ack", 0))
        rst = int(flags.get("rst", 0))
        record.update(
            {
                "tcp_flags_observed": True,
                "tcp_syn_count": syn,
                "tcp_ack_count": ack,
                "tcp_rst_count": rst,
                "tcp_syn_only_count": int(bool(syn and not ack and not rst)),
                "tcp_syn_ack_count": int(bool(syn and ack and not rst)),
                "tcp_ack_only_count": int(bool(ack and not syn and not rst)),
                "bidirectional": False,
                "tcp_syn_only_observations": (
                    [{"offset_us": 0, "sequence": tcp_sequence}]
                    if syn and not ack and not rst and tcp_sequence is not None
                    else []
                ),
                "tcp_syn_only_observations_truncated": False,
            }
        )
    if retain_payload_sample_bytes and payload:
        record["payload_sample_hex"] = payload[:retain_payload_sample_bytes].hex()
    if retain_packet_bytes:
        _retain_packet(record, captured, retain_packet_bytes_as_bytes)
    return record


def _complete_transport(captured: _CapturedPacket, decoded: dict[str, Any], payload: bytes) -> bool:
    # Legacy packet evidence accepts a shorter UDP datagram within the IP payload.
    # Require exact agreement for C2 without changing the older evidence contract.
    return (
        len(captured.data) == captured.original_length
        and decoded["packet_evidence"]["packet_evidence_complete"] is True
        and decoded.get("ipv6_options_complete", True) is True
        and (decoded["protocol"] != "UDP" or decoded["transport_length"] == 8 + len(payload))
    )


def _retain_packet(record: dict[str, Any], captured: _CapturedPacket, as_bytes: bool) -> None:
    if as_bytes:
        record["raw_packet_bytes"] = captured.data
    else:
        record["raw_packet_hex"] = captured.data.hex()
    record["raw_packet_link_type"] = captured.link_type
    record["raw_packet_captured_length"] = len(captured.data)
    record["raw_packet_original_length"] = captured.original_length
    record["raw_packet_index"] = captured.packet_index
    record["raw_packet_interface_id"] = captured.interface_id


def _network_packet(packet: bytes, link_type: int) -> tuple[int, bytes] | None:
    if link_type == 1:  # Ethernet
        if len(packet) < 14:
            return None
        protocol = int.from_bytes(packet[12:14], "big")
        offset = 14
        for _ in range(2):
            if protocol not in {0x8100, 0x88A8, 0x9100}:
                break
            if len(packet) < offset + 4:
                return None
            protocol = int.from_bytes(packet[offset + 2 : offset + 4], "big")
            offset += 4
        return _ethertype_payload(protocol, packet[offset:])
    if link_type in {12, 101}:  # DLT_RAW values used by common libpcap platforms
        return _raw_ip(packet)
    if link_type == 228:
        return (4, packet) if packet and packet[0] >> 4 == 4 else None
    if link_type == 229:
        return (6, packet) if packet and packet[0] >> 4 == 6 else None
    if link_type == 113:  # Linux cooked capture v1
        if len(packet) < 16:
            return None
        return _ethertype_payload(int.from_bytes(packet[14:16], "big"), packet[16:])
    if link_type == 276:  # Linux cooked capture v2
        if len(packet) < 20:
            return None
        return _ethertype_payload(int.from_bytes(packet[0:2], "big"), packet[20:])
    if link_type in {0, 108}:  # BSD loopback/null
        if len(packet) < 4:
            return None
        families = {int.from_bytes(packet[:4], "little"), int.from_bytes(packet[:4], "big")}
        if 2 in families:
            return (4, packet[4:])
        if families & {10, 24, 28, 30}:
            return (6, packet[4:])
    return None


def _ethertype_payload(protocol: int, payload: bytes) -> tuple[int, bytes] | None:
    if protocol == 0x0800:
        return (4, payload)
    if protocol == 0x86DD:
        return (6, payload)
    return None


def _raw_ip(packet: bytes) -> tuple[int, bytes] | None:
    if not packet:
        return None
    version = packet[0] >> 4
    return (version, packet) if version in {4, 6} else None


def _decode_ipv4(packet: bytes) -> dict[str, Any] | None:
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    header_length = (packet[0] & 0x0F) * 4
    total_length = int.from_bytes(packet[2:4], "big")
    if header_length < 20 or total_length < header_length or len(packet) < header_length:
        return None
    end = min(len(packet), total_length)
    protocol_number = packet[9]
    fragment_offset = int.from_bytes(packet[6:8], "big") & 0x1FFF
    transport = packet[header_length:end]
    protocol, source_port, destination_port, payload, tcp_flags, tcp_sequence = _transport(
        protocol_number, transport, fragment_offset == 0
    )
    result: dict[str, Any] = {
        "ip_length": total_length,
        "transport_length": len(transport),
        "source_ip": ip_address(packet[12:16]),
        "destination_ip": ip_address(packet[16:20]),
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "payload": payload,
    }
    if tcp_flags:
        result["tcp_flags"] = tcp_flags
    result["tcp_sequence"] = tcp_sequence
    result["packet_evidence"] = _packet_evidence(
        protocol_number,
        transport,
        len(packet) >= total_length and not (int.from_bytes(packet[6:8], "big") & 0x3FFF),
        packet[8],
    )
    result["packet_evidence"].update(
        {
            "ip_id_observed_count": 1,
            "ip_id_zero_count": int(packet[4:6] == b"\0\0"),
            "ip_id_distinct_count": 1,
        }
    )
    return result


def _ipv6_extension_end(packet: bytes, header: int, offset: int, end: int) -> int | None:
    if offset + 2 > end:
        return None
    if header == 44:
        length = 8
    elif header == 51:
        length = (packet[offset + 1] + 2) * 4
    else:
        length = (packet[offset + 1] + 1) * 8
    return offset + length if offset + length <= end else None


def _ipv6_options_fit(packet: bytes, offset: int, end: int) -> bool:
    """Check TLV framing without reading beyond this extension or interpreting values."""
    while offset < end:
        if packet[offset] == 0:  # Pad1 has no length byte.
            offset += 1
        elif offset + 2 > end:
            return False
        else:
            offset += 2 + packet[offset + 1]
    return offset == end


def _decode_ipv6(
    packet: bytes, observations: PacketObservationBudget | None = None
) -> dict[str, Any] | None:
    if len(packet) < 40 or packet[0] >> 4 != 6:
        return None
    payload_length = int.from_bytes(packet[4:6], "big")
    end = min(len(packet), 40 + payload_length) if payload_length else len(packet)
    next_header = packet[6]
    offset = 40
    first_fragment = True
    fragmented = False
    check_options = observations is not None and observations.remaining_rows > 1
    options_complete = True
    for _ in range(8):
        if next_header not in {0, 43, 44, 51, 60}:
            break
        extension_end = _ipv6_extension_end(packet, next_header, offset, end)
        if extension_end is None:
            return None
        if next_header == 44:
            fragmented = True
            first_fragment = (int.from_bytes(packet[offset + 2 : offset + 4], "big") >> 3) == 0
        elif check_options and next_header in {0, 60}:
            # An invalid TLV invalidates C2 observations, not the row or DDoS evidence.
            options_complete = options_complete and _ipv6_options_fit(
                packet, offset + 2, extension_end
            )
        next_header, offset = packet[offset], extension_end
    protocol, source_port, destination_port, payload, tcp_flags, tcp_sequence = _transport(
        next_header, packet[offset:end], first_fragment
    )
    result: dict[str, Any] = {
        "ip_length": 40 + payload_length,
        "transport_length": end - offset,
        "ipv6_options_complete": options_complete,
        "source_ip": ip_address(packet[8:24]),
        "destination_ip": ip_address(packet[24:40]),
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "payload": payload,
        "tcp_flags": tcp_flags,
    }
    result["tcp_sequence"] = tcp_sequence
    result["packet_evidence"] = _packet_evidence(
        next_header,
        packet[offset:end],
        bool(payload_length) and len(packet) >= 40 + payload_length and not fragmented,
        packet[7],
    )
    return result


def _packet_evidence(protocol: int, transport: bytes, complete: bool, ttl: int) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "ip_ttl": ttl,
        "packet_evidence_complete": complete,
        "hop_limit_min": ttl,
        "hop_limit_max": ttl,
        "hop_limit_mode": ttl,
        "hop_limit_distinct_count": 1,
    }
    if protocol == 6:
        header = (transport[12] >> 4) * 4 if len(transport) >= 20 else 0
        valid = 20 <= header <= len(transport)
        evidence["packet_evidence_complete"] = complete and valid
        if valid:
            evidence["tcp_acknowledgment"] = int.from_bytes(transport[8:12], "big")
            evidence["tcp_window"] = int.from_bytes(transport[14:16], "big")
            evidence["transport_payload_length"] = len(transport) - header
    elif protocol == 17:
        length = int.from_bytes(transport[4:6], "big") if len(transport) >= 8 else 0
        evidence["packet_evidence_complete"] = complete and 8 <= length <= len(transport)
        evidence["transport_payload_length"] = max(0, length - 8)
    elif protocol in {1, 58}:
        evidence["packet_evidence_complete"] = complete and len(transport) >= 8
        if len(transport) >= 8:
            evidence["icmp_type"], evidence["icmp_code"] = transport[0], transport[1]
            error_types = {3, 4, 5, 11, 12} if protocol == 1 else {1, 2, 3, 4}
            evidence["icmp_error"] = transport[0] in error_types
            if evidence["icmp_error"]:
                evidence["icmp_quoted_flow"] = _quoted_flow(transport[8:])
    return evidence


def _quoted_flow(packet: bytes) -> dict[str, Any] | None:
    """Decode only quoted addresses/ports; ICMP commonly quotes just eight L4 bytes."""
    if len(packet) >= 20 and packet[0] >> 4 == 4:
        offset = (packet[0] & 15) * 4
        if offset < 20 or int.from_bytes(packet[6:8], "big") & 0x1FFF:
            return None
        protocol = packet[9]
        source, destination = packet[12:16], packet[16:20]
    elif len(packet) >= 40 and packet[0] >> 4 == 6:
        offset, protocol = 40, packet[6]
        source, destination = packet[8:24], packet[24:40]
    else:
        return None
    if protocol not in {6, 17} or len(packet) < offset + 4:
        return None
    sport, dport = struct.unpack_from("!HH", packet, offset)
    return {
        "source_ip": str(ip_address(source)),
        "destination_ip": str(ip_address(destination)),
        "source_port": sport,
        "destination_port": dport,
        "protocol": "TCP" if protocol == 6 else "UDP",
    }


def _transport(
    protocol_number: int, transport: bytes, first_fragment: bool
) -> tuple[str, int | None, int | None, bytes, dict[str, int], int | None]:
    """Return protocol, ports, payload, TCP flags, and TCP sequence."""

    tcp_flags: dict[str, int] = {}
    protocol = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPV6"}.get(
        protocol_number, f"IP_{protocol_number}"
    )
    if not first_fragment:
        return protocol, None, None, b"", tcp_flags, None
    if protocol_number == 6 and len(transport) >= 20:
        source_port, destination_port = struct.unpack_from("!HH", transport)
        tcp_sequence = struct.unpack_from("!I", transport, 4)[0]
        header_length = (transport[12] >> 4) * 4
        payload = transport[header_length:] if 20 <= header_length <= len(transport) else b""
        # Extract TCP flag bits from byte offset 13.
        flags_byte: int = transport[13]
        tcp_flags = {
            "fin": (flags_byte & 0x01) >> 0,
            "syn": (flags_byte & 0x02) >> 1,
            "rst": (flags_byte & 0x04) >> 2,
            "psh": (flags_byte & 0x08) >> 3,
            "ack": (flags_byte & 0x10) >> 4,
            "urg": (flags_byte & 0x20) >> 5,
        }
        return protocol, source_port, destination_port, payload, tcp_flags, tcp_sequence
    if protocol_number == 17 and len(transport) >= 8:
        source_port, destination_port, udp_length = struct.unpack_from("!HHH", transport)
        end = min(len(transport), udp_length) if udp_length >= 8 else len(transport)
        return protocol, source_port, destination_port, transport[8:end], tcp_flags, None
    header_length = 8 if protocol_number in {1, 58} and len(transport) >= 8 else 0
    return protocol, None, None, transport[header_length:], tcp_flags, None


def _direction(source: str, destination: str, networks: tuple[Network, ...]) -> str:
    source_address = ip_address(source)
    destination_address = ip_address(destination)
    source_internal = any(
        source_address.version == network.version and source_address in network
        for network in networks
    )
    destination_internal = any(
        destination_address.version == network.version and destination_address in network
        for network in networks
    )
    if source_internal and not destination_internal:
        return "OUTBOUND"
    if destination_internal and not source_internal:
        return "INBOUND"
    return "UNKNOWN"


def _application_domain(
    protocol: str,
    source_port: int | None,
    destination_port: int | None,
    payload: bytes,
) -> str | None:
    if payload.startswith(b"sni-"):
        return _safe_application_text(payload)
    if 53 in {source_port, destination_port}:
        dns_payload = payload[2:] if protocol == "TCP" and len(payload) >= 2 else payload
        domain = _dns_query_name(dns_payload)
        if domain:
            return domain
    if protocol == "TCP" and {source_port, destination_port} & {80, 8000, 8080, 8888}:
        for line in payload[:8192].split(b"\r\n"):
            if line.lower().startswith(b"host:"):
                host = line.split(b":", 1)[1].strip().split(b":", 1)[0]
                return _safe_application_text(host)
    return None


def _dns_query_name(payload: bytes) -> str | None:
    if len(payload) < 13 or int.from_bytes(payload[4:6], "big") < 1:
        return None
    labels: list[str] = []
    offset = 12
    while offset < len(payload):
        length = payload[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 or length > 63 or offset + length > len(payload):
            return None
        raw_label = payload[offset : offset + length]
        if any(byte < 0x21 or byte > 0x7E for byte in raw_label):
            return None
        try:
            label = raw_label.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not label:
            return None
        labels.append(label.lower())
        offset += length
        if sum(len(item) + 1 for item in labels) > 253:
            return None
    return ".".join(labels) or None


def _safe_application_text(raw: bytes, max_length: int = 253) -> str | None:
    """Decode bounded protocol text without admitting control or non-ASCII bytes."""
    raw = raw[:max_length]
    if not raw:
        return None
    if any(byte < 0x20 or byte == 0x7F or byte > 0x7E for byte in raw):
        return None
    try:
        value = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    value = value.strip().lower()
    if not value or "\x00" in value:
        return None
    return value
