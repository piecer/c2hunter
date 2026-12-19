"""Actual Go witness plus explicitly synthetic raw-body mutations."""

import hashlib
import json
import struct
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

import pytest

from c2hunter_controller import flow_batch_delivery as delivery
from c2hunter_controller.schemas import FlowBatchCreate

FIXTURE = Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json"
WIRE_HASH = "75724699976a32c0c0c7dddbeae909605399f52cf63040b55a272190af380c84"


def decode(body: bytes):
    return delivery.decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
    )


def reference_projection(body: bytes) -> tuple[tuple[str, ...], str]:
    raw = json.loads(body)
    del raw["delivery"]
    model = FlowBatchCreate.model_validate(raw)
    rows = tuple(
        json.dumps(
            record.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        for record in model.records
    )
    # Independent framing oracle: assembled here, incremental in production.
    framed = b"c2hunter/flow-records-projection-v1\x00" + struct.pack(">Q", len(rows))
    for row in rows:
        encoded = row.encode("utf-8")
        framed += struct.pack(">Q", len(encoded)) + encoded
    return rows, hashlib.sha256(framed).hexdigest()


def test_actual_go_wire_projects_through_existing_models():
    body = FIXTURE.read_bytes()
    assert len(body) == 1417
    assert hashlib.sha256(body).hexdigest() == WIRE_HASH
    assert not body.endswith(b"\n")
    result = decode(body)
    rows, digest = reference_projection(body)
    assert result.projected_records == rows
    assert result.storage_sha256 == digest
    assert result.wire_sha256 == WIRE_HASH != digest
    assert result.projection_version == "flow-records-projection-v1"
    assert result.record_count == 1
    assert result.batch_id == json.loads(body)["batch_id"]
    assert result.origin.sequence == 9007199254740991
    assert result.origin.version == "flow-batch-custody-v1"
    assert result.origin.capture_id == "01234567-89ab-1cde-8123-456789abcdef"
    assert_projected_witness(rows[0])


def assert_projected_witness(row):
    projected = json.loads(row)
    assert projected["timestamp"] == "2026-12-18T00:00:00.123456-07:00"
    assert projected["domain"] == "한글.example<>&"
    assert projected["payload_printable_ratio"] == 0
    assert projected["tcp_syn_only_observations"] == [{"offset_us": 0, "sequence": 0}]
    assert projected["hop_limit_min"] is None
    assert projected["ip_id_observed_count"] == 0


@pytest.mark.parametrize(
    "header",
    [
        "0" * 64,
        WIRE_HASH.upper(),
        " " + WIRE_HASH,
        WIRE_HASH + "\n",
        WIRE_HASH[:-1],
        "g" * 64,
        None,
    ],
)
def test_hash_refusal_precedes_semantic_models(header):
    with (
        patch.object(FlowBatchCreate, "model_validate") as validate,
        patch.object(delivery.json, "JSONDecoder") as parser,
    ):
        with pytest.raises(ValueError, match="wire SHA256"):
            delivery.decode_delivery_batch(
                FIXTURE.read_bytes(), header, expected_sensor_id="sensor-a", max_body_bytes=2000
            )
        validate.assert_not_called()
        parser.assert_not_called()


def test_malformed_body_distinguishes_integrity_from_semantics():
    malformed = b'{"records":'
    with pytest.raises(ValueError, match="wire SHA256 mismatch"):
        delivery.decode_delivery_batch(
            malformed, WIRE_HASH, expected_sensor_id="sensor-a", max_body_bytes=2000
        )
    with pytest.raises(ValueError) as caught:
        decode(malformed)
    assert "wire SHA256" not in str(caught.value)


@pytest.mark.parametrize("sensor", ["sensor-b", "", None, 1])
def test_caller_sensor_is_authoritative(sensor):
    with pytest.raises(ValueError, match="sensor"):
        delivery.decode_delivery_batch(
            FIXTURE.read_bytes(), WIRE_HASH, expected_sensor_id=sensor, max_body_bytes=2000
        )


def test_mixed_record_sensors_still_reject():
    raw = json.loads(FIXTURE.read_bytes())
    raw["records"].append({**raw["records"][0], "sensor_id": "sensor-b"})
    with pytest.raises(ValueError, match="sensor"):
        decode(json.dumps(raw).encode())


def mutated(path, value):
    raw = json.loads(FIXTURE.read_bytes())
    target = raw
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return json.dumps(raw).encode()


@pytest.mark.parametrize(
    "path,value",
    [
        (("delivery",), None),
        (("delivery",), []),
        (("delivery",), {}),
        (("delivery", "extra"), 0),
        (("delivery", "version"), "legacy"),
        (("delivery", "version"), 1),
        (("delivery", "capture_id"), "A" * 36),
        (("delivery", "boot_id"), None),
        (("delivery", "stream_epoch"), 1),
        (("delivery", "capture_id"), "01234567-89ab-1cde-8123-456789abcdef\n"),
        (("batch_id",), "legacy-id"),
        (("batch_id",), "A" * 64),
        (("batch_id",), "0" * 64 + "\n"),
        (("batch_id",), 123),
        (("records",), []),
        (("records",), None),
        (("records",), {}),
        (("records", 0, "unexpected"), 1),
        (("records", 0, "tcp_syn_only_observations", 0, "unexpected"), 1),
        (("unexpected",), 1),
    ],
)
def test_closed_shape_and_origin_types(path, value):
    with pytest.raises(ValueError):
        decode(mutated(path, value))


@pytest.mark.parametrize("key", ["batch_id", "records", "delivery"])
def test_missing_root_members_never_downgrade(key):
    raw = json.loads(FIXTURE.read_bytes())
    del raw[key]
    with pytest.raises(ValueError):
        decode(json.dumps(raw).encode())


@pytest.mark.parametrize("key", ["version", "capture_id", "boot_id", "stream_epoch", "sequence"])
def test_missing_origin_members(key):
    raw = json.loads(FIXTURE.read_bytes())
    del raw["delivery"][key]
    with pytest.raises(ValueError):
        decode(json.dumps(raw).encode())


@pytest.mark.parametrize(
    "token",
    [b"true", b"false", b"1.0", b"1e0", b'"1"', b"-0", b"0", b"-1", b"9007199254740992", b"null"],
)
def test_sequence_lexemes(token):
    body = FIXTURE.read_bytes().replace(b'"sequence":9007199254740991', b'"sequence":' + token)
    with pytest.raises(ValueError):
        decode(body)


@pytest.mark.parametrize("body", [b"[]", b"null", b"1", b'"text"'])
def test_root_requires_object(body):
    with pytest.raises(ValueError):
        decode(body)


def test_uuid_not_v4_only_and_sequence_minimum():
    body = FIXTURE.read_bytes().replace(b'"sequence":9007199254740991', b'"sequence":1')
    result = decode(body)
    assert result.origin.sequence == 1
    assert result.origin.boot_id == "12345678-9abc-2def-9234-56789abcdef0"
    assert result.origin.stream_epoch == "23456789-abcd-3ef0-a345-6789abcdef01"


@pytest.mark.parametrize(
    "old,new",
    [
        (b'"batch_id":', b'"batch_id":"' + b"0" * 64 + b'","batch_id":'),
        (b'"sensor_id":', b'"sensor_id":"sensor-a","sensor_id":'),
        (b'"version":', b'"version":"flow-batch-custody-v1","version":'),
        (b'"offset_us":0', b'"offset_us":0,"offset_us":0'),
        (b'"fin":0', b'"fin":0,"fin":0'),
        (
            b'"capture_id":',
            b'"capture\\u005fid":"01234567-89ab-1cde-8123-456789abcdef","capture_id":',
        ),
    ],
)
def test_duplicate_keys_at_every_decoded_depth(old, new):
    with pytest.raises(ValueError, match="duplicate"):
        decode(FIXTURE.read_bytes().replace(old, new, 1))


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32", "utf-32-be"])
def test_only_utf8_input(encoding):
    with pytest.raises(ValueError):
        decode(FIXTURE.read_text().encode(encoding))


@pytest.mark.parametrize("suffix", [b"{}", b" null", b"x", b",", b"\x00"])
def test_trailing_data_refused(suffix):
    with pytest.raises(ValueError):
        decode(FIXTURE.read_bytes() + suffix)


@pytest.mark.parametrize("token", [b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999"])
def test_nonfinite_numbers_rejected_before_models(token):
    body = FIXTURE.read_bytes().replace(
        b'"average_packet_size":60.5', b'"average_packet_size":' + token
    )
    with patch.object(FlowBatchCreate, "model_validate") as validate:
        with pytest.raises(ValueError, match="finite"):
            decode(body)
        validate.assert_not_called()


@pytest.mark.parametrize(
    "body", [b"{", b'{"a":01}', b'{"a":1.}', b'{"a":+1}', b'{"a":1e}', b'{"a":1,}', b'"\xff"']
)
def test_invalid_json_rejected(body):
    with pytest.raises(ValueError):
        decode(body)


@pytest.mark.parametrize("budget", [0, -1, True, False, 1417.0, "1417", None])
def test_budget_is_actual_positive_integer(budget):
    with pytest.raises(ValueError, match="budget"):
        delivery.decode_delivery_batch(
            FIXTURE.read_bytes(), WIRE_HASH, expected_sensor_id="sensor-a", max_body_bytes=budget
        )


def test_exact_body_budget_and_one_byte_over_before_allocation():
    body = FIXTURE.read_bytes()
    assert decode(body).wire_sha256 == WIRE_HASH
    with (
        patch.object(FlowBatchCreate, "model_validate") as validate,
        patch.object(delivery.hashlib, "sha256") as digest,
        patch.object(delivery.json, "JSONDecoder") as parser,
        patch.object(delivery.json, "loads") as loads,
    ):
        with pytest.raises(ValueError, match="body.*budget"):
            delivery.decode_delivery_batch(
                body, WIRE_HASH, expected_sensor_id="sensor-a", max_body_bytes=len(body) - 1
            )
        validate.assert_not_called()
        digest.assert_not_called()
        parser.assert_not_called()
        loads.assert_not_called()


def origin_padded(size, outside=0):
    body = FIXTURE.read_bytes()
    prefix, origin = body.split(b'"delivery":', 1)
    origin = origin[:-1]
    assert origin.startswith(b"{") and origin.endswith(b"}")
    padding = b" " * (size - len(origin))
    return prefix + b'"delivery":' + b" " * outside + b"{" + padding + origin[1:] + b"}"


def test_origin_bound_counts_wire_whitespace_not_remarshal():
    exact = decode(origin_padded(4096, outside=5000))
    assert exact.origin == decode(FIXTURE.read_bytes()).origin
    assert exact.storage_sha256 == decode(FIXTURE.read_bytes()).storage_sha256
    with pytest.raises(ValueError, match="delivery.*4096"):
        decode(origin_padded(4097))


@pytest.mark.parametrize("body", ["text", bytearray(b"{}"), memoryview(b"{}"), None])
def test_body_requires_immutable_bytes(body):
    with pytest.raises(ValueError, match="bytes"):
        delivery.decode_delivery_batch(
            body, WIRE_HASH, expected_sensor_id="sensor-a", max_body_bytes=2000
        )


def test_root_trailing_comma_is_not_valid_json():
    with pytest.raises(ValueError):
        decode(FIXTURE.read_bytes()[:-1] + b",}")


@pytest.mark.parametrize("order", [(0,), (0, 1), (1, 0), (0, 0), (0, 1, 0)])
def test_projection_order_count_and_multiplicity(order):
    raw = json.loads(FIXTURE.read_bytes())
    first = raw["records"][0]
    second = {**first, "total_bytes": 122}
    raw["records"] = [[first, second][index] for index in order]
    body = json.dumps(raw).encode()
    result = decode(body)
    rows, digest = reference_projection(body)
    assert result.projected_records == rows
    assert result.storage_sha256 == digest
    assert result.record_count == len(order)
    assert tuple(json.loads(row)["total_bytes"] for row in rows) == tuple(
        [121, 122][index] for index in order
    )


def test_order_and_multiplicity_change_storage_commitment():
    raw = json.loads(FIXTURE.read_bytes())
    first = raw["records"][0]
    second = {**first, "total_bytes": 122}
    digests = []
    for rows in [[first], [first, first], [first, second], [second, first]]:
        raw["records"] = rows
        digests.append(decode(json.dumps(raw).encode()).storage_sha256)
    assert len(set(digests)) == 4


def test_projection_does_not_serialize_a_whole_list_to_hash():
    with patch.object(delivery.json, "dumps", wraps=json.dumps) as dumps:
        result = decode(FIXTURE.read_bytes())
    assert len(dumps.call_args_list) == result.record_count
    assert all(isinstance(call.args[0], dict) for call in dumps.call_args_list)
    assert all(call.kwargs["allow_nan"] is False for call in dumps.call_args_list)


def test_projection_is_isolated_from_retained_models_and_decoded_copies():
    models = []
    original = FlowBatchCreate.model_validate

    def capture(value):
        batch = original(value)
        models.append(batch)
        return batch

    with patch.object(FlowBatchCreate, "model_validate", side_effect=capture):
        result = decode(FIXTURE.read_bytes())
    rows, digest = reference_projection(FIXTURE.read_bytes())
    models[0].records[0].domain = "changed"
    models[0].records[0].tcp_syn_only_observations[0].sequence = 9
    models[0].records.clear()
    detached = json.loads(result.projected_records[0])
    detached["packet_sizes"].append(999)
    assert result.projected_records == rows
    assert result.storage_sha256 == digest
    with pytest.raises(FrozenInstanceError):
        result.storage_sha256 = "changed"
    with pytest.raises(FrozenInstanceError):
        result.origin.sequence = 1
    with pytest.raises(TypeError):
        result.projected_records[0] = "changed"


def test_wire_lexemes_are_not_storage_canonicalization():
    body = FIXTURE.read_bytes()
    changed = (
        body.replace("한글".encode(), b"\\ud55c\\uae00")
        .replace(b"\\u003c\\u003e\\u0026", b"<>&")
        .replace(b".123456789-07:00", b".123456-07:00")
    )
    result, equivalent = decode(body), decode(changed)
    assert result.wire_sha256 != equivalent.wire_sha256
    assert result.storage_sha256 == equivalent.storage_sha256
    assert result.projected_records == equivalent.projected_records
    assert "\\ud55c\\uae00.example<>&" in result.projected_records[0]
    with pytest.raises(ValueError, match="wire SHA256 mismatch"):
        delivery.decode_delivery_batch(
            changed, WIRE_HASH, expected_sensor_id="sensor-a", max_body_bytes=len(changed)
        )


def test_batch_id_remains_producer_asserted_not_recomputed():
    body = mutated(("batch_id",), "0" * 64)
    result = decode(body)
    assert result.batch_id == "0" * 64
    assert result.storage_sha256 == decode(FIXTURE.read_bytes()).storage_sha256


def test_legacy_model_is_unchanged_and_separate():
    raw = json.loads(FIXTURE.read_bytes())
    with pytest.raises(ValueError, match="delivery"):
        FlowBatchCreate.model_validate(raw)
    del raw["delivery"]
    raw["batch_id"] = "legacy-id"
    assert FlowBatchCreate.model_validate(raw).batch_id == "legacy-id"
    with pytest.raises(ValueError):
        decode(json.dumps(raw).encode())


@pytest.mark.parametrize(
    "order", [("delivery", "records", "batch_id"), ("records", "batch_id", "delivery")]
)
def test_root_order_whitespace_and_decoy_strings(order):
    raw = json.loads(FIXTURE.read_bytes())
    raw["records"][0]["domain"] = '한글.example "delivery": { }'
    body = json.dumps({key: raw[key] for key in order}, indent=2).encode()
    result = decode(b" \r\n\t" + body + b" \n\t")
    assert result.projected_records == reference_projection(body)[0]


def test_escaped_origin_wire_bytes_count_toward_limit():
    body = origin_padded(4096).replace(b"01234567", b"\\u0030" + b"1234567")
    with pytest.raises(ValueError, match="delivery.*4096"):
        decode(body)


def test_nested_packet_sizes_are_invalid_record_data():
    with pytest.raises(ValueError, match="packet_sizes"):
        decode(mutated(("records", 0, "packet_sizes"), [[60], [61]]))


@pytest.mark.parametrize("token", ['"batch_id"', "["])
def test_json_parser_recursion_is_an_input_error_before_record_validation(token):
    # Test the error contract, not an interpreter-specific nesting threshold.
    failure = RecursionError("parser limit")
    original = json.JSONDecoder.raw_decode

    def parse(parser, text, position):
        if text.startswith(token, position):
            raise failure
        return original(parser, text, position)

    with (
        patch.object(json.JSONDecoder, "raw_decode", parse),
        patch.object(FlowBatchCreate, "model_validate") as validate,
        pytest.raises(ValueError, match="JSON nesting") as caught,
    ):
        decode(FIXTURE.read_bytes())
    assert caught.value.__cause__ is failure
    validate.assert_not_called()


@pytest.mark.parametrize(
    "owner,method", [(FlowBatchCreate, "model_validate"), (delivery, "_project")]
)
def test_internal_recursion_is_not_misclassified_as_bad_json(owner, method):
    with patch.object(owner, method, side_effect=RecursionError("internal")):
        with pytest.raises(RecursionError, match="internal"):
            decode(FIXTURE.read_bytes())
