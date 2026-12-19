# Frozen Go wire witness and controller-only prerequisite

`go-wire-v1.json` is an exact copy, not Python-generated producer data:

- Producer base revision: `08cadb8e0354036a0c69c923d02616bf41bbfa46` with the Go changes below.
- SHA256: `75724699976a32c0c0c7dddbeae909605399f52cf63040b55a272190af380c84`.
- Length: 1417 bytes, UTF-8, no trailing newline.
- Actual producer: `sensor/internal/transport/delivery_test.go`,
  `deliveryFixture` / `TestDeliveryExactBodySpoolReopenUpload`, using Go packet
  aggregation and `flowbatch.NewWithDelivery` / `DeliveryRequest`.
- From `sensor/`, run `go test -count=1 -v -run '^TestDeliveryExactBodySpoolReopenUpload$' ./internal/transport`.
  Compare the bytes after `producer_wire=` (without the log line ending) and
  `producer_wire_sha256=` with the fixture and its SHA256. Do not reformat JSON.
- Frozen producer source hashes from its manifest:
  - `sensor/internal/flowbatch/flowbatch.go`:
    `386823b2ba1b9e8da803daa81e8d027030e63094b2942d6c277e2e7a870c2112`
  - `sensor/internal/flowbatch/delivery.go`:
    `4b1848ff900b34c2dce096ef72b003844c35bf3f6dd394178f15a6405e13c995`
  - `sensor/internal/flowbatch/delivery_test.go`:
    `30440fc0058bcaee2641c32fdb85e891dd03dcecdf308526c3e068d79ee1e064`
  - `sensor/internal/transport/delivery_test.go`:
    `49123c05e29323a0283903beb50c9b5a3ef69598934bb316200eda658ce2b8ab`

All mutated bodies in `test_flow_batch_delivery.py` are explicitly synthetic
consumer tests. They are not additional Go producer witnesses.

## Internal contract

`decode_delivery_batch(body, wire_sha256, *, expected_sensor_id, max_body_bytes)`
returns frozen scalar origin metadata and a tuple of immutable record JSON
strings. It does not publish a route, construct an ACK, authenticate a sensor,
reserve a key, or persist anything. The caller supplies the positive integer
whole-body byte budget; there is no new default body cap. Body admission precedes
hashing and decoding; an exact lowercase digest token and full-body digest match
precede all semantic parsing.

The root and origin are closed, duplicates reject at every decoded object depth,
UTF-8 is required, and trailing data and nonfinite numeric tokens (including
exponent overflow) reject. Origin sequence is a positive unsigned JSON integer
token no larger than 9007199254740991, not a coerced float, boolean or string.
UUID syntax is lowercase 8-4-4-4-12 hex, not v4-only. The origin byte limit is
4096 measured on its original opening-brace-through-closing-brace span, including
internal whitespace and escape spelling, not on a remarshal. Root-member parsing
retains one decoded generic record graph; origin size is checked after syntactic
decoding, not as a streaming preallocation guard.

Only validated delivery metadata is removed before existing `FlowBatchCreate`
and `FlowRecord` admission. Existing record defaults, timestamps, record-count
limits, coercions and explicitly open dictionaries (such as TCP flag mappings)
remain authoritative and unchanged. Unknown keys in closed model objects reject;
this does not convert existing open mapping fields into a new closed schema.
The caller's sensor ID must match every admitted record.

BatchID is retained as a **producer-asserted identity**, bound here to the raw
body hash and typed origin, pending repository checks. It is not recalculated
from Python-normalized records. Neither digest authenticates the sender.

Projection version is `flow-records-projection-v1`: each admitted record's
`model_dump(mode='json')` is serialized with sorted keys, compact separators,
ASCII escaping and `allow_nan=False`. Storage SHA256 incrementally consumes:

1. `b'c2hunter/flow-records-projection-v1\x00'`;
2. record count as unsigned 64-bit big-endian;
3. for each record, UTF-8 byte length as unsigned 64-bit big-endian followed by
   those exact bytes, in original order, preserving duplicate multiplicity.

No whole projected-list serialization is created just to hash it. The actual Go
witness covers nanosecond offset time, Unicode and HTML escaping, a maximum
sequence, floats and defaulted fields; Python's microsecond/defaulted projection
is intentionally distinct from its retained wire hash. Finite float parsing and
ordinary record semantics are Python/Pydantic semantics, not lossless arbitrary
precision decimal preservation or a cross-language canonicalization promise.

Memory remains linear in the batch (raw body, decoded text and generic values,
Pydantic records, projected strings, transient per-record dumps/encodings).
A 64 MiB whole-pipeline bound and throughput/RSS measurements are unproven.
The internal `commitment()` binds the checked sensor, origin, producer batch ID,
both hashes, projection version, record count and total projected bytes. The
physical key uses a `delivery/v1/` prefix outside the legacy public ID alphabet.
It identifies exact data, not which batch won a sequence reservation. The
MemoryFlowStore keeps these immutable rows separate from timestamp snapshots;
ClickHouse stores the exact strings under the same reserved key namespace in
`flow_records`, excluding that namespace from ordinary timestamp snapshots.
It reads distinct index/value pairs in index order, independently of the old
ledger. A retry checks existing pairs before filling only the missing indices.
An absent key returns `None`; a partial or mismatched read is an integrity error.
Neither case is a receipt. Cross-store reservations, activation, end-to-end
delivery and complete S02 acceptance remain future work.

The parser error tests inject an exception on this ordinary fixture; they check
the input-error boundary, not the interpreter's native nesting limit.
