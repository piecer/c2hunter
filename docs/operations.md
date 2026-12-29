# Operations Runbook

## Routine checks

```bash
docker compose --env-file .env ps
curl -fsS http://localhost:8000/api/v1/health
curl -fsS http://localhost:8000/api/v1/ready
curl -fsS http://localhost:8000/api/v1/metrics
```

Alert on offline/degraded sensors, queue depth, spool bytes, capture drops, clock offset, job failures, object-storage growth, DB capacity, and certificate expiry. `/health` is process liveness; `/ready` must represent dependency readiness.

## PostgreSQL schema initialization and upgrades

PostgreSQL connections, reconnects, repository readiness and worker healthchecks
are read-only with respect to schema and legacy data. They **do not bootstrap or
repair a database**. Memory and SQLite initialization are unchanged.

Before starting this release against a fresh or legacy database, back up the
database and schedule a maintenance window. Stop old-version consumers first:
older binaries still perform implicit DDL and do not participate in the new
initializer protocol. Run the matching controller image's explicit migration:

```bash
# Uses only C2HUNTER_DATABASE_URL from the process environment; no .env auto-load.
python -m c2hunter_controller.migrate --lock-timeout 30
# Compose alternative, with the operator's chosen environment file:
docker compose --env-file .env run --rm postgres-migrate
```

The Compose `postgres-migrate` one-shot service must complete successfully before
controller and worker services start. On upgrades, explicitly rerun it with the
new image; do not rely on an old exited one-shot container. It needs schema-owner
DDL rights. Runtime roles need their normal table/sequence DML rights and schema
USAGE, but not schema CREATE/ALTER ownership; readiness itself works with SELECT
only. Compose retains the existing database identity by default—it does not
provision separate least-privilege roles automatically.

Initializers hold one session advisory lock across bootstrap commits, ordered
parent-row fences, legacy backfills, concurrent index maintenance and historical
owner migration. The lock wait defaults to 30 seconds (finite, greater than zero,
at most 300); timeout fails instead of retrying the migration. This is the
initializer-admission wait, not a total migration execution deadline. Configure
PostgreSQL statement/lock timeouts for the maintenance workload as appropriate.

A committed empty `controller_schema_version` marks an in-progress or failed
migration. Version 1 is published only after all phases and compatibility checks
succeed. Some earlier phases may already have committed on failure; the failed
phase rolls back when its owned connection closes. Preserve backups, inspect the
cause and rerun the idempotent command; never insert a readiness marker manually.
An unknown version is refused without erasing it. Missing/malformed markers,
changed required table/column/default/constraint layouts, and invalid historical
owner guards fail readiness closed. The v1 layout is pinned to the shipped
PostgreSQL 16 schema; secondary indexes are deliberately outside its compatibility
digest. Custom incompatible schema changes require an explicit reviewed migration,
not automatic repair by a healthcheck. The CLI exits nonzero with a sanitized
message; it does not print database URLs or driver errors containing legacy data.

## PostgreSQL redundant indexes and heartbeat audit policy

The same explicit migration removes only these redundant **secondary** indexes:
`candidate_records_job_position`, `job_flow_record_chunks_job_id`,
`pcap_offset_index_packets_lookup`, and `pcap_posting_index_chunks_read`.
Fresh installations no longer create them. Their constraint-backed PK/UNIQUE
indexes, foreign keys, table rows and existing audit history remain intact;
SQLite indexes and schema version 1 are unchanged.

This phase is **maintenance-only, not online/nonblocking**. It takes ordered
ACCESS EXCLUSIVE table locks, validates every candidate and keeper against the
catalog, rechecks OIDs/definitions under lock, then uses transactional DROP
RESTRICT. Table locks do not block every index rename: the phase also rechecks
name-to-OID identity immediately before DROP and verifies that the original
candidate OIDs are absent before committing. A late name substitution rolls
back the entire removal transaction, including any already-issued DROP.
Its per-lock wait is capped at the smaller of `--lock-timeout` and five
seconds; each statement is capped at four times that bound. A missing extra is
idempotent, but does not waive keeper validation. A same-name mismatch, unexpected
dependency/role or lock timeout aborts without partial index removal and leaves
the migration incomplete. Investigate rather than renaming/dropping constraints
or manually publishing the readiness marker. Stop old binaries first: they may
recreate the redundant indexes. Runtime connections and healthchecks never run
this removal.

Only PostgreSQL routine `sensor-heartbeat` audit INSERTs may be omitted. Every
heartbeat still updates current state and runs capture-completion processing.
The decision uses the latest locked sensor row and the API's configured clock
skew/heartbeat timeout, not client-supplied thresholds. Ordinary timestamp,
resource usage, pending-byte and nondecreasing received-packet changes need not
produce telemetry history. Status/error changes (including clearing), loss or
reset counters, clock-threshold crossings, timeout recovery/clock regression,
interface/discovery/configuration/job changes and unknown fields remain audited.
Missing/invalid context or comparison data retains auditing. Memory/SQLite audit
behavior is unchanged.

Registration/re-registration, configuration, credentials/enrollment, security,
job/candidate/decision events and explicit audit appends are **not filtered**.
Registration retries and genuine loss/status events can still grow audit data;
this is not a hard growth cap. Historical `sensor` rows cannot be assumed to be
heartbeat telemetry. This optimization does not delete or compact existing general
`audit_events` rows or implement their automatic retention, and existing disk-space
reclamation is not promised. The separate account-security `auth_audit` table has
the automatic maintenance policy in `authentication.md`. General retention constants
alone do not execute retention.

## Authentication and token management

### Static bearer tokens

The Controller validates `Authorization: Bearer <token>` headers by comparing
SHA-256 digests (`security.py:70-99`). To rotate a token:

1. Compute the new digest: `echo -n 'new-token' | sha256sum | cut -d' ' -f1`
2. Update the corresponding `C2HUNTER_*_TOKEN_SHA256` variable in `.env`
3. Restart the Controller container so pydantic settings reload

Existing sessions minted via dev-login are stored in-process memory
(`security.py`) and expire on restart or TTL expiry (default 28800 s / 8 hours).
This legacy TTL is separate from named-account idle/absolute session policies.
There is no cross-process revocation — if a token is compromised, rotate the
digest immediately and audit Controller logs for unauthorized requests.

### Rate limit exceeded (HTTP 429)

The legacy/domain limiter returns HTTP 429 with a `Retry-After` header when a rolling-window
limit is exceeded (`security.py`). The header value is the number of
seconds until the current window's oldest request expires. Typical scenarios:

- **Dev-login flood** — client IP exceeded `C2HUNTER_DEV_LOGIN_RATE_LIMIT`
  (default 10/min). Wait for `Retry-After`, then retry with exponential backoff.
- **Enrollment-claim spike** — automated tools claiming multiple enrollments.
  Review audit logs for suspicious enrollment tokens.
- **Analysis-job burst** — a user/script creating too many jobs. Check the auth
  audit and request IDs; Prometheus request counters do not expose auth-subject labels.

The rate limiter runs per-controller process. In multi-replica environments,
aggregate limits can be higher than configured expectations. Use ingress-level
rate limiting or Redis-backed distributed counters for strict production control.

To adjust limits at runtime without restart is not supported — change the env
variable and restart the Controller. Monitor 429 response codes in Prometheus:

```bash
curl -fsS http://localhost:8000/api/v1/metrics \
  | grep 'c2hunter_api_request_duration_seconds\|c2hunter_api_requests_total'
```

Controller AI observability is exposed in the API registry as `c2hunter_ai_enqueue_duration_seconds`, `c2hunter_ai_queue_waiting_depth`, `c2hunter_ai_enqueue_failures_total`, and `c2hunter_ai_feedback_total`. Model execution, processing depth, and validation failures are exported separately by the AI worker as described below. Alert on sustained queue growth, schema-invalid output, failures, or p95 latency regression rather than a single event.

## Disk and retention

Defaults are raw PCAP 7 days, Flow 30, results 180, audit 365, and heartbeat detail 30. Set organization policy before capture. Monitor Docker volume and sensor spool filesystems with byte and inode thresholds. PCAP is opt-in; narrow BPF and shorter capture/rotation reduce risk. Cleanup must be paged and audited. An expired PCAP changes availability; it must not delete candidate evidence.

AI Run, Assessment, generated draft, and analyst-feedback ledgers follow the parent Analysis Job result-retention period. Job deletion cascades these records in Memory, SQLite, and PostgreSQL, deleting feedback and artifacts before assessments and runs. Feedback remains append-only while the parent job exists; never delete individual feedback rows to rewrite analyst history.

Offline PCAP upload defaults to 500 MiB and 2,000,000 packets. The bundled web proxy accepts the same size, streams request bodies to the Controller, and allows up to 10 minutes for upload processing. Configure any external reverse proxy with a matching or larger request-body limit and timeout. Tune `C2HUNTER_PCAP_UPLOAD_MAX_BYTES` and `C2HUNTER_PCAP_UPLOAD_MAX_PACKETS` below available Controller/Worker memory, PostgreSQL I/O, and MinIO capacity. The original upload is retained once in MinIO, normalized flow records are stored separately from job metadata, and Redis carries only a job reference. Raw packet bytes are reconstructed from the retained object only for an explicit export. Use Analysis history for metadata correction; use reanalysis for detector changes. Only terminal jobs can be manually deleted, and manual deletion intentionally cascades to candidates, the retained source capture, and generated exports.

The current two-step upload creates a job with `201` at
`POST /api/v1/pcap-analysis-jobs/initiate`, then accepts its raw capture with `202`
at `PUT /api/v1/pcap-analysis-jobs/{job_id}/capture`. Acceptance precedes parsing
and analysis. Preparation runs inside the Controller, not a separate Compose
service; inspect `processing.phase` and the job's terminal state before treating
the upload as analyzed.

For `ddos_attack`, keep Controller and analysis worker on the same release before admitting jobs. The worker
returns a validated bounded report, not Candidates. Alert on `INVALID_DDOS_RESULT`, input/target/bucket/finding
limit warnings, unavailable baselines, partial sensor capture, and sustained worker queue growth. Response codes
are advisory and require operator approval; C2Hunter does not apply firewall, FlowSpec, RTBH or scrubbing changes.
See [DDoS 공격 트래픽 분석](ddos-attack-analysis.md).

Stage 9 builds a derived, best-effort structural index while accepting a canonical offline `PCAP_UPLOAD`. Stage 10 extends the same internal metadata model to eligible, finalized, retained LIVE segments. The upload request only marks and durably admits work; it never scans or waits, and queue capacity/dependency/metrics failures do not change the existing 201 response or canonical source. LIVE bytes are uploaded without a repository/DB lock to an immutable generation key (`sensor-pcaps/{sensor_id}/{segment_id}/{generation}.pcap`); duplicate-race losers compensate only their exact key, while the public filename and segment response remain unchanged. Historical deterministic keys remain valid because reads and cleanup use the metadata's exact object key. `pcap-offset-index-worker` owns separate PostgreSQL/MinIO connections, lease recovery, bounded marker reconciliation, stale staging cleanup, terminal cleanup, heartbeats, retries, and oldest-eligible claims. Source/job binding and deletion cascades prevent publication after canonical LIVE source deletion. The index remains optional controller-side per-segment metadata with no public API/OpenAPI schema. Sync and claimed durable async exports intentionally perform zero index lookups until Stage 12. Stage 10 includes no Stage 11 posting index and no Stage 12 selected-offset/range-read path.

Bound resource use with `C2HUNTER_PCAP_OFFSET_INDEX_MAX_PACKETS`, `...MAX_INTERFACES`, and `...BATCH_SIZE`. Queue/worker controls are `...LIVE_ENABLED`, `...QUEUE_CAPACITY`, `...WORKER_CONCURRENCY`, `...LEASE_SECONDS`, `...LEASE_RENEW_SECONDS`, `...MAX_ATTEMPTS`, `...RETRY_BASE_SECONDS`, and `...JOB_TIMEOUT_SECONDS`; renewal must be at most half the lease, timeout must exceed it, and concurrency cannot exceed capacity. Intent markers are `PENDING/DEFERRED/COMPLETED/FAILED`: reconciliation retries only the first two, and terminal cleanup must not recreate the latter two. A timed-out builder may remain blocked in an orphan daemon thread, so the worker enters fatal-stop, stops heartbeats and claims, leaves lease recovery to the durable ledger, and the process must be restarted; do not continue serving work or close a repository still used by that orphan. Reconciliation, staging/terminal cleanup, shutdown grace, and the dedicated low-cardinality Prometheus endpoint are bounded by the corresponding `...RECONCILE_*`, `...STAGING_*`, `...CLEANUP_*`, `...TERMINAL_*`, `...SHUTDOWN_GRACE_SECONDS`, and `...METRICS_PORT` settings. The real PostgreSQL+MinIO path remains opt-in via `C2HUNTER_RUN_STORAGE_INTEGRATION=1`; a default skip is not live-backend verification.

### Stage 11 packet-posting index operation

Stage 11 is optional internal derived metadata, not an export feature flag. `C2HUNTER_PCAP_POSTING_INDEX_ENABLED` defaults to `false` and must be set consistently for the Controller and the Compose `pcap-offset-index-worker` service. That service jointly runs Stage 10 structural workers and Stage 11 posting workers against PostgreSQL/MinIO and exposes both metric families on the existing internal `C2HUNTER_PCAP_OFFSET_INDEX_METRICS_PORT` (default `9104`); there is no separate posting port. Enabling postings admits new eligible canonical uploads/finalized LIVE segments and starts `C2HUNTER_PCAP_POSTING_INDEX_WORKER_CONCURRENCY` posting threads. It does not change REST/OpenAPI responses and does not make sync or durable async export consume postings.

Key posting queue controls are `...QUEUE_CAPACITY`, `...WORKER_CONCURRENCY`, `...LEASE_SECONDS`, `...HEARTBEAT_INTERVAL_SECONDS`, `...MAX_ATTEMPTS`, `...RETRY_BASE_SECONDS`, `...OPERATION_TIMEOUT_SECONDS`, `...POLL_INTERVAL_SECONDS`, `...RECONCILE_INTERVAL_SECONDS`, and `...RECONCILE_BATCH_SIZE`. Heartbeat must be at most half the lease, operation timeout must exceed both heartbeat and lease, and concurrency cannot exceed capacity. Recovery runs before reconciliation and claims; expired running tasks retry only within the persisted attempt bound. `...STAGING_MAX_AGE_SECONDS`/`...STAGING_CLEANUP_BATCH_SIZE` remove only unowned stale staging generations, while `...TERMINAL_RETENTION_SECONDS`/`...TERMINAL_CLEANUP_BATCH_SIZE` bound terminal task cleanup. Canonical source deletion and structural-owner replacement own child posting cleanup; do not delete posting rows manually.

Build resource ceilings are `...BUILD_MAX_PACKETS`, `...BUILD_MAX_MEMBERSHIPS`, `...BUILD_MAX_DISTINCT_KEYS`, `...BUILD_MAX_ENCODED_BYTES`, `...BUILD_MAX_CHUNKS`, and `...BUILD_BATCH_SIZE`. Internal safe-superset selection is separately fail-closed by `...QUERY_MAX_OPERATIONS`, `...QUERY_MAX_RESULT_ORDINALS`, `...QUERY_MAX_DECODED_MEMBERSHIPS`, `...QUERY_MAX_DIRECTORY_CHUNKS`, and `...QUERY_MAX_DICTIONARY_TERMS`: exceeding any query bound returns no posting view and requires sequential fallback. These settings do not authorize Stage 12 offset/range reads.

Historical backfill has a separate explicit switch and is **disabled by default**. Set both `C2HUNTER_PCAP_POSTING_INDEX_ENABLED=true` and `C2HUNTER_PCAP_POSTING_INDEX_BACKFILL_ENABLED=true`, choose a conservative `C2HUNTER_PCAP_POSTING_INDEX_BACKFILL_BATCH_SIZE`, and restart the joint index worker. Each admitted source is read completely and digest-verified, so backfill can consume substantial MinIO bandwidth, PostgreSQL write I/O, CPU, and encoded-index storage even though admission and reconciliation are batched. Start with a small batch during a maintenance window, watch backlog/build duration/storage throughput, and disable backfill after the intended population is declared; ordinary posting workers may remain enabled for new sources.

Posting metrics use only fixed bounded labels:

- `c2hunter_pcap_posting_index_admissions_total{source_kind,outcome}`: source kind `PCAP_UPLOAD|LIVE_SEGMENT|other`; outcome `queued|coalesced|deferred|ineligible|error|other`.
- `c2hunter_pcap_posting_index_tasks_total{source_kind,outcome,reason}`: outcome `completed|retry|failed|stale|other`; reason `none|build_rejected|storage|timeout|lease_lost|deleted|heartbeat_unavailable|worker_fatal|other`.
- `c2hunter_pcap_posting_index_queue_depth{status}`: `QUEUED|RUNNING|COMPLETED|FAILED|other`.
- `c2hunter_pcap_posting_index_build_seconds{source_kind,outcome}`: build outcome `completed|failed|stale|timeout|other`.
- `c2hunter_pcap_posting_index_memberships_total{source_kind}` and `c2hunter_pcap_posting_index_encoded_bytes_total{source_kind}`.

Do not add source IDs, object keys, addresses, build IDs, or digests as metric labels. `C2HUNTER_PCAP_POSTING_INDEX_METRICS_ENABLED=false` suppresses posting collectors only; it does not disable indexing.

For rollback, set `C2HUNTER_PCAP_POSTING_INDEX_ENABLED=false` in both Controller and worker environments and restart them. This stops new posting admission/claims but leaves source data, structural indexes, and existing derived posting rows intact for later lease recovery or bounded cleanup. No export rollback is required because Stage 11 export paths perform zero posting lookups. To pause only historical population, leave the main switch enabled and set `...BACKFILL_ENABLED=false`.

Troubleshooting:

- **No postings appear:** confirm the main switch in both containers, a READY source-bound structural parent, worker readiness, and that the source is canonical/retained/eligible. A full queue may leave an intent `DEFERRED`; reconciliation admits it when capacity returns.
- **Queue remains `RUNNING`:** inspect lease/heartbeat storage availability and worker logs. On restart, lease recovery requeues or terminally fails the exact attempt; never edit lease tokens or attempts by hand.
- **Timeout/fatal worker exit:** a timed-out Python builder cannot be killed safely. The shared fatal control stops both posting and structural claims in the joint process. Restore PostgreSQL/MinIO health or lower work bounds, restart the whole `pcap-offset-index-worker`, and let durable lease recovery proceed.
- **Repeated `FAILED` generation:** inspect the stable internal error and source/parent/version/digest binding. Permanent malformed, stale, corrupt, contract, or resource-limit failures are terminal; do not repeatedly re-admit them without replacing the authoritative source or structural parent through the supported lifecycle.
- **Posting view is broad or returns fallback:** non-indexed atoms deliberately leave a broad safe superset. Missing/stale/corrupt ownership, unsupported index contracts, manifest races, or query-limit exhaustion return fallback instead. Neither outcome is evidence that export range reads ran or that export became faster.

The PostgreSQL+MinIO integration test remains opt-in with `C2HUNTER_RUN_STORAGE_INTEGRATION=1` and was not run for the Stage 11 documentation closeout. Unit/adapter parity does not substitute for live-backend verification.

### Stage 12 indexed export rollout and rollback

**Current Compose prerequisite:** the checked-in `pcap-export-worker` environment
does not forward `C2HUNTER_PCAP_POSTING_INDEX_ENABLED`. Setting only `.env` to
shadow/active therefore fails Settings validation with
`indexed PCAP export requires the posting index`. Before rollout, add an explicit
Compose override forwarding that flag to the export worker, render/verify the
effective settings for all affected services, and enable posting indexing there
as well as on Controller/index worker. Otherwise keep export mode `off`.
This is a deployment-wiring limitation, not evidence that indexed export ran.

Stage 12 remains **off by default**. Configure Controller and `pcap-export-worker` identically with these exact settings and defaults: `C2HUNTER_PCAP_INDEXED_EXPORT_MODE=off` (`off|shadow|active`), `C2HUNTER_PCAP_INDEXED_EXPORT_CANARY_BASIS_POINTS=0` (valid only in shadow), `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_SOURCES=128`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_GAP_BYTES=65536`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_RANGE_BYTES=8388608`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_RANGES=4096`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_TOTAL_FETCHED_BYTES=268435456`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_AMPLIFICATION_NUMERATOR=4`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_AMPLIFICATION_DENOMINATOR=1`, `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_SOURCE_FRACTION_NUMERATOR=1`, and `C2HUNTER_PCAP_INDEXED_EXPORT_MAX_SOURCE_FRACTION_DENOMINATOR=2`. Posting indexing must be enabled before shadow/active. Sparse active success never calls a full-source open/get and reads only exact immutable ranges; dense or unsafe plans fall back sequentially once. Shadow always treats sequential output as authoritative and never publishes the provisional indexed artifact.

Roll out after READY index coverage stabilizes: shadow 1% (`100` basis points), then 10% (`1000`), then 100% (`10000`), then active with canary reset to `0`. Hold each step long enough for representative PCAP/PCAPNG, upload/LIVE and filter mixes. Promote only when artifact SHA/size/count parity is exact, errors do not regress, typed fallback rates are understood, range bytes/source bytes improve for sparse workloads, amplification and source fraction remain within configured ceilings, and CPU/duration/spool/peak RSS remain within the deployment budget. Do not promote from a single benchmark timing. Roll back immediately by setting mode `off` in both services and rendering `docker compose --env-file .env config`; restart Controller/export workers. Off performs zero Stage 11/12 lookups and preserves sequential behavior. Existing derived indexes may remain for later use.

Metrics use bounded labels only: `c2hunter_pcap_indexed_export_executions_total{path}` (`indexed|shadow|sequential|fallback`), `c2hunter_pcap_indexed_export_fallback_total{reason}`, `c2hunter_pcap_indexed_export_shadow_parity_total{result}`, and unlabeled `c2hunter_pcap_indexed_export_requested_ranges_total`, `c2hunter_pcap_indexed_export_coalesced_ranges_total`, `c2hunter_pcap_indexed_export_selected_payload_bytes_total`, `c2hunter_pcap_indexed_export_fetched_bytes_total`, and `c2hunter_pcap_indexed_export_source_saved_bytes_total`; `c2hunter_pcap_indexed_export_amplification_total{bucket}` and `c2hunter_pcap_indexed_export_source_fraction_total{bucket}` use fixed labels. Never add source IDs, object keys, addresses, filters, job IDs or hashes.

MinIO/S3 must support standards-compliant exact byte Range GETs, immutable/versioned object identity (or generation-unique keys), exact metadata/stat, and read-after-write consistency for the retained key. Lifecycle rules must not expire canonical retained captures or LIVE segments before PostgreSQL retention/outbox cleanup, and must retain the existing incomplete-multipart abort rule for exports. Troubleshoot `index_unavailable/index_corrupt` by checking READY source→structural→posting ownership; `resource_limit` by inspecting range count, fetched bytes, amplification and source fraction; `range_missing/range_short/range_unavailable/version_drift` by checking provider range semantics, immutable version/key and lifecycle; `ownership_changed` by checking source replacement/deletion or index publication races. Do not widen bounds merely to suppress fallback. The PostgreSQL+MinIO Stage 12 gate is opt-in and was not run in this closeout.

Filtered PCAP export defaults to hybrid execution. Trusted work at or below both `C2HUNTER_PCAP_EXPORT_SYNC_MAX_SOURCE_BYTES=33554432` (32 MiB, inclusive) and `C2HUNTER_PCAP_EXPORT_SYNC_MAX_PACKETS=100000` stays on the bounded synchronous path; an exceeded or unknown estimate is admitted to the PostgreSQL-owned durable queue. `C2HUNTER_PCAP_EXPORT_EXECUTION_MODE=sync_only` stops **new** async admission only. Do not stop `pcap-export-worker`, status/cancel/download routes, or shared database/object storage while accepted async rows remain `QUEUED` or `RUNNING`.

Queue capacity counts `QUEUED + RUNNING`. Principal-scoped idempotency/coalescing lookup happens before new-job capacity checks, so a replay remains available when full; only new work receives `429 PCAP_EXPORT_QUEUE_FULL` with `Retry-After`. Claims are oldest-eligible and lease-token guarded (PostgreSQL uses `FOR UPDATE SKIP LOCKED`): default lease 120 seconds, heartbeat 30 seconds, maximum 3 claims, persisted retry delays based on 5 then 10 seconds, and cooperative timeout 1,800 seconds. Expired leases recover to retry/terminal state; stale attempts cannot update progress or publish. Cancellation is immediate for queued work and cooperative for running work.

Publication is metadata-last: verify source size/SHA, build and independently reparse a packet-boundary-complete artifact, commit an object-key-bound `UPLOADING` cleanup intent, upload to the immutable attempt-owned staging key without holding a database lock, verify remote size, and atomically stage hidden artifact metadata while changing that exact intent to `STAGED`. The lifecycle completion transaction locks every cleanup intent for the object key and publishes only when the canonical publication intent is the sole `STAGED` owner; it consumes that intent while publishing metadata and the terminal `COMPLETED` winner. A crash before that transaction leaves both hidden metadata and its durable cleanup owner.

An error reply does not prove publication failed. A late uploader must claim its own unreferenced attempt before deleting bytes. A replacement upload can retire an unpublished copy only when its identity is consistent and no conflicting reservation exists. A delayed worker must not take over a parent deletion, remove a hold or discard a published winner's reservations. Inspect the committed lifecycle, artifact and cleanup rows together before intervening.

Orphan maintenance claims eligible cleanup rows as `DELETING`. Any lifecycle or other artifact referencing the key blocks removal. In particular, `FAILED` with `PCAP_NO_MATCH` can retain an unpublished copy. Do not treat that copy as a crashed attempt or retry it under the same ID. An aged `UPLOADING` row remains protected while its exact attempt and lease are `RUNNING`. For aged unpublished artifacts the worker checks ownership before applying the batch limit and again when claiming the copy. Taking over a `STAGED` intent requires the exact publication ID, key, export ID, attempt and lease. A conflicting key digest on a legacy reservation can block cleanup, never authorize it.

Terminal retention and parent deletion record cleanup obligations in the same transaction as metadata removal. Independently retained sensor-PCAP archives keep their existing retention ownership. Terminal cleanup enforces three independent bounds: age (`C2HUNTER_PCAP_EXPORT_TERMINAL_RETENTION_SECONDS`), row count (`...TERMINAL_MAX_COUNT`), and retained artifact bytes (`...TERMINAL_MAX_ARTIFACT_BYTES`).

The dedicated export worker exposes liveness/readiness and Prometheus metrics separately on `C2HUNTER_PCAP_EXPORT_METRICS_PORT` (default 9103). Readiness fails when PostgreSQL or object storage is unavailable. Alert on queue depth by state, enqueue result, duration by mode/status, retry reasons, lease expiry, stale progress, retained artifact bytes, orphan-cleanup result, worker unready, and jobs approaching timeout. The worker never consumes Redis analysis/AI queues.

**Parent deletion and PCAP copies (PostgreSQL/MinIO).** An export belongs to its requesting `job_id`, not the capture's `source_job_id`. Deleting a LIVE job schedules both synchronous and asynchronous copies and its explicitly linked sensor segments. A segment without an object key is logged; no filename is inferred. Only a PCAP_UPLOAD job can schedule its current upload generation or, for a retained legacy upload without a version row or parent, its deterministic key. HISTORICAL and REANALYSIS jobs never acquire source deletion rights. Active exports (including source and provenance references) and active AI runs still block deletion.

Deletion uses a separate PostgreSQL session. One transaction reuses matching `STAGED` intents, queues one `READY` obligation per distinct object, removes metadata and records a `job-delete` receipt. A shared key or conflicting cleanup owner rolls back deletion: inspect `PCAP cleanup held` warnings before retrying a `503 PCAP_EXPORT_STORAGE_ERROR`. A lost commit reply is checked against the exact audit receipt on a new session; confirmed work is left for the worker. HTTP 204 means metadata deletion committed, not that every byte is gone.

Inline cleanup and worker retries check references and mark the exact intent `DELETING`. After that transaction commits, a fresh read checks the same claim and its references immediately before deletion. This catches a hold committed while the claim was in progress. If verification, provider deletion or acknowledgement fails, keep the export worker running. It retries committed obligations, including already absent keys. Acknowledgements must match the claimed ID, object key, state and worker claim generation. A stale acknowledgement cannot consume a replacement obligation. Drain old publishers and workers before switching versions: older acknowledgements do not check `cleanup_claim`.

For a PCAP_UPLOAD original, the publisher reserves the new generation as `UPLOADING` before PUT. Publishing the version consumes that exact reservation in the same transaction. A failed publisher can request cleanup only while its original reservation is intact. A missing version after a lost commit reply is not permission to delete: the parent may already have transferred responsibility to the worker. Replacement rolls back if another owner or reservation still protects the previous generation.

When replacing a retained, parentless upload with no version row, the publisher checks the legacy key in MinIO outside the transaction. A missing object needs no cleanup; an unavailable check blocks replacement. The locked job and version are rechecked before publication. A newly installed version takes precedence. Initial publication and inherited sources do not grant rights to a legacy key.

The same ownership rule protects legacy originals during cleanup. If retained `PCAP_UPLOAD` metadata is restored before the claim or during its commit, the matching `captures/<job_id>.pcap` and its cleanup reservation stay in place. No version row is required for this protection. An inherited source or a different current generation does not pin the old key. Reconcile the owner before releasing a hold; do not remove a reservation to force another deletion.

An upload timeout does not mean the provider stopped writing. For PostgreSQL-managed exports the streaming writer leaves cleanup to the reservation owner, including on transport and verification errors. The worker checks each expired or uncertain upload with MinIO STAT before deleting. If it did not observe the immutable object, the deletion acknowledgement records a `pcap_export_expiry` watch in `controller_objects` in the same commit. A rearmed reservation with an uncertain outcome carries that responsibility through its next acknowledgement. A failed STAT or a missing object cannot discharge it.

The watch tracks a possible late write, not permission to delete. Each orphan pass checks at most one outstanding watch in addition to its deletion batch, rotating across records without listing the bucket. New watches join the back of the queue using the database clock, so a stream of timeouts cannot continually displace older checks. If bytes appear, the worker checks the exact owner, key and remaining references before restoring a `READY` obligation for normal guarded processing. Unresolved watches have no automatic TTL: monitor their count and reconcile them read-only with publisher and provider records before any manual action.

Sensor uploads also reserve their immutable key before PUT. Publishing the segment and audit event consumes that reservation in one transaction. If the database fails before publication, a worker can recover the unconsumed reservation even if immediate cleanup fails. After a lost commit reply, missing segment metadata does not prove rollback; parent deletion may already own the cleanup. The publisher cannot recreate its previous reservation.

Claims are not exclusive leases: duplicate removals must be safe. Do not reuse keys, restore metadata or change holds after the deletion claim commits. PostgreSQL cannot fence external writes once the final check has run. Exercise these races with `controller/tests/test_pcap_cleanup_integration.py` alongside `controller/tests/test_storage_integration.py` only in a dedicated test database and bucket.

Each `pcap-export-worker` thread runs terminal retention and one orphan cleanup batch at startup. Only orphan cleanup repeats: the worker waits at least 30 seconds after each batch finishes, even on failure, then checks for pending work while idle or between exports. Each pass attempts at most `C2HUNTER_PCAP_EXPORT_ORPHAN_CLEANUP_BATCH_SIZE` deletions (default 100). A long export can delay the next pass; missed intervals do not trigger catch-up batches. New `READY` rows need no worker restart.

Pending obligations and eligible aged unpublished copies share that limit. The worker selects the oldest reservation or last attempt first, using the artifact creation time for an old copy without a reservation. At claim time it records `cleanup_attempted_at` using the database clock. That moves a failed deletion behind waiting work even across worker restarts and with a batch size of one. This timestamp only orders work; it does not prove ownership or replace the claim generation. Keep worker and database clocks synchronized.

SQLite keeps export bytes locally by export ID. Startup and periodic orphan cleanup exclude lifecycle IDs and shared keys before applying the batch limit. If a completion reply is lost, compensation checks the stored result against the lifecycle. A committed `PCAP_NO_MATCH` copy remains hidden and retained. Terminal retention removes the lifecycle, metadata and bytes together when its limits apply.

If an SQLite worker stops after staging but before completion, lease recovery discards only that attempt's hidden local copy in the same transaction that requeues the job. A transient retry uses the same rule. The export ID, parent, attempt and lease token must match. A late worker cannot refill the slot with its old lease. A published, keyed or mismatched copy is not replaced; reconcile it rather than forcing a retry or deleting it by age.

At startup, terminal retention checks the export lifecycle, stored artifact, other references and cleanup reservations before retiring a copy. A `PCAP retention held` warning means that export was skipped; its metadata and bytes remain for reconciliation. Other eligible exports can still expire. Retention commits the cleanup reservation with metadata removal, then checks it again before deleting bytes.

After metadata commit, a `PCAP cleanup held` warning identifies a blocked reservation and its reason: a hold, an invalid key binding, or a remaining reference or conflicting reservation. Inline cleanup checks the individual intent. Each orphan pass reports at most one blocked intent, advancing by ID independently of the deletion limit. These warnings are samples, not a complete inventory; restarting the worker resets the reporting position.

For possible leftovers from earlier releases, reconcile a read-only `exports/` inventory with export audit records, live `controller_objects` references, `pcap_export_jobs`, `pcap_capture_source_versions` and cleanup intents. Keep a restricted report of exact key/version, ownership evidence, remaining references, retention holds and disposition. Include any legacy `job-delete:` obligation coexisting with a `STAGED` publication for the same key, any ID whose key digest no longer matches, and any staged record whose `export_id` disagrees with its publication ID. These conflicts require manual reconciliation, not a worker restart. A missing database row alone never authorizes deletion. No historical sweep is performed. Stop new parent deletions on discrepancies, preserve pending obligations and obtain separate retention/backup approval before any manual removal. A code rollback does not restore deleted bytes.

Existing scan/output safeguards remain: `C2HUNTER_PCAP_EXPORT_MAX_BYTES`, `...SCAN_MAX_BYTES`, and `...SCAN_MAX_PACKETS` inherit upload ceilings when omitted; the synchronous semaphore `...MAX_CONCURRENT` defaults to 1 and returns `429 PCAP_EXPORT_BUSY`. At scan/output ceilings, stop before the next complete source/packet/block and return a parseable partial prefix. Source blobs remain one-at-a-time size/digest-verified streams. Capacity planning must cover worker concurrency, construction/download spool disk and inodes, PostgreSQL queue rows, and object-store staging plus retained artifact bytes.

Artifact persistence/download defaults to `C2HUNTER_PCAP_ARTIFACT_IO=streaming`; `legacy` is a temporary same-layout rollback path, not a retry. Every streaming download is fully size/SHA-validated in a private local spool before response headers, including a complete bounded second read of that immutable spool. `C2HUNTER_PCAP_DOWNLOAD_SPOOL_MAX_MEMORY_BYTES` defaults to 8 MiB per concurrent download; larger artifacts roll to `C2HUNTER_PCAP_DOWNLOAD_SPOOL_DIRECTORY`, or the system temporary directory when blank/unset. Capacity planning must include concurrent spool disk bytes and inodes. Monitor this filesystem for ENOSPC/permission failures, which return sanitized `503` before headers. After successful validation, an operating-system read failure can only terminate the already-started HTTP body and clean up the spool; HTTP cannot retract headers already sent.

MinIO/S3 bucket provisioning **must** install an `AbortIncompleteMultipartUpload` lifecycle rule for the configured export bucket. SDK cleanup of a named object does not guarantee that remote multipart parts are aborted after process, network, or SDK failure. Provision with credentials authorized to manage bucket lifecycle (application credentials may remain least-privileged):

```bash
cat > /tmp/c2hunter-export-lifecycle.json <<'JSON'
{"Rules":[{"ID":"c2hunter-abort-incomplete-multipart","Status":"Enabled","Filter":{"Prefix":"exports/"},"AbortIncompleteMultipartUpload":{"DaysAfterInitiation":1}}]}
JSON
aws --endpoint-url "$C2HUNTER_S3_ENDPOINT" s3api put-bucket-lifecycle-configuration \
  --bucket "${C2HUNTER_S3_BUCKET:-c2hunter}" \
  --lifecycle-configuration file:///tmp/c2hunter-export-lifecycle.json
aws --endpoint-url "$C2HUNTER_S3_ENDPOINT" s3api get-bucket-lifecycle-configuration \
  --bucket "${C2HUNTER_S3_BUCKET:-c2hunter}"
rm /tmp/c2hunter-export-lifecycle.json
```

Operator verification is mandatory after initial provisioning, bucket replacement, or lifecycle changes: the `get-bucket-lifecycle-configuration` output must contain the enabled rule, the `exports/` prefix, and `DaysAfterInitiation` of 1. If it is absent or altered, stop export traffic, re-run the `put-bucket-lifecycle-configuration` command with the reviewed policy, verify it, and inspect object-store capacity/incomplete multipart metrics before resuming. The Controller does not mutate or claim to verify this administrative policy at startup, preserving compatibility with external buckets and least-privileged runtime credentials.

Analyst-guided Payload signatures are also snapshotted outside compact job metadata. Signature changes
affect only analyses created afterward; use reanalysis to apply them to retained evidence. Structural
matches are monitor-only until reviewed. Disabling a bad signature preserves its versions and source
label while excluding it from future snapshots. Payload preview reparses the retained source capture
only after an explicit analyst action and returns at most 256 bytes; repeated previews of large captures
are CPU/I/O intensive and should not be used as a polling endpoint.

At 70% disk, investigate growth; at 80%, shorten optional retention or add capacity; at 90%, stop new PCAP capture before metadata/audit integrity is endangered. Never manually delete database files from a mounted volume.

## Packet drops and backpressure

Compare `captured_packets_total`, `dropped_packets_total`, pending/spool bytes, interface counters, and job sensor loss. Validate capture privileges, ring/buffer sizing, CPU affinity, storage latency, BPF selectivity, batch size, and Controller ingestion rate. Application payloads on well-known ports are retained without invoking unrelated application decoders; for example, a non-SIP payload on UDP/5060 remains analyzable. Malformed or truncated L2-L4 frames are isolated to that packet, counted as decode errors and dropped packets, and do not degrade the sensor. Source, queue, spool, or transport failures remain health errors. Backpressure order is memory queue → file spool → smaller batches → retry → explicit deletion or capture stop. Any loss must be reported, never silently discarded.

### Sensor BPF expression support

Sensor capture filters are evaluated after packet decoding in userspace. The supported primitives are
`ip`, `ip6`, `tcp`, `udp`, `icmp`, `icmp6`, numeric `host IP`, CIDR `net CIDR`,
`port N`, and `portrange START-END` (also `START:END`). Host/net/port/portrange
accept `src` or `dst` qualifiers. Expressions support
parentheses and the boolean operators `not`, `and`, and `or`, with precedence `not` > `and` > `or`.
Adjacent primitives imply `and`. Global and per-interface BPF expressions are combined with `and`.
Malformed or unsupported expressions reject the desired capture configuration instead of silently
matching all traffic. These filters reduce retained/processed traffic but do not reduce packets entering
the AF_PACKET socket; use upstream network controls when kernel-level capture reduction is required.

## Time synchronization

Run `timedatectl status` and `chronyc tracking` (or the site's PTP tooling) on Controller and every sensor. Target ≤100 ms; >2 seconds marks a sensor DEGRADED and reduces analysis confidence. Correct NTP reachability before restarting analysis; do not hide offset warnings by editing result timestamps.

## Backup

Use application-consistent native tools and encrypt backup media:

```bash
docker compose --env-file .env exec -T postgres pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB" > c2hunter-postgres.dump
docker compose --env-file .env exec -T clickhouse clickhouse-client --query 'BACKUP DATABASE c2hunter TO Disk(backup, latest)'
```

Replicate MinIO buckets with versioning/object-lock policy where appropriate and save object inventory/checksums. Redis is not authoritative, but queue loss can interrupt work; drain or quiesce jobs before maintenance. Store configuration and CA/revocation metadata separately—never private keys in ordinary backups without dedicated key controls.

The PostgreSQL dump includes `ai_analysis_runs`, `ai_candidate_assessments`, `ai_generated_artifacts`, and `ai_feedback`; verify all four tables are present in the archive catalog before declaring an AI-capable backup complete. No model credential or raw packet/payload belongs in these tables or evaluation reports.

## Restore drill

Restore into an isolated environment using the same pinned versions. Restore PostgreSQL, ClickHouse, and MinIO, reconcile object references/checksums, start Redis, then Controller and Worker. Verify `/ready`, sensor records, one historical result, PCAP access authorization, and audit continuity. Record RPO/RTO and test quarterly. Do not overwrite production to test a restore.

For AI restore verification, select one completed Run and confirm its Assessment bundle hash, generated draft revisions, and analyst-feedback order. Run `make test-ai` and `make evaluate-ai`; compare the generated profile metrics with the pre-backup report without sending restored evidence to an external model.

## AI evaluation and model-profile operation

`make evaluate-ai` executes the fixed AI-A–AI-J Flow fixture through candidate generation, Evidence Builder, deterministic FakeGateway, strict output/evidence validation, and artifact generation. It reports Recall@20, Precision@20, malicious ranks, reduction ratio, verdict quality, Brier calibration, citation/safety metrics, stage latency, and actual bundle token estimates. `make benchmark-ai` repeats the same pipeline and records total/stage latency, CPU time, peak traced memory, candidate metrics, and token totals. Reports contain labels and aggregate metadata only, never raw PCAP, packet, or payload bytes.

The local gateway cache is bounded LRU and keyed by provider, model, non-secret endpoint/model configuration hash, prompt hash, output-schema hash, and canonical Evidence Bundle hash. Cached values are schema/evidence validated again before use, and cancellation is checked before return. Restarting the worker safely clears this optimization cache.

Controller metrics at `/api/v1/metrics` expose enqueue latency/failure, waiting depth, and analyst-feedback totals. The AI worker exposes actual Run execution latency, model/validation failures, schema-invalid totals, and waiting/processing depth on the internal `ai-worker:9102/metrics` endpoint (`C2HUNTER_AI_METRICS_PORT`). Configure Prometheus to scrape both endpoints; do not interpret Controller enqueue latency as model inference latency.

## Failure recovery

- **Controller:** queue intake pauses; restart after dependencies are ready. DB state is authoritative.
- **Redis:** restore service; idempotent tasks may redeliver. Verify no duplicate side effects.
- **Worker:** restart; late ACK and DB ledger should allow safe retry.
- **Sensor network:** local spool grows and replays after reconnect; inspect loss counters.
- **MinIO:** disable new PCAP/export, retain metadata/flows, retry bounded jobs after recovery.
- **PostgreSQL:** stop state-changing services, restore DB, reconcile ingestion ledger and ClickHouse watermark.
- **Partial sensor failure:** preserve usable data as `PARTIALLY_COMPLETED` with explicit failed sensor/loss details.

## Performance tuning

Run `make benchmark-1m`; archive `artifacts/benchmark-1m.json` and `.md` with host CPU/RAM/storage. Tune chunk and DB insert sizes without materializing the full dataset. Measure stage time and peak RSS; goal is <180 seconds and <8 GiB on the reference Controller. For Sensor 100k PPS, tune capture ring, CPU pinning, BPF, flow timeout, spool disk, and NIC offload based on measured drops. Run one change at a time and retain baseline artifacts.

### Controller/PostgreSQL latency

Job metadata, immutable normalized flow records, and per-job Payload signature snapshots are stored separately. Controller schedulers, history/detail APIs, state transitions, and terminal UI polling must not hydrate the flow/signature payload. Worker queue messages contain a job ID and the Worker loads both immutable snapshots from PostgreSQL only when analysis starts.

Explicit migration with the matching release image (`python -m c2hunter_controller.migrate`)
moves legacy inline/`job_flow_records` payloads into `job_flow_record_chunks` and
embedded signatures into `job_payload_signatures`. Normal Controller startup only
checks schema readiness; it does not run this migration. Follow the initialization
sequence above before restarting consumers. A database with large historical
uploads can temporarily consume substantial CPU, I/O, and disk during migration.
Back up PostgreSQL, provide disk headroom, and use a maintenance window. After a
successful migration and readiness check, run ordinary online statistics maintenance:

```bash
docker compose --env-file .env exec -T postgres sh -lc \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "VACUUM (ANALYZE) controller_objects;"'
```

Do not run `VACUUM FULL` during normal service; it takes an exclusive table lock.

For a latency spike, capture a synchronized snapshot before restarting services:

```bash
date -u
docker compose --env-file .env stats --no-stream
docker compose --env-file .env ps
curl -fsS http://localhost:8000/api/v1/metrics \
  | grep -E 'c2hunter_api_request_duration_seconds|c2hunter_api_requests_total'
docker compose --env-file .env logs --since 15m --timestamps controller worker postgres \
  > c2hunter-latency.log
```

Inspect active queries, legacy payloads, and table sizes:

```bash
docker compose --env-file .env exec -T postgres sh -lc \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
SELECT pid, application_name, state, now() - query_start AS age,
       wait_event_type, wait_event, left(query, 240) AS query
FROM pg_stat_activity
WHERE datname = current_database() AND state <> 'idle'
ORDER BY query_start;

SELECT count(*) AS legacy_jobs_with_inline_flows
FROM controller_objects
WHERE kind = 'job' AND data ? 'flow_records';

SELECT count(*) AS legacy_jobs_with_inline_signatures
FROM controller_objects
WHERE kind = 'job' AND data ? 'payload_signatures';

SELECT count(DISTINCT job_id) AS flow_payload_jobs,
       count(*) AS flow_payload_chunks,
       pg_size_pretty(COALESCE(sum(pg_column_size(data)), 0)::bigint) AS payload_size
FROM job_flow_record_chunks;

SELECT count(*) AS remaining_legacy_flow_payloads FROM job_flow_records;

SELECT count(*) AS signature_snapshot_jobs,
       pg_size_pretty(COALESCE(sum(pg_column_size(data)), 0)::bigint) AS payload_size
FROM job_payload_signatures;

SELECT relname,
       pg_size_pretty(pg_total_relation_size(relid)) AS total_size,
       n_live_tup, n_dead_tup, last_autovacuum, last_autoanalyze
FROM pg_stat_user_tables
WHERE relname IN ('controller_objects', 'job_flow_record_chunks', 'job_flow_records',
                  'job_payload_signatures', 'candidate_records', 'job_candidates', 'audit_events')
ORDER BY pg_total_relation_size(relid) DESC;
SQL
```

Both inline legacy counters and `remaining_legacy_flow_payloads` should be zero after
successful explicit migration. Readiness alone is not a historical-row scan. If latency
persists, collect the command output, `c2hunter-latency.log`, request path and UTC time range,
job count, largest upload size, active signature count, PostgreSQL/Controller CPU and memory
limits, storage type, and whether the spike occurs during upload, analysis, flow review,
history browsing, or idle time. Do not include PCAP contents, credentials, bearer tokens,
or Payload previews.

## Common commands

`make up`, `make down`, `make lint`, `make test`, `make generate-test-pcaps`, and `make benchmark-1m` are safe documented entry points. `make clean` removes generated caches/results, not named service volumes.
