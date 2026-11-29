# Security

## Scope and threat model

C2Hunter is defensive passive analysis. It does not contact a candidate, bypass authentication, control endpoints, scan the Internet, decrypt TLS, or replay attacks. Traffic metadata and PCAP may contain personal, credential, or organizationally sensitive data and must be handled as restricted evidence.

Threats include malicious sensor enrollment, stolen credentials, forged telemetry, parser/resource exhaustion, path traversal in export, unauthorized PCAP access, dependency compromise, secret leakage, tampered evidence, and administrator misuse.

## Identity and authorization

Human users authenticate with named accounts and server-side sessions by default. Browser
writes require session-bound CSRF; bootstrap, password changes, session revocation and audit
retention are documented in `authentication.md`. This is shared-team RBAC, not tenant isolation.
Service bearer credentials retain permitted domain operations but cannot manage human accounts
or sessions; an invalid bearer is not rescued by a cookie and mixed credentials are rejected.
Sensors authenticate with `X-Sensor-Token` headers and credential hashes stored by the repository
— they do not participate in the human RBAC role hierarchy.

### Roles and minimum privilege

The Controller defines three roles (`security.py:14-17`):

| Role   | Privilege | Typical use                              |
|--------|-----------|------------------------------------------|
| VIEWER | 1         | Read analysis results, flows, dashboard  |
| ANALYST| 2         | Create jobs, cancel/reanalyze, export    |
| ADMIN  | 3         | Enrollment, sensor config/rotate/revoke, settings |

Account mode uses the closed, default-deny route policy in `auth_policy.py`; mounted operations
are checked by `test_account_auth_policy.py`. Do not infer authority merely from the HTTP method.
Route-specific ownership and resource checks still apply, including private investigations.
Health/setup/device routes have explicit policies, not a general anonymous-access exception.

### Legacy and service token configuration

Explicit `C2HUNTER_ACCOUNT_AUTH_ENABLED=false` selects legacy static-bearer mode while keeping
`C2HUNTER_API_AUTH_REQUIRED=true`. In account mode, configured service bearers have only their
documented domain permissions. See `authentication.md` for the exact compatibility boundary.

Configure only SHA-256 hex digests (`security.py:70-99`):

```
C2HUNTER_VIEWER_TOKEN_SHA256=..64 hex chars..
C2HUNTER_ANALYST_TOKEN_SHA256=..64 hex chars..
C2HUNTER_ADMIN_TOKEN_SHA256=..64 hex chars..
```

Plaintext tokens must never appear in `.env`. The Controller compares digests with
`hmac.compare_digest` for constant-time equality (timing-attack safe).
Keep plaintext tokens in an external secret manager and rotate them periodically.
Authentication is fail-closed: outside `C2HUNTER_ENVIRONMENT=test`,
`api_auth_required` defaults to `true` (`config.py:44-46`).

### Sensor authentication (separate from RBAC)

Sensors use enrollment-based credentials. After enrollment and claim, the Controller stores
a per-sensor credential hash in PostgreSQL. Every sensor API call includes an `X-Sensor-Token`
header; the Controller validates it with `hmac.compare_digest` against the stored hash
and checks revocation status (`app.py:665-678`). Sensors do not map to VIEWER/ANALYST/ADMIN roles.

### Development login

POST `/api/v1/auth/dev-login` is a local-convenience endpoint (`app.py:631-656`).
When `C2HUNTER_DEV_LOGIN_ENABLED=true`, it mints a short-lived in-memory session with
fixed `ADMIN` role and configurable TTL (`C2HUNTER_DEV_TOKEN_TTL_SECONDS`,
1~86400 초, 기본 28800 초/8시간).
The response includes `access_token`, `token_type: bearer`, `expires_in`, `username`,
`role: ADMIN`, and a `limitations` disclaimer. Disabled environments return HTTP 404
(not 403) to avoid fingerprinting. Sessions live only in process memory — they expire on
Controller restart or TTL expiry. Development login defaults off and is rejected when account
auth is enabled or the environment is production. Use named accounts and HTTPS for shared
deployments. OIDC, SSO and MFA are not implemented; do not present them as available switches.

### Rate limiting

The following legacy/domain endpoints are rate-limited per-process with fixed-window counters
(`security.py`). Account login has separate bounded controls described in `authentication.md`:

| Endpoint                 | Key        | Default limit  | Window   | Override env                          |
|--------------------------|------------|----------------|----------|---------------------------------------|
| `/auth/dev-login`        | Client IP  | ≤10 requests   | 60 s     | `C2HUNTER_DEV_LOGIN_RATE_LIMIT`       |
| Enrollment claim         | Client IP  | ≤10 requests   | 60 s     | `C2HUNTER_ENROLLMENT_CLAIM_RATE_LIMIT`|
| Analysis job creation    | Auth subject | ≤30 requests | 60 s     | `C2HUNTER_ANALYSIS_JOB_RATE_LIMIT`    |

Window duration is set by `C2HUNTER_RATE_LIMIT_WINDOW_SECONDS` (default 60, max 3600).
When the limit is exceeded, the Controller returns HTTP 429 with a `Retry-After` header
(second count until window head expires). These are per-process safeguards — use
ingress-level or Redis-backed distributed limiting for multi-replica production.

## Secret management

`.env.example` contains names and deliberately unusable development placeholders. Real values and all `*.key`, `*.pem`, `*.p12` files are ignored. Inject production secrets with a secret manager/read-only mount, scope and rotate them, and prevent their appearance in logs, URLs, crash dumps, fixtures, images, CI artifacts, and shell history. A leaked key requires revocation and audit, not only deletion from Git.

## PCAP and privacy

Payload/PCAP retention is opt-in and shortest-necessary. Prefer flow statistics and hashes. Validate scalar and nested export filters, source provenance, cumulative packet/byte limits, and retained-object digests before creating bounded output. Generate object keys and filenames server-side and authorize both creation and Controller-mediated download. Audit request/result/bytes without storing payload in audit records. Use encryption at rest and restricted backup access.

Offline uploads are untrusted binary input. The Controller enforces a byte limit before buffering, a packet-count limit while parsing, validates PCAP/PCAPNG block lengths and timestamps, supports only explicit link types, and strips client path components from the displayed filename. Keep the defaults conservative, reject unsupported media types, and never invoke external packet tools or contact addresses found in a capture. Uploaded packet bytes are restricted evidence and follow the analysis-result retention policy.

Analysis metadata edits cannot alter source data, time range, detector settings, evidence, or scores. Job deletion is limited to terminal jobs and removes the associated candidates and generated exports; an analysis job with a queued/running export is protected by `409 JOB_HAS_ACTIVE_PCAP_EXPORT`. Require an explicit UI confirmation and retain the append-only deletion audit in production.

### Durable export security boundary

Async admission preserves the same ANALYST authorization, requested-job/candidate ownership, trusted-proxy identity, and endpoint rate limit as sync execution. The immutable request fingerprint is scoped to the authenticated principal and includes canonical filters, requested/resolved source, source generation, effective limits, and policy version; it excludes secrets and storage keys. Header/body idempotency conflicts fail before work allocation, and principal-scoped replay/coalescing precedes queue-capacity rejection.

Unknown work is never guessed small: only trusted estimates at or below 32 MiB and 100,000 packets use sync. Queue capacity, per-principal active limit, worker concurrency, lease/deadline/retry bounds, existing scan/output limits, and construction/download spools remain defense-in-depth against resource exhaustion. Every progress/publication mutation requires matching running state, attempt and random lease token, preventing recovered stale workers from publishing.

Cancellation is cooperative and checked between bounded phases; responses never claim that an in-flight CPU/object-store call was forcibly terminated. Public active responses do not disclose or fabricate artifact metadata. Publication verifies source and completed artifact integrity, uses immutable attempt-owned staging keys, verifies remote size, then commits metadata and `COMPLETED` last. Cleanup is reference-aware: losing attempts delete only their own objects and orphan cleanup deletes only old unreferenced staging keys. Public errors remain sanitized and never expose source filename/path, object key, SQL, credentials, lease token, or raw exception text.

## Input and resource defenses

Validate REST/Pydantic fields, normalized IP/CIDR/domain/fingerprint values, BPF policy, pagination limits, capture packet/byte/time limits, decompression/object size, checksums, and schema versions. The protobuf file is a future transport draft, not the current runtime validator (ADR-0003). Use bounded chunks/queues, timeouts, quotas, retry backoff, and idempotency ledgers. Never interpolate user input into paths, object keys, SQL, shell commands, or `Content-Disposition` filenames.

## Audit and integrity

The audit contract covers login, analysis create/cancel/reanalysis, PCAP export/download,
allowlist, sensor enrollment/removal, settings, roles, and deletion. Record UTC time, actor,
source IP, request ID, action, target, and result. General audit retention defaults to 365 days;
the separate account-security audit retention defaults to 180 days with protected lifecycle
records (`authentication.md`). Full cross-domain audit acceptance remains tracked in TASKS.md;
real PostgreSQL durable-job audit reconciliation is a separate pending gate. Preserve detector
version, parameter/allowlist snapshot, object checksum, loss/skew warning, and state transitions
so a result can be reproduced and challenged.

PCAP export object keys and filenames are server-generated/sanitized; storage exceptions are mapped to typed public errors without backend keys, credentials, or provider details. Streaming publication independently counts and hashes exact `bytes` chunks and compensates failed PostgreSQL publication with object deletion. Download validates the complete object before headers, adds `nosniff`, ignores Range rather than exposing partial unvalidated bytes, and closes backend/local resources on exhaustion, faults, or cancellation. Cleanup failures are logged but never replace the primary integrity/storage error.

## Network and container hardening

Expose only the HTTPS ingress. Keep PostgreSQL, Redis, ClickHouse, MinIO, Worker, and sensor gateway private. Use non-root containers, read-only roots where supported, dropped capabilities, resource limits, and separate service accounts. Live sensor capture receives only required capabilities (`CAP_NET_RAW`, optionally `CAP_NET_ADMIN`) rather than root. Pin release images by digest and patch on a measured schedule.

## CI security gates

`.github/workflows/ci.yml` runs production npm audit, Python dependency audit, Gitleaks, and Trivy after lint→unit→integration→build. It scans source and dependencies; deployment should additionally scan built image digests and generate an SBOM/signature. A high/critical finding blocks release unless a documented, time-bounded risk exception identifies reachability, owner, and remediation date.

## Incident response

1. Isolate affected credential/service without deleting evidence.
2. Revoke user/session/sensor/object credentials and rotate related secrets.
3. Preserve audit logs, image digests, configuration, timestamps, and object checksums.
4. Determine unauthorized access/export and fulfill notification obligations.
5. Patch/rebuild from pinned clean inputs, restore only validated data, and monitor recurrence.
6. Document root cause and update controls/tests.

Report vulnerabilities privately to the repository security contact; do not include real PCAP, credentials, or candidate infrastructure in a public issue.
