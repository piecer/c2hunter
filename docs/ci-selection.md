# Minimal change-based CI selection

The initial policy is deliberately a **manual CSS dependency allowlist**, not a
complete repository dependency graph or an individual-test selector.

## Eligible changes

A nonempty endpoint diff may select `frontend-only` when it changes only these
existing regular CSS files:

- `web/src/styles.css` — imported by `App.tsx`.
- `web/src/investigation.css` — imported by `AIInvestigationPanel.tsx`.
- `web/src/jobInvestigation.css` — imported by `JobInvestigationPanel.tsx`.

The combined added-plus-deleted line count must be at most 200. Each old and new
file must be at most 128 KiB, UTF-8 text without NUL bytes, with Git mode 100644.
Adds, deletes, renames, mode changes, binary data and similarly named files are
not eligible. All other paths—including TS/TSX, shared fixtures, documentation,
backend code, dependency files, configuration and CI itself—select `full`.

The retained checks are `lint`, `security`, `unit-web`, `e2e` and `build`.
Web tests may still run Python fixture producers, and the full build still
includes backend builds. The Python/Controller shard groups, `repository-contracts`,
other backend unit/coverage groups and scenario generation are deliberate
job-level skips, not passed backend tests.

## Repository contracts (full only)

`repository-contracts` runs `make test-repository-contracts` separately from the
plain and coverage shards. The job initializes a fresh PostgreSQL 16 cluster
under a private runner-temp directory, using peer authentication on its own
Unix socket, no TCP listener and no existing service or database secret. The
job's exit trap stops the cluster before removing its directory. A failed stop
fails the job and leaves cleanup to runner disposal, as does forced termination.

For a local run, **first provision a disposable database you own exclusively**.
Export its DSN as `C2H_TEST_OWNED_POSTGRES_DSN` and run the same Make target.
Specify the database and an absolute socket directory or a numeric loopback
address with an explicit port. This variable asserts ownership; local addressing
alone cannot prove it. Never use a shared or production database. The local
provisioner must dispose of the database even after failures. The launcher
derives a private `H2H3_PG_FIXTURE` JSON file from that same DSN and removes it
after pytest. It does not reuse an inherited fixture, driver defaults or pytest
options; unset `PYTEST_ADDOPTS`. The fixtures create and drop a fresh schema
per PostgreSQL test. Blob-store doubles do not test an object storage service.

The gate runs the candidate result, candidate workflow and detector preset
PostgreSQL suites, the duplicate result-publication case and the repository
contract file. It checks native connections and isolated schema identities,
excluding protocol-only tests from native counts. Signature storage and HTTP
deletion, sensor replacement and group isolation, integration settings version
conflicts, flow label ordering and reassignment, allowlist replacement and
deletion, and preservation of analyst edits on duplicate delivery must pass on
memory, SQLite and PostgreSQL with the matching adapter. The publication test
reads back the edited score and exclusion flag before replaying the delivery.

For non-historical AI runs, all three adapters must preserve the first terminal
state (`COMPLETED`, `FAILED` or `CANCELLED`) on replay and late updates.
Duplicate assessments and feedback keep the first row, while artifacts can
be revised. PostgreSQL returns the ignored proposal for assessments and
feedback; SQLite does so for feedback only. The tests check both the return
value and the stored row.

Historical requests bind the persisted source, not the order of JSON keys
before storage. All three adapters must reject a changed source before
admission and replay the saved snapshot after admission. Independent SQL
connections also verify that explicit audit appends preserve repeated events
and their original data in order.

The launcher pins required test IDs (including native parameter combinations and
SQLite transaction ownership for saves, deletes and deletion after a failed
PATCH), not just per-suite counts. New cases in the
selected files must also pass. The launcher reconciles collected node IDs
with execution and every test phase;
missing, duplicate, deselected, skipped, expected-failure or failed cases and
an unavailable database fail the job. Only bounded verdicts, not raw pytest
diagnostics or the fixture, go into the job log. Ordinary local opt-in skips
are not PostgreSQL evidence. A skipped, cancelled, failed or missing
`repository-contracts` job cannot satisfy the full `ci` gate.

## Event and failure handling

PR selection compares the event head with the merge-base of the event base and
head. Fast selection also requires both event commits to be ancestors of the
actual tested checkout, whose tree must equal the event-head tree. This can
conservatively select full validation when the base branch advances.

Push selection compares the complete `before` to `after` endpoint delta, not
just the final commit. It does not claim to inspect every intermediate commit.
New branches, unavailable or invalid diff endpoints, empty diffs, unsupported
events, tags and manual `workflow_dispatch` runs use full validation. Invalid
checkout identity or policy binding is a hard failure, not permission to skip.

The lint ratchet is separate from job selection. A first push with a zero
`before` or a manual run compares with the unique merge base of the tested
checkout and `refs/remotes/origin/master`, not just the last commit's parent.
For a manual run already on master history, supply `comparison_base` as the
full SHA of an earlier ancestor. Without a distinct base lint fails, even
when the selector requests full validation. See [CONTRIBUTING](../CONTRIBUTING.md).

## Final gate and evidence

`change-plan` publishes an attempt-specific plan, its mode and SHA-256. The plan
binds the repository, run, attempt, event/ref, raw and resolved Git endpoints,
tested source and the selector/workflow policy. The final `ci` job recomputes
that plan from its own checkout before accepting the exact job-result set.
Selected jobs must succeed; only explicitly unselected jobs may be skipped.
A failed selector, missing artifact, stale attempt, wrong output, cancelled job
or unplanned skip fails the gate. No previous-run coverage is substituted.

A frontend-only verdict is **partial validation**: it does not certify omitted
backend tests, backend coverage or the health of the base revision. Full mode
retains all existing tests, shard reconciliation and package coverage floors.

Artifacts never fall back across attempts. Use **Re-run all jobs**, rather than
a failed-jobs-only rerun that lacks a plan for the new attempt. A manual workflow
run is also an explicit full-validation path. No new recurring workflow is
introduced by this initial policy.

Changes to the selector or workflow itself always select full validation.
Local real-Git CSS fixtures exercise the fast path, but are not a claim that a
hosted frontend-only run has occurred. Broader UI/document selection, automatic
dependency discovery and per-test selection are outside this initial scope.
