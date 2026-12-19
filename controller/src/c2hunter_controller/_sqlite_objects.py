"""SQLite connection initialization, migrations and noncommitting job part writes."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import _baseline_storage as baseline_storage
from . import historical_ai_sql as historical_sql


@contextmanager
def _borrowed_batch(db: sqlite3.Connection) -> Iterator[None]:
    """Undo only this batch if a later statement fails in the caller's transaction."""
    db.execute("SAVEPOINT repository_batch")
    try:
        yield
    except BaseException:
        if db.in_transaction:  # SQLite may already have rolled back the transaction.
            db.execute("ROLLBACK TO repository_batch")
            db.execute("RELEASE repository_batch")
        raise
    else:
        db.execute("RELEASE repository_batch")


class SQLiteObjectStore:
    @property
    def local_runtime_database_path(self) -> Path:
        if self._path == ":memory:" or self._path.startswith("file:"):
            raise ValueError("local runtime ownership requires a file-backed SQLite database")
        return Path(self._path).resolve()

    def __init__(
        self,
        path: str | Path,
        *,
        _lease_clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._path = str(path)
        self._lease_clock = _lease_clock or (lambda: datetime.now(UTC))
        self.connection = sqlite3.connect(self._path, check_same_thread=False)
        self.connection.execute("PRAGMA foreign_keys=ON")
        try:
            self.connection.executescript(baseline_storage.schema(postgres=False))
        except BaseException:
            try:
                self.connection.close()
            except BaseException:  # noqa: S110 -- preserve the initialization failure
                pass
            raise
        self._lock = threading.RLock()
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS objects (
              kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL,
              PRIMARY KEY(kind, id)
            );
            CREATE TABLE IF NOT EXISTS idempotency (
              key TEXT PRIMARY KEY, job_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS candidates (
              job_id TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS candidate_records (
              candidate_id TEXT PRIMARY KEY,
              job_id TEXT NOT NULL,
              position INTEGER NOT NULL,
              score INTEGER NOT NULL DEFAULT 0,
              severity TEXT NOT NULL DEFAULT '',
              excluded INTEGER NOT NULL DEFAULT 0,
              data TEXT NOT NULL,
              UNIQUE(job_id,position)
            );
            CREATE INDEX IF NOT EXISTS candidate_records_job_position
              ON candidate_records(job_id,position);
            CREATE TABLE IF NOT EXISTS ai_analysis_runs (
              run_id TEXT PRIMARY KEY,
              analysis_job_id TEXT NOT NULL,
              idempotency_key TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data TEXT NOT NULL,
              UNIQUE(analysis_job_id, idempotency_key)
            );
            CREATE INDEX IF NOT EXISTS ai_analysis_runs_job_created
              ON ai_analysis_runs(analysis_job_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS ai_candidate_assessments (
              assessment_id TEXT PRIMARY KEY,
              ai_run_id TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ai_candidate_assessments_run_created
              ON ai_candidate_assessments(ai_run_id, created_at);
            CREATE TABLE IF NOT EXISTS ai_generated_artifacts (
              artifact_id TEXT PRIMARY KEY,
              assessment_id TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ai_generated_artifacts_assessment_created
              ON ai_generated_artifacts(assessment_id, created_at);
            CREATE TABLE IF NOT EXISTS ai_feedback (
              feedback_id TEXT PRIMARY KEY,
              assessment_id TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ai_feedback_assessment_created
              ON ai_feedback(assessment_id, created_at);
            CREATE TABLE IF NOT EXISTS audit_events (
              sequence INTEGER PRIMARY KEY AUTOINCREMENT,
              kind TEXT NOT NULL,
              object_id TEXT NOT NULL,
              occurred_at TEXT NOT NULL,
              data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS job_flow_records (
              job_id TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS job_payload_signatures (
              job_id TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS job_capture_blobs (
              job_id TEXT PRIMARY KEY, content BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pcap_capture_source_versions (
              source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              object_key TEXT NOT NULL,
              source_version_id TEXT NOT NULL,
              source_size_bytes INTEGER NOT NULL CHECK(source_size_bytes>=0),
              source_sha256 TEXT NOT NULL,
              PRIMARY KEY(source_kind,source_id)
            );
            CREATE TABLE IF NOT EXISTS export_blobs (
              export_id TEXT PRIMARY KEY, content BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pcap_export_jobs (
              export_id TEXT PRIMARY KEY,
              principal_scope TEXT NOT NULL,
              idempotency_key TEXT,
              request_fingerprint TEXT NOT NULL,
              coalesce_fingerprint TEXT NOT NULL,
              status TEXT NOT NULL,
              next_attempt_at TEXT,
              queued_at TEXT NOT NULL,
              lease_expires_at TEXT,
              data TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS pcap_export_jobs_principal_idempotency
              ON pcap_export_jobs(principal_scope,idempotency_key)
              WHERE idempotency_key IS NOT NULL;
            CREATE INDEX IF NOT EXISTS pcap_export_jobs_claim
              ON pcap_export_jobs(status,next_attempt_at,queued_at);
            CREATE INDEX IF NOT EXISTS pcap_export_jobs_lease
              ON pcap_export_jobs(status,lease_expires_at);
            CREATE INDEX IF NOT EXISTS pcap_export_jobs_parent
              ON pcap_export_jobs(json_extract(data,'$.job_id'),status);
            CREATE TABLE IF NOT EXISTS sensor_pcap_blobs (
              segment_id TEXT PRIMARY KEY, content BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pcap_offset_index_jobs (
              source_kind TEXT NOT NULL CHECK(source_kind='LIVE_SEGMENT'),
              source_id TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('QUEUED','RUNNING','COMPLETED','FAILED')),
              next_attempt_at TEXT NOT NULL,
              queued_at TEXT NOT NULL,
              data TEXT NOT NULL,
              PRIMARY KEY(source_kind,source_id)
            );
            CREATE INDEX IF NOT EXISTS pcap_offset_index_jobs_claim
              ON pcap_offset_index_jobs(status,next_attempt_at,queued_at,source_id);
            CREATE TABLE IF NOT EXISTS pcap_offset_index_generations (
              build_id TEXT PRIMARY KEY,
              source_kind TEXT NOT NULL DEFAULT 'PCAP_UPLOAD'
                CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('STAGING','READY')),
              binding TEXT NOT NULL,
              created_at TEXT NOT NULL,
              packet_count INTEGER,
              interface_count INTEGER,
              index_sha256 TEXT
            );
            CREATE TABLE IF NOT EXISTS pcap_offset_index_interfaces (
              build_id TEXT NOT NULL REFERENCES pcap_offset_index_generations(build_id)
                ON DELETE CASCADE,
              interface_ordinal INTEGER NOT NULL,
              data TEXT NOT NULL,
              PRIMARY KEY(build_id,interface_ordinal)
            );
            CREATE TABLE IF NOT EXISTS pcap_offset_index_packets (
              build_id TEXT NOT NULL REFERENCES pcap_offset_index_generations(build_id)
                ON DELETE CASCADE,
              packet_index INTEGER NOT NULL,
              data TEXT NOT NULL,
              PRIMARY KEY(build_id,packet_index)
            );
            CREATE TABLE IF NOT EXISTS pcap_offset_index_owners (
              source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              build_id TEXT NOT NULL UNIQUE REFERENCES pcap_offset_index_generations(build_id)
                ON DELETE CASCADE,
              PRIMARY KEY(source_kind,source_id)
            );
            CREATE INDEX IF NOT EXISTS pcap_offset_index_packets_lookup
              ON pcap_offset_index_packets(build_id,packet_index);
            CREATE INDEX IF NOT EXISTS pcap_offset_index_generations_staging
              ON pcap_offset_index_generations(state,created_at,build_id);
            CREATE TABLE IF NOT EXISTS pcap_posting_index_intents (
              source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              parent_structural_build_id TEXT NOT NULL
                REFERENCES pcap_offset_index_generations(build_id) ON DELETE CASCADE,
              status TEXT NOT NULL CHECK(status IN ('PENDING','DEFERRED','COMPLETED','FAILED')),
              requested_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              data TEXT NOT NULL,
              PRIMARY KEY(source_kind,source_id),
              UNIQUE(source_kind,source_id,parent_structural_build_id),
              FOREIGN KEY(source_kind,source_id)
                REFERENCES pcap_capture_source_versions(source_kind,source_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS pcap_posting_index_intents_reconcile
              ON pcap_posting_index_intents(status,requested_at,source_kind,source_id);
            CREATE TABLE IF NOT EXISTS pcap_posting_index_jobs (
              source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              parent_structural_build_id TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('QUEUED','RUNNING','COMPLETED','FAILED')),
              attempt INTEGER NOT NULL CHECK(attempt>=0),
              lease_token TEXT,
              lease_expires_at TEXT,
              next_attempt_at TEXT NOT NULL,
              queued_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              data TEXT NOT NULL,
              PRIMARY KEY(source_kind,source_id),
              FOREIGN KEY(source_kind,source_id,parent_structural_build_id)
                REFERENCES pcap_posting_index_intents(
                  source_kind,source_id,parent_structural_build_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS pcap_posting_index_jobs_claim
              ON pcap_posting_index_jobs(status,next_attempt_at,queued_at,source_kind,source_id);
            CREATE INDEX IF NOT EXISTS pcap_posting_index_jobs_lease
              ON pcap_posting_index_jobs(status,lease_expires_at,source_kind,source_id);
            CREATE TABLE IF NOT EXISTS pcap_posting_index_generations (
              build_id TEXT PRIMARY KEY,
              source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              parent_structural_build_id TEXT NOT NULL
                REFERENCES pcap_offset_index_generations(build_id) ON DELETE CASCADE,
              state TEXT NOT NULL CHECK(state IN ('STAGING','READY')),
              binding TEXT NOT NULL,
              created_at TEXT NOT NULL,
              generation_metadata TEXT NOT NULL,
              builder_attempt INTEGER NOT NULL CHECK(builder_attempt>0),
              lease_token TEXT NOT NULL,
              expected_owner_build_id TEXT,
              UNIQUE(source_kind,source_id,parent_structural_build_id,build_id)
            );
            CREATE TABLE IF NOT EXISTS pcap_posting_index_chunks (
              build_id TEXT NOT NULL REFERENCES pcap_posting_index_generations(build_id)
                ON DELETE CASCADE,
              dimension TEXT NOT NULL CHECK(dimension IN (
                'ALL_PACKET','SUPPORTED','SRC_ADDRESS','DST_ADDRESS',
                'SRC_PORT','DST_PORT','PROTOCOL','HAS_PAYLOAD')),
              canonical_value BLOB NOT NULL,
              chunk_ordinal INTEGER NOT NULL CHECK(chunk_ordinal>=0),
              first_packet_index INTEGER NOT NULL CHECK(first_packet_index>=0),
              last_packet_index INTEGER NOT NULL CHECK(last_packet_index>=first_packet_index),
              membership_count INTEGER NOT NULL CHECK(membership_count>0),
              encoded_ordinals BLOB NOT NULL,
              PRIMARY KEY(build_id,dimension,canonical_value,chunk_ordinal)
            );
            CREATE TABLE IF NOT EXISTS pcap_posting_index_owners (
              source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
              source_id TEXT NOT NULL,
              parent_structural_build_id TEXT NOT NULL
                REFERENCES pcap_offset_index_generations(build_id) ON DELETE CASCADE,
              build_id TEXT NOT NULL UNIQUE,
              PRIMARY KEY(source_kind,source_id,parent_structural_build_id),
              FOREIGN KEY(source_kind,source_id,parent_structural_build_id,build_id)
                REFERENCES pcap_posting_index_generations(
                  source_kind,source_id,parent_structural_build_id,build_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS pcap_posting_index_generations_staging
              ON pcap_posting_index_generations(state,created_at,build_id);
            CREATE INDEX IF NOT EXISTS pcap_posting_index_chunks_lookup
              ON pcap_posting_index_chunks(build_id,dimension,canonical_value,chunk_ordinal);
            CREATE INDEX IF NOT EXISTS objects_pending_dispatch ON objects(id)
              WHERE kind='job' AND json_extract(data,'$.status')='ANALYZING'
              AND json_extract(data,'$.mode') IN ('LIVE','REANALYSIS')
              AND json_extract(data,'$.processing.phase')='ANALYSIS_ENQUEUE_PENDING';
            CREATE INDEX IF NOT EXISTS objects_sensor_pcap_job_uploaded_id
              ON objects(
                json_extract(data, '$.analysis_job_id'),
                json_extract(data, '$.uploaded_at'),
                id
              ) WHERE kind='sensor_pcap';
        """)
        self._migrate_stage10_offset_index_schema()
        self._migrate_stage11_posting_owner_schema()
        candidate_columns = {
            str(row[1]) for row in self.connection.execute("PRAGMA table_info(candidate_records)")
        }
        for column, definition in {
            "score": "INTEGER NOT NULL DEFAULT 0",
            "severity": "TEXT NOT NULL DEFAULT ''",
            "excluded": "INTEGER NOT NULL DEFAULT 0",
        }.items():
            if column not in candidate_columns:
                self.connection.execute(
                    f"ALTER TABLE candidate_records ADD COLUMN {column} {definition}"
                )
        self.connection.execute(
            "UPDATE candidate_records SET "
            "score=CAST(COALESCE(json_extract(data,'$.score'),0) AS INTEGER),"
            "severity=COALESCE(json_extract(data,'$.severity'),''),"
            "excluded=CAST(COALESCE(json_extract(data,'$.excluded'),0) AS INTEGER)"
        )
        self.connection.commit()
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            self._migrate_embedded_job_flows()
            self._migrate_embedded_job_signatures()
            self._migrate_legacy_candidates()
        try:
            with self._lock:
                historical_sql.initialize_sqlite(self.connection)
        except Exception:
            self.connection.close()
            raise

    def _migrate_stage11_posting_owner_schema(self) -> None:
        """Bind each posting owner to one exact source/parent generation identity."""
        owner_row = self.connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='pcap_posting_index_owners'"
        ).fetchone()
        normalized = "" if owner_row is None else "".join(str(owner_row[0]).split()).lower()
        composite = (
            "foreignkey(source_kind,source_id,parent_structural_build_id,build_id)"
            "referencespcap_posting_index_generations("
            "source_kind,source_id,parent_structural_build_id,build_id)"
        )
        if composite in normalized:
            return
        self.connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS pcap_posting_index_generations_identity "
            "ON pcap_posting_index_generations("
            "source_kind,source_id,parent_structural_build_id,build_id)"
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys=OFF")
        try:
            self.connection.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE pcap_posting_index_owners_stage11 (
                  source_kind TEXT NOT NULL
                    CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
                  source_id TEXT NOT NULL,
                  parent_structural_build_id TEXT NOT NULL
                    REFERENCES pcap_offset_index_generations(build_id) ON DELETE CASCADE,
                  build_id TEXT NOT NULL UNIQUE,
                  PRIMARY KEY(source_kind,source_id,parent_structural_build_id),
                  FOREIGN KEY(source_kind,source_id,parent_structural_build_id,build_id)
                    REFERENCES pcap_posting_index_generations(
                      source_kind,source_id,parent_structural_build_id,build_id
                    ) ON DELETE CASCADE
                );
                INSERT INTO pcap_posting_index_owners_stage11(
                  source_kind,source_id,parent_structural_build_id,build_id
                ) SELECT source_kind,source_id,parent_structural_build_id,build_id
                  FROM pcap_posting_index_owners;
                DROP TABLE pcap_posting_index_owners;
                ALTER TABLE pcap_posting_index_owners_stage11
                  RENAME TO pcap_posting_index_owners;
                COMMIT;
            """)
        except Exception:
            self.connection.rollback()
            raise
        finally:
            self.connection.execute("PRAGMA foreign_keys=ON")
        violations = self.connection.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise sqlite3.IntegrityError(
                f"Stage11 posting owner migration violated FKs: {violations}"
            )

    def _migrate_stage10_offset_index_schema(self) -> None:
        """Transactionally rebuild deployed Stage9 index tables exactly once."""

        def columns(table: str) -> set[str]:
            return {str(row[1]) for row in self.connection.execute(f"PRAGMA table_info({table})")}

        source_row = self.connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' "
            "AND name='pcap_capture_source_versions'"
        ).fetchone()
        if (
            "source_kind" in columns("pcap_offset_index_owners")
            and "source_kind" in columns("pcap_offset_index_generations")
            and source_row is not None
            and "LIVE_SEGMENT" in str(source_row[0])
        ):
            return
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys=OFF")
        try:
            self.connection.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE pcap_capture_source_versions_stage10 (
                  source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
                  source_id TEXT NOT NULL, object_key TEXT NOT NULL,
                  source_version_id TEXT NOT NULL, source_size_bytes INTEGER NOT NULL
                    CHECK(source_size_bytes>=0), source_sha256 TEXT NOT NULL,
                  PRIMARY KEY(source_kind,source_id));
                INSERT INTO pcap_capture_source_versions_stage10
                  SELECT * FROM pcap_capture_source_versions;
                CREATE TABLE pcap_offset_index_generations_stage10 (
                  build_id TEXT PRIMARY KEY, source_kind TEXT NOT NULL DEFAULT 'PCAP_UPLOAD'
                    CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
                  source_id TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('STAGING','READY')),
                  binding TEXT NOT NULL, created_at TEXT NOT NULL, packet_count INTEGER,
                  interface_count INTEGER, index_sha256 TEXT);
                INSERT INTO pcap_offset_index_generations_stage10
                  SELECT build_id,COALESCE(json_extract(binding,'$.source_kind'),'PCAP_UPLOAD'),
                         source_id,state,binding,created_at,packet_count,interface_count,index_sha256
                  FROM pcap_offset_index_generations;
                CREATE TABLE pcap_offset_index_interfaces_stage10 (
                  build_id TEXT NOT NULL REFERENCES pcap_offset_index_generations_stage10(build_id)
                    ON DELETE CASCADE, interface_ordinal INTEGER NOT NULL, data TEXT NOT NULL,
                  PRIMARY KEY(build_id,interface_ordinal));
                INSERT INTO pcap_offset_index_interfaces_stage10
                  SELECT * FROM pcap_offset_index_interfaces;
                CREATE TABLE pcap_offset_index_packets_stage10 (
                  build_id TEXT NOT NULL REFERENCES pcap_offset_index_generations_stage10(build_id)
                    ON DELETE CASCADE, packet_index INTEGER NOT NULL, data TEXT NOT NULL,
                  PRIMARY KEY(build_id,packet_index));
                INSERT INTO pcap_offset_index_packets_stage10
                  SELECT * FROM pcap_offset_index_packets;
                CREATE TABLE pcap_offset_index_owners_stage10 (
                  source_kind TEXT NOT NULL CHECK(source_kind IN ('PCAP_UPLOAD','LIVE_SEGMENT')),
                  source_id TEXT NOT NULL, build_id TEXT NOT NULL UNIQUE
                    REFERENCES pcap_offset_index_generations_stage10(build_id) ON DELETE CASCADE,
                  PRIMARY KEY(source_kind,source_id));
                INSERT INTO pcap_offset_index_owners_stage10
                  SELECT COALESCE(json_extract(g.binding,'$.source_kind'),'PCAP_UPLOAD'),
                         o.source_id,o.build_id
                  FROM pcap_offset_index_owners o
                  JOIN pcap_offset_index_generations g ON g.build_id=o.build_id;
                DROP TABLE pcap_offset_index_owners;
                DROP TABLE pcap_offset_index_interfaces;
                DROP TABLE pcap_offset_index_packets;
                DROP TABLE pcap_offset_index_generations;
                DROP TABLE pcap_capture_source_versions;
                ALTER TABLE pcap_offset_index_generations_stage10
                  RENAME TO pcap_offset_index_generations;
                ALTER TABLE pcap_offset_index_interfaces_stage10
                  RENAME TO pcap_offset_index_interfaces;
                ALTER TABLE pcap_offset_index_packets_stage10
                  RENAME TO pcap_offset_index_packets;
                ALTER TABLE pcap_offset_index_owners_stage10 RENAME TO pcap_offset_index_owners;
                ALTER TABLE pcap_capture_source_versions_stage10
                  RENAME TO pcap_capture_source_versions;
                CREATE INDEX pcap_offset_index_packets_lookup
                  ON pcap_offset_index_packets(build_id,packet_index);
                CREATE INDEX pcap_offset_index_generations_staging
                  ON pcap_offset_index_generations(state,created_at,build_id);
                COMMIT;
            """)
        except Exception:
            self.connection.rollback()
            raise
        finally:
            self.connection.execute("PRAGMA foreign_keys=ON")

    @staticmethod
    def _serialize(value: Any) -> str:
        return json.dumps(value, separators=(",", ":"), default=str)

    def _migrate_legacy_candidates(self) -> None:
        """Migrate only existing parents inside the initializer's write transaction."""
        rows = self.connection.execute(
            "SELECT c.job_id,c.data FROM candidates c JOIN objects j "
            "ON j.kind='job' AND j.id=c.job_id ORDER BY c.job_id"
        ).fetchall()
        for job_id, raw_data in rows:
            candidates = json.loads(raw_data)
            for position, candidate in enumerate(candidates):
                self.connection.execute(
                    "INSERT INTO candidate_records("
                    "candidate_id,job_id,position,score,severity,excluded,data"
                    ") VALUES(?,?,?,?,?,?,?) ON CONFLICT(candidate_id) DO NOTHING",
                    (
                        str(candidate["id"]),
                        str(job_id),
                        position,
                        int(candidate.get("score", 0)),
                        str(candidate.get("severity", "")),
                        int(bool(candidate.get("excluded", False))),
                        self._serialize(candidate),
                    ),
                )
        self.connection.execute("DELETE FROM candidates")

    def _sqlite_write(self, *, batch: bool = False) -> AbstractContextManager[object]:
        """Choose ownership under _lock, before the first DML can implicitly BEGIN."""
        db = self.connection
        if not db.in_transaction:
            return db  # Native context rolls back both statement and COMMIT failures.
        return _borrowed_batch(db) if batch else nullcontext()

    def _put(self, kind: str, object_id: str, value: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._sqlite_write():
            self.connection.execute(
                "INSERT INTO objects(kind,id,data) VALUES(?,?,?) "
                "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                (kind, object_id, self._serialize(value)),
            )
        return deepcopy(value)

    def _get(self, kind: str, object_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind=? AND id=?", (kind, object_id)
            ).fetchone()
        return json.loads(row[0]) if row else None

    def _list(self, kind: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT data FROM objects WHERE kind=? ORDER BY rowid", (kind,)
            ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def _migrate_embedded_job_flows(self) -> None:
        rows = self.connection.execute(
            "SELECT id,data FROM objects WHERE kind='job' "
            "AND json_type(data, '$.flow_records') IS NOT NULL"
        ).fetchall()
        for job_id, raw in rows:
            job = json.loads(raw)
            records = job.pop("flow_records", [])
            self.connection.execute(
                "INSERT INTO job_flow_records(job_id,data) VALUES(?,?) "
                "ON CONFLICT(job_id) DO NOTHING",
                (job_id, self._serialize(records)),
            )
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(job), job_id),
            )

    def _migrate_embedded_job_signatures(self) -> None:
        rows = self.connection.execute(
            "SELECT id,data FROM objects WHERE kind='job' "
            "AND json_type(data, '$.payload_signatures') IS NOT NULL"
        ).fetchall()
        for job_id, raw in rows:
            job = json.loads(raw)
            signatures = job.pop("payload_signatures", [])
            self.connection.execute(
                "INSERT INTO job_payload_signatures(job_id,data) VALUES(?,?) "
                "ON CONFLICT(job_id) DO NOTHING",
                (job_id, self._serialize(signatures)),
            )
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(job), job_id),
            )

    def _save_job_parts(self, job: dict[str, Any]) -> None:
        """Write supplied job parts inside the public caller's transaction."""
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        self.connection.execute(
            "INSERT INTO objects(kind,id,data) VALUES(?,?,?) "
            "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
            ("job", job["id"], self._serialize(metadata)),
        )
        if "flow_records" in job:
            self.connection.execute(
                "INSERT INTO job_flow_records(job_id,data) VALUES(?,?) "
                "ON CONFLICT(job_id) DO UPDATE SET data=excluded.data",
                (job["id"], self._serialize(job["flow_records"])),
            )
        if "payload_signatures" in job:
            self.connection.execute(
                "INSERT INTO job_payload_signatures(job_id,data) VALUES(?,?) "
                "ON CONFLICT(job_id) DO UPDATE SET data=excluded.data",
                (job["id"], self._serialize(job["payload_signatures"])),
            )

    def ready(self) -> bool:
        try:
            return bool(self.connection.execute("SELECT 1").fetchone() == (1,))
        except sqlite3.Error:
            return False

    def _posting_now(self) -> datetime:
        return self._lease_clock()

    def close(self) -> None:
        with self._lock:
            self.connection.close()
