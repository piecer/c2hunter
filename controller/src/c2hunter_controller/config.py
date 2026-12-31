import re
from ipaddress import ip_address, ip_network
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="C2HUNTER_", extra="ignore")

    service_name: str = "c2hunter-controller"
    environment: str = "development"
    clock_skew_threshold_seconds: float = Field(default=2.0, gt=0)
    heartbeat_timeout_seconds: int = Field(default=30, gt=0)
    dashboard_read_isolation: bool = False
    database_url: str = "memory://"
    redis_url: str = "memory://"
    clickhouse_url: str = "memory://"
    clickhouse_database: str = "c2hunter"
    clickhouse_user: str = "default"
    clickhouse_password: str = ""
    s3_endpoint: str = "memory://"
    s3_access_key: str = ""
    s3_secret_key: str = ""
    s3_bucket: str = "c2hunter"
    queue_visibility_timeout_seconds: int = Field(default=300, gt=0)
    flow_ingestion_grace_seconds: int = Field(default=65, ge=0)
    c2_observations_enabled: bool = False
    pcap_upload_max_bytes: int = Field(default=500 * 1024 * 1024, gt=0)
    pcap_upload_max_packets: int = Field(default=2_000_000, gt=0)
    pcap_preparation_lease_seconds: int = Field(default=120, gt=1, le=86_400)
    pcap_preparation_lease_renew_seconds: int = Field(default=30, gt=0, le=43_200)
    pcap_preparation_max_attempts: int = Field(default=3, ge=1, le=20)
    pcap_offset_index_max_packets: int | None = Field(default=None, gt=0)
    pcap_offset_index_max_interfaces: int = Field(default=4_096, gt=0, le=1_000_000)
    pcap_offset_index_batch_size: int = Field(default=1_000, gt=0, le=10_000)
    pcap_offset_index_staging_max_age_seconds: int = Field(default=3_600, gt=0)
    pcap_offset_index_cleanup_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_offset_index_live_enabled: bool = True
    pcap_offset_index_queue_capacity: int = Field(default=100, gt=0)
    pcap_offset_index_worker_concurrency: int = Field(default=1, gt=0, le=64)
    pcap_offset_index_lease_seconds: int = Field(default=120, gt=1)
    pcap_offset_index_lease_renew_seconds: int = Field(default=30, gt=0)
    pcap_offset_index_max_attempts: int = Field(default=3, ge=1, le=20)
    pcap_offset_index_retry_base_seconds: int = Field(default=5, gt=0)
    pcap_offset_index_job_timeout_seconds: int = Field(default=1800, gt=0)
    pcap_offset_index_reconcile_interval_seconds: int = Field(default=30, gt=0)
    pcap_offset_index_reconcile_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_offset_index_terminal_retention_seconds: int = Field(default=604_800, gt=0)
    pcap_offset_index_terminal_cleanup_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_offset_index_shutdown_grace_seconds: int = Field(default=30, gt=0)
    pcap_offset_index_metrics_port: int = Field(default=9104, ge=1024, le=65535)
    pcap_posting_index_enabled: bool = False
    pcap_posting_index_queue_capacity: int = Field(default=100, gt=0, le=100_000)
    pcap_posting_index_worker_concurrency: int = Field(default=1, gt=0, le=64)
    pcap_posting_index_lease_seconds: int = Field(default=120, gt=1, le=86_400)
    pcap_posting_index_heartbeat_interval_seconds: int = Field(default=30, gt=0, le=43_200)
    pcap_posting_index_max_attempts: int = Field(default=3, ge=1, le=20)
    pcap_posting_index_retry_base_seconds: int = Field(default=5, gt=0, le=86_400)
    pcap_posting_index_operation_timeout_seconds: int = Field(default=1800, gt=0, le=86_400)
    pcap_posting_index_poll_interval_seconds: float = Field(default=0.25, gt=0, le=60)
    pcap_posting_index_reconcile_interval_seconds: int = Field(default=30, gt=0, le=86_400)
    pcap_posting_index_reconcile_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_posting_index_staging_max_age_seconds: int = Field(default=3600, gt=0, le=31_536_000)
    pcap_posting_index_staging_cleanup_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_posting_index_terminal_retention_seconds: int = Field(default=604_800, gt=0, le=31_536_000)
    pcap_posting_index_terminal_cleanup_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_posting_index_build_max_packets: int = Field(default=10_000_000, gt=0, le=10_000_000)
    pcap_posting_index_build_max_memberships: int = Field(default=20_000_000, gt=0, le=20_000_000)
    pcap_posting_index_build_max_distinct_keys: int = Field(default=1_000_000, gt=0, le=1_000_000)
    pcap_posting_index_build_max_encoded_bytes: int = Field(
        default=512 * 1024 * 1024, gt=0, le=512 * 1024 * 1024
    )
    pcap_posting_index_build_max_chunks: int = Field(default=1_000_000, gt=0, le=1_000_000)
    pcap_posting_index_build_batch_size: int = Field(default=1_000, gt=0, le=100_000)
    pcap_posting_index_query_max_operations: int = Field(default=100_000, gt=0, le=10_000_000)
    pcap_posting_index_query_max_result_ordinals: int = Field(default=100_000, gt=0, le=10_000_000)
    pcap_posting_index_query_max_decoded_memberships: int = Field(
        default=100_000, gt=0, le=10_000_000
    )
    pcap_posting_index_query_max_directory_chunks: int = Field(default=100_000, gt=0, le=10_000_000)
    pcap_posting_index_query_max_dictionary_terms: int = Field(default=100_000, gt=0, le=10_000_000)
    pcap_posting_index_metrics_enabled: bool = True
    pcap_posting_index_backfill_enabled: bool = False
    pcap_posting_index_backfill_batch_size: int = Field(default=100, gt=0, le=10_000)
    # Stage 12 shadow is sampled; active applies to every eligible export.
    pcap_indexed_export_mode: Literal["off", "shadow", "active"] = "off"
    pcap_indexed_export_canary_basis_points: int = Field(default=0, ge=0, le=10_000)
    pcap_indexed_export_max_sources: int = Field(default=128, gt=0, le=1_024)
    pcap_indexed_export_max_gap_bytes: int = Field(default=65_536, gt=0, le=(1 << 63) - 1)
    pcap_indexed_export_max_range_bytes: int = Field(
        default=8 * 1024 * 1024, gt=0, le=(1 << 63) - 1
    )
    pcap_indexed_export_max_ranges: int = Field(default=4_096, gt=0, le=(1 << 63) - 1)
    pcap_indexed_export_max_total_fetched_bytes: int = Field(
        default=256 * 1024 * 1024, gt=0, le=(1 << 63) - 1
    )
    pcap_indexed_export_max_amplification_numerator: int = Field(default=4, gt=0, le=(1 << 63) - 1)
    pcap_indexed_export_max_amplification_denominator: int = Field(
        default=1, gt=0, le=(1 << 63) - 1
    )
    pcap_indexed_export_max_source_fraction_numerator: int = Field(
        default=1, gt=0, le=(1 << 63) - 1
    )
    pcap_indexed_export_max_source_fraction_denominator: int = Field(
        default=2, gt=0, le=(1 << 63) - 1
    )
    pcap_export_max_bytes: int | None = Field(default=None, ge=24)
    pcap_export_scan_max_bytes: int | None = Field(default=None, gt=0)
    pcap_export_scan_max_packets: int | None = Field(default=None, gt=0)
    pcap_export_max_concurrent: int = Field(default=1, ge=1, le=16)
    # Threshold is per spool; neutral + output replay can approach twice this memory.
    pcap_export_spool_max_memory_bytes: int = Field(default=8 * 1024 * 1024, gt=0)
    pcap_export_spool_directory: str | None = None
    pcap_export_pipeline: Literal["streaming", "legacy"] = "streaming"
    pcap_artifact_io: Literal["streaming", "legacy"] = "streaming"
    pcap_download_spool_max_memory_bytes: int = Field(default=8 * 1024 * 1024, gt=0)
    pcap_download_spool_directory: str | None = None
    pcap_export_execution_mode: Literal["hybrid", "sync_only"] = "hybrid"
    pcap_export_sync_max_source_bytes: int = Field(default=32 * 1024 * 1024, gt=0)
    pcap_export_sync_max_packets: int = Field(default=100_000, gt=0)
    pcap_export_async_worker_concurrency: int = Field(default=2, gt=0, le=64)
    pcap_export_queue_capacity: int = Field(default=100, gt=0)
    pcap_export_per_principal_active_limit: int = Field(default=10, gt=0)
    pcap_export_lease_seconds: int = Field(default=120, gt=1)
    pcap_export_lease_renew_seconds: int = Field(default=30, gt=0)
    pcap_export_max_attempts: int = Field(default=3, ge=1, le=20)
    pcap_export_retry_base_seconds: int = Field(default=5, gt=0)
    pcap_export_job_timeout_seconds: int = Field(default=1800, gt=0)
    pcap_export_terminal_retention_seconds: int = Field(default=604_800, gt=0)
    pcap_export_terminal_max_count: int = Field(default=10_000, gt=0)
    pcap_export_terminal_max_artifact_bytes: int = Field(default=100 * 1024**3, gt=0)
    pcap_export_orphan_max_age_seconds: int = Field(default=3600, gt=0)
    pcap_export_orphan_cleanup_batch_size: int = Field(default=100, gt=0, le=10_000)
    pcap_export_metrics_port: int = Field(default=9103, ge=1024, le=65535)
    inline_flow_records_enabled: bool | None = None
    # This only enables the explicitly limited development token minting endpoint.
    # Production deployments should use pre-hashed static tokens or a future OIDC integration.
    dev_login_enabled: bool = False
    dev_token_ttl_seconds: int = Field(default=28_800, gt=0, le=86_400)
    api_auth_required: bool | None = None
    account_auth_enabled: bool | None = None
    auth_database_path: str = "data/security/auth.sqlite3"
    auth_audit_retention_days: int = Field(default=180, ge=1, le=3650)
    auth_session_idle_timeout_seconds: int = Field(default=1800, ge=900, le=28800)
    auth_session_absolute_timeout_seconds: int = Field(default=43200, ge=3600, le=172800)
    auth_public_origin: str | None = None
    auth_insecure_loopback_http: bool = False
    viewer_token_sha256: str = Field(default="", pattern=r"^(?:|[0-9a-f]{64})$")
    analyst_token_sha256: str = Field(default="", pattern=r"^(?:|[0-9a-f]{64})$")
    admin_token_sha256: str = Field(default="", pattern=r"^(?:|[0-9a-f]{64})$")
    rate_limit_window_seconds: int = Field(default=60, gt=0, le=3600)
    dev_login_rate_limit: int = Field(default=10, gt=0)
    enrollment_claim_rate_limit: int = Field(default=10, gt=0)
    analysis_job_rate_limit: int = Field(default=30, gt=0)
    trusted_proxy_cidrs: str = ""
    # Operator-provisioned only. No upload, URL or per-request override.
    c2_review_snapshot_path: str | None = Field(default=None, exclude=True, repr=False)
    c2_review_snapshot_sha256: str | None = Field(default=None, exclude=True, repr=False)
    ai_analysis_enabled: bool = False
    # Opt-in application-owned investigation supervisor; legacy AI queue is unchanged.
    ai_investigation_inline_enabled: bool = False
    # Experimental JOB discovery is separate from legacy IP investigations.
    ai_job_investigation_enabled: bool = False
    ai_model_provider: Literal["fake", "ollama", "openai-compatible"] = "fake"
    ai_model_base_url: str = "http://127.0.0.1:11434"
    ai_model_name: str = "qwen3.6-agent:256k"
    ai_model_api_key: SecretStr = SecretStr("")
    ai_model_timeout_seconds: float = Field(default=120, gt=0, le=600)
    ai_model_retries: int = Field(default=1, ge=0, le=3)
    ai_model_temperature: float = Field(default=0.1, ge=0, le=1)
    ai_model_context_tokens: int = Field(default=16384, ge=8192, le=262144)
    ai_model_max_output_tokens: int = Field(default=4096, ge=512, le=16384)
    ai_metrics_port: int = Field(default=9102, ge=1024, le=65535)
    virustotal_api_key: SecretStr = SecretStr("")
    abuseipdb_api_key: SecretStr = SecretStr("")
    threat_intel_timeout_seconds: float = Field(default=10.0, gt=0, le=30)
    threat_intel_request_delay_seconds: float = Field(default=1.0, ge=0, le=60)
    abuseipdb_max_age_days: int = Field(default=90, ge=1, le=365)
    candidate_auto_enrichment_limit: int = Field(default=20, ge=0, le=200)
    candidate_auto_enrichment_workers: int = Field(default=4, ge=1, le=16)
    candidate_auto_enrichment_queue_capacity: int = Field(default=200, ge=1, le=2000)
    misp_url: str = ""
    misp_api_key: SecretStr = SecretStr("")
    misp_verify_tls: bool = True
    misp_default_event_id: str = Field(default="", max_length=100)

    @field_validator("pcap_export_spool_directory", "pcap_download_spool_directory", mode="before")
    @classmethod
    def normalize_blank_spool_directory(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @property
    def trusted_proxy_networks(self) -> tuple[str, ...]:
        return tuple(item.strip() for item in self.trusted_proxy_cidrs.split(",") if item.strip())

    @property
    def ai_model_endpoint_is_remote(self) -> bool:
        if self.ai_model_provider == "fake":
            return False
        host = urlsplit(self.ai_model_base_url).hostname
        if host in {"localhost", "localhost.localdomain", "host.docker.internal"}:
            return False
        try:
            address = ip_address(host or "")
        except ValueError:
            return True
        return not (address.is_private or address.is_loopback or address.is_link_local)

    @model_validator(mode="after")
    def compatibility_defaults(self) -> "Settings":
        if self.inline_flow_records_enabled is None:
            self.inline_flow_records_enabled = self.environment == "test"
        if self.api_auth_required is None:
            # Unit tests use isolated in-memory repositories; deployable modes are closed.
            self.api_auth_required = self.environment != "test"
        if self.pcap_export_max_bytes is None:
            self.pcap_export_max_bytes = self.pcap_upload_max_bytes
        if self.pcap_offset_index_max_packets is None:
            self.pcap_offset_index_max_packets = self.pcap_upload_max_packets
        if self.pcap_export_scan_max_bytes is None:
            self.pcap_export_scan_max_bytes = self.pcap_upload_max_bytes
        if self.pcap_export_scan_max_packets is None:
            self.pcap_export_scan_max_packets = self.pcap_upload_max_packets
        if self.pcap_preparation_lease_renew_seconds * 2 > self.pcap_preparation_lease_seconds:
            raise ValueError(
                "PCAP preparation lease renewal must be at most half the lease duration"
            )
        if self.pcap_offset_index_lease_renew_seconds * 2 > self.pcap_offset_index_lease_seconds:
            raise ValueError(
                "PCAP offset index lease renewal must be at most half the lease duration"
            )
        if self.pcap_offset_index_job_timeout_seconds <= self.pcap_offset_index_lease_seconds:
            raise ValueError("PCAP offset index timeout must exceed the lease duration")
        if self.pcap_offset_index_worker_concurrency > self.pcap_offset_index_queue_capacity:
            raise ValueError("PCAP offset index worker concurrency must not exceed queue capacity")
        if (
            self.pcap_posting_index_heartbeat_interval_seconds * 2
            > self.pcap_posting_index_lease_seconds
        ):
            raise ValueError("PCAP posting index heartbeat must be at most half the lease duration")
        if (
            self.pcap_posting_index_operation_timeout_seconds
            <= self.pcap_posting_index_lease_seconds
        ):
            raise ValueError("PCAP posting index timeout must exceed the lease duration")
        if (
            self.pcap_posting_index_operation_timeout_seconds
            <= self.pcap_posting_index_heartbeat_interval_seconds
        ):
            raise ValueError("PCAP posting index timeout must exceed the heartbeat interval")
        if self.pcap_posting_index_worker_concurrency > self.pcap_posting_index_queue_capacity:
            raise ValueError("PCAP posting index worker concurrency must not exceed queue capacity")
        if self.pcap_indexed_export_mode != "off" and not self.pcap_posting_index_enabled:
            raise ValueError("indexed PCAP export requires the posting index")
        if self.pcap_indexed_export_mode == "shadow":
            if self.pcap_indexed_export_canary_basis_points == 0:
                raise ValueError("indexed PCAP export shadow mode requires a non-zero canary")
        elif self.pcap_indexed_export_canary_basis_points != 0:
            raise ValueError("indexed PCAP export canary is only valid in shadow mode")
        if (
            self.pcap_indexed_export_max_range_bytes
            > self.pcap_indexed_export_max_total_fetched_bytes
        ):
            raise ValueError("indexed PCAP export range limit must not exceed the total limit")
        if (
            self.pcap_indexed_export_max_amplification_numerator
            < self.pcap_indexed_export_max_amplification_denominator
        ):
            raise ValueError("indexed PCAP export amplification must be at least one")
        if (
            self.pcap_indexed_export_max_source_fraction_numerator
            > self.pcap_indexed_export_max_source_fraction_denominator
        ):
            raise ValueError("indexed PCAP export source fraction must not exceed one")
        if self.pcap_export_lease_renew_seconds * 2 > self.pcap_export_lease_seconds:
            raise ValueError("pcap export lease renewal must be at most half the lease duration")
        if self.pcap_export_job_timeout_seconds <= self.pcap_export_lease_seconds:
            raise ValueError("pcap export timeout must exceed the lease duration")
        if self.pcap_export_async_worker_concurrency > self.pcap_export_queue_capacity:
            raise ValueError("pcap export worker concurrency must not exceed queue capacity")
        return self

    @model_validator(mode="after")
    def validate_network_boundaries(self) -> "Settings":
        try:
            for network in self.trusted_proxy_networks:
                ip_network(network, strict=False)
        except ValueError as exc:
            raise ValueError(f"trusted_proxy_cidrs contains an invalid network: {exc}") from exc

        endpoint = urlsplit(self.ai_model_base_url)
        if (
            endpoint.scheme not in {"http", "https"}
            or not endpoint.hostname
            or endpoint.username is not None
            or endpoint.password is not None
        ):
            raise ValueError(
                "ai_model_base_url must be an absolute HTTP(S) URL without embedded credentials"
            )
        return self

    @field_validator("auth_audit_retention_days", mode="before")
    @classmethod
    def validate_audit_retention_days(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Audit retention must be 1..3650 days")
        return value

    @field_validator(
        "auth_session_idle_timeout_seconds", "auth_session_absolute_timeout_seconds", mode="before"
    )
    @classmethod
    def validate_session_timeout_integer(cls, value: object) -> int:
        if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
            return int(value)
        if type(value) is not int:
            raise ValueError("Session timeout must be an integer number of seconds")
        return value

    @model_validator(mode="after")
    def validate_account_security(self) -> "Settings":
        if self.auth_session_idle_timeout_seconds > self.auth_session_absolute_timeout_seconds:
            raise ValueError("Session idle timeout cannot exceed its absolute timeout")
        if self.account_auth_enabled is None:
            self.account_auth_enabled = self.environment != "test"
        if self.account_auth_enabled and (not self.api_auth_required or self.dev_login_enabled):
            raise ValueError(
                "account_auth_enabled requires api_auth_required and forbids dev_login_enabled"
            )
        if self.environment != "test" and not self.api_auth_required:
            raise ValueError("Deployable modes require API authentication")
        digests = [
            value
            for value in (
                self.viewer_token_sha256,
                self.analyst_token_sha256,
                self.admin_token_sha256,
            )
            if value
        ]
        if len(digests) != len(set(digests)):
            raise ValueError("Static token digests must be unique across roles")
        if self.auth_public_origin == "":
            self.auth_public_origin = None
        if self.auth_public_origin is not None:
            origin = self.auth_public_origin
            parsed = urlsplit(origin)
            host = parsed.hostname or ""
            try:
                loopback = ip_address(host).is_loopback
                valid_host = True
            except ValueError:
                loopback = host == "localhost"
                valid_host = len(host) <= 253 and all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")
                )
            authority = f"[{host}]" if ":" in host else host
            port = parsed.port
            if port is not None:
                authority += f":{port}"
            if (
                not valid_host
                or port == 0
                or not origin.isascii()
                or any(char.isspace() or ord(char) < 32 for char in origin)
                or origin != f"{parsed.scheme}://{authority}"
                or parsed.username is not None
                or parsed.password is not None
                or (
                    parsed.scheme != "https"
                    and not (
                        parsed.scheme == "http" and loopback and self.auth_insecure_loopback_http
                    )
                )
                or port == (443 if parsed.scheme == "https" else 80)
            ):
                raise ValueError("auth_public_origin must be a canonical secure origin")
        return self

    @model_validator(mode="after")
    def reject_dev_login_in_production(self) -> "Settings":
        if self.dev_login_enabled and self.environment not in {"development", "test"}:
            raise ValueError(
                f"dev_login_enabled=True is not allowed in environment='{self.environment}'. "
                "Disable C2HUNTER_DEV_LOGIN_ENABLED or use static hashed tokens instead."
            )
        return self
