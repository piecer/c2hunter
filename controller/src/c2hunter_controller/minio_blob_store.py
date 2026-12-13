"""MinIO capture and export storage, independent of the PostgreSQL adapter."""

from __future__ import annotations

import hashlib
import io
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import Any, BinaryIO

from .pcap_indexed_export import (
    CaptureByteRange,
    CaptureRangeError,
    CaptureRangeMissing,
    CaptureRangeShortRead,
    CaptureRangeUnavailable,
    CaptureRangeVersionDrift,
)
from .repositories import (
    ArtifactMissingError,
    ArtifactProducerError,
    ArtifactStorageError,
    ArtifactWriteResult,
    CaptureSource,
)

logger = logging.getLogger("c2hunter_controller.production")
capture_source_factory: Callable[..., CaptureSource] = CaptureSource

_MISSING_OBJECT_CODES = {"NoSuchKey", "NoSuchObject", "NoSuchVersion"}


def _is_missing_object_error(exc: Exception) -> bool:
    return isinstance(exc, FileNotFoundError | KeyError) or getattr(exc, "code", None) in (
        _MISSING_OBJECT_CODES
    )


class MinioBlobStore:
    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        bucket: str,
    ) -> None:
        from minio import Minio

        secure = endpoint.startswith("https://")
        address = endpoint.removeprefix("https://").removeprefix("http://")
        self.client = Minio(address, access_key=access_key, secret_key=secret_key, secure=secure)
        self.bucket = bucket

    def ready(self) -> bool:
        try:
            if not self.client.bucket_exists(self.bucket):
                self.client.make_bucket(self.bucket)
            return bool(self.client.bucket_exists(self.bucket))
        except Exception:
            return False

    def put(self, key: str, content: bytes) -> None:
        if not self.client.bucket_exists(self.bucket):
            self.client.make_bucket(self.bucket)
        self.client.put_object(
            self.bucket,
            key,
            io.BytesIO(content),
            len(content),
            content_type="application/vnd.tcpdump.pcap",
        )

    def read_range(
        self,
        key: str,
        *,
        expected_version_id: str,
        expected_size: int,
        offset: int,
        length: int,
    ) -> bytes:
        """Read one exact immutable object range with only bounded reads."""
        byte_range = CaptureByteRange(offset, length)
        if type(expected_size) is not int or not 0 <= expected_size <= (1 << 63) - 1:
            raise ValueError("expected capture size must be a non-negative signed 64-bit integer")
        if byte_range.offset + byte_range.length > expected_size:
            raise ValueError("capture range exceeds expected object size")
        kwargs: dict[str, Any] = {"offset": offset, "length": length}
        expected_kind, separator, expected_value = expected_version_id.partition(":")
        if not separator or not expected_value or expected_kind not in {"s3-version", "etag"}:
            raise CaptureRangeVersionDrift("unsupported immutable object version identity")
        if expected_kind == "s3-version":
            kwargs["version_id"] = expected_value
        else:
            kwargs["request_headers"] = {"If-Match": f'"{expected_value}"'}
        response: Any = None
        try:
            try:
                response = self.client.get_object(self.bucket, key, **kwargs)
            except Exception as exc:
                code = str(getattr(exc, "code", ""))
                if _is_missing_object_error(exc):
                    raise CaptureRangeMissing("capture object version is missing") from exc
                if code in {"PreconditionFailed", "InvalidRequest"}:
                    raise CaptureRangeVersionDrift("capture object version changed") from exc
                raise CaptureRangeUnavailable("MinIO capture range open failed") from exc
            status = getattr(response, "status", None)
            if status in {404, 410}:
                raise CaptureRangeMissing("capture object version is missing")
            if status in {409, 412}:
                raise CaptureRangeVersionDrift("capture object version changed")
            if isinstance(status, int) and status >= 500:
                raise CaptureRangeUnavailable("MinIO capture range backend unavailable")
            if status != 206:
                raise CaptureRangeShortRead("MinIO backend ignored exact range request")
            raw_headers = getattr(response, "headers", {}) or {}
            headers = {str(name).lower(): str(value).strip() for name, value in raw_headers.items()}
            content_length = headers.get("content-length")
            if content_length is None:
                raise CaptureRangeShortRead("MinIO range content length is missing")
            try:
                if int(content_length) != length:
                    raise CaptureRangeShortRead("MinIO range content length mismatch")
            except ValueError as exc:
                raise CaptureRangeShortRead("MinIO range content length is invalid") from exc
            content_range = headers.get("content-range")
            match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", content_range or "", re.IGNORECASE)
            if (
                match is None
                or int(match.group(1)) != offset
                or int(match.group(2)) != offset + length - 1
                or int(match.group(3)) != expected_size
            ):
                raise CaptureRangeShortRead("MinIO content range mismatch")
            if expected_kind == "etag":
                if headers.get("etag", "").strip('"') != expected_value:
                    raise CaptureRangeVersionDrift("MinIO response ETag changed")
            else:
                response_version = headers.get("x-amz-version-id")
                if response_version != expected_value:
                    raise CaptureRangeVersionDrift("MinIO response version changed")
            result = bytearray()
            while len(result) < byte_range.length:
                remaining = byte_range.length - len(result)
                try:
                    chunk = response.read(remaining)
                except Exception as exc:
                    raise CaptureRangeUnavailable("MinIO capture range read failed") from exc
                if type(chunk) is not bytes:
                    raise CaptureRangeUnavailable("MinIO range response returned non-bytes data")
                if not chunk:
                    raise CaptureRangeShortRead("MinIO range response ended early")
                if len(chunk) > remaining:
                    raise CaptureRangeShortRead("MinIO range response exceeded requested length")
                result.extend(chunk)
            return bytes(result)
        except CaptureRangeError:
            raise
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    logger.debug("MinIO range response close failed", exc_info=True)
                try:
                    response.release_conn()
                except Exception:
                    logger.debug("MinIO range response release failed", exc_info=True)

    def put_stream(
        self,
        key: str,
        chunks: Iterable[bytes],
        *,
        size_hint: int,
        content_type: str,
    ) -> ArtifactWriteResult:
        if size_hint < 0:
            raise ArtifactProducerError("artifact size hint must be non-negative")

        class BoundedReader(io.RawIOBase):
            def __init__(self) -> None:
                self.iterator = iter(chunks)
                self.buffer = b""
                self.size = 0
                self.digest = hashlib.sha256()
                self.ended = False
                self.validated = False

            def _next(self) -> bytes:
                try:
                    chunk = next(self.iterator)
                except StopIteration:
                    self.ended = True
                    return b""
                except Exception as exc:
                    raise ArtifactProducerError("artifact producer failed") from exc
                if type(chunk) is not bytes:
                    raise ArtifactProducerError("artifact chunks must be exact bytes values")
                return chunk

            def read(self, size: int = -1) -> bytes:
                if size < 0:
                    size = max(1, size_hint - self.size)
                wanted = min(size, size_hint - self.size)
                while len(self.buffer) < wanted and not self.ended:
                    chunk = self._next()
                    if chunk:
                        self.buffer += chunk
                data, self.buffer = self.buffer[:wanted], self.buffer[wanted:]
                self.size += len(data)
                self.digest.update(data)
                return data

            def readable(self) -> bool:
                return True

            def readinto(self, buffer: Any) -> int:
                data = self.read(len(buffer))
                buffer[: len(data)] = data
                return len(data)

            def finish(self) -> ArtifactWriteResult:
                if self.size != size_hint:
                    raise ArtifactProducerError("artifact producer ended before size hint")
                if self.buffer:
                    raise ArtifactProducerError("artifact producer yielded more than size hint")
                while not self.ended:
                    chunk = self._next()
                    if chunk:
                        raise ArtifactProducerError("artifact producer yielded more than size hint")
                self.validated = True
                return ArtifactWriteResult(self.size, self.digest.hexdigest())

        bounded_reader = BoundedReader()
        reader: BinaryIO = io.BufferedReader(bounded_reader, buffer_size=1024 * 1024)
        upload_attempted = False
        try:
            if not self.client.bucket_exists(self.bucket):
                self.client.make_bucket(self.bucket)
            upload_attempted = True
            self.client.put_object(
                self.bucket,
                key,
                reader,
                size_hint,
                content_type=content_type,
                part_size=5 * 1024 * 1024,
            )
            result = bounded_reader.finish()
            try:
                remote = self.client.stat_object(self.bucket, key)
                if remote.size is None:
                    raise ArtifactStorageError("MinIO artifact size unavailable")
                remote_size = int(remote.size)
            except Exception as exc:
                try:
                    self.client.remove_object(self.bucket, key)
                except Exception:
                    logger.warning("Failed to clean up unverifiable artifact object %s", key)
                raise ArtifactStorageError("MinIO artifact verification failed") from exc
            if remote_size != result.size_bytes:
                try:
                    self.client.remove_object(self.bucket, key)
                except Exception:
                    logger.warning("Failed to clean up mismatched artifact object %s", key)
                raise ArtifactStorageError("MinIO artifact remote size mismatch")
            return result
        except ArtifactProducerError:
            raise
        except Exception as exc:
            raise ArtifactStorageError("MinIO artifact upload failed") from exc
        finally:
            if upload_attempted and not bounded_reader.validated:
                try:
                    self.client.remove_object(self.bucket, key)
                except Exception:
                    logger.warning("Failed to clean up incomplete artifact object %s", key)

    @contextmanager
    def open_stream(self, key: str, *, chunk_size: int) -> Iterator[Iterator[bytes]]:
        if chunk_size <= 0:
            raise ValueError("artifact read chunk size must be positive")
        try:
            response = self.client.get_object(self.bucket, key)
        except Exception as exc:
            if _is_missing_object_error(exc):
                raise ArtifactMissingError(f"artifact object is missing: {key}") from exc
            raise ArtifactStorageError("MinIO artifact open failed") from exc
        closed = False

        def close() -> None:
            nonlocal closed
            if closed:
                return
            closed = True
            failure: Exception | None = None
            try:
                response.close()
            except Exception as exc:
                failure = exc
            try:
                response.release_conn()
            except Exception as exc:
                if failure is None:
                    failure = exc
            if failure is not None:
                raise ArtifactStorageError("MinIO artifact stream close failed") from failure

        class OwnedIterator(Iterator[bytes]):
            def __next__(self) -> bytes:
                if closed:
                    raise StopIteration
                try:
                    chunk = response.read(chunk_size)
                    if type(chunk) is not bytes:
                        raise ArtifactStorageError(
                            "MinIO artifact reader returned a non-bytes chunk"
                        )
                    if not chunk:
                        close()
                        raise StopIteration
                    return chunk
                except StopIteration:
                    raise
                except ArtifactStorageError:
                    try:
                        close()
                    except ArtifactStorageError:
                        pass
                    raise
                except Exception as exc:
                    try:
                        close()
                    except ArtifactStorageError:
                        pass
                    raise ArtifactStorageError("MinIO artifact read failed") from exc

            def close(self) -> None:
                close()

        owned = OwnedIterator()
        try:
            yield owned
        except BaseException:
            try:
                owned.close()
            except ArtifactStorageError:
                logger.debug("Artifact response cleanup failed", exc_info=True)
            raise
        else:
            owned.close()

    def get(self, key: str) -> bytes:
        source = self.open(key)
        with source:
            return b"".join(source.iter_chunks())

    def open(self, key: str) -> CaptureSource:
        response = self.client.get_object(self.bucket, key)
        try:
            headers = getattr(response, "headers", {})
            normalized_headers = {str(name).lower(): str(value) for name, value in headers.items()}
            object_version = normalized_headers.get("x-amz-version-id", "").strip()
            version_id = (
                f"s3-version:{object_version}"
                if object_version and object_version.lower() != "null"
                else None
            )
            if version_id is None:
                etag = normalized_headers.get("etag", "").strip().strip('"').strip()
                version_id = f"etag:{etag}" if etag else None
            if version_id is None:
                raise ValueError("object response lacks immutable version identity")
            release_conn = response.release_conn
            return capture_source_factory(response, version_id, release_conn=release_conn)
        except Exception:
            try:
                response.close()
            except Exception:
                logger.debug(
                    "Capture response close failed during cleanup; preserving primary open error",
                    exc_info=True,
                )
            try:
                response.release_conn()
            except Exception:
                logger.debug(
                    "Capture response connection release failed during cleanup; "
                    "preserving primary open error",
                    exc_info=True,
                )
            raise

    def delete(self, key: str) -> None:
        self.client.remove_object(self.bucket, key)
