"""Bounded capture reader shared by stream consumers and repository adapters."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Protocol

_DEFAULT_CAPTURE_CHUNK_SIZE = 64 * 1024


class _CaptureStream(Protocol):
    def read(self, size: int | None = -1, /) -> bytes: ...
    def close(self) -> None: ...


class CaptureSource:
    """An owned stream for one immutable capture version.

    ``read()`` is always bounded: omitted, ``None``, and non-positive sizes read at
    most one 64 KiB chunk. Positive sizes are forwarded exactly, and EOF is
    reported as ``b""``. Use :meth:`iter_chunks` or a compatibility adapter to
    drain the stream.
    """

    def __init__(
        self, stream: _CaptureStream, version_id: str, *, release_conn: Any = None
    ) -> None:
        if not version_id:
            raise ValueError("capture source requires an immutable version identity")
        self._stream = stream
        self._version_id = version_id
        self._release_conn = release_conn
        self._closed = False

    @property
    def version_id(self) -> str:
        return self._version_id

    @property
    def closed(self) -> bool:
        return self._closed

    def read(self, size: int | None = -1) -> bytes:
        """Read one bounded chunk without requesting an unbounded backend read."""
        if self._closed:
            raise ValueError("I/O operation on closed capture source")
        bounded_size = size if size is not None and size > 0 else _DEFAULT_CAPTURE_CHUNK_SIZE
        chunk = self._stream.read(bounded_size)
        if not isinstance(chunk, bytes):
            raise TypeError("capture stream read must return bytes")
        return chunk

    def iter_chunks(self, chunk_size: int = _DEFAULT_CAPTURE_CHUNK_SIZE) -> Iterator[bytes]:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        while (chunk := self.read(chunk_size)) != b"":
            yield chunk

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        close_error: BaseException | None = None
        try:
            self._stream.close()
        except BaseException as exc:
            close_error = exc
        try:
            if self._release_conn is not None:
                self._release_conn()
        except BaseException:
            if close_error is None:
                raise
        if close_error is not None:
            raise close_error

    def __enter__(self) -> CaptureSource:
        if self._closed:
            raise ValueError("I/O operation on closed capture source")
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()
