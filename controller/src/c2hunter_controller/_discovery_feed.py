"""Operator-pinned local snapshot. No enrichment or configuration from HTTP."""

import os
import re
import stat
from hashlib import sha256
from pathlib import Path

from .config import Settings

_LIMIT = 512 * 1024


def _read(path: Path) -> bytes:
    original = path.lstat()
    if not stat.S_ISREG(original.st_mode):
        raise ValueError
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(original, opened):
            raise ValueError
        if opened.st_size > _LIMIT:
            raise OverflowError
        data = stream.read(_LIMIT + 1)
        after = os.fstat(stream.fileno())
        if (
            len(data) != opened.st_size
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
        ):
            raise ValueError
    return data


def load_feed(config: Settings) -> tuple[bytes | None, str | None]:
    path = config.c2_review_snapshot_path
    pin = config.c2_review_snapshot_sha256
    if path is None and pin is None:
        return None, None
    if not path or not Path(path).is_absolute() or not re.fullmatch("[0-9a-f]{64}", pin or ""):
        raise ValueError("SNAPSHOT_INVALID")
    try:
        data = _read(Path(path))
    except OverflowError:
        raise ValueError("SNAPSHOT_LIMIT") from None
    except (OSError, ValueError):
        raise ValueError("SNAPSHOT_INVALID") from None
    if sha256(data).hexdigest() != pin:
        raise ValueError("SNAPSHOT_INVALID")
    return data, pin
