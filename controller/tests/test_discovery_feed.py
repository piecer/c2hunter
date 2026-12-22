import os
from hashlib import sha256
from pathlib import Path

import pytest

from c2hunter_controller._discovery_feed import load_feed
from c2hunter_controller.config import Settings


def test_review_reads_only_the_configured_local_snapshot(tmp_path: Path) -> None:
    path = tmp_path / "local.json"
    data = b'{"version":"local-ioc-v1"}'
    digest = sha256(data).hexdigest()
    path.write_bytes(data)
    configured = Settings(
        environment="test", c2_review_snapshot_path=str(path), c2_review_snapshot_sha256=digest
    )
    assert load_feed(configured) == (data, digest)
    assert load_feed(Settings(environment="test")) == (None, None)
    assert str(path) not in configured.model_dump_json() and digest not in repr(configured)


def _config(path: Path | None, pin: str | None) -> Settings:
    return Settings(
        environment="test",
        c2_review_snapshot_path=str(path) if path else None,
        c2_review_snapshot_sha256=pin,
    )


def test_feed_refuses_missing_pin_unbounded_files_and_nonregular_paths(tmp_path: Path) -> None:
    data = b"x" * (512 * 1024)
    pin = sha256(data).hexdigest()
    path = tmp_path / "feed"
    path.write_bytes(data)
    assert load_feed(_config(path, pin)) == (data, pin)
    link = tmp_path / "link"
    link.symlink_to(path)
    for target, digest in (
        (None, pin),
        (path, None),
        (path, ""),
        (path, "0" * 64),
        (link, pin),
        (tmp_path, pin),
        (Path("relative"), pin),
        (tmp_path / "absent", pin),
    ):
        with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
            load_feed(_config(target, digest))
    path.write_bytes(data + b"x")
    with pytest.raises(ValueError, match="^SNAPSHOT_LIMIT$"):
        load_feed(_config(path, pin))
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="^SNAPSHOT_INVALID$"):
        load_feed(_config(fifo, pin))


def test_read_access_time_is_not_content_drift(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    path.write_bytes(b"{}")
    os.utime(path, (1, 2))
    pin = sha256(b"{}").hexdigest()
    assert load_feed(_config(path, pin)) == (b"{}", pin)
