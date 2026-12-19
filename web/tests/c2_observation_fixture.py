"""Replay the same cross-stack proof as pytest and emit the original JSON bodies."""

import sys
from contextlib import closing
from pathlib import Path

from pytest import MonkeyPatch


def main():
    root = Path(__file__).resolve().parents[2]
    sys.path[:0] = [
        str(root / item)
        for item in (
            "controller/tests",
            "controller/src",
            "analysis/src",
            "sensor/worker/src",
        )
    ]
    from test_c2_observation_parity import serialized_results
    from c2hunter_controller.repositories import MemoryRepository

    with closing(MemoryRepository()) as repo, MonkeyPatch.context() as patch:
        bodies = serialized_results(repo, patch)
    sys.stdout.buffer.write(b"[" + b",".join(bodies) + b"]")


if __name__ == "__main__":
    main()
