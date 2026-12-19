"""Fields owned by analyst edits, not by a detached worker result."""

from typing import Any


def terminal_metadata(target: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Merge under the terminal writer's lock, before persisting and auditing."""
    result = {
        key: value
        for key, value in target.items()
        if key not in {"flow_records", "payload_signatures"}
    }
    if "metadata_updates" in current:
        for field in ("name", "description", "metadata_updates"):
            if field in current:
                result[field] = current[field]
    return result
