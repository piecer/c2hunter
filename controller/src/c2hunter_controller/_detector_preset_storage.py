"""Detector-preset domain bodies; repository facades retain their owner locks.

These backend-specific helpers borrow the facade and its connection/state. They
preserve the existing transaction and materialization boundaries rather than
introducing a shared CRUD or transaction abstraction. Repository types are used
only for static checking, so storage never imports a facade at runtime.
"""

from __future__ import annotations

import json
from copy import deepcopy
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .production import PostgresRepository
    from .repositories import MemoryRepository, SQLiteRepository


def memory_save(repository: MemoryRepository, preset: dict[str, Any]) -> dict[str, Any]:
    if preset.get("is_default"):
        for item in repository.detector_weight_presets.values():
            item["is_default"] = False
    repository.detector_weight_presets[preset["id"]] = deepcopy(preset)
    return deepcopy(preset)


def memory_get(repository: MemoryRepository, preset_id: str) -> dict[str, Any] | None:
    preset = repository.detector_weight_presets.get(preset_id)
    return deepcopy(preset) if preset is not None else None


def memory_update(
    repository: MemoryRepository,
    preset_id: str,
    updates: dict[str, Any],
    *,
    set_as_default: bool = False,
) -> dict[str, Any] | None:
    preset = repository.detector_weight_presets.get(preset_id)
    if preset is None:
        return None
    preset.update(deepcopy(updates))
    if set_as_default:
        for item in repository.detector_weight_presets.values():
            item["is_default"] = item["id"] == preset_id
    return deepcopy(preset)


def memory_list(repository: MemoryRepository) -> list[dict[str, Any]]:
    return deepcopy(list(repository.detector_weight_presets.values()))


def memory_delete(repository: MemoryRepository, preset_id: str) -> bool:
    return repository.detector_weight_presets.pop(preset_id, None) is not None


def memory_set_default(repository: MemoryRepository, preset_id: str) -> dict[str, Any] | None:
    selected = repository.detector_weight_presets.get(preset_id)
    if selected is None:
        return None
    for preset in repository.detector_weight_presets.values():
        preset["is_default"] = preset["id"] == preset_id
    return deepcopy(selected)


def sqlite_save(repository: SQLiteRepository, preset: dict[str, Any]) -> dict[str, Any]:
    try:
        if preset.get("is_default"):
            rows = repository.connection.execute(
                "SELECT id,data FROM objects WHERE kind='detector_weight_preset'"
            ).fetchall()
            for object_id, raw in rows:
                item = json.loads(raw)
                item["is_default"] = False
                repository.connection.execute(
                    "UPDATE objects SET data=? WHERE kind='detector_weight_preset' AND id=?",
                    (repository._serialize(item), object_id),
                )
        repository.connection.execute(
            "INSERT INTO objects(kind,id,data) VALUES(?,?,?) "
            "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
            ("detector_weight_preset", preset["id"], repository._serialize(preset)),
        )
        repository.connection.commit()
    except Exception:
        repository.connection.rollback()
        raise
    return deepcopy(preset)


def sqlite_update(
    repository: SQLiteRepository,
    preset_id: str,
    updates: dict[str, Any],
    *,
    set_as_default: bool = False,
) -> dict[str, Any] | None:
    try:
        preset = repository.get_detector_weight_preset(preset_id)
        if preset is None:
            return None
        preset.update(updates)
        if set_as_default:
            rows = repository.connection.execute(
                "SELECT id,data FROM objects WHERE kind='detector_weight_preset'"
            ).fetchall()
            for object_id, raw in rows:
                item = json.loads(raw)
                item["is_default"] = object_id == preset_id
                if object_id == preset_id:
                    item.update(updates)
                    preset = item
                repository.connection.execute(
                    "UPDATE objects SET data=? WHERE kind='detector_weight_preset' AND id=?",
                    (repository._serialize(item), object_id),
                )
        else:
            repository.connection.execute(
                "UPDATE objects SET data=? WHERE kind='detector_weight_preset' AND id=?",
                (repository._serialize(preset), preset_id),
            )
        repository.connection.commit()
        return deepcopy(preset)
    except Exception:
        repository.connection.rollback()
        raise


def sqlite_delete(repository: SQLiteRepository, preset_id: str) -> bool:
    with repository._sqlite_write():
        cursor = repository.connection.execute(
            "DELETE FROM objects WHERE kind='detector_weight_preset' AND id=?", (preset_id,)
        )
    return cursor.rowcount > 0


def sqlite_set_default(repository: SQLiteRepository, preset_id: str) -> dict[str, Any] | None:
    try:
        selected = repository.get_detector_weight_preset(preset_id)
        if selected is None:
            return None
        presets = repository.list_detector_weight_presets()
        for preset in presets:
            preset["is_default"] = preset["id"] == preset_id
            repository.connection.execute(
                "UPDATE objects SET data=? WHERE kind='detector_weight_preset' AND id=?",
                (repository._serialize(preset), preset["id"]),
            )
        repository.connection.commit()
        return next(preset for preset in presets if preset["id"] == preset_id)
    except Exception:
        repository.connection.rollback()
        raise


def postgres_save(repository: PostgresRepository, connection: Any, preset: dict[str, Any]) -> None:
    try:
        with connection.cursor() as cursor:
            if preset.get("is_default"):
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(%s)",
                    (repository._DETECTOR_PRESET_ADVISORY_LOCK,),
                )
                cursor.execute(
                    "SELECT id,data FROM controller_objects "
                    "WHERE kind='detector-weight-preset' FOR UPDATE"
                )
                for object_id, value in cursor.fetchall():
                    item = value if isinstance(value, dict) else json.loads(value)
                    item["is_default"] = False
                    cursor.execute(
                        "UPDATE controller_objects SET data=%s::jsonb "
                        "WHERE kind='detector-weight-preset' AND id=%s",
                        (repository._json(item), object_id),
                    )
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES(%s,%s,%s::jsonb) "
                "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                ("detector-weight-preset", preset["id"], repository._json(preset)),
            )
        repository._audit("detector-weight-preset", preset["id"], preset)
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def postgres_update(
    repository: PostgresRepository,
    connection: Any,
    preset_id: str,
    updates: dict[str, Any],
    *,
    set_as_default: bool = False,
) -> dict[str, Any] | None:
    try:
        with connection.cursor() as cursor:
            if set_as_default:
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(%s)",
                    (repository._DETECTOR_PRESET_ADVISORY_LOCK,),
                )
            cursor.execute(
                "SELECT id,data FROM controller_objects "
                "WHERE kind='detector-weight-preset' FOR UPDATE"
            )
            rows = cursor.fetchall()
            if not any(str(object_id) == preset_id for object_id, _ in rows):
                connection.commit()
                return None
            selected: dict[str, Any] | None = None
            for object_id, value in rows:
                preset = value if isinstance(value, dict) else json.loads(value)
                if str(object_id) == preset_id:
                    preset.update(updates)
                    selected = preset
                if set_as_default:
                    preset["is_default"] = str(object_id) == preset_id
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb "
                    "WHERE kind='detector-weight-preset' AND id=%s",
                    (repository._json(preset), object_id),
                )
        if selected is None:
            raise RuntimeError("locked preset disappeared during update")
        repository._audit("detector-weight-preset", preset_id, selected)
        connection.commit()
        return deepcopy(selected)
    except Exception:
        connection.rollback()
        raise


def postgres_delete(repository: PostgresRepository, connection: Any, preset_id: str) -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='detector-weight-preset' AND id=%s",
                (preset_id,),
            )
            deleted = bool(cursor.rowcount > 0)
        connection.commit()
        return deleted
    except Exception:
        connection.rollback()
        raise


def postgres_set_default(
    repository: PostgresRepository, connection: Any, preset_id: str
) -> dict[str, Any] | None:
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (repository._DETECTOR_PRESET_ADVISORY_LOCK,),
            )
            cursor.execute(
                "SELECT id,data FROM controller_objects "
                "WHERE kind='detector-weight-preset' FOR UPDATE"
            )
            rows = cursor.fetchall()
            if not any(str(object_id) == preset_id for object_id, _ in rows):
                connection.commit()
                return None
            presets: list[dict[str, Any]] = []
            for object_id, value in rows:
                preset = value if isinstance(value, dict) else json.loads(value)
                preset["is_default"] = str(object_id) == preset_id
                presets.append(preset)
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb "
                    "WHERE kind='detector-weight-preset' AND id=%s",
                    (repository._json(preset), object_id),
                )
        selected = next((preset for preset in presets if preset["id"] == preset_id), None)
        connection.commit()
        return deepcopy(selected) if selected is not None else None
    except Exception:
        connection.rollback()
        raise
