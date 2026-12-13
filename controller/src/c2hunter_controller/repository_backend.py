"""Nominal storage identities for bootstrap and SQL dialect selection.

These markers have no storage methods. Do not infer a dialect from optional
attributes on a repository double, or bootstrap an unknown backend as local.
"""

from typing import Literal


class MemoryBackend:
    __slots__ = ()


class SQLiteBackend:
    __slots__ = ()


class PostgresBackend:
    __slots__ = ()


def backend_kind(repository: object) -> Literal["memory", "sqlite", "postgres"] | None:
    if isinstance(repository, MemoryBackend):
        return "memory"
    if isinstance(repository, SQLiteBackend):
        return "sqlite"
    if isinstance(repository, PostgresBackend):
        return "postgres"
    return None
