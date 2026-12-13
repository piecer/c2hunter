"""Local storage has distinct owners without changing caller-facing adapter identity."""

import inspect

import pytest

from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository


@pytest.mark.parametrize(
    ("adapter", "owner"),
    [(MemoryRepository, "memory_repository"), (SQLiteRepository, "sqlite_repository")],
)
def test_local_job_storage_has_no_facade_dependency(adapter, owner):
    for name in (
        "create_job",
        "save_job",
        "delete_job",
        "publish_job_capture",
        "save_sensor_pcap_limited",
    ):
        operation = getattr(adapter, name)
        assert operation.__module__ == "c2hunter_controller." + owner
        module = inspect.getmodule(operation)
        assert module is not None
        source = inspect.getsource(module)
        assert "from .repositories import" not in source
        assert "from .production import" not in source


def test_sqlite_initialize_and_structural_operations_have_distinct_owners():
    assert SQLiteRepository.__init__.__module__.endswith("._sqlite_objects")
    assert SQLiteRepository.publish_structural_index.__module__.endswith(
        "._sqlite_structural_index"
    )
    assert (
        SQLiteRepository.get_structural_index.__module__
        == SQLiteRepository.publish_structural_index.__module__
    )
