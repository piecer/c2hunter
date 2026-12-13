"""App startup publishes per-instance operations, not a shared global service."""

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository


def test_lifespan_operations_are_bound_to_their_own_application():
    instances = [create_app(Settings(environment="test"), MemoryRepository()) for _ in range(2)]
    left, right = (instance.state for instance in instances)
    assert left.process_results_once() is False and right.process_results_once() is False
    for name, owner in [
        ("process_results_once", "result_publication"),
        ("process_due_live_jobs_once", "result_publication"),
        ("schedule_candidate_enrichment", "candidate_automation"),
    ]:
        first, second = getattr(left, name), getattr(right, name)
        assert first is not second
        assert first.__module__ == second.__module__ == "c2hunter_controller." + owner
