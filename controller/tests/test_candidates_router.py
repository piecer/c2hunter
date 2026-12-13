"""Candidate routes must retain order around settings and their public identities."""

import importlib
import inspect

from fastapi.routing import iter_route_contexts

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings

EXPECTED = [
    "list_all_candidates",
    "get_integration_settings",
    "create_candidate_bulk_operation",
    "update_integration_settings",
    "get_global_candidate",
    "update_candidate",
    "create_candidate_verdict",
    "create_candidate_action",
    "lookup_candidate_threat_intelligence",
    "export_candidate_to_misp",
    "delete_candidate",
]


def candidate_routes():
    app = create_app(Settings(environment="test"))
    return [
        route.endpoint
        for route in iter_route_contexts(app.routes)
        if route.path.startswith(("/api/v1/candidate", "/api/v1/integration-settings"))
    ]


def test_route_registration_precedence():
    assert [endpoint.__name__ for endpoint in candidate_routes()] == EXPECTED


def test_global_candidates_are_registered_by_their_router():
    for endpoint in candidate_routes():
        if not endpoint.__name__.endswith("integration_settings"):
            assert endpoint.__module__ == "c2hunter_controller.candidates_api"
    module = importlib.import_module("c2hunter_controller.candidates_api")
    for factory in (
        module.candidate_list_router,
        module.candidate_bulk_router,
        module.candidate_router,
    ):
        port = inspect.get_annotations(factory, eval_str=True)["repo"]
        operations = [n for n, _ in inspect.getmembers(port, inspect.isfunction) if n[0] != "_"]
        assert 0 < len(operations) <= 15
        assert "save_job" not in operations
