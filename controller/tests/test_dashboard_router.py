import importlib
import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import get_type_hints

from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_dashboard_read import repository
from test_repository_ports import operations

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings

MODULE = "c2hunter_controller.dashboard_api"


def test_dashboard_registered_from_a_read_only_router():
    assert importlib.util.find_spec(MODULE), "missing dashboard router"
    router = importlib.import_module(MODULE).dashboard_router
    assert set(operations(get_type_hints(router)["repository"])) == {
        "list_sensors",
        "list_jobs",
        "list_candidate_sets",
        "list_candidate_actions",
        "list_candidate_decisions",
        "list_candidate_ti_lookups",
        "list_candidate_misp_actions",
    }
    app = FastAPI()
    app.include_router(router(repository([], [], {}), heartbeat_timeout_seconds=lambda: 30))
    assert TestClient(app).get("/api/v1/dashboard").json()["fleet"]["total"] == 0
    real = create_app(Settings(environment="test"))
    assert not any(getattr(r, "path", None) == "/api/v1/dashboard" for r in real.routes)
    assert TestClient(real).get("/api/v1/dashboard").status_code == 200


def test_router_does_not_initialize_storage_or_app():
    source = Path(__file__).parents[1] / "src"
    subprocess.run(
        [
            sys.executable,
            "-c",
            f"""
import sys
sys.path.insert(0, {str(source)!r})
for mod in ('app', 'production', 'repositories'):
    sys.modules['c2hunter_controller.' + mod] = None
import {MODULE}
""",
        ],
        check=True,
    )
