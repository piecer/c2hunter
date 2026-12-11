"""Owned loopback backend for browser tests; never touches deployment storage."""

import json
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from c2hunter_controller.app import create_app
from c2hunter_controller.auth_store import AuthStore
from c2hunter_controller.config import Settings
from c2hunter_controller.security import Role


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="session-policy-") as directory:
        clock = [time.time()]
        store = AuthStore(
            sqlite_path=Path(directory) / "security" / "auth.sqlite3",
            clock=lambda: clock[0],
        )
        store.initialize()
        password = "test-session-policy-password"
        store.bootstrap("admin", password)
        admin = store.login("admin", password)
        store.create_user(admin.token, "analyst", password, Role.ANALYST)
        analyst = store.login("analyst", password)
        store.change_password(analyst.token, password, "test-session-policy-analyst")
        store.logout(admin.token)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
            app = create_app(
                Settings(
                    environment="test",
                    account_auth_enabled=True,
                    api_auth_required=True,
                    auth_public_origin=origin,
                    auth_insecure_loopback_http=True,
                ),
                auth_store=store,
            )
            dist = Path(__file__).resolve().parents[1] / "dist"
            web = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
            web.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

            @web.get("/{path:path}", include_in_schema=False)
            def frontend(path: str):
                return FileResponse(dist / "index.html")

            async def combined(scope, receive, send):
                # Mirror the deployed static-web/API split, retaining the complete
                # production middleware and lifespan for every API request.
                target = (
                    app
                    if scope["type"] != "http" or scope["path"].startswith("/api/")
                    else web
                )
                await target(scope, receive, send)

            def commands() -> None:
                for line in sys.stdin:
                    command = json.loads(line)
                    clock[0] += command["advance"]
                    print("CLOCK_ADVANCED", flush=True)

            threading.Thread(target=commands, daemon=True).start()
            print("TEST_ORIGIN=" + origin, flush=True)
            uvicorn.Server(
                uvicorn.Config(combined, log_level="error", access_log=False)
            ).run(sockets=[listener])


if __name__ == "__main__":
    main()
