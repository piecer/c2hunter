"""Bootstrap policy configuration must not change existing issued sessions."""

import pytest
from pydantic import ValidationError

from c2hunter_controller.auth_cli import configured_store, main
from c2hunter_controller.auth_runtime import build_auth_store
from c2hunter_controller.config import Settings


def test_session_timeout_defaults_preserve_existing_behavior():
    settings = Settings(environment="test")
    assert settings.auth_session_idle_timeout_seconds == 1800
    assert settings.auth_session_absolute_timeout_seconds == 43200


@pytest.mark.parametrize(
    "values",
    [
        {"auth_session_idle_timeout_seconds": 899},
        {"auth_session_idle_timeout_seconds": 28801},
        {"auth_session_idle_timeout_seconds": True},
        {"auth_session_idle_timeout_seconds": 900.0},
        {"auth_session_idle_timeout_seconds": "1e3"},
        {"auth_session_idle_timeout_seconds": ""},
        {"auth_session_absolute_timeout_seconds": 3599},
        {"auth_session_absolute_timeout_seconds": 172801},
        {"auth_session_absolute_timeout_seconds": False},
        {"auth_session_absolute_timeout_seconds": 86400.0},
        {"auth_session_idle_timeout_seconds": 7200, "auth_session_absolute_timeout_seconds": 3600},
    ],
)
def test_invalid_session_timeout_defaults_fail_closed(values):
    with pytest.raises(ValidationError):
        Settings(environment="test", **values)


def test_bootstrap_timeouts_from_environment(monkeypatch):
    monkeypatch.setenv("C2HUNTER_AUTH_SESSION_IDLE_TIMEOUT_SECONDS", "7200")
    monkeypatch.setenv("C2HUNTER_AUTH_SESSION_ABSOLUTE_TIMEOUT_SECONDS", "86400")
    settings = Settings(environment="test")
    assert settings.auth_session_idle_timeout_seconds == 7200
    assert settings.auth_session_absolute_timeout_seconds == 86400


@pytest.mark.parametrize("factory", ["runtime", "cli"])
def test_bootstrap_defaults_reach_persistent_store(tmp_path, monkeypatch, factory):
    path = tmp_path / "security" / "auth.sqlite3"
    monkeypatch.setenv("C2HUNTER_DATABASE_URL", "memory://")
    monkeypatch.setenv("C2HUNTER_AUTH_DATABASE_PATH", str(path))
    monkeypatch.setenv("C2HUNTER_AUTH_SESSION_IDLE_TIMEOUT_SECONDS", "7200")
    monkeypatch.setenv("C2HUNTER_AUTH_SESSION_ABSOLUTE_TIMEOUT_SECONDS", "86400")
    settings = Settings(environment="test", account_auth_enabled=True, api_auth_required=True)
    store = configured_store() if factory == "cli" else build_auth_store(settings)
    assert store is not None
    assert not path.exists(), "Constructing a store must not migrate it"
    store.initialize()
    store.bootstrap("admin", "a test only strong password")
    issued = store.login("admin", "a test only strong password")
    assert issued.timeout_metadata()["idle_timeout_seconds"] == 7200
    assert issued.timeout_metadata()["absolute_timeout_seconds"] == 86400


@pytest.mark.parametrize("value", ["", "true", "900.0", "1e3", "-1", "1_800"])
def test_cli_invalid_bootstrap_default_refused_without_database(tmp_path, monkeypatch, value):
    path = tmp_path / "security" / "auth.sqlite3"
    monkeypatch.setenv("C2HUNTER_DATABASE_URL", "memory://")
    monkeypatch.setenv("C2HUNTER_AUTH_DATABASE_PATH", str(path))
    monkeypatch.setenv("C2HUNTER_AUTH_SESSION_IDLE_TIMEOUT_SECONDS", value)
    assert main(["init"]) == 2
    assert not path.exists()
