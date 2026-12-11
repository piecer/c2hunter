"""Persistent auth construction shared by HTTP and workers; never migrates."""

from .auth_session_policy import SessionTimeouts
from .auth_store import AuthStore
from .config import Settings


def build_auth_store(settings: Settings) -> AuthStore | None:
    if not settings.account_auth_enabled:
        return None
    defaults = SessionTimeouts(
        settings.auth_session_idle_timeout_seconds,
        settings.auth_session_absolute_timeout_seconds,
    )
    if settings.database_url == "memory://":
        return AuthStore(sqlite_path=settings.auth_database_path, session_policy_defaults=defaults)
    return AuthStore(database_url=settings.database_url, session_policy_defaults=defaults)
