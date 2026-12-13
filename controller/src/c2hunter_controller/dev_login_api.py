"""Optional development-only session creation."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter

from .api_errors import ApiError
from .config import Settings
from .schemas import DevLoginRequest
from .security import Role, SessionStore


def dev_login_router(config: Settings, sessions: SessionStore) -> APIRouter:
    app = APIRouter()

    @app.post(
        "/api/v1/auth/dev-login",
        summary="Mint a short-lived development token",
        description=(
            "Disabled unless C2HUNTER_DEV_LOGIN_ENABLED=true. The opaque token is a local "
            "development convenience with server-side expiry and ADMIN authorization. It does "
            "not provide production identity, refresh, revocation, OIDC, or MFA."
        ),
    )
    def development_login(payload: DevLoginRequest) -> dict[str, Any]:
        if not config.dev_login_enabled:
            # Keep the disabled surface indistinguishable from an unavailable optional feature.
            raise ApiError(404, "DEV_LOGIN_DISABLED", "개발 로그인이 활성화되지 않았습니다")
        token = secrets.token_urlsafe(32)
        sessions.add(token, payload.username, Role.ADMIN, config.dev_token_ttl_seconds)
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": config.dev_token_ttl_seconds,
            "username": payload.username,
            "role": Role.ADMIN.name,
            "limitations": (
                "Development-only in-memory session; no production identity, refresh, OIDC, "
                "MFA, or cross-process session semantics are provided."
            ),
        }

    return app
