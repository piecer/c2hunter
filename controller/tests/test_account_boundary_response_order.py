"""Observe the HTTP boundary before a server or exception handler can retry a send."""

import asyncio
import hashlib
import json
from unittest.mock import Mock

import pytest

from c2hunter_controller.auth_http import HARDENING, AccountBoundary
from c2hunter_controller.auth_job_context import current_job_audit
from c2hunter_controller.auth_models import Actor, AuthError
from c2hunter_controller.auth_store import AuthStore
from c2hunter_controller.config import Settings
from c2hunter_controller.security import Role, SessionStore, TokenAuthenticator


@pytest.mark.parametrize(
    "failure,events,status,code",
    [
        (None, ["started", "handler", "denied", "failed", "send"], 403, None),
        ("started", ["started", "send"], 503, "SECURITY_UNAVAILABLE"),
        ("failed", ["started", "handler", "denied", "failed", "send"], 503, "SECURITY_UNAVAILABLE"),
        ("handler", ["started", "handler", "unknown", "send"], 500, "INTERNAL_ERROR"),
        ("unknown", ["started", "handler", "unknown", "send"], 503, "SECURITY_UNAVAILABLE"),
        ("after", ["started", "handler", "denied", "failed", "send"], 403, None),
        ("send", ["started", "handler", "denied", "failed", "send"], 403, None),
        ("cancel", ["started", "handler"], None, None),
    ],
)
def test_audit_and_response_commit_order(failure, events, status, code):
    trace = []
    sent = []
    store = Mock(spec=AuthStore)
    store.ready.return_value = True
    store.hmac_key.return_value = b"fixture"
    scope = {
        "type": "http",
        "path": "/api/v1/analysis-jobs",
        "method": "POST",
        "headers": [(b"host", b"testserver"), (b"authorization", b"Bearer service")],
        "client": ("192.0.2.7", 1234),
    }
    actor = Actor("static-admin", "static-admin", Role.ADMIN, "bearer")

    def record(who, action, target, outcome, **kwargs):
        trace.append(outcome)
        assert who == actor
        assert action == ("access.denied" if outcome == "denied" else "http.operation")
        assert target == scope["path"]
        expected = {"source_ip": "192.0.2.7", "request_id": scope["state"]["request_id"]}
        if outcome != "started":
            expected["status"] = 500 if outcome == "unknown" else 403
        assert kwargs == expected
        if outcome == failure:
            raise AuthError("SECURITY_UNAVAILABLE")
        return "intent"

    store.record_event.side_effect = record

    async def handler(scope, receive, send):
        trace.append("handler")
        audit = current_job_audit()
        assert audit is not None
        assert audit.actor == actor and audit.intent_id == "intent"
        assert audit.store is store and audit.request_id == scope["state"]["request_id"]
        if failure in ("handler", "unknown"):
            raise RuntimeError("before start")
        if failure == "cancel":
            raise asyncio.CancelledError
        await send({"type": "http.response.start", "status": 403, "headers": []})
        if failure == "after":
            raise AuthError("LATE_FAILURE")
        await send({"type": "http.response.body", "body": b"denied"})

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.start":
            trace.append("send")
            if failure == "send":
                raise RuntimeError("send failed")

    boundary = AccountBoundary(
        handler,
        store=store,
        settings=Settings(
            environment="test",
            api_auth_required=True,
            account_auth_enabled=True,
            auth_public_origin="https://testserver",
        ),
        authenticator=TokenAuthenticator(
            SessionStore(), admin_token_sha256=hashlib.sha256(b"service").hexdigest()
        ),
    )

    async def run():
        try:
            await boundary(scope, Mock(), send)
        finally:
            assert current_job_audit() is None

    if failure == "after":
        with pytest.raises(AuthError, match="LATE_FAILURE"):
            asyncio.run(run())
    elif failure == "send":
        with pytest.raises(RuntimeError, match="send failed"):
            asyncio.run(run())
    elif failure == "cancel":
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(run())
    else:
        asyncio.run(run())
    assert trace == events
    _check_response(sent, scope, failure, status, code)


def _check_response(sent, scope, failure, status, code):
    if status is None:
        assert not sent
        return
    assert sent[0]["status"] == status
    headers = {k.decode(): v.decode() for k, v in sent[0]["headers"]}
    assert headers.items() >= HARDENING.items()
    assert headers["x-request-id"] == scope["state"]["request_id"]
    if code:
        error = {"code": code, "message": code}
        if failure != "started":
            error["outcome"] = "unknown"
        assert json.loads(sent[1]["body"]) == {
            "error": error,
            "request_id": headers["x-request-id"],
        }
