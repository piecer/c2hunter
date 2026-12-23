"""Audit source for flow decisions. Never accept a reviewer identity in the request body."""

import hashlib
import json
import re
from typing import Any, NamedTuple

from fastapi import Request

from .api_errors import ApiError
from .api_pagination import _page
from .auth_models import AuthSession
from .schemas import FlowLabelCreate
from .security import Principal, Role

# Five untruncated approvals plus the page envelope fit the Web 256 KiB reader.
_MAX_APPROVAL_BYTES = 40 * 1024


def _encoded(record: dict[str, Any]) -> bytes:
    return json.dumps(
        record, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


class Reviewer(NamedTuple):
    subject: str = "unattributed"
    source: str = "UNATTRIBUTED"


def review_author(request: Request) -> Reviewer:
    principal = getattr(request.state, "principal", None)
    if not isinstance(principal, Principal) or not principal.subject:
        return Reviewer()
    session = getattr(request.state, "auth_session", None)
    if (
        isinstance(session, AuthSession)
        and session.user.active
        and not session.user.must_change_password
        and session.user.role == principal.role
        and principal.role >= Role.ANALYST
        and principal.subject == session.identity_scope
    ):
        return Reviewer(principal.subject, "ACCOUNT")
    return Reviewer(principal.subject, "PRINCIPAL")


def _signature(snapshot: dict[str, Any]) -> dict[str, Any]:
    digest = snapshot.get("payload_hash")
    if not isinstance(digest, str) or not re.fullmatch("[a-fA-F0-9]{64}", digest):
        raise ValueError("missing fingerprint")
    return {
        "version": 1,
        "protocol": snapshot["protocol"],
        "direction": snapshot["direction"],
        "service_port": snapshot["service_port"],
        "payload_hash": digest,
    }


def _sample(label: dict[str, Any], choice: str) -> dict[str, Any]:
    """One immutable development revision per approval, not a new detector rule."""
    if (
        label["review_source"] != "ACCOUNT"
        or not label["created_by"].startswith("user:")
        or not label["dataset_id"]
        or label["confidence"] != "CONFIRMED"
        or label["verdict"] not in ("C2", "BENIGN")
        or choice not in ("LABEL", "LABEL_AND_SIGNATURE")
        or (choice == "LABEL_AND_SIGNATURE" and label["verdict"] != "C2")
    ):
        raise ValueError("not approved")
    sample = {
        "schema": "flow-feedback-v1",
        "split": "DEVELOPMENT",
        "approval": choice,
        "signature": _signature(label["flow_snapshot"])
        if choice == "LABEL_AND_SIGNATURE"
        else None,
    }
    record = {**label, "development_sample": sample}
    version = {**sample, "revision": hashlib.sha256(_encoded(record)).hexdigest()}
    if len(_encoded({**label, "development_sample": version})) > _MAX_APPROVAL_BYTES:
        raise ValueError("development evidence too large")
    return version


def reviewed_label(
    label: dict[str, Any], payload: FlowLabelCreate, job: dict[str, Any]
) -> dict[str, Any]:
    if payload.development_review == "OFF":
        return label
    if label["review_source"] != "ACCOUNT":
        raise ApiError(403, "HUMAN_REVIEW_REQUIRED", "A named analyst session is required")
    if job.get("status") != "COMPLETED" or job.get("analysis", {}).get("module", "c2") != "c2":
        raise ApiError(409, "REVIEW_JOB_UNAVAILABLE", "A completed C2 job is required")
    try:
        sample = _sample(label, payload.development_review)
    except (KeyError, TypeError, ValueError) as exc:
        raise ApiError(422, "INVALID_REVIEW_SAMPLE", "Invalid development evidence") from exc
    # Store the approval with its source, never in a second, independently failing write.
    return {**label, "development_sample": sample}


def review_page(
    labels: list[dict[str, Any]], job_id: str, page: int, page_size: int, development_only: bool
) -> dict[str, Any]:
    """Project the approval journal. Later decisions do not rewrite past versions."""
    if not development_only:
        return _page(labels, page, page_size)
    start = (page - 1) * page_size
    total = 0
    items = []
    for label in labels:
        if "development_sample" not in label:
            continue
        try:
            sample = label["development_sample"]
            expected = _sample(label, sample["approval"])
            if label["job_id"] != job_id or _encoded(expected) != _encoded(sample):
                raise ValueError("revision mismatch")
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise ApiError(
                409, "INVALID_REVIEW_REVISION", "Review history is inconsistent"
            ) from exc
        if start <= total < start + page_size:
            items.append(label)
        total += 1
    return {"page": page, "page_size": page_size, "items": items, "total": total}
