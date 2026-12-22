"""Create once from approved observations. No detector, history or AI execution."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime

from c2hunter_analysis.intelligence_matching import Matches, Observation, match_snapshot

from ._discovery_document import ReviewDocument, ReviewPage, decode
from ._discovery_feed import load_feed
from ._discovery_scope import ReviewScope, review_scope
from ._discovery_selection import select_review
from ._discovery_storage import ReviewError, publish_review, read_review
from .config import Settings

_BUDGET = 5


def _stamp(at: datetime | None) -> str | None:
    if at is None:
        return None
    return at.astimezone(UTC).isoformat().removesuffix("+00:00") + "Z"


def _assemble(
    job_id: str,
    scope: ReviewScope,
    snapshot: Matches,
    pin: str | None,
    at: datetime,
) -> bytes:
    selection = select_review(
        rules=scope.rules,
        behavior=scope.behavior,
        matches=tuple((row.peer, row.kinds, row.distinct) for row in snapshot.hits),
        limit=_BUDGET,
    )
    items = [dict(asdict(row), kinds=list(row.kinds)) for row in selection.items]
    arms = [
        dict(
            name=arm.name,
            pool=arm.pool,
            selected=list(arm.selected),
            gained=list(arm.gained),
            displaced=list(arm.displaced),
        )
        for arm in selection.arms
    ]
    omitted = sum(row.reason == "BUDGET_LIMIT" for row in selection.items)
    document = ReviewDocument.model_validate(
        {
            "version": "manual-review-v1",
            "job_id": job_id,
            "reviewed_at": _stamp(at),
            "manual_only": True,
            "history": "NOT_EVALUATED",
            "external_ti": "NOT_QUERIED",
            "budget": _BUDGET,
            "total": len(items),
            "selected_count": len(items) - omitted,
            "omitted_count": omitted,
            "observation_count": len(scope.observations),
            "excluded_peers": scope.excluded,
            "snapshot": {
                "state": snapshot.state,
                "revision": snapshot.revision,
                "approved_at": _stamp(snapshot.approved_at),
                "expires_at": _stamp(snapshot.expires_at),
                "outside_count": snapshot.outside_count,
            },
            "pin": pin,
            "warnings": sorted(set(scope.warnings)),
            "arms": arms,
            "items": items,
        }
    )
    document.check()
    return document.model_dump_json().encode()


def _build(job_id: str, config: Settings, scope: ReviewScope) -> bytes:
    try:
        data, pin = load_feed(config)
        at = datetime.now(UTC)
        snapshot = match_snapshot(
            tuple(Observation(*row) for row in scope.observations),
            data=data,
            approved_sha256=pin,
            reviewed_at=at,
        )
    except ValueError as exc:
        if exc.args == ("SNAPSHOT_INVALID",):
            raise ReviewError("UNAVAILABLE") from None
        raise
    return _assemble(job_id, scope, snapshot, pin, at)


def manual_review(
    repo: object, job_id: str, *, config: Settings, create: bool, page: int
) -> ReviewPage:
    """Return the original as-of result even if the operator later rotates the feed."""
    try:
        source = read_review(repo, job_id)
        if source.saved is not None:
            return decode(source.saved, job_id).page(page)
        if not create:
            raise ReviewError("NOT_FOUND")
        if page != 1:
            raise ReviewError("INVALID")
        data = _build(job_id, config, review_scope(source.acquired))
        binding = source.binding
        del source  # Do not retain the acquired rows across publication's fresh read fence.
        decoded = decode(data, job_id)
        saved = publish_review(repo, job_id, binding=binding, payload=data)
        if saved != data:
            raise ReviewError("CONFLICT")
        return decoded.page(page)
    except ReviewError:
        raise
    except (ValueError, TypeError, OverflowError, RecursionError, KeyError) as exc:
        if exc.args in (("REVIEW_LIMIT",), ("SNAPSHOT_LIMIT",)):
            raise ReviewError("LIMIT") from None
        raise ReviewError("INVALID") from None
