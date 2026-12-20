import uuid
from datetime import UTC, datetime
from typing import Any

from c2hunter_analysis.domain import AllowlistEntry
from fastapi import APIRouter, Query, Response

from .api_errors import ApiError
from .repository_ports import AllowlistOperations
from .schemas import AllowlistCreate


def _page(items: list[dict[str, Any]], page: int, page_size: int) -> dict[str, Any]:
    start = (page - 1) * page_size
    return {
        "items": items[start : start + page_size],
        "page": page,
        "page_size": page_size,
        "total": len(items),
    }


def _apply_exception(
    repository: AllowlistOperations,
    job_id: str,
    candidates: list[dict[str, Any]],
    policy: AllowlistEntry,
    saved: dict[str, Any],
    created_at: datetime,
) -> bool:
    """A retrospective edit can hide a peer, not rescore one of its services."""
    scoped: bool | None = None
    changed = False
    for candidate in candidates:
        peer = str(candidate["candidate_ip"])
        metrics = [
            item.get("metrics", {}) if isinstance(item, dict) else {}
            for item in candidate.get("evidence", [])
        ]
        if not policy.matches_metrics(peer, metrics, created_at):
            continue
        if policy.type in {"DOMAIN_SUFFIX", "TLS_FINGERPRINT", "CERT_FINGERPRINT"}:
            if scoped is None:
                job = repository.get_job_summary(job_id)
                if job is None:
                    return False
                scoped = job.get("analysis", {}).get("c2_policy_version") == "service-v1"
            # Missing scope is not positive evidence that the exception applies.
            if scoped and not all(policy.matches_metrics(peer, [m], created_at) for m in metrics):
                continue
        candidate.update(
            excluded=True,
            exclude_reason=f"Allowlist: {saved['description']}",
            suppressed_at=created_at.isoformat(),
            suppressed_by_allowlist_id=saved["id"],
            updated_at=created_at.isoformat(),
        )
        changed = True
    return changed


def allowlist_router(repository: AllowlistOperations) -> APIRouter:
    """Build allowlist CRUD routes and candidate suppression side effects."""
    router = APIRouter(prefix="/api/v1/allowlist", tags=["allowlist"])

    @router.post("", status_code=201)
    def create_allowlist_entry(payload: AllowlistCreate) -> dict[str, Any]:
        created_at = datetime.now(UTC)
        entry = {
            "id": str(uuid.uuid4()),
            **payload.model_dump(mode="json"),
            "created_at": created_at.isoformat(),
        }
        saved = repository.save_allowlist(entry)
        policy = AllowlistEntry.from_mapping(saved)
        for job_id, candidates in repository.list_candidate_sets().items():
            if _apply_exception(repository, job_id, candidates, policy, saved, created_at):
                try:
                    repository.save_candidates(job_id, candidates)
                except ValueError as error:
                    if error.args != ("candidate parent job not found",):
                        raise
                    # The snapshot can outlive its parent; never recreate its metadata.
                    continue
                job = repository.get_job(job_id)
                if job is not None:
                    job["candidate_count"] = sum(
                        not candidate.get("excluded", False) for candidate in candidates
                    )
                    repository.save_job_metadata(job)
        return saved

    @router.get("")
    def list_allowlist(
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        type: str | None = None,
        enabled: bool | None = None,
        sort: str = "value",
    ) -> dict[str, Any]:
        items = repository.list_allowlist()
        if type:
            items = [item for item in items if item["type"] == type]
        if enabled is not None:
            items = [item for item in items if item["enabled"] is enabled]
        descending = sort.startswith("-")
        field = sort.removeprefix("-")
        if field not in {"value", "type", "created_at", "expires_at"}:
            raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
        items.sort(key=lambda item: str(item.get(field, "")), reverse=descending)
        return _page(items, page, page_size)

    @router.delete("/{entry_id}", status_code=204)
    def delete_allowlist_entry(entry_id: str) -> Response:
        if not repository.delete_allowlist(entry_id):
            raise ApiError(404, "ALLOWLIST_NOT_FOUND", "allowlist 항목을 찾을 수 없습니다")
        return Response(status_code=204)

    return router
