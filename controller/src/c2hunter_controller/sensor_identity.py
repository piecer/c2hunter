"""Shared sensor enrollment and authentication token digest."""

from __future__ import annotations

import hashlib


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
