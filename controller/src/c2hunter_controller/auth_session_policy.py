"""Validated immutable bootstrap and new-session timeout values."""

from dataclasses import dataclass


@dataclass(frozen=True)
class SessionTimeouts:
    idle_timeout_seconds: int = 1800
    absolute_timeout_seconds: int = 43200

    def __post_init__(self) -> None:
        if (
            type(self.idle_timeout_seconds) is not int
            or type(self.absolute_timeout_seconds) is not int
            or not 900 <= self.idle_timeout_seconds <= 28800
            or not 3600 <= self.absolute_timeout_seconds <= 172800
            or self.idle_timeout_seconds > self.absolute_timeout_seconds
        ):
            raise ValueError("Invalid session timeouts")


DEFAULT_SESSION_TIMEOUTS = SessionTimeouts()
