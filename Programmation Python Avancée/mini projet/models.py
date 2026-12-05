from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class EventType(Enum):
    FAILED_PASSWORD = "failed_password"  # nosec B105
    FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"  # nosec B105
    ACCEPTED_PASSWORD = "accepted_password"  # nosec B105
    INVALID_USER = "invalid_user"
    FAILED_NONE = "failed_none"
    BREAK_IN_ATTEMPT = "break_in_attempt"
    NO_IDENTIFICATION = "no_identification"

    @property
    def is_failure(self) -> bool:
        return self in _FAILURES

    @property
    def is_success(self) -> bool:
        return self is EventType.ACCEPTED_PASSWORD

    @property
    def is_login_attempt(self) -> bool:
        return self in _LOGIN_ATTEMPTS


_FAILURES = frozenset({EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER})
_LOGIN_ATTEMPTS = _FAILURES | {
    EventType.ACCEPTED_PASSWORD,
    EventType.INVALID_USER,
    EventType.FAILED_NONE,
}


@dataclass(frozen=True, slots=True)
class LogEntry:
    timestamp: datetime
    ip: str
    user: str | None
    event_type: EventType
    count: int = 1
    pid: int | None = None
    port: int | None = None
    raw_line_no: int | None = None

    def __post_init__(self) -> None:
        if self.count < 1:
            raise ValueError(f"count doit être >= 1 (reçu {self.count})")
