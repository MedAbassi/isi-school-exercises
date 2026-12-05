from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Alert:
    severity: Severity
    rule: str
    ip: str
    event_count: int
    start: datetime
    end: datetime
    description: str

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError("la fin de la période précède son début")
        if self.event_count < 1:
            raise ValueError("une alerte porte sur au moins un événement")

    @property
    def duration_seconds(self) -> float:
        return (self.end - self.start).total_seconds()

    def sort_key(self) -> tuple[int, datetime, str]:
        return (-self.severity, self.start, self.ip)

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity.name,
            "rule": self.rule,
            "ip": self.ip,
            "event_count": self.event_count,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "description": self.description,
        }
