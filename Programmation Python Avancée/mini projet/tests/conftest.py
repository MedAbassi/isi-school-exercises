from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from models import EventType, LogEntry

T0 = datetime(2016, 12, 10, 8, 0, 0)
SAMPLE_LOG = PROJECT_DIR / "data" / "SSH_25.log"


def make_entry(
    seconds: float,
    ip: str = "10.0.0.1",
    event_type: EventType = EventType.FAILED_PASSWORD,
    user: str | None = "root",
    count: int = 1,
) -> LogEntry:
    return LogEntry(T0 + timedelta(seconds=seconds), ip, user, event_type, count)


@pytest.fixture
def entry():
    return make_entry
