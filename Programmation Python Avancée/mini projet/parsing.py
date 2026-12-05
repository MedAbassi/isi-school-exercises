from __future__ import annotations

import ipaddress
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from models import EventType, LogEntry

DEFAULT_YEAR = 2016

_MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}

_HEADER_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)

_USER_IP_PORT = r"(?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)"

_MESSAGE_PATTERNS: tuple[tuple[EventType, re.Pattern[str]], ...] = (
    (EventType.ACCEPTED_PASSWORD, re.compile(rf"^Accepted (?:password|publickey|keyboard-interactive/pam) for {_USER_IP_PORT}")),
    (EventType.FAILED_PASSWORD_INVALID_USER, re.compile(rf"^Failed password for invalid user {_USER_IP_PORT}")),
    (EventType.FAILED_PASSWORD, re.compile(rf"^Failed password for {_USER_IP_PORT}")),
    (EventType.FAILED_NONE, re.compile(rf"^Failed none for invalid user {_USER_IP_PORT}")),
    (EventType.INVALID_USER, re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+?)(?: port (?P<port>\d+))?\s*$")),
    (EventType.BREAK_IN_ATTEMPT, re.compile(r"^reverse mapping checking getaddrinfo for \S+ \[(?P<ip>[^\]]+)\] failed - POSSIBLE BREAK-IN ATTEMPT!")),
    (EventType.NO_IDENTIFICATION, re.compile(r"^Did not receive identification string from (?P<ip>\S+)")),
)

_REPEATED_RE = re.compile(r"^message repeated (?P<times>\d+) times: \[\s*(?P<inner>.*?)\s*\]\s*$")


@dataclass
class ParserStats:
    lines_read: int = 0
    lines_recognized: int = 0
    lines_ignored: int = 0
    lines_malformed: int = 0
    by_type: Counter[EventType] = field(default_factory=Counter)

    def as_dict(self) -> dict[str, int]:
        return {
            "lines_read": self.lines_read,
            "lines_recognized": self.lines_recognized,
            "lines_ignored": self.lines_ignored,
            "lines_malformed": self.lines_malformed,
        }


class _MalformedLine(ValueError):
    pass


def read_lines(path: Path, encoding: str = "utf-8") -> Iterator[tuple[int, str]]:
    with Path(path).open("r", encoding=encoding, errors="replace") as handle:
        for line_no, line in enumerate(handle, start=1):
            yield line_no, line.rstrip("\r\n")


class LogParser:
    def __init__(self, year: int = DEFAULT_YEAR) -> None:
        if not 1970 <= year <= 9998:
            raise ValueError(f"année hors limites : {year}")
        self.start_year = year
        self.stats = ParserStats()
        self._year = year
        self._last_month: int | None = None

    def reset(self) -> None:
        self.stats = ParserStats()
        self._year = self.start_year
        self._last_month = None

    def parse(self, path: Path) -> Iterator[LogEntry]:
        self.reset()
        for line_no, line in read_lines(Path(path)):
            entry = self._consume(line, line_no)
            if entry is not None:
                yield entry

    def parse_lines(self, lines: Iterable[str]) -> Iterator[LogEntry]:
        self.reset()
        for line_no, line in enumerate(lines, start=1):
            entry = self._consume(line.rstrip("\r\n"), line_no)
            if entry is not None:
                yield entry

    def follow(
        self,
        path: Path,
        poll_interval: float = 1.0,
        from_start: bool = False,
        should_stop: Callable[[], bool] | None = None,
    ) -> Iterator[LogEntry]:
        self.reset()
        path = Path(path)
        line_no = 0
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            if not from_start:
                handle.seek(0, 2)
            pending = ""
            while should_stop is None or not should_stop():
                chunk = handle.readline()
                if not chunk:
                    if path.stat().st_size < handle.tell():
                        handle.seek(0)
                    time.sleep(poll_interval)
                    continue
                pending += chunk
                if not pending.endswith("\n"):
                    continue
                line_no += 1
                entry = self._consume(pending.rstrip("\r\n"), line_no)
                pending = ""
                if entry is not None:
                    yield entry

    def _consume(self, line: str, line_no: int | None) -> LogEntry | None:
        self.stats.lines_read += 1
        try:
            entry = self.parse_line(line, line_no)
        except _MalformedLine:
            self.stats.lines_ignored += 1
            self.stats.lines_malformed += 1
            return None
        if entry is None:
            self.stats.lines_ignored += 1
            return None
        self.stats.lines_recognized += 1
        self.stats.by_type[entry.event_type] += 1
        return entry

    def parse_line(self, line: str, line_no: int | None = None) -> LogEntry | None:
        header = _HEADER_RE.match(line)
        if header is None:
            raise _MalformedLine(line)

        timestamp = self._timestamp(header)
        message = header["msg"]
        count = 1

        repeated = _REPEATED_RE.match(message)
        if repeated is not None:
            count = int(repeated["times"])
            message = repeated["inner"]
            if count < 1:
                raise _MalformedLine(line)

        for event_type, pattern in _MESSAGE_PATTERNS:
            match = pattern.match(message)
            if match is None:
                continue
            groups = match.groupdict()
            ip = _validate_ip(groups["ip"], line)
            port = groups.get("port")
            return LogEntry(
                timestamp=timestamp,
                ip=ip,
                user=groups.get("user"),
                event_type=event_type,
                count=count,
                pid=int(header["pid"]),
                port=int(port) if port else None,
                raw_line_no=line_no,
            )
        return None

    def _timestamp(self, header: re.Match[str]) -> datetime:
        month = _MONTHS.get(header["month"])
        if month is None:
            raise _MalformedLine(header.string)
        if self._last_month is not None and month < self._last_month:
            self._year += 1
        try:
            timestamp = datetime(
                self._year,
                month,
                int(header["day"]),
                int(header["hour"]),
                int(header["minute"]),
                int(header["second"]),
            )
        except ValueError as exc:
            raise _MalformedLine(header.string) from exc
        self._last_month = month
        return timestamp


def _validate_ip(value: str, line: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise _MalformedLine(line) from exc
