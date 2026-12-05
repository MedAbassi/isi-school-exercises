from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from alerts import Alert, Severity
from models import LogEntry

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_MINUTES = 10
DEFAULT_DISTINCT_USERS = 5


class Detector(ABC):
    name: str = "detector"

    @abstractmethod
    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        pass


class StreamingDetector(Detector):
    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        self.reset()
        for entry in entries:
            self.feed(entry)
        return self.flush()

    @abstractmethod
    def reset(self) -> None:
        pass

    @abstractmethod
    def feed(self, entry: LogEntry) -> list[Alert]:
        pass

    @abstractmethod
    def flush(self) -> list[Alert]:
        pass


def _validate_positive(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} doit être >= 1 (reçu {value})")


def _validate_window(window: timedelta) -> None:
    if window <= timedelta(0):
        raise ValueError("la fenêtre doit être strictement positive")


class _FailureWindow:
    __slots__ = ("events", "total")

    def __init__(self) -> None:
        self.events: deque[tuple[datetime, int, str | None]] = deque()
        self.total = 0

    def add(self, when: datetime, count: int, user: str | None = None) -> None:
        self.events.append((when, count, user))
        self.total += count

    def evict_before(self, limit: datetime) -> None:
        while self.events and self.events[0][0] < limit:
            _, count, _ = self.events.popleft()
            self.total -= count

    def clear(self) -> None:
        self.events.clear()
        self.total = 0

    @property
    def oldest(self) -> datetime:
        return self.events[0][0]

    def users(self) -> set[str]:
        return {user for _, _, user in self.events if user}


@dataclass
class _Incident:
    start: datetime
    end: datetime
    count: int
    users: set[str]


class BruteForceDetector(StreamingDetector):
    name = "brute_force"

    def __init__(
        self,
        threshold: int = DEFAULT_THRESHOLD,
        window: timedelta = timedelta(minutes=DEFAULT_WINDOW_MINUTES),
    ) -> None:
        _validate_positive("threshold", threshold)
        _validate_window(window)
        self.threshold = threshold
        self.window = window
        self.reset()

    def reset(self) -> None:
        self._windows: dict[str, _FailureWindow] = {}
        self._open: dict[str, _Incident] = {}
        self._closed: list[tuple[str, _Incident]] = []

    def feed(self, entry: LogEntry) -> list[Alert]:
        if not entry.event_type.is_failure:
            return []
        ip, now = entry.ip, entry.timestamp
        window = self._windows.setdefault(ip, _FailureWindow())
        window.add(now, entry.count, entry.user)
        window.evict_before(now - self.window)

        incident = self._open.get(ip)
        if incident is not None and now - incident.end <= self.window:
            incident.end = now
            incident.count += entry.count
            if entry.user:
                incident.users.add(entry.user)
            return []

        if window.total >= self.threshold:
            if incident is not None:
                self._closed.append((ip, incident))
            new = _Incident(window.oldest, now, window.total, window.users())
            self._open[ip] = new
            return [self._to_alert(ip, new)]
        return []

    def flush(self) -> list[Alert]:
        incidents = self._closed + list(self._open.items())
        return [self._to_alert(ip, incident) for ip, incident in incidents]

    def _to_alert(self, ip: str, incident: _Incident) -> Alert:
        severity = Severity.HIGH if incident.count >= 10 * self.threshold else Severity.MEDIUM
        minutes = self.window.total_seconds() / 60
        return Alert(
            severity=severity,
            rule=self.name,
            ip=ip,
            event_count=incident.count,
            start=incident.start,
            end=incident.end,
            description=(
                f"{incident.count} échecs d'authentification (seuil {self.threshold} "
                f"en {minutes:g} min) visant {len(incident.users)} compte(s)"
            ),
        )


class UserEnumerationDetector(StreamingDetector):
    name = "user_enumeration"

    def __init__(self, min_users: int = DEFAULT_DISTINCT_USERS) -> None:
        _validate_positive("min_users", min_users)
        self.min_users = min_users
        self.reset()

    def reset(self) -> None:
        self._state: dict[str, _Incident] = {}

    def feed(self, entry: LogEntry) -> list[Alert]:
        if not entry.event_type.is_login_attempt or entry.user is None:
            return []
        state = self._state.get(entry.ip)
        if state is None:
            state = self._state[entry.ip] = _Incident(entry.timestamp, entry.timestamp, 0, set())
        state.end = entry.timestamp
        state.count += entry.count
        before = len(state.users)
        state.users.add(entry.user)
        if before < self.min_users <= len(state.users):
            return [self._to_alert(entry.ip, state)]
        return []

    def flush(self) -> list[Alert]:
        return [
            self._to_alert(ip, state)
            for ip, state in self._state.items()
            if len(state.users) >= self.min_users
        ]

    def _to_alert(self, ip: str, state: _Incident) -> Alert:
        distinct = len(state.users)
        severity = Severity.HIGH if distinct >= 3 * self.min_users else Severity.MEDIUM
        sample = ", ".join(sorted(state.users)[:5])
        more = "…" if distinct > 5 else ""
        return Alert(
            severity=severity,
            rule=self.name,
            ip=ip,
            event_count=state.count,
            start=state.start,
            end=state.end,
            description=f"{distinct} noms d'utilisateurs distincts essayés (ex. : {sample}{more})",
        )


class CompromiseDetector(StreamingDetector):
    name = "compromise"

    def __init__(
        self,
        min_failures: int = DEFAULT_THRESHOLD,
        window: timedelta = timedelta(minutes=DEFAULT_WINDOW_MINUTES),
    ) -> None:
        _validate_positive("min_failures", min_failures)
        _validate_window(window)
        self.min_failures = min_failures
        self.window = window
        self.reset()

    def reset(self) -> None:
        self._windows: dict[str, _FailureWindow] = {}
        self._alerts: list[Alert] = []

    def feed(self, entry: LogEntry) -> list[Alert]:
        if entry.event_type.is_failure:
            self._windows.setdefault(entry.ip, _FailureWindow()).add(entry.timestamp, entry.count)
            return []
        if not entry.event_type.is_success:
            return []
        window = self._windows.get(entry.ip)
        if window is None:
            return []
        window.evict_before(entry.timestamp - self.window)
        if window.total < self.min_failures:
            return []
        alert = Alert(
            severity=Severity.CRITICAL,
            rule=self.name,
            ip=entry.ip,
            event_count=window.total + entry.count,
            start=window.oldest,
            end=entry.timestamp,
            description=(
                f"connexion RÉUSSIE pour « {entry.user} » après {window.total} échecs "
                f"en moins de {self.window.total_seconds() / 60:g} min : compte probablement compromis"
            ),
        )
        window.clear()
        self._alerts.append(alert)
        return [alert]

    def flush(self) -> list[Alert]:
        return list(self._alerts)


class DetectionEngine:
    def __init__(self, detectors: Sequence[Detector]) -> None:
        if not detectors:
            raise ValueError("au moins un détecteur est requis")
        self.detectors = list(detectors)

    def run(self, entries: Iterable[LogEntry]) -> list[Alert]:
        ordered = sorted(entries, key=lambda entry: entry.timestamp)
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.detect(ordered))
        return sort_alerts(alerts)

    def reset(self) -> None:
        for detector in self.detectors:
            if isinstance(detector, StreamingDetector):
                detector.reset()

    def feed(self, entry: LogEntry) -> list[Alert]:
        raised: list[Alert] = []
        for detector in self.detectors:
            if isinstance(detector, StreamingDetector):
                raised.extend(detector.feed(entry))
        return sort_alerts(raised)


def sort_alerts(alerts: Iterable[Alert]) -> list[Alert]:
    return sorted(alerts, key=Alert.sort_key)


def build_default_engine(
    threshold: int = DEFAULT_THRESHOLD,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    distinct_users: int = DEFAULT_DISTINCT_USERS,
) -> DetectionEngine:
    window = timedelta(minutes=window_minutes)
    return DetectionEngine(
        [
            BruteForceDetector(threshold, window),
            UserEnumerationDetector(distinct_users),
            CompromiseDetector(threshold, window),
        ]
    )
