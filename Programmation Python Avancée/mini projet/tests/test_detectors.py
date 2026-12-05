from __future__ import annotations

import time
from datetime import timedelta

import pytest

from alerts import Alert, Severity
from conftest import T0, make_entry
from detectors import (
    BruteForceDetector,
    CompromiseDetector,
    DetectionEngine,
    Detector,
    UserEnumerationDetector,
    build_default_engine,
)
from models import EventType

FAIL = EventType.FAILED_PASSWORD
FAIL_INVALID = EventType.FAILED_PASSWORD_INVALID_USER
OK = EventType.ACCEPTED_PASSWORD
TEN_MIN = timedelta(minutes=10)


def failures(n, every=10.0, start=0.0, ip="10.0.0.1", event_type=FAIL, user="root"):
    return [make_entry(start + i * every, ip, event_type, user) for i in range(n)]


def test_detector_is_abstract():
    with pytest.raises(TypeError):
        Detector()


class TestBruteForce:
    def test_positive(self):
        alerts = BruteForceDetector(5, TEN_MIN).detect(failures(5))
        assert len(alerts) == 1
        alert = alerts[0]
        assert (alert.rule, alert.ip, alert.event_count) == ("brute_force", "10.0.0.1", 5)
        assert alert.start == T0 and alert.end == T0 + timedelta(seconds=40)
        assert alert.severity is Severity.MEDIUM

    def test_negative_below_threshold(self):
        assert BruteForceDetector(5, TEN_MIN).detect(failures(4)) == []

    def test_negative_successes_and_other_events_ignored(self):
        events = [make_entry(i, event_type=t) for i, t in enumerate(
            [OK, EventType.INVALID_USER, EventType.BREAK_IN_ATTEMPT, EventType.FAILED_NONE] * 3)]
        assert BruteForceDetector(2, TEN_MIN).detect(events) == []

    def test_limit_exactly_window_is_inclusive(self):
        events = failures(5, every=150)
        assert len(BruteForceDetector(5, TEN_MIN).detect(events)) == 1

    def test_limit_one_second_over_window(self):
        events = failures(5, every=150.25)
        assert BruteForceDetector(5, TEN_MIN).detect(events) == []

    def test_limit_threshold_minus_one_then_one_more(self):
        detector = BruteForceDetector(5, TEN_MIN)
        detector.reset()
        raised = [detector.feed(e) for e in failures(5)]
        assert [len(r) for r in raised] == [0, 0, 0, 0, 1]

    def test_ips_are_counted_separately(self):
        events = failures(3, ip="1.1.1.1") + failures(3, ip="2.2.2.2", start=1)
        events.sort(key=lambda e: e.timestamp)
        assert BruteForceDetector(5, TEN_MIN).detect(events) == []

    def test_invalid_user_failures_count(self):
        events = failures(3) + failures(2, start=31, event_type=FAIL_INVALID, user="admin")
        alerts = BruteForceDetector(5, TEN_MIN).detect(events)
        assert len(alerts) == 1
        assert "2 compte(s)" in alerts[0].description

    def test_repeated_message_weight(self):
        events = [make_entry(0), make_entry(5, count=4)]
        alerts = BruteForceDetector(5, TEN_MIN).detect(events)
        assert len(alerts) == 1 and alerts[0].event_count == 5

    def test_long_campaign_gives_one_alert(self):
        events = failures(600, every=30)
        alerts = BruteForceDetector(5, TEN_MIN).detect(events)
        assert len(alerts) == 1
        assert alerts[0].event_count == 600
        assert alerts[0].severity is Severity.HIGH

    def test_separate_bursts_give_separate_alerts(self):
        events = failures(5) + failures(5, start=3600)
        alerts = BruteForceDetector(5, TEN_MIN).detect(events)
        assert len(alerts) == 2
        assert alerts[1].start == T0 + timedelta(hours=1)

    def test_detect_is_repeatable(self):
        detector = BruteForceDetector(5, TEN_MIN)
        events = failures(5)
        assert detector.detect(events) == detector.detect(events)

    @pytest.mark.parametrize("kwargs", [{"threshold": 0}, {"window": timedelta(0)}])
    def test_invalid_parameters(self, kwargs):
        with pytest.raises(ValueError):
            BruteForceDetector(**kwargs)

    def test_linear_complexity(self):
        events = [make_entry(i * 0.5, ip=f"10.0.{i % 50}.1") for i in range(200_000)]
        started = time.perf_counter()
        BruteForceDetector(5, TEN_MIN).detect(events)
        assert time.perf_counter() - started < 5


class TestUserEnumeration:
    def users(self, names, ip="10.0.0.1", event_type=FAIL_INVALID):
        return [make_entry(i, ip, event_type, name) for i, name in enumerate(names)]

    def test_positive(self):
        alerts = UserEnumerationDetector(5).detect(self.users(["a", "b", "c", "d", "e"]))
        assert len(alerts) == 1
        assert alerts[0].rule == "user_enumeration"
        assert "5 noms" in alerts[0].description

    def test_negative_many_attempts_same_user(self):
        assert UserEnumerationDetector(5).detect(self.users(["root"] * 100, event_type=FAIL)) == []

    def test_limit_k_minus_one_distinct(self):
        assert UserEnumerationDetector(5).detect(self.users(["a", "b", "c", "d", "a", "b"])) == []

    def test_limit_exactly_k_distinct(self):
        assert len(UserEnumerationDetector(5).detect(self.users(["a", "b", "c", "d", "a", "e"]))) == 1

    def test_mixed_event_types_count(self):
        events = [
            make_entry(0, event_type=EventType.INVALID_USER, user="a"),
            make_entry(1, event_type=FAIL_INVALID, user="b"),
            make_entry(2, event_type=FAIL, user="c"),
            make_entry(3, event_type=EventType.FAILED_NONE, user="d"),
            make_entry(4, event_type=EventType.BREAK_IN_ATTEMPT, user=None),
        ]
        assert UserEnumerationDetector(4).detect(events)[0].event_count == 4

    def test_ips_are_separate(self):
        events = self.users(["a", "b", "c"], ip="1.1.1.1") + self.users(["d", "e"], ip="2.2.2.2")
        assert UserEnumerationDetector(5).detect(events) == []

    def test_feed_raises_once(self):
        detector = UserEnumerationDetector(2)
        detector.reset()
        raised = [len(detector.feed(e)) for e in self.users(["a", "b", "c", "d"])]
        assert raised == [0, 1, 0, 0]

    def test_high_severity_for_large_enumeration(self):
        alerts = UserEnumerationDetector(5).detect(self.users([f"u{i}" for i in range(15)]))
        assert alerts[0].severity is Severity.HIGH


class TestCompromise:
    def test_positive(self):
        events = failures(5) + [make_entry(60, event_type=OK, user="admin")]
        alerts = CompromiseDetector(5, TEN_MIN).detect(events)
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.severity is Severity.CRITICAL
        assert alert.event_count == 6
        assert alert.start == T0 and alert.end == T0 + timedelta(seconds=60)
        assert "admin" in alert.description

    def test_negative_success_without_failures(self):
        assert CompromiseDetector(5, TEN_MIN).detect([make_entry(0, event_type=OK)]) == []

    def test_negative_failures_from_other_ip(self):
        events = failures(10, ip="6.6.6.6") + [make_entry(200, ip="7.7.7.7", event_type=OK)]
        assert CompromiseDetector(5, TEN_MIN).detect(events) == []

    def test_limit_below_threshold(self):
        events = failures(4) + [make_entry(60, event_type=OK)]
        assert CompromiseDetector(5, TEN_MIN).detect(events) == []

    def test_limit_failures_outside_window(self):
        events = failures(5) + [make_entry(40 + 601, event_type=OK)]
        assert CompromiseDetector(5, TEN_MIN).detect(events) == []

    def test_limit_window_inclusive(self):
        events = failures(5) + [make_entry(600, event_type=OK)]
        assert len(CompromiseDetector(5, TEN_MIN).detect(events)) == 1

    def test_second_success_not_reported_twice(self):
        events = failures(5) + [make_entry(60, event_type=OK), make_entry(70, event_type=OK)]
        assert len(CompromiseDetector(5, TEN_MIN).detect(events)) == 1


class TestEngine:
    def test_sorted_by_severity_then_date(self):
        events = (
            failures(5, ip="1.1.1.1")
            + [make_entry(100 + i, "2.2.2.2", FAIL_INVALID, f"u{i}") for i in range(5)]
            + failures(5, ip="3.3.3.3", start=200) + [make_entry(300, "3.3.3.3", OK)]
        )
        alerts = build_default_engine(5, 10, 5).run(reversed(events))
        assert [a.severity for a in alerts] == sorted((a.severity for a in alerts), reverse=True)
        assert alerts[0].rule == "compromise"
        medium = [a for a in alerts if a.severity is Severity.MEDIUM]
        assert [a.start for a in medium] == sorted(a.start for a in medium)
        assert {a.rule for a in alerts} == {"brute_force", "user_enumeration", "compromise"}

    def test_requires_detectors(self):
        with pytest.raises(ValueError):
            DetectionEngine([])

    def test_custom_detector_is_pluggable(self):
        class EveryBreakIn(Detector):
            name = "break_in"

            def detect(self, entries):
                return [Alert(Severity.LOW, self.name, e.ip, 1, e.timestamp, e.timestamp, "dns")
                        for e in entries if e.event_type is EventType.BREAK_IN_ATTEMPT]

        engine = DetectionEngine([EveryBreakIn(), BruteForceDetector(5, TEN_MIN)])
        alerts = engine.run([make_entry(0, event_type=EventType.BREAK_IN_ATTEMPT)] + failures(5, start=1))
        assert [a.rule for a in alerts] == ["brute_force", "break_in"]

    def test_feed_streaming(self):
        engine = build_default_engine(5, 10, 5)
        engine.reset()
        raised = [alert for e in failures(5) for alert in engine.feed(e)]
        assert [a.rule for a in raised] == ["brute_force"]


def test_alert_validation():
    with pytest.raises(ValueError):
        Alert(Severity.LOW, "r", "1.1.1.1", 1, T0 + TEN_MIN, T0, "fin avant début")
    with pytest.raises(ValueError):
        Alert(Severity.LOW, "r", "1.1.1.1", 0, T0, T0, "aucun événement")
