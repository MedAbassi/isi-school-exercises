from __future__ import annotations

import dataclasses
import types
from datetime import datetime

import pytest

from conftest import SAMPLE_LOG
from models import EventType, LogEntry
from parsing import LogParser

HEADER = "Dec 10 06:55:48 LabSZ sshd[24200]: "


@pytest.fixture
def parser() -> LogParser:
    return LogParser(year=2016)


@pytest.mark.parametrize(
    ("message", "event_type", "ip", "user", "port"),
    [
        ("Failed password for root from 5.36.59.76 port 42393 ssh2",
         EventType.FAILED_PASSWORD, "5.36.59.76", "root", 42393),
        ("Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2",
         EventType.FAILED_PASSWORD_INVALID_USER, "173.234.31.186", "webmaster", 38926),
        ("Accepted password for fztu from 119.137.62.142 port 49116 ssh2",
         EventType.ACCEPTED_PASSWORD, "119.137.62.142", "fztu", 49116),
        ("Invalid user test9 from 52.80.34.196",
         EventType.INVALID_USER, "52.80.34.196", "test9", None),
        ("Failed none for invalid user 0 from 5.188.10.180 port 49800 ssh2",
         EventType.FAILED_NONE, "5.188.10.180", "0", 49800),
        ("reverse mapping checking getaddrinfo for ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!",
         EventType.BREAK_IN_ATTEMPT, "173.234.31.186", None, None),
        ("Did not receive identification string from 123.31.31.5",
         EventType.NO_IDENTIFICATION, "123.31.31.5", None, None),
    ],
    ids=lambda value: value.name if isinstance(value, EventType) else None,
)
def test_each_event_type(parser, message, event_type, ip, user, port):
    entry = parser.parse_line(HEADER + message)
    assert entry is not None
    assert entry.event_type is event_type
    assert entry.ip == ip
    assert entry.user == user
    assert entry.port == port
    assert entry.pid == 24200
    assert entry.count == 1
    assert entry.timestamp == datetime(2016, 12, 10, 6, 55, 48)


def test_invalid_user_is_not_mistaken_for_valid_user(parser):
    entry = parser.parse_line(HEADER + "Failed password for invalid user root from 1.2.3.4 port 1 ssh2")
    assert entry.event_type is EventType.FAILED_PASSWORD_INVALID_USER
    assert entry.user == "root"


def test_message_repeated_counts_n_failures(parser):
    line = HEADER + "message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]"
    entry = parser.parse_line(line)
    assert entry.event_type is EventType.FAILED_PASSWORD
    assert entry.count == 5
    assert entry.ip == "5.36.59.76"


def test_username_with_spaces_or_empty(parser):
    spaced = parser.parse_line(HEADER + "Failed password for invalid user  0101 from 5.188.10.180 port 1 ssh2")
    empty = parser.parse_line(HEADER + "Invalid user  from 5.188.10.180")
    assert spaced.user == " 0101"
    assert empty.user == ""


def test_ipv6_source(parser):
    entry = parser.parse_line(HEADER + "Failed password for root from 2001:db8::1 port 22 ssh2")
    assert entry.ip == "2001:db8::1"


def test_irrelevant_line_is_ignored_not_malformed(parser):
    lines = [HEADER + "pam_unix(sshd:auth): check pass; user unknown"]
    assert list(parser.parse_lines(lines)) == []
    assert parser.stats.lines_ignored == 1
    assert parser.stats.lines_malformed == 0


@pytest.mark.parametrize(
    "line",
    [
        "",
        "ceci n'est pas une ligne de log",
        "Dec 10 06:55:48 LabSZ cron[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Foo 10 06:55:48 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Feb 30 06:55:48 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Dec 10 25:61:00 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Dec 10 06:55:48 LabSZ sshd[1]: Failed password for root from 999.2.3.4 port 1 ssh2",
        "\x00\xff\x1b[31m",
    ],
)
def test_malformed_line_does_not_crash(parser, line):
    assert list(parser.parse_lines([line])) == []
    assert parser.stats.lines_read == 1
    assert parser.stats.lines_ignored == 1
    assert parser.stats.lines_malformed == 1


def test_malformed_lines_do_not_stop_processing(parser):
    lines = ["garbage", HEADER + "Invalid user a from 1.1.1.1", "\x00\x01", HEADER + "Invalid user b from 1.1.1.1"]
    assert [e.user for e in parser.parse_lines(lines)] == ["a", "b"]


def test_counters(parser):
    lines = [
        HEADER + "Failed password for root from 1.1.1.1 port 1 ssh2",
        HEADER + "Accepted password for bob from 1.1.1.1 port 1 ssh2",
        HEADER + "Connection closed by 1.1.1.1 [preauth]",
        HEADER + "pam_unix(sshd:session): session opened for user bob",
        "ligne cassée",
    ]
    entries = list(parser.parse_lines(lines))
    stats = parser.stats
    assert len(entries) == 2
    assert (stats.lines_read, stats.lines_recognized, stats.lines_ignored, stats.lines_malformed) == (5, 2, 3, 1)
    assert stats.lines_read == stats.lines_recognized + stats.lines_ignored
    assert stats.by_type[EventType.FAILED_PASSWORD] == 1
    assert stats.by_type[EventType.ACCEPTED_PASSWORD] == 1


def test_counters_reset_between_runs(parser):
    list(parser.parse_lines(["x", "y"]))
    list(parser.parse_lines(["z"]))
    assert parser.stats.lines_read == 1


def test_year_rolls_over_from_december_to_january(parser):
    lines = [
        "Dec 31 23:59:59 h sshd[1]: Invalid user a from 1.1.1.1",
        "Jan  1 00:00:01 h sshd[2]: Invalid user b from 1.1.1.1",
    ]
    first, second = parser.parse_lines(lines)
    assert first.timestamp == datetime(2016, 12, 31, 23, 59, 59)
    assert second.timestamp == datetime(2017, 1, 1, 0, 0, 1)
    assert second.timestamp > first.timestamp


def test_parse_returns_lazy_generator(tmp_path, parser):
    log = tmp_path / "auth.log"
    log.write_text(HEADER + "Invalid user a from 1.1.1.1\n", encoding="utf-8")
    result = parser.parse(log)
    assert isinstance(result, types.GeneratorType)
    assert parser.stats.lines_read == 0
    assert len(list(result)) == 1


def test_log_entry_is_immutable():
    entry = LogEntry(datetime(2016, 1, 1), "1.1.1.1", "root", EventType.FAILED_PASSWORD)
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.ip = "2.2.2.2"


def test_log_entry_rejects_invalid_count():
    with pytest.raises(ValueError):
        LogEntry(datetime(2016, 1, 1), "1.1.1.1", "root", EventType.FAILED_PASSWORD, count=0)


def test_invalid_year_rejected():
    with pytest.raises(ValueError):
        LogParser(year=10_000)


@pytest.mark.skipif(not SAMPLE_LOG.exists(), reason="échantillon Loghub absent")
def test_sample_file_counts():
    parser = LogParser()
    entries = list(parser.parse(SAMPLE_LOG))
    assert parser.stats.lines_read == 2000
    assert parser.stats.lines_malformed == 0
    assert len(entries) == parser.stats.lines_recognized
    assert parser.stats.by_type[EventType.ACCEPTED_PASSWORD] == 1
    assert all(a.timestamp <= b.timestamp for a, b in zip(entries, entries[1:]))
