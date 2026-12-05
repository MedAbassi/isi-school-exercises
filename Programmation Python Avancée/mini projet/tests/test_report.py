from __future__ import annotations

import hashlib
import json
import threading
import time

import pytest

import monitor
import report
from analysis import compute_statistics, to_dataframe
from conftest import SAMPLE_LOG, make_entry
from models import EventType

HEADER = "Dec 10 06:55:48 LabSZ sshd[24200]: "


def test_sha256_matches_hashlib_on_multi_chunk_file(tmp_path):
    data = bytes(range(256)) * 5000
    path = tmp_path / "big.log"
    path.write_bytes(data)
    assert report.sha256_file(path, chunk_size=4096) == hashlib.sha256(data).hexdigest()


def test_markdown_escaping_neutralises_log_content():
    hostile = "<script>|`x`*[a](b)\n"
    escaped = report.md(hostile)
    assert "<script>" not in escaped
    assert "\\|" in escaped and "\n" not in escaped


@pytest.mark.parametrize(
    "extra",
    [["--threshold", "0"], ["--window", "-5"], ["--users", "abc"], ["--year", "1800"], ["--top", "1000"]],
)
def test_cli_rejects_invalid_values(tmp_path, extra):
    log = tmp_path / "a.log"
    log.write_text("", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        report.build_arg_parser().parse_args([str(log), *extra])
    assert exc.value.code == 2


def test_cli_rejects_missing_file(tmp_path):
    with pytest.raises(SystemExit):
        report.build_arg_parser().parse_args([str(tmp_path / "absent.log")])


def test_cli_rejects_directory_as_log(tmp_path):
    with pytest.raises(SystemExit):
        report.build_arg_parser().parse_args([str(tmp_path)])


def test_cli_rejects_file_as_output_dir(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("", encoding="utf-8")
    with pytest.raises(SystemExit):
        report.build_arg_parser().parse_args([str(log), "--output-dir", str(log)])


def test_statistics():
    entries = [
        make_entry(0, "1.1.1.1", EventType.FAILED_PASSWORD, "root", count=3),
        make_entry(1, "1.1.1.1", EventType.FAILED_PASSWORD_INVALID_USER, "zz"),
        make_entry(3600, "2.2.2.2", EventType.ACCEPTED_PASSWORD, "bob"),
        make_entry(3601, "3.3.3.3", EventType.BREAK_IN_ATTEMPT, None),
    ]
    stats = compute_statistics(to_dataframe(entries))
    assert stats.total_failures == 4
    assert stats.invalid_user_ratio == pytest.approx(0.25)
    assert stats.top_ips.to_dict() == {"1.1.1.1": 4}
    assert stats.top_users.index[0] == "root"
    assert stats.hourly[8] == 4 and stats.hourly[9] == 1 and stats.hourly.sum() == 5
    assert len(stats.hourly) == 24


def test_statistics_empty():
    stats = compute_statistics(to_dataframe([]))
    assert stats.total_failures == 0 and stats.invalid_user_ratio == 0.0


def test_end_to_end_report(tmp_path):
    log = tmp_path / "auth.log"
    lines = [f"Dec 10 08:00:{i:02d} h sshd[1]: Failed password for invalid user u{i} from 9.9.9.9 port 1 ssh2"
             for i in range(10)]
    lines += ["Dec 10 08:01:00 h sshd[1]: Accepted password for u3 from 9.9.9.9 port 1 ssh2", "garbage"]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "out"

    assert report.main([str(log), "-o", str(out), "--json"]) == 0

    text = (out / "report.md").read_text(encoding="utf-8")
    assert hashlib.sha256(log.read_bytes()).hexdigest() in text
    for section in ("Résumé chiffré", "Intégrité des preuves", "### CRITICAL", "Recommandations",
                    "R1", "R2", "R3", "figures/hourly.png"):
        assert section in text
    assert (out / "figures" / "top_ips.png").stat().st_size > 0
    payload = json.loads((out / "alerts.json").read_text(encoding="utf-8"))
    assert payload["parser"] == {"lines_read": 12, "lines_recognized": 11, "lines_ignored": 1, "lines_malformed": 1}
    assert payload["alerts"][0]["severity"] == "CRITICAL"
    assert {a["rule"] for a in payload["alerts"]} == {"compromise", "brute_force", "user_enumeration"}


@pytest.mark.skipif(not SAMPLE_LOG.exists(), reason="échantillon Loghub absent")
def test_sample_report(tmp_path):
    assert report.main([str(SAMPLE_LOG), "-o", str(tmp_path)]) == 0
    assert "183.62.140.253" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_monitor_follows_growing_file(tmp_path, capsys):
    log = tmp_path / "live.log"
    log.write_text("", encoding="utf-8")
    deadline = time.monotonic() + 10

    def writer():
        time.sleep(0.3)
        with log.open("a", encoding="utf-8") as handle:
            for i in range(5):
                handle.write(HEADER + f"Failed password for root from 4.4.4.4 port {i} ssh2\n")
                handle.flush()

    thread = threading.Thread(target=writer)
    thread.start()

    seen: list[str] = []

    def should_stop():
        seen.append(capsys.readouterr().out)
        return any("brute_force" in chunk for chunk in seen) or time.monotonic() > deadline

    monitor.main([str(log), "--poll", "1", "--json"], should_stop=should_stop)
    thread.join()
    output = "".join(seen) + capsys.readouterr().out
    alert = json.loads(next(line for line in output.splitlines() if "brute_force" in line))
    assert alert["ip"] == "4.4.4.4" and alert["severity"] == "MEDIUM"
