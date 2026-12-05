from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from models import EventType, LogEntry

COLUMNS = ["timestamp", "ip", "user", "event_type", "count"]


@dataclass(frozen=True)
class Statistics:
    total_events: int
    total_failures: int
    invalid_user_failures: int
    successes: int
    unique_ips: int
    unique_users: int
    first_event: pd.Timestamp | None
    last_event: pd.Timestamp | None
    top_ips: pd.Series
    hourly: pd.Series
    top_users: pd.Series
    events_by_type: pd.Series

    @property
    def invalid_user_ratio(self) -> float:
        return self.invalid_user_failures / self.total_failures if self.total_failures else 0.0


def to_dataframe(entries: Iterable[LogEntry]) -> pd.DataFrame:
    df = pd.DataFrame(
        [(e.timestamp, e.ip, e.user, e.event_type.value, e.count) for e in entries],
        columns=COLUMNS,
    )
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["count"] = df["count"].astype("int64")
    failure_types = {t.value for t in EventType if t.is_failure}
    df["is_failure"] = df["event_type"].isin(failure_types)
    df["is_success"] = df["event_type"] == EventType.ACCEPTED_PASSWORD.value
    df["hour"] = df["timestamp"].dt.hour
    return df


def compute_statistics(df: pd.DataFrame, top: int = 10) -> Statistics:
    failures = df[df["is_failure"]]
    attempts = df[df["is_failure"] | df["is_success"]]

    top_ips = failures.groupby("ip")["count"].sum().sort_values(ascending=False).head(top)
    hourly = attempts.groupby("hour")["count"].sum().reindex(range(24), fill_value=0)
    top_users = (
        failures.dropna(subset=["user"]).groupby("user")["count"].sum()
        .sort_values(ascending=False).head(top)
    )
    invalid = failures[failures["event_type"] == EventType.FAILED_PASSWORD_INVALID_USER.value]

    return Statistics(
        total_events=int(df["count"].sum()),
        total_failures=int(failures["count"].sum()),
        invalid_user_failures=int(invalid["count"].sum()),
        successes=int(df.loc[df["is_success"], "count"].sum()),
        unique_ips=int(df["ip"].nunique()),
        unique_users=int(df["user"].dropna().nunique()),
        first_event=df["timestamp"].min() if not df.empty else None,
        last_event=df["timestamp"].max() if not df.empty else None,
        top_ips=top_ips,
        hourly=hourly,
        top_users=top_users,
        events_by_type=df.groupby("event_type")["count"].sum().sort_values(ascending=False),
    )


def _save(fig: plt.Figure, path: Path) -> Path:
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    return path


def plot_top_ips(stats: Statistics, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5))
    data = stats.top_ips.sort_values()
    ax.barh(data.index, data.values, color="#c0392b")
    ax.set_title(f"Top {len(data)} des adresses IP par échecs d'authentification")
    ax.set_xlabel("Nombre d'échecs d'authentification (événements)")
    ax.set_ylabel("Adresse IP source")
    for y, value in enumerate(data.values):
        ax.text(value, y, f" {value}", va="center", fontsize=8)
    return _save(fig, path)


def plot_hourly(stats: Statistics, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.bar(stats.hourly.index, stats.hourly.values, color="#2c7fb8")
    ax.set_title("Répartition horaire des tentatives d'authentification par mot de passe")
    ax.set_xlabel("Heure de la journée (h, heure locale du serveur)")
    ax.set_ylabel("Nombre de tentatives (événements)")
    ax.set_xticks(range(24))
    ax.grid(axis="y", alpha=0.3)
    return _save(fig, path)


def plot_top_users(stats: Statistics, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5))
    data = stats.top_users.sort_values()
    labels = [repr(u) if u != u.strip() or not u else u for u in data.index]
    ax.barh(labels, data.values, color="#7b3294")
    ax.set_title(f"Top {len(data)} des noms d'utilisateurs ciblés")
    ax.set_xlabel("Nombre d'échecs d'authentification (événements)")
    ax.set_ylabel("Nom d'utilisateur")
    return _save(fig, path)


def plot_all(stats: Statistics, output_dir: Path) -> dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    charts: dict[str, Path] = {}
    if not stats.top_ips.empty:
        charts["top_ips"] = plot_top_ips(stats, output_dir / "top_ips.png")
    charts["hourly"] = plot_hourly(stats, output_dir / "hourly.png")
    if not stats.top_users.empty:
        charts["top_users"] = plot_top_users(stats, output_dir / "top_users.png")
    return charts
