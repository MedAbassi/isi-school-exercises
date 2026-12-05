from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from alerts import Alert, Severity
from analysis import Statistics, compute_statistics, plot_all, to_dataframe
from cli import add_detection_arguments, bounded_int, output_directory
from detectors import build_default_engine
from parsing import LogParser, ParserStats

CHUNK_SIZE = 64 * 1024


def sha256_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def md(text: object) -> str:
    return _MD_SPECIAL.sub(r"\\\1", _CONTROL.sub("?", str(text)))


@dataclass
class AnalysisContext:
    log_path: Path
    sha256: str
    analysed_at: datetime
    args: argparse.Namespace
    parser_stats: ParserStats
    stats: Statistics
    alerts: list[Alert]
    charts: dict[str, Path]
    root_failures: int
    alerted_ip_failures: int


def _fmt_dt(value: object) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value is not None else "—"


def _pct(part: float, whole: float) -> str:
    return f"{100 * part / whole:.1f} %" if whole else "—"


def render_markdown(ctx: AnalysisContext, report_dir: Path, max_alerts: int) -> str:
    s, p, a = ctx.stats, ctx.parser_stats, ctx.args
    by_severity = Counter(alert.severity for alert in ctx.alerts)
    by_rule = Counter(alert.rule for alert in ctx.alerts)
    out: list[str] = []
    w = out.append

    w("# Rapport d'analyse — tentatives d'intrusion SSH\n")
    w(f"- **Fichier analysé :** {md(ctx.log_path.name)} ({ctx.log_path.stat().st_size:,} octets)".replace(",", " "))
    w(f"- **Date de l'analyse :** {ctx.analysed_at.isoformat(timespec='seconds')}")
    w(f"- **Période couverte :** {_fmt_dt(s.first_event)} → {_fmt_dt(s.last_event)} "
      f"(année de référence {a.year}, non présente dans le log)")
    w(f"- **Paramètres :** N = {a.threshold} échecs, T = {a.window} min, K = {a.users} utilisateurs distincts\n")

    w("## 1. Résumé chiffré\n")
    w("| Indicateur | Valeur |")
    w("|---|---:|")
    rows = [
        ("Lignes lues", p.lines_read),
        ("Lignes reconnues (événements d'authentification)", p.lines_recognized),
        ("Lignes ignorées (non pertinentes)", p.lines_ignored - p.lines_malformed),
        ("Lignes mal formées (ignorées)", p.lines_malformed),
        ("Échecs d'authentification par mot de passe", s.total_failures),
        ("… dont sur des utilisateurs inexistants", f"{s.invalid_user_failures} ({_pct(s.invalid_user_failures, s.total_failures)})"),
        ("… dont sur le compte root", f"{ctx.root_failures} ({_pct(ctx.root_failures, s.total_failures)})"),
        ("Connexions réussies", s.successes),
        ("Adresses IP distinctes", s.unique_ips),
        ("Noms d'utilisateurs distincts", s.unique_users),
        ("**Alertes émises**", f"**{len(ctx.alerts)}**"),
    ]
    rows += [(f"… {sev.name}", by_severity.get(sev, 0)) for sev in sorted(Severity, reverse=True)]
    rows += [(f"… règle `{rule}`", count) for rule, count in sorted(by_rule.items())]
    w("\n".join(f"| {label} | {value} |" for label, value in rows) + "\n")

    w("## 2. Intégrité des preuves\n")
    w("Empreinte calculée **avant** l'analyse, par lecture du fichier par blocs de "
      f"{CHUNK_SIZE // 1024} Kio (`hashlib`). Toute modification ultérieure du log sera détectable.\n")
    w("| Algorithme | Empreinte | Calculée le |")
    w("|---|---|---|")
    w(f"| SHA-256 | `{ctx.sha256}` | {ctx.analysed_at.isoformat(timespec='seconds')} |\n")
    w("Vérification : `sha256sum <fichier>` (Linux) ou `Get-FileHash <fichier>` (PowerShell).\n")

    w("## 3. Alertes classées par sévérité\n")
    if not ctx.alerts:
        w("Aucune alerte avec les seuils choisis.\n")
    for severity in sorted(Severity, reverse=True):
        group = [alert for alert in ctx.alerts if alert.severity is severity]
        if not group:
            continue
        w(f"### {severity.name} ({len(group)})\n")
        w("| Règle | IP source | Événements | Début | Fin | Description |")
        w("|---|---|---:|---|---|---|")
        for alert in group[:max_alerts]:
            w(f"| {alert.rule} | {alert.ip} | {alert.event_count} | {_fmt_dt(alert.start)} | "
              f"{_fmt_dt(alert.end)} | {md(alert.description)} |")
        if len(group) > max_alerts:
            hint = " (voir `alerts.json`)" if a.json else " (relancer avec `--json` pour la liste complète)"
            w(f"\n*… et {len(group) - max_alerts} autre(s) alerte(s) {severity.name}{hint}.*")
        w("")

    w("## 4. Analyse statistique\n")
    w(f"### 4.1 Top {len(s.top_ips)} des adresses IP (échecs d'authentification)\n")
    w("| Rang | IP | Échecs | Part des échecs |")
    w("|---:|---|---:|---:|")
    for rank, (ip, count) in enumerate(s.top_ips.items(), start=1):
        w(f"| {rank} | {ip} | {count} | {_pct(count, s.total_failures)} |")
    w("")
    _figure(out, ctx.charts, "top_ips", report_dir, "Top des IP par échecs")

    w("### 4.2 Répartition horaire des tentatives\n")
    busiest = s.hourly.idxmax() if s.hourly.sum() else None
    if busiest is not None:
        w(f"Heure la plus active : **{busiest:02d} h** ({s.hourly.max()} tentatives). "
          f"Heures sans aucune tentative : {int((s.hourly == 0).sum())} / 24.\n")
    w("| Heure | " + " | ".join(f"{h:02d}" for h in s.hourly.index) + " |")
    w("|---|" + "---:|" * len(s.hourly))
    w("| Tentatives | " + " | ".join(str(v) for v in s.hourly.values) + " |\n")
    _figure(out, ctx.charts, "hourly", report_dir, "Répartition horaire")

    w("### 4.3 Noms d'utilisateurs les plus ciblés\n")
    w("| Rang | Utilisateur | Échecs |")
    w("|---:|---|---:|")
    for rank, (user, count) in enumerate(s.top_users.items(), start=1):
        w(f"| {rank} | {md(user) if user.strip() else '*(vide)*'} | {count} |")
    w("")
    _figure(out, ctx.charts, "top_users", report_dir, "Utilisateurs ciblés")

    w("### 4.4 Proportion d'échecs sur utilisateurs invalides\n")
    w(f"**{_pct(s.invalid_user_failures, s.total_failures)}** des échecs "
      f"({s.invalid_user_failures} / {s.total_failures}) visent un compte qui n'existe pas sur le serveur : "
      "ces tentatives proviennent de dictionnaires génériques, pas d'un attaquant connaissant la cible.\n")

    w("### 4.5 Événements par type\n")
    w("| Type | Nombre |")
    w("|---|---:|")
    for event_type, count in s.events_by_type.items():
        w(f"| `{event_type}` | {count} |")
    w("")

    w("## 5. Recommandations de remédiation\n")
    w(_recommendations(ctx))

    w("## 6. Limites\n")
    w("Les choix de seuils, les faux positifs / négatifs possibles et les limites de l'outil sont "
      "discutés dans la note d'analyse critique (`NOTE_ANALYSE.md`).\n")
    w("---\n*Rapport généré automatiquement par `report.py`.*")
    return "\n".join(out) + "\n"


def _figure(out: list[str], charts: dict[str, Path], key: str, report_dir: Path, alt: str) -> None:
    if key in charts:
        out.append(f"![{alt}]({charts[key].relative_to(report_dir).as_posix()})\n")


def _recommendations(ctx: AnalysisContext) -> str:
    s, a = ctx.stats, ctx.args
    brute = [alert for alert in ctx.alerts if alert.rule == "brute_force"]
    brute_ips = {alert.ip for alert in brute}
    compromises = [alert for alert in ctx.alerts if alert.rule == "compromise"]
    worst = s.top_ips.index[0] if not s.top_ips.empty else None
    worst_count = int(s.top_ips.iloc[0]) if worst else 0

    return f"""\
### R1 — Imposer l'authentification par clé et désactiver les mots de passe

**Constat :** {s.total_failures} essais de mot de passe ont échoué, depuis {s.unique_ips} adresses IP \
distinctes. {_pct(s.invalid_user_failures, s.total_failures)} visent des comptes inexistants : le serveur \
subit un balayage par dictionnaire automatisé et permanent.{' **' + str(len(compromises)) + ' connexion(s) réussie(s) après une rafale d’échecs** laissent penser qu’un mot de passe a déjà été deviné.' if compromises else ''}

**Action :** dans `/etc/ssh/sshd_config`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, \
`PubkeyAuthentication yes`, après avoir déployé une clé (ed25519) pour chaque utilisateur légitime.

**Pourquoi :** une clé privée n'est pas devinable par force brute ; toutes les attaques observées ici \
deviennent inopérantes d'un coup, quels que soient les dictionnaires utilisés.

### R2 — Interdire la connexion directe de `root`

**Constat :** `root` est la cible de {ctx.root_failures} échecs ({_pct(ctx.root_failures, s.total_failures)} \
des échecs) : c'est le seul nom dont l'attaquant est certain qu'il existe, et il donne tous les droits.

**Action :** `PermitRootLogin no` ; l'administration passe par un compte nominatif puis `sudo`. \
Compléter par `AllowUsers` / `AllowGroups` pour n'accepter que les comptes prévus, ce qui rejette aussi \
les {s.invalid_user_failures} essais sur des noms inexistants avant toute vérification.

**Pourquoi :** l'attaquant doit alors deviner à la fois un nom valide *et* son secret, et chaque action \
d'administration est attribuable à une personne (traçabilité).

### R3 — Bloquer automatiquement les adresses répétitives (fail2ban)

**Constat :** {len(brute)} alertes de force brute concernent {len(brute_ips)} adresses IP qui totalisent \
{ctx.alerted_ip_failures} échecs, soit {_pct(ctx.alerted_ip_failures, s.total_failures)} du total. \
{f'La plus active, {worst}, a cumulé {worst_count} échecs à elle seule.' if worst else ''}

**Action :** installer fail2ban (jail `sshd`) avec `maxretry = {a.threshold}`, `findtime = {a.window}m` \
(les mêmes seuils que cette analyse), `bantime = 1h` et `bantime.increment = true` pour allonger le \
bannissement des récidivistes. Limiter aussi `MaxAuthTries 3` et `LoginGraceTime 30` dans sshd.

**Pourquoi :** une poignée d'IP produit l'essentiel du bruit ; les bannir après quelques essais \
réduit fortement la surface d'attaque, la charge du serveur et le volume de logs à analyser.
"""


def run_analysis(args: argparse.Namespace) -> AnalysisContext:
    analysed_at = datetime.now(timezone.utc)
    digest = sha256_file(args.logfile)

    parser = LogParser(year=args.year)
    entries = list(parser.parse(args.logfile))
    engine = build_default_engine(args.threshold, args.window, args.users)
    alerts = engine.run(entries)

    df = to_dataframe(entries)
    stats = compute_statistics(df, top=args.top)
    charts = plot_all(stats, args.output_dir / "figures")

    failures = df[df["is_failure"]]
    brute_ips = {alert.ip for alert in alerts if alert.rule == "brute_force"}
    return AnalysisContext(
        log_path=args.logfile,
        sha256=digest,
        analysed_at=analysed_at,
        args=args,
        parser_stats=parser.stats,
        stats=stats,
        alerts=alerts,
        charts=charts,
        root_failures=int(failures.loc[failures["user"] == "root", "count"].sum()),
        alerted_ip_failures=int(failures.loc[failures["ip"].isin(brute_ips), "count"].sum()),
    )


def export_json(ctx: AnalysisContext, path: Path) -> Path:
    payload = {
        "log_file": ctx.log_path.name,
        "sha256": ctx.sha256,
        "analysed_at": ctx.analysed_at.isoformat(timespec="seconds"),
        "parameters": {
            "threshold": ctx.args.threshold,
            "window_minutes": ctx.args.window,
            "distinct_users": ctx.args.users,
            "year": ctx.args.year,
        },
        "parser": ctx.parser_stats.as_dict(),
        "alerts": [alert.to_dict() for alert in ctx.alerts],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Détecte les attaques par force brute dans un log sshd et produit un rapport Markdown.",
    )
    add_detection_arguments(parser)
    parser.add_argument("--output-dir", "-o", type=output_directory, default=output_directory("output"),
                        help="répertoire de sortie (défaut : ./output)")
    parser.add_argument("--json", action="store_true", help="exporte aussi toutes les alertes dans alerts.json")
    parser.add_argument("--top", type=bounded_int(1, 100), default=10,
                        help="taille des classements (défaut 10)")
    parser.add_argument("--max-alerts", type=bounded_int(1, 10_000), default=25,
                        help="nombre maximal d'alertes listées par sévérité dans le rapport (défaut 25)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    args.output_dir.mkdir(parents=True, exist_ok=True)

    ctx = run_analysis(args)
    report_path = args.output_dir / "report.md"
    report_path.write_text(render_markdown(ctx, args.output_dir, args.max_alerts), encoding="utf-8")

    print(f"Lignes lues : {ctx.parser_stats.lines_read} | reconnues : {ctx.parser_stats.lines_recognized} "
          f"| ignorées : {ctx.parser_stats.lines_ignored}")
    print(f"SHA-256 : {ctx.sha256}")
    print(f"Alertes : {len(ctx.alerts)} " + str({sev.name: n for sev, n in Counter(a.severity for a in ctx.alerts).items()}))
    print(f"Rapport : {report_path}")
    if args.json:
        print(f"JSON    : {export_json(ctx, args.output_dir / 'alerts.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
