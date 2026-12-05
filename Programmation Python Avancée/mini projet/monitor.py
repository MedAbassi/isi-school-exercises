from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable, Sequence

from alerts import Alert
from cli import add_detection_arguments, bounded_int
from detectors import build_default_engine
from parsing import LogParser


def format_alert(alert: Alert, as_json: bool) -> str:
    if as_json:
        return json.dumps(alert.to_dict(), ensure_ascii=False)
    return (f"[{alert.severity.name:<8}] {alert.end:%Y-%m-%d %H:%M:%S} {alert.rule:<16} "
            f"{alert.ip:<15} {alert.description}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Surveille un log sshd en continu et affiche les alertes.")
    add_detection_arguments(parser)
    parser.add_argument("--poll", type=bounded_int(1, 60), default=1,
                        help="intervalle de scrutation du fichier, en secondes (défaut 1)")
    parser.add_argument("--from-start", action="store_true",
                        help="lit d'abord le contenu existant au lieu de partir de la fin du fichier")
    parser.add_argument("--json", action="store_true", help="une alerte JSON par ligne (JSON Lines)")
    return parser


def main(argv: Sequence[str] | None = None, should_stop: Callable[[], bool] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    parser = LogParser(year=args.year)
    engine = build_default_engine(args.threshold, args.window, args.users)
    raised: Counter[str] = Counter()

    print(f"Surveillance de {args.logfile.name} (N={args.threshold}, T={args.window} min, "
          f"K={args.users}) — Ctrl+C pour arrêter", file=sys.stderr)
    try:
        for entry in parser.follow(args.logfile, args.poll, args.from_start, should_stop):
            for alert in engine.feed(entry):
                raised[alert.severity.name] += 1
                print(format_alert(alert, args.json), flush=True)
    except KeyboardInterrupt:
        pass
    print(f"Arrêt. Lignes lues : {parser.stats.lines_read}, reconnues : {parser.stats.lines_recognized}, "
          f"alertes : {dict(raised)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
