import argparse
from pathlib import Path

from detectors import DEFAULT_DISTINCT_USERS, DEFAULT_THRESHOLD, DEFAULT_WINDOW_MINUTES
from parsing import DEFAULT_YEAR

MAX_THRESHOLD = 100_000
MAX_WINDOW_MINUTES = 7 * 24 * 60


def bounded_int(minimum: int, maximum: int):

    def parse(text: str) -> int:
        try:
            value = int(text, 10)
        except ValueError:
            raise argparse.ArgumentTypeError(f"entier attendu, reçu {text!r}") from None
        if not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(f"doit être compris entre {minimum} et {maximum} (reçu {value})")
        return value

    parse.__name__ = "entier"
    return parse


def existing_file(text: str) -> Path:
    path = Path(text).expanduser()
    if not path.exists():
        raise argparse.ArgumentTypeError(f"fichier introuvable : {text}")
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"ce n'est pas un fichier régulier : {text}")
    try:
        with path.open("rb"):
            pass
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"fichier illisible : {text} ({exc.strerror})") from None
    return path.resolve()


def output_directory(text: str) -> Path:
    path = Path(text).expanduser()
    if path.exists() and not path.is_dir():
        raise argparse.ArgumentTypeError(f"existe déjà et n'est pas un répertoire : {text}")
    return path.resolve()


def add_detection_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "logfile",
        type=existing_file,
        help="fichier de log sshd à analyser")
    parser.add_argument(
        "--threshold",
        "-n",
        type=bounded_int(1, MAX_THRESHOLD),
        default=DEFAULT_THRESHOLD,
        help=f"N : nombre d'échecs depuis une même IP déclenchant une alerte de force brute "
             f"(défaut {DEFAULT_THRESHOLD}, comme maxretry de fail2ban)",
    )
    parser.add_argument(
        "--window", "-t",
        type=bounded_int(1, MAX_WINDOW_MINUTES),
        default=DEFAULT_WINDOW_MINUTES,
        help=f"T : largeur de la fenêtre glissante, en minutes (défaut {DEFAULT_WINDOW_MINUTES}, "
             f"comme findtime de fail2ban)",
    )
    parser.add_argument(
        "--users", "-k",
        type=bounded_int(2, MAX_THRESHOLD),
        default=DEFAULT_DISTINCT_USERS,
        help=f"K : nombre de noms d'utilisateurs distincts essayés par une IP signalant une "
             f"énumération (défaut {DEFAULT_DISTINCT_USERS})",
    )
    parser.add_argument(
        "--year",
        type=bounded_int(1970, 9998),
        default=DEFAULT_YEAR,
        help=f"année du premier événement, absente des logs syslog (défaut {DEFAULT_YEAR}) ; "
             f"elle est incrémentée automatiquement au passage décembre -> janvier",
    )
