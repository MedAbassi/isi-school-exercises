# Mini projet — Détection d'attaques par force brute dans des logs SSH

Mini projet pour le cours de Programmation Python Avancée (sujet : `Mini Projet PDF/MiniProjPythonSSII.pdf`).

Cet outil défensif analyse un journal `sshd` (jeu de données Loghub), détecte la force brute, l'énumération de comptes et les compromissions probables, puis génère un rapport Markdown avec statistiques, graphiques, empreinte SHA-256 et recommandations.

## Installation

Python ≥ 3.11.

```bash
pip install -r requirements.txt
```

## Utilisation

```bash
# Rapport complet (+ export JSON des alertes) dans ./output
python report.py data/SSH_25.log --json

# Seuils personnalisés : N échecs en T minutes, K noms distincts
python report.py data/SSH_25.log --threshold 10 --window 5 --users 8 -o output_strict

# Bonus : suivi continu d'un fichier qui grossit (tail -f), Ctrl+C pour arrêter
python monitor.py /var/log/auth.log
python monitor.py data/SSH_25.log --from-start --json   # rejoue un fichier existant
```

| Option | Défaut | Rôle |
|---|---|---|
| `logfile` | (obligatoire) | log sshd à analyser |
| `--threshold`, `-n` | 5 | N : échecs depuis une IP qui déclenchent l'alerte de force brute (et de compromission) |
| `--window`, `-t` | 10 | T : largeur de la fenêtre glissante, en minutes |
| `--users`, `-k` | 5 | K : noms d'utilisateurs distincts essayés par une IP qui signalent une énumération |
| `--year` | 2016 | année du premier événement (absente des logs syslog) |
| `--output-dir`, `-o` | `./output` | dossier du rapport |
| `--json` | — | exporte aussi `alerts.json` |
| `--top` / `--max-alerts` | 10 / 25 | taille des classements / alertes listées par sévérité |

Les valeurs N = 5 et T = 10 min reprennent les réglages par défaut de fail2ban (`maxretry`, `findtime`). Leur choix est discuté dans [NOTE_ANALYSE.md](NOTE_ANALYSE.md).

## Tests et audit

```bash
python -m pytest                                    # 80 tests
python -m bandit -c bandit.yaml -r . -x ./output    # audit de sécurité (voir audit/BANDIT.md)
```

## Structure

| Fichier | Étape | Contenu |
|---|---|---|
| `models.py` | 1 | `EventType` (Enum), `LogEntry` (dataclass immuable, `slots`) |
| `parsing.py` | 1 | `LogParser` : lecture en flux (générateur + `pathlib`), regex, compteurs, `follow()` (tail -f) |
| `alerts.py` | 2 | `Severity` (LOW → CRITICAL), `Alert` |
| `detectors.py` | 2 | `Detector` (ABC), `BruteForceDetector`, `UserEnumerationDetector`, `CompromiseDetector`, `DetectionEngine` |
| `cli.py` | 2–3 | options `argparse` et validation des entrées |
| `analysis.py` | 3 | statistiques pandas et graphiques matplotlib |
| `report.py` | 3 | point d'entrée : SHA-256, pipeline, rapport Markdown, export JSON |
| `monitor.py` | bonus | surveillance continue |
| `tests/` | 1–3 | tests pytest |
| `audit/` | 3 | rapports bandit et justification des alertes |
| `output/` | 3 | rapport généré sur l'échantillon (`report.md`, `alerts.json`, `figures/`) |
| `NOTE_ANALYSE.md` | 3 | note d'analyse critique |

## Choix de conception

**Année absente des logs.** Le parseur part de `--year` (2016 par défaut, fixe pour que les résultats soient reproductibles ; année bissextile pour accepter le 29 février). Il ajoute un an chaque fois que le mois recule (décembre → janvier) : le jeu Loghub complet chevauche le Nouvel An.

**Types d'événements** (`EventType`) :

| Type | Ligne sshd | Pourquoi |
|---|---|---|
| `FAILED_PASSWORD` | `Failed password for root from …` | imposé : échec sur un compte existant |
| `FAILED_PASSWORD_INVALID_USER` | `Failed password for invalid user X from …` | imposé : échec sur un compte inexistant |
| `ACCEPTED_PASSWORD` | `Accepted password for X from …` | imposé : connexion réussie |
| `INVALID_USER` | `Invalid user X from IP` | trace d'énumération, même si le client abandonne avant d'envoyer un mot de passe |
| `FAILED_NONE` | `Failed none for invalid user X …` | sonde de scanner sur les méthodes d'authentification |
| `BREAK_IN_ATTEMPT` | `reverse mapping … POSSIBLE BREAK-IN ATTEMPT!` | DNS inverse incohérent, signal faible de reconnaissance |
| `NO_IDENTIFICATION` | `Did not receive identification string from IP` | balayage de ports (connexion TCP sans dialogue SSH) |

Les lignes syslog `message repeated N times: [ Failed password … ]` donnent **un** événement de poids `count = N`. Sans cela, l'échantillon perdrait des échecs.

**Lignes ignorées.** Les lignes sans rapport avec l'authentification (PAM, déconnexions…) et les lignes mal formées (en-tête absent, date impossible, IP invalide) ne lèvent pas d'exception. Elles sont comptées dans `parser.stats` (`lines_read = lines_recognized + lines_ignored`, dont `lines_malformed`).

**Fenêtre glissante en O(n).** Pour chaque IP, une `collections.deque` contient les échecs des T dernières minutes, avec leur somme courante. Chaque événement y entre et en sort une seule fois. Un test vérifie le passage à 200 000 événements.

**Une alerte par campagne.** Une fois le seuil atteint, les échecs suivants de la même IP, espacés de moins de T, prolongent l'alerte existante au lieu d'en créer une nouvelle.

**Sévérités.** Force brute : MEDIUM, HIGH à partir de 10 × N échecs. Énumération : MEDIUM, HIGH à partir de 3 × K noms. Compromission : toujours CRITICAL.

## Bonus réalisés

- Export JSON des alertes (`--json`).
- Suivi continu d'un fichier en croissance (`monitor.py`, gère aussi la rotation du fichier).
- Non réalisés : géolocalisation GeoLite2 (demande une base MaxMind téléchargée avec un compte) et détecteur IsolationForest.
