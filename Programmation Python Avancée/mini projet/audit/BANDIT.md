# Audit de sécurité du code avec bandit

Commande (depuis le dossier du projet) :

```bash
python -m bandit -c bandit.yaml -r . -x ./output -f txt -o audit/bandit_report.txt
```

| Fichier | Contenu |
|---|---|
| `bandit_initial.txt` | Premier passage, sans configuration : 112 alertes, toutes de sévérité **Low**. |
| `bandit_report.txt` | Passage final : **aucune alerte** (3 exclusions ciblées, justifiées ci-dessous). |

## Alertes initiales et traitement

| Règle | Nb | Où | Décision | Justification |
|---|---:|---|---|---|
| B105 `hardcoded_password_string` | 3 | `models.py`, valeurs de `EventType` (`"failed_password"`, `"failed_password_invalid_user"`, `"accepted_password"`) | **Faux positif, justifié** par `# nosec B105` sur chaque ligne | bandit signale toute chaîne affectée à un nom contenant « password ». Ce sont des noms de types d'événements, pas des secrets. L'exclusion est limitée à la règle B105 et à ces trois lignes. |
| B101 `assert_used` | 109 | `tests/*.py` | **Justifié**, exclu pour `tests/` seulement dans `bandit.yaml` | Dans pytest, `assert` *est* le mécanisme de vérification. Le risque signalé (assertions supprimées par `python -O`) ne concerne pas les tests. La règle reste active pour tout le code applicatif, qui n'utilise aucun `assert`. |

## Bonnes pratiques vérifiées

- Pas de `eval`, `exec`, `pickle`, ni de `subprocess` (avec ou sans `shell=True`).
- Pas de secret ni de chemin absolu en dur. Le fichier de log est un argument obligatoire et le répertoire de sortie est relatif par défaut (`./output`).
- Toutes les entrées de la ligne de commande sont validées (`cli.py`) : entiers bornés, fichier existant, régulier et lisible, répertoire de sortie qui n'est pas un fichier.
- Les données venant du log (noms d'utilisateurs choisis par l'attaquant) sont échappées avant d'être écrites dans le rapport Markdown (`report.md()`), ce qui empêche l'injection HTML ou de tableau.
- Les fichiers sont lus avec `errors="replace"` : un octet invalide dans le log ne fait pas planter l'analyse.
- `matplotlib` utilise le backend `Agg` (aucune interface graphique). Aucun accès réseau.
