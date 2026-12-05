# Rapport d'analyse — tentatives d'intrusion SSH

- **Fichier analysé :** SSH\_25.log (225 216 octets)
- **Date de l'analyse :** 2026-12-05T19:41:10+00:00
- **Période couverte :** 2016-12-10 06:55:46 → 2016-12-10 11:04:45 (année de référence 2016, non présente dans le log)
- **Paramètres :** N = 5 échecs, T = 10 min, K = 5 utilisateurs distincts

## 1. Résumé chiffré

| Indicateur | Valeur |
|---|---:|
| Lignes lues | 2000 |
| Lignes reconnues (événements d'authentification) | 733 |
| Lignes ignorées (non pertinentes) | 1267 |
| Lignes mal formées (ignorées) | 0 |
| Échecs d'authentification par mot de passe | 528 |
| … dont sur des utilisateurs inexistants | 135 (25.6 %) |
| … dont sur le compte root | 378 (71.6 %) |
| Connexions réussies | 1 |
| Adresses IP distinctes | 27 |
| Noms d'utilisateurs distincts | 64 |
| **Alertes émises** | **16** |
| … CRITICAL | 0 |
| … HIGH | 4 |
| … MEDIUM | 12 |
| … LOW | 0 |
| … règle `brute_force` | 12 |
| … règle `user_enumeration` | 4 |

## 2. Intégrité des preuves

Empreinte calculée **avant** l'analyse, par lecture du fichier par blocs de 64 Kio (`hashlib`). Toute modification ultérieure du log sera détectable.

| Algorithme | Empreinte | Calculée le |
|---|---|---|
| SHA-256 | `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f` | 2026-12-05T19:41:10+00:00 |

Vérification : `sha256sum <fichier>` (Linux) ou `Get-FileHash <fichier>` (PowerShell).

## 3. Alertes classées par sévérité

### HIGH (4)

| Règle | IP source | Événements | Début | Fin | Description |
|---|---|---:|---|---|---|
| user_enumeration | 103.99.0.122 | 81 | 2016-12-10 09:11:20 | 2016-12-10 11:04:45 | 19 noms d'utilisateurs distincts essayés (ex. : 1234, Management, PlcmSpIp, admin, anonymous…) |
| brute_force | 187.141.143.180 | 80 | 2016-12-10 09:12:48 | 2016-12-10 09:20:02 | 80 échecs d'authentification (seuil 5 en 10 min) visant 28 compte(s) |
| user_enumeration | 187.141.143.180 | 109 | 2016-12-10 09:12:48 | 2016-12-10 09:20:02 | 28 noms d'utilisateurs distincts essayés (ex. : abc, bssh, butter, cyrus, deploy…) |
| brute_force | 183.62.140.253 | 286 | 2016-12-10 10:54:29 | 2016-12-10 11:04:43 | 286 échecs d'authentification (seuil 5 en 10 min) visant 10 compte(s) |

### MEDIUM (12)

| Règle | IP source | Événements | Début | Fin | Description |
|---|---|---:|---|---|---|
| brute_force | 5.36.59.76 | 6 | 2016-12-10 07:13:43 | 2016-12-10 07:13:56 | 6 échecs d'authentification (seuil 5 en 10 min) visant 1 compte(s) |
| brute_force | 112.95.230.3 | 26 | 2016-12-10 07:27:52 | 2016-12-10 07:28:51 | 26 échecs d'authentification (seuil 5 en 10 min) visant 3 compte(s) |
| brute_force | 123.235.32.19 | 7 | 2016-12-10 07:32:27 | 2016-12-10 07:34:23 | 7 échecs d'authentification (seuil 5 en 10 min) visant 1 compte(s) |
| user_enumeration | 5.188.10.180 | 29 | 2016-12-10 08:24:32 | 2016-12-10 08:26:24 | 7 noms d'utilisateurs distincts essayés (ex. :  0101, 0, 1234, admin, default…) |
| brute_force | 5.188.10.180 | 18 | 2016-12-10 08:24:35 | 2016-12-10 08:26:24 | 18 échecs d'authentification (seuil 5 en 10 min) visant 7 compte(s) |
| brute_force | 106.5.5.195 | 6 | 2016-12-10 08:39:49 | 2016-12-10 08:39:59 | 6 échecs d'authentification (seuil 5 en 10 min) visant 1 compte(s) |
| brute_force | 185.190.58.151 | 17 | 2016-12-10 09:07:58 | 2016-12-10 09:12:59 | 17 échecs d'authentification (seuil 5 en 10 min) visant 3 compte(s) |
| brute_force | 103.99.0.122 | 30 | 2016-12-10 09:11:21 | 2016-12-10 09:12:44 | 30 échecs d'authentification (seuil 5 en 10 min) visant 19 compte(s) |
| brute_force | 60.2.12.12 | 5 | 2016-12-10 10:04:54 | 2016-12-10 10:05:22 | 5 échecs d'authentification (seuil 5 en 10 min) visant 1 compte(s) |
| brute_force | 119.4.203.64 | 6 | 2016-12-10 10:14:01 | 2016-12-10 10:14:13 | 6 échecs d'authentification (seuil 5 en 10 min) visant 1 compte(s) |
| user_enumeration | 183.62.140.253 | 295 | 2016-12-10 10:54:27 | 2016-12-10 11:04:43 | 10 noms d'utilisateurs distincts essayés (ex. : 123, 123456, boot, dff, git…) |
| brute_force | 103.99.0.122 | 16 | 2016-12-10 11:03:39 | 2016-12-10 11:04:45 | 16 échecs d'authentification (seuil 5 en 10 min) visant 12 compte(s) |

## 4. Analyse statistique

### 4.1 Top 10 des adresses IP (échecs d'authentification)

| Rang | IP | Échecs | Part des échecs |
|---:|---|---:|---:|
| 1 | 183.62.140.253 | 286 | 54.2 % |
| 2 | 187.141.143.180 | 80 | 15.2 % |
| 3 | 103.99.0.122 | 46 | 8.7 % |
| 4 | 112.95.230.3 | 26 | 4.9 % |
| 5 | 5.188.10.180 | 18 | 3.4 % |
| 6 | 185.190.58.151 | 17 | 3.2 % |
| 7 | 123.235.32.19 | 7 | 1.3 % |
| 8 | 106.5.5.195 | 6 | 1.1 % |
| 9 | 119.4.203.64 | 6 | 1.1 % |
| 10 | 5.36.59.76 | 6 | 1.1 % |

![Top des IP par échecs](figures/top_ips.png)

### 4.2 Répartition horaire des tentatives

Heure la plus active : **10 h** (171 tentatives). Heures sans aucune tentative : 18 / 24.

| Heure | 00 | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 | 09 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tentatives | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 48 | 29 | 134 | 171 | 146 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

![Répartition horaire](figures/hourly.png)

### 4.3 Noms d'utilisateurs les plus ciblés

| Rang | Utilisateur | Échecs |
|---:|---|---:|
| 1 | root | 378 |
| 2 | admin | 44 |
| 3 | oracle | 6 |
| 4 | support | 6 |
| 5 | test | 5 |
| 6 | uucp | 5 |
| 7 | user | 4 |
| 8 | ftp | 3 |
| 9 | matlab | 3 |
| 10 | 1234 | 3 |

![Utilisateurs ciblés](figures/top_users.png)

### 4.4 Proportion d'échecs sur utilisateurs invalides

**25.6 %** des échecs (135 / 528) visent un compte qui n'existe pas sur le serveur : ces tentatives proviennent de dictionnaires génériques, pas d'un attaquant connaissant la cible.

### 4.5 Événements par type

| Type | Nombre |
|---|---:|
| `failed_password` | 393 |
| `failed_password_invalid_user` | 135 |
| `invalid_user` | 113 |
| `break_in_attempt` | 85 |
| `no_identification` | 10 |
| `failed_none` | 4 |
| `accepted_password` | 1 |

## 5. Recommandations de remédiation

### R1 — Imposer l'authentification par clé et désactiver les mots de passe

**Constat :** 528 essais de mot de passe ont échoué, depuis 27 adresses IP distinctes. 25.6 % visent des comptes inexistants : le serveur subit un balayage par dictionnaire automatisé et permanent.

**Action :** dans `/etc/ssh/sshd_config`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PubkeyAuthentication yes`, après avoir déployé une clé (ed25519) pour chaque utilisateur légitime.

**Pourquoi :** une clé privée n'est pas devinable par force brute ; toutes les attaques observées ici deviennent inopérantes d'un coup, quels que soient les dictionnaires utilisés.

### R2 — Interdire la connexion directe de `root`

**Constat :** `root` est la cible de 378 échecs (71.6 % des échecs) : c'est le seul nom dont l'attaquant est certain qu'il existe, et il donne tous les droits.

**Action :** `PermitRootLogin no` ; l'administration passe par un compte nominatif puis `sudo`. Compléter par `AllowUsers` / `AllowGroups` pour n'accepter que les comptes prévus, ce qui rejette aussi les 135 essais sur des noms inexistants avant toute vérification.

**Pourquoi :** l'attaquant doit alors deviner à la fois un nom valide *et* son secret, et chaque action d'administration est attribuable à une personne (traçabilité).

### R3 — Bloquer automatiquement les adresses répétitives (fail2ban)

**Constat :** 12 alertes de force brute concernent 11 adresses IP qui totalisent 503 échecs, soit 95.3 % du total. La plus active, 183.62.140.253, a cumulé 286 échecs à elle seule.

**Action :** installer fail2ban (jail `sshd`) avec `maxretry = 5`, `findtime = 10m` (les mêmes seuils que cette analyse), `bantime = 1h` et `bantime.increment = true` pour allonger le bannissement des récidivistes. Limiter aussi `MaxAuthTries 3` et `LoginGraceTime 30` dans sshd.

**Pourquoi :** une poignée d'IP produit l'essentiel du bruit ; les bannir après quelques essais réduit fortement la surface d'attaque, la charge du serveur et le volume de logs à analyser.

## 6. Limites

Les choix de seuils, les faux positifs / négatifs possibles et les limites de l'outil sont discutés dans la note d'analyse critique (`NOTE_ANALYSE.md`).

---
*Rapport généré automatiquement par `report.py`.*
