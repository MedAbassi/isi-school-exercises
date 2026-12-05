# Note d'analyse critique

*Mini-projet : détection d'attaques par force brute dans des logs SSH.*
Les chiffres cités viennent de l'échantillon Loghub `data/SSH_25.log` (2 000 lignes, environ 4 h le 10 décembre).

## 1. Choix des seuils

| Paramètre | Défaut | Justification |
|---|---|---|
| N (`--threshold`) | 5 échecs | Valeur `maxretry` par défaut de fail2ban. Un humain qui se trompe de mot de passe en fait rarement plus de 2 ou 3 d'affilée. |
| T (`--window`) | 10 min | Valeur `findtime` par défaut de fail2ban. Assez large pour couvrir un robot lent, assez court pour ne pas additionner des erreurs humaines espacées dans la journée. |
| K (`--users`) | 5 noms distincts | Un poste légitime utilise 1 ou 2 comptes. Au-delà de 5 noms différents, on est presque sûrement face à un dictionnaire (`admin`, `test`, `oracle`, `ftp`…). |

**Sensibilité mesurée sur l'échantillon** (nombre d'IP signalées pour force brute) :

| N / T | 1 min | 10 min | 60 min |
|---|---|---|---|
| N = 3 | — | 13 | — |
| N = 5 | 11 | **11** | 11 |
| N = 10 | — | 6 | — |
| N = 20 | — | 4 | — |

T ne change presque rien : les robots observés envoient leurs essais en rafales de quelques secondes. Le résultat dépend surtout de N. Sur les 23 IP qui ont des échecs, 11 en totalisent moins de 5 : ce sont des sondes ponctuelles, qu'il est raisonnable de ne pas signaler une par une. À l'inverse, N = 20 laisserait passer des attaques réelles. Pour K, descendre à 3 fait passer les alertes d'énumération de 4 à 9 ; monter à 10 les fait tomber à 3.

## 2. Faux positifs possibles

- **NAT / proxy d'entreprise.** Plusieurs salariés derrière la même IP publique additionnent leurs erreurs de frappe et leurs noms différents. Avec N = 5 et K = 5, quinze personnes qui se connectent en même temps un lundi matin peuvent déclencher la force brute et l'énumération. Parade : liste blanche des IP connues, ou seuils par sous-réseau.
- **Scripts et outils d'administration mal configurés.** Un Ansible ou un cron avec une clé expirée échoue en boucle : techniquement « force brute », mais sans intention malveillante.
- **Utilisateur qui se trompe puis réussit.** Le détecteur de compromission signale toute réussite précédée de N échecs en T minutes. Un administrateur distrait qui rate 5 fois son mot de passe génère une alerte CRITICAL. C'est voulu (mieux vaut vérifier), mais c'est du bruit.
- **Double comptage dans l'énumération.** sshd écrit à la fois « Invalid user X » et « Failed password for invalid user X » pour un même essai : le *nombre d'événements* d'une alerte d'énumération est donc surestimé (environ ×2). Le nombre de **noms distincts**, qui sert au déclenchement, n'est pas affecté.

## 3. Faux négatifs possibles

- **Attaque lente (« low and slow »).** 4 essais toutes les 10 minutes ne déclenchent jamais la règle N = 5 / T = 10, mais font quand même 576 essais par jour. L'énumération (comptée sur toute la période) en rattrape une partie seulement si les noms varient.
- **Attaque distribuée.** Un botnet où chaque IP ne fait que 1 ou 2 essais passe sous tous les seuils par IP. C'est exactement ce que montrent les 11 IP à moins de 5 échecs de l'échantillon. Seule une agrégation par compte ciblé ou par sous-réseau le verrait.
- **Compromission différée.** Si l'attaquant trouve le mot de passe puis se reconnecte plus de T minutes après, la réussite n'est plus corrélée aux échecs. De même, un succès depuis une *autre* IP que celle des échecs n'est pas vu.
- **Événements non couverts.** L'authentification par clé, `keyboard-interactive` en échec ou les messages PAM seuls (sans ligne « Failed password ») ne sont pas comptés comme échecs. Les lignes « Disconnecting: Too many authentication failures » ne contiennent pas d'IP et sont ignorées.

## 4. Limites de l'outil

- **Année et fuseau horaire.** syslog n'indique ni l'année ni le fuseau. L'année est une hypothèse (`--year`, 2016 par défaut, incrémentée au passage décembre → janvier) ; l'heure est celle du serveur, supposée locale. La répartition horaire n'est donc pas comparable d'un serveur à l'autre sans normalisation.
- **Ordre des lignes.** Les fenêtres glissantes supposent un ordre chronologique. Le moteur trie les événements, mais un log assemblé depuis plusieurs serveurs aux horloges décalées fausserait les fenêtres.
- **Mémoire.** La lecture se fait en flux (générateur), mais le moteur garde en mémoire les événements *pertinents* pour les faire passer dans plusieurs détecteurs (environ un tiers des lignes ici). C'est acceptable pour le jeu complet (~650 000 lignes) ; au-delà, il faudrait utiliser le mode flux (`monitor.py`) sur tout le pipeline.
- **Preuve.** L'empreinte SHA-256 prouve que le fichier n'a pas changé *depuis l'analyse*, pas qu'il était intact avant. Une vraie chaîne de preuve demande un horodatage externe et une copie en lecture seule.
- **Contenu hostile.** Les noms d'utilisateurs sont fournis par l'attaquant. Ils sont échappés dans le rapport Markdown, mais un autre outil qui consommerait `alerts.json` doit faire de même.

## 5. Pistes d'amélioration

1. **Agrégation par compte et par sous-réseau (/24).** Elle détecterait les attaques distribuées que l'analyse par IP rate.
2. **Seuils adaptatifs.** Calculer une base « normale » par heure et par IP, puis signaler les écarts. Le bonus IsolationForest de scikit-learn va dans ce sens.
3. **Listes blanches et renseignement sur les menaces.** Exclure les IP internes connues ; enrichir les alertes avec la géolocalisation (GeoLite2 hors ligne) et la réputation des IP.
4. **Corrélation de session par PID.** Le PID sshd relie les lignes d'une même connexion (break-in, invalid user, échec, déconnexion). En s'en servant, on compterait des tentatives et non des lignes, ce qui supprime le double comptage.
5. **Réponse active.** Brancher `monitor.py` sur un pare-feu (comme fail2ban) pour bannir automatiquement, avec une liste blanche obligatoire pour ne pas s'enfermer dehors.
