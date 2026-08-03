# Processus fantômes — applet Cinnamon

Repère les applications de développement lancées puis oubliées : serveurs locaux
sans fenêtre, orphelins dont le parent est mort, gros consommateurs invisibles.
Affiche la mémoire réellement récupérable et permet de les arrêter en sécurité.

![Le compteur dans le panneau](docs/panneau.png)

## Le problème

Certaines applications n'offrent aucune commande d'arrêt et survivent à la fermeture
de leur interface. Sur la machine de développement ayant servi de référence :

| Processus | Constat | Coût |
|---|---|---|
| `aparte` (venv d'un projet) | orphelin, 46 h d'uptime, port 8765, aucune fenêtre | **1,2 Go de swap** |
| OpenDesign (2 instances node) | ports 40421 et 36333, aucune fenêtre, `ps` affiche `MainThread` | **~3 Go** |

Un moniteur classique ne les distingue pas : leur nom est illisible et ils ne
possèdent pas de fenêtre à laquelle les rattacher.

## Installation

```bash
./install.sh
```

Puis clic droit sur le panneau → **Applets** → **Processus fantômes** → **+**.
Si l'applet n'apparaît pas, rechargez Cinnamon avec `Alt+F2`, `r`, `Entrée`.

Prérequis : `python3-psutil` et `wmctrl` (l'installateur les vérifie).
Testé sur Linux Mint 22.3 / Cinnamon 6.6.

## Utilisation

Le compteur du panneau n'affiche que la mémoire des **fantômes confirmés** —
jamais celle de vos applications de bureau ni de vos services. Le menu détaille
quatre sections :

- **Serveurs locaux oubliés** — port ouvert, lancé depuis un projet, sans fenêtre
- **Orphelins** — parent mort, lancé depuis un projet
- **Gros consommateurs** — au-dessus du seuil, sans fenêtre : signalés comme *suspects*
- **Applications et services** — affichés avec leur coût, jamais comptés au total

Chaque ligne indique le port, le projet, le PID, l'âge, le swap et les raisons du
signalement. Deux boutons : arrêter, ou exclure définitivement.

## En ligne de commande

Le moteur s'utilise seul, sans l'applet :

```bash
ghost-processes@alexandre/ghostscan.py --explain   # lisible
ghost-processes@alexandre/ghostscan.py --json      # brut
```

## Comment un processus est classé

Trois règles **conjonctives** — toutes les conditions doivent être réunies. Un score
pondéré à seuil unique a été écarté : « port ouvert », « dossier de projet » et
« interpréteur de dev » décrivent souvent le même fait, et les additionner fabrique
une certitude qui n'existe pas.

Le discriminant central est **l'ancrage dans un projet** (`.git`, `package.json`,
`pyproject.toml`…). C'est ce qui sépare un serveur de développement oublié d'une
application installée : Aparté possède son propre lanceur `.desktop`, mais
l'instance qui traîne tourne depuis un dossier de projet.

Ne sont **jamais** listés : `cinnamon`, `Xorg`, `systemd`, les processus `crashpad`,
les services du bureau, et l'applet lui-même.

## Sécurité de l'arrêt

Chaque ligne porte un jeton d'identité incluant `create_time`. Sans lui, un serveur
redémarré avec la même commande dans le même dossier produirait un jeton identique
alors qu'il ne s'agit plus du processus observé.

Le jeton est **revalidé avant l'arrêt propre et avant l'arrêt forcé** : entre les
deux, le PID peut avoir été recyclé par un autre processus.

S'y ajoutent : restriction aux processus vous appartenant, liste de protection par
nom et par chemin, refus de tout ancêtre de la session Cinnamon, et arrêt forcé
derrière une confirmation distincte.

Vérifié en conditions réelles : un jeton falsifié est refusé, et `cinnamon` reste
refusé **même avec son jeton valide**.

## Réglages

Clic droit sur l'applet → **Configurer**. Intervalle d'analyse (60 s par défaut),
seuil « gros consommateur », âges minimaux, délai avant arrêt forcé.

Une analyse coûte environ 0,25 s. Le menu est de toute façon rafraîchi à chaque
ouverture, quel que soit l'intervalle.

## Exclusions

Le bouton « exclure » retient une signature **normalisée** : elle survit à un
changement de port aléatoire (OpenDesign tire 40421 puis 36333) tout en distinguant
deux processus différents d'un même projet. Elles vivent dans
`~/.config/ghost-processes/ignored.json` et se retirent avec :

```bash
ghostscan.py --ignore-list
ghostscan.py --ignore-remove <signature>
```

## Tests

```bash
python3 tests/test_ghostscan.py
```

27 tests sur fixtures simulées, couvrant les cas non reproductibles à la demande :
Slack et Telegram au systray, Syncthing, `cinnamon`, service systemd, build sans
port, dossier inaccessible, absence de `DISPLAY`.

## Limites connues

- Sans `wmctrl` ou sans `DISPLAY`, le signal « fenêtre » disparaît et **rien n'est
  confirmé** : l'applet devient volontairement prudent plutôt que bavard.
- La détection est une heuristique. Un processus atypique peut être manqué, et un
  cas limite signalé à tort — d'où les suspects, jamais comptés au total, et le
  bouton d'exclusion.
- Les seuils ont été calibrés sur un poste. Ils méritent un ajustement après
  quelques jours d'usage sur une machine différente.

## Licence

GPL-3.0 — voir [LICENSE](LICENSE). C'est la licence de Cinnamon lui-même et des
applets du dépôt officiel Spices.
