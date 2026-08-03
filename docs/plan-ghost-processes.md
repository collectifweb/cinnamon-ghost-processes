# Plan : Applet Cinnamon « Processus fantômes »

## Contexte

Sur des postes Linux Mint, des applications de développement lancées puis oubliées continuent de
tourner sans fenêtre et sans commande d'arrêt documentée. Elles consomment RAM et swap sans que
l'utilisateur puisse les identifier depuis un moniteur classique, notamment parce que `ps` leur
donne parfois un nom illisible (`MainThread` pour une application Node).

Cas mesurés sur la machine de référence (15 Go RAM, 11 Go utilisés, 6,8 Go de swap sur 8) :

| Process | Preuves | Coût |
|---|---|---|
| `aparte` (`~/Apps-coding/Murmur/.venv`) | orphelin (PPID=1), ~46 h d'uptime, port 8765, aucune fenêtre | RSS 156 Mo, **swap 1096 Mo** |
| OpenDesign ×2 (`~/open-design`, node) | ports 40421 et 36333, aucune fenêtre, nommés `MainThread` | RSS 2947 + 187 Mo |

L'objectif est un applet de panneau Cinnamon affichant la mémoire réellement récupérable, listant
ces processus avec leur port et leur coût, et permettant de les arrêter d'un clic en sécurité.

Un prototype de filtre naïf « processus utilisateur sans fenêtre » a été écrit et exécuté avant
conception. Il s'est révélé **dangereux et faux** : il remontait `cinnamon` lui-même (le tuer
détruit la session), Slack et Telegram simplement minimisés au systray, Syncthing voulu au
démarrage, et annonçait « 6,5 Go récupérables » pour un réel d'environ 4,3 Go. Deux signaux ont
été écartés à la mesure : « absence de fenêtre » seul (une app au systray n'a pas de fenêtre
`wmctrl`) et la détection de connexion X11 par descripteurs de fichiers (retourne faux pour tous
les process testés, y compris `cinnamon`).

## Approche

### Architecture : applet GJS pour l'UI, helper Python pour la logique

Un applet GJS s'exécute **dans le processus Cinnamon** : toute I/O lourde synchrone fige le bureau.
Le scan et le kill sont donc délégués à `ghostscan.py`, invoqué en asynchrone via
`Gio.Subprocess.communicate_utf8_async` **avec un tableau `argv`** (jamais une chaîne shell), et
retournant du JSON. `psutil` 5.9.8 est déjà présent en système — aucune dépendance à installer.

```
ghost-processes@alexandre/
├── metadata.json          # cinnamon-version 6.0 → 6.6
├── applet.js              # UI : badge, menu, timer, actions
├── ghostscan.py           # scan, classification, kill
├── settings-schema.json   # seuils, cadence, ignorés persistants
└── icons/
install.sh                 # déploiement vers ~/.local/share/cinnamon/applets/
```

### Détection : trois règles conjonctives explicites

Un score pondéré à seuil unique a été écarté : les signaux « port TCP », « cwd projet » et
« interpréteur venv/nvm » sont fortement corrélés — ils décrivent le même fait — et les additionner
fabrique une certitude statistique qui n'existe pas. Le score subsiste **uniquement pour trier et
expliquer**, jamais pour décider.

1. **Serveur de dev oublié** — port en écoute (en distinguant loopback, `0.0.0.0` et ports connus
   d'applications) + `cwd` sous une racine de projet + interpréteur ou outil de dev + aucune fenêtre
   dans tout l'arbre d'ancêtres + âge minimal.
2. **Orphelin de projet** — `PPID == 1` + `cwd` sous une racine de projet + commande de dev
   identifiable + aucune fenêtre + âge élevé.
3. **Glouton** — `USS + swap` au-dessus d'un seuil + aucune fenêtre + pas d'ancrage desktop/session.
   Classé **« suspect »**, pas « confirmé ».

**Remontée d'arbre obligatoire** : un processus est visible si lui *ou un de ses ancêtres* possède
une fenêtre. Sans cela, chaque onglet Brave et chaque processus enfant de VS Code serait signalé
(`wmctrl -lp` ne remonte que les PID top-level).

Les applications `.desktop` et les services `systemd --user` ne sont pas exemptés — un service mal
configuré peut être précisément le problème — mais ils sont affichés dans une **section dédiée avec
kill encadré**, et ne sont **jamais comptés dans le badge**.

### Ordre de scan (contrainte de performance)

Mesures sur la machine hôte, 210 processus utilisateur :

| Primitive | Coût |
|---|---|
| `memory_full_info()` (smaps_rollup) sur tous | **389 ms** (1,87 ms/process) |
| `memory_info()` (statm, RSS) sur tous | **3,5 ms** |
| `VmSwap` via `/proc/PID/status` sur tous | **6,8 ms** |
| `process_iter` | 67 ms · `net_connections` 40 ms · `wmctrl` 4 ms |

L'ordre suivant est **impératif** — il évite à la fois le coût de `smaps_rollup` généralisé et une
circularité (la règle « glouton » dépend de `USS + swap`, qui ne peut donc pas être calculé après
elle) :

1. **Passe légère, tous les processus** : fenêtres + arbre, `uid`, âge, ports, `cwd`/`exe`/`cmdline`
   quand lisibles, `RSS` via `memory_info()`, `VmSwap` via `/proc/PID/status`.
2. **Garde-fous non mémoire** : blacklist nom et chemin, UID courant, ancêtres de Cinnamon et du
   helper, liste d'ignorés.
3. **Pré-filtrage** : règles serveur et orphelin (sans coût mémoire) + pré-filtre glouton sur
   `RSS + VmSwap`, **à 50 % du seuil d'affichage configuré** (la marge doit suivre le seuil : seuil
   200 Mo → pré-filtre 100 Mo).
4. **`memory_full_info()` sur les seules lignes retenues.**
5. **Classification finale et badge sur `USS + swap`**, jamais RSS, groupés par projet.

Budget attendu : **~148 ms** par scan.

Justification du pré-filtre `RSS + VmSwap` plutôt que `RSS` seul : un pré-filtre RSS à 200 Mo
**raterait `aparte`** (RSS 156 Mo) alors que `RSS + VmSwap` l'attrape (1252 Mo) — soit le cas
d'usage principal. La borne `RSS + VmSwap ≥ USS + swap` est vraie par construction mais connaît
2 violations sur 207 processus dues à la non-atomicité des deux lectures ; la marge de 50 % les absorbe.

### Cadence

Scan à l'ouverture du menu, rescan immédiat après un kill ou un ignore, et scan de fond à **60 s**
par défaut (réglable 30–300 s). Un timer à 10 s représenterait ~3 % d'un cœur en permanence — un
outil de monitoring qui pèse sur ce qu'il mesure. Le badge affiche le dernier résultat connu avec
son âge lorsqu'il dépasse la période.

Garanties : **pas de scans concurrents**, timeout du helper, et **séquencement** pour qu'un
résultat obsolète ne remplace jamais un résultat plus récent.

### Sécurité du kill

**Token de kill éphémère et strict** : `pid + create_time + uid + exe + cwd + cmdline + ppid/pgid/sid`.
`create_time` est indispensable : sans lui, un serveur redémarré avec la même commande dans le même
dossier produit une signature identique alors que ce n'est plus le processus observé.

Le token est **revalidé avant SIGTERM et avant SIGKILL**. Sans la seconde revalidation, le scénario
suivant tue un innocent : SIGTERM réussit → le PID est recyclé → l'utilisateur clique « forcer ».

Protections cumulées : kill restreint à l'UID courant · blacklist par nom **et par chemin
d'exécutable** (`cinnamon`, `cinnamon-session`, `Xorg`, `systemd`, `csd-*`, `nemo-desktop`,
`dbus-daemon`, `pulseaudio`, `pipewire`, `gvfsd*`, `at-spi*`, `ibus*`, `dconf`, `*crashpad*`) ·
refus de tout ancêtre de Cinnamon et du helper · prudence sur les leaders de session et de groupe ·
SIGKILL derrière une confirmation séparée · affichage du PID, de la cmdline, du cwd et des raisons
avant toute action.

Séquence : SIGTERM → `wait_procs(timeout=3)` → si vivant, bouton « forcer » distinct qui revalide
tout et indique que l'arrêt propre a échoué.

### Ignorés persistants

Deux signatures distinctes, car elles remplissent des fonctions contradictoires :

- **Kill** : éphémère et stricte (avec `create_time`), volontairement instable entre lancements.
- **Ignore** : normalisée et persistante — racine de projet + famille d'exécutable + commande
  signifiante, **arguments volatils retirés** (ports aléatoires, tokens, chemins de cache).

Trois portées proposées dans l'UI : **ignorer cette fois / cette commande / ce projet**.
Stockage dans `settings-schema.json` (type `generic`), **jamais indexé par PID**.

### Robustesse et UI

Noms lisibles : si le nom est générique (`MainThread`, `node`, `python3*`), le remplacer par
`basename(cwd)` + interpréteur → `open-design (node) · port 40421`. Groupement par projet :
OpenDesign correspond à 2 PID mais une seule unité fonctionnelle ; le détail des PID reste visible
avant kill.

Échec de `wmctrl` ou `DISPLAY` indisponible → **mode conservateur** (ne rien confirmer), jamais
l'inverse. États explicites : scan en cours, résultat obsolète, helper indisponible, `psutil`
absent, permissions insuffisantes, kill refusé par revalidation, SIGTERM envoyé mais processus vivant.

Cycle de vie : retirer le timer dans `on_applet_removed_from_panel`, ignorer les callbacks après
suppression, ne pas empiler les timers au rechargement de Cinnamon, tuer le subprocess helper en
cas de dépassement de timeout.

## Étapes d'implémentation

1. `ghostscan.py` — passe légère, garde-fous, pré-filtrage, règles conjonctives, classification,
   sortie JSON. Modes `--json`, `--explain`, `--kill`.
2. Tests unitaires sur fixtures simulées : Slack systray, Telegram systray, Syncthing, Cinnamon,
   node en projet, venv orphelin, service systemd user, build sans port, `cwd` inaccessible.
3. `applet.js` — badge `USS + swap` des confirmés, sections repliables, timer, appels asynchrones.
4. Kill sécurisé (double revalidation) et ignorés persistants à trois portées.
5. `install.sh`, `README.md`, `tasks/todo.md`, `tasks/lessons.md`.

Commits par chemins explicites à chaque étape franchie, sans `git add -A` (sessions concurrentes
sur la machine).

## Points de vigilance

- La règle « glouton » dépend de `USS + swap` : ne jamais la placer après le calcul d'USS.
- La marge du pré-filtre doit **suivre** le seuil configurable, pas être une constante.
- `metadata.json` doit déclarer `cinnamon-version` jusqu'à 6.6 (l'applet de référence déclare 6.2
  et fonctionne, mais autant éviter l'avertissement).
- Ne pas dupliquer les jauges CPU/RAM/SWAP : `combined-monitor@danipin` les affiche déjà.
- Tester le kill sur un `sleep 999` jetable, jamais sur `aparte` tant que le chemin n'est pas prouvé.

## Décisions explicitement écartées

- **Score pondéré à seuil unique (6)** — signaux corrélés, fausse certitude, et la catégorie
  « glouton » y était mathématiquement inatteignable faute de signal mémoire.
- **GJS pur sans helper** — complexité accrue dans le processus le plus sensible du bureau.
- **Timer à 10 s** — ~3 % d'un cœur en permanence pour un scan à 295 ms.
- **RSS comme mesure de « mémoire récupérable »** — surestime par double comptage des pages
  partagées (mesuré : 3135 Mo de RSS cumulé contre 3034 Mo d'USS sur OpenDesign).
- **Démon systemd tuant automatiquement** — trop ambigu, l'humain doit rester dans la boucle.
- **Application GTK fenêtrée séparée** — un applet de panneau est demandé.
- **`ss`/`lsof` en sous-processus** — `psutil.net_connections()` suffit et fonctionne sans root.
