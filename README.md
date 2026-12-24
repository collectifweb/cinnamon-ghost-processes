# Processus fantômes — applet Cinnamon

Repère les applications de développement lancées puis oubliées : serveurs locaux
sans fenêtre, orphelins dont le parent est mort, gros consommateurs invisibles,
conteneurs Docker dont plus personne ne se sert. Affiche la mémoire réellement
récupérable et permet de les arrêter en sécurité.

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
jamais celle de vos applications de bureau ni de vos services. L'icône, un fantôme
recoloré par le thème, dit l'état d'un coup d'œil : en contour quand il n'y a rien à
signaler, pleine quand des fantômes sont confirmés, marquée d'un « ! » quand l'analyse
a échoué.

Le menu s'ouvre sur un résumé (mémoire récupérable, heure de l'analyse), puis trois
groupes :

- **Fantômes confirmés**, ouvert d'office : les seuls qui comptent au total. Un
  serveur local oublié (port ouvert, lancé depuis un projet, sans fenêtre), un
  orphelin (parent mort, lancé depuis un projet), un conteneur Docker inutilisé depuis
  assez longtemps.
- **À surveiller** : les mêmes catégories quand une condition manque (trop récent,
  connexion en cours, mesure indisponible), et les gros consommateurs sans fenêtre.
- **Applications, services et sessions** : affichés avec leur coût, jamais comptés.
  Un service `systemd --user` n'a pas de bouton d'arrêt : il est lancé exprès, et
  systemd le relancerait. Les sessions Claude ou Codex apparaissent sous leur nom
  (`--name`, `--remote-control`) ; arrêter une session coupe une conversation. Leur
  mémoire est estimée (marquée « ≈ ») : la mesurer exactement coûterait 90 ms pour
  16 sessions.

Chaque ligne dit ce qu'elle est en mots (« serveur local · port 5181 · lancé il y a
32 h · dans tmux »), puis pourquoi elle est signalée. La bulle d'aide du texte donne le
détail : commande résumée, date de démarrage, PID, origine lue dans le cgroup. Un trait
de couleur à gauche marque les confirmés.

Deux boutons par ligne : arrêter, ou ne plus signaler. Un confirmé s'arrête d'un clic ;
tout le reste demande un second clic sur « Arrêter ? ». **Sélectionner plusieurs…**
ajoute une case aux lignes arrêtables, confirmés déjà cochés, sessions à cocher à la
main, services jamais ; « Arrêter la sélection (N · taille) » envoie le tout en une
demande. Le menu reste ouvert après une action : la ligne passe « arrêt en cours… »,
puis une notification dit ce qui a été arrêté, refusé ou a résisté. Un processus qui
résiste à l'arrêt propre fait apparaître « Forcer l'arrêt » en tête du menu.

Les processus semblables se regroupent sur une ligne (deux réglages) :

- **par lancement d'application** : les processus d'un même lancement (même scope
  `app-*.scope`) forment une ligne, arrêtable d'un coup. Deux `python3` lancés dans
  deux volets tmux ne sont jamais réunis ;
- **par nom** : les programmes listés dans « Toujours regrouper ces programmes »
  (`claude, codex` par défaut). Pour l'affichage seulement : chaque processus reste
  arrêtable seul, jamais tous d'un coup.

Un groupe se déplie (flèche devant son nom) et le reste d'une analyse à l'autre. Les
membres d'un groupe d'application sont montrés sans bouton : leur unité d'arrêt est
le groupe. Ceux d'un groupe par nom ont chacun le leur.

Un groupe n'est confirmé que si chacun de ses membres l'est. Aucune ligne n'affiche la
commande brute : le moteur n'en garde qu'un résumé fait de ce qu'il reconnaît
(programme, script, sous-commande comme `npm run dev`), sans valeur d'option, URL ni
consigne d'agent.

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

## Comment un conteneur est classé

Un conteneur tourne sous root ou sous un compte de service, et n'a jamais de
fenêtre. Les signaux qui servent aux processus ne disent donc rien de lui, et le
scan des processus ne le voit même pas. Il a sa propre règle, fondée sur une seule
idée : **un conteneur oublié est un conteneur dont plus personne ne se sert.**

Deux mesures, instantanées et sans droits particuliers :

- les connexions ouvertes vers ses ports publiés, lues dans `/proc/net/tcp`
- sa charge processeur, relevée dans les compteurs du noyau

Quand les deux restent à zéro pendant assez longtemps (4 h par défaut), le
conteneur est signalé, et l'applet affiche depuis combien de temps il ne sert plus.
Le compteur du processeur est cumulatif : le relevé précédent est donc conservé sur
disque d'un scan à l'autre. Au premier scan, la moyenne depuis le démarrage sert de
repli, et un conteneur dormant se repère sans attendre le scan suivant.

La politique de redémarrage n'entre pas en compte. Un `restart: always` sur une base
de données de développement est un confort, pas une déclaration d'intention : elle
doit s'arrêter quand on ne travaille plus sur ce projet.

Les conteneurs d'un même projet compose (un wp-env en lance trois à six) tiennent
sur **une seule ligne**, sous le nom du projet, avec la mémoire de tous
ses conteneurs. Le projet n'est signalé que si **chacun** de ses conteneurs est
inutilisé : une connexion au site suffit à montrer que le projet sert encore, même
si sa base de données, elle, ne reçoit rien de l'extérieur. Le bouton d'arrêt
arrête le projet entier, et « exclure » l'exclut en entier. Un conteneur lancé hors
compose garde sa propre ligne.

La mémoire annoncée suit la même formule que `docker stats` (total du groupe moins
le cache de fichiers inactif), pour que le chiffre corresponde à ce que vous lisez
ailleurs.

Sans Docker, sans droit d'accès à sa prise de communication, ou si le démon est
éteint : rien n'est affiché et l'analyse se poursuit normalement.

La section disparaît du menu quand elle est vide, comme les autres. Pour savoir si
la surveillance tourne encore, l'infobulle de l'applet l'indique au survol :
« 6 conteneurs surveillés », « aucun conteneur en cours » ou « injoignable ». Sans
cette ligne, une machine au repos et une fonction en panne donnent le même écran
vide.

## Sécurité de l'arrêt

Chaque ligne porte un jeton d'identité incluant `create_time`. Sans lui, un serveur
redémarré avec la même commande dans le même dossier produirait un jeton identique
alors qu'il ne s'agit plus du processus observé.

Le jeton est **revalidé avant l'arrêt propre et avant l'arrêt forcé** : entre les
deux, le PID peut avoir été recyclé par un autre processus.

S'y ajoutent : restriction aux processus vous appartenant, liste de protection par
nom et par chemin, refus de tout ancêtre de la session Cinnamon, et arrêt forcé
derrière une action distincte. Le bouton d'arrêt envoie toujours un arrêt propre.
Si le processus y résiste, une notification le signale et une entrée « Forcer
l'arrêt » apparaît en tête du menu, pour ce processus seulement. Elle disparaît s'il
finit par s'arrêter, ou si son PID est repris par un autre programme.

Vérifié en conditions réelles : un jeton falsifié est refusé, et `cinnamon` reste
refusé **même avec son jeton valide**.

Un conteneur, lui, ne reçoit jamais de signal : il est arrêté par `docker stop`.
L'opération est réversible. L'image et les volumes restent en place, le conteneur
se relance. Son jeton mélange l'identifiant et l'heure de démarrage, et il est
revalidé juste avant l'arrêt : entre l'analyse et le clic, le conteneur a pu être
recréé sous le même nom. Pour un projet compose, tous les jetons sont revalidés
avant le premier arrêt : si un seul conteneur a changé, rien n'est arrêté. Les
arrêts partent ensuite en même temps, pour que l'attente d'un conteneur lent ne
s'additionne pas à celle des autres.

### Arrêt par lot (`--batch`)

L'arrêt depuis le menu, d'une ligne ou de plusieurs, passe par une seule voie :
`ghostscan.py --batch '<json>'`, en un seul argument, jamais par un shell. Pour chaque
cible, l'applet renvoie ce que l'analyse lui avait montré : jetons, « confirmé » ou non,
et les protections de chaque membre (connexion en cours, connexions illisibles, mesure
manquante, fenêtre, signal fenêtre perdu, service). Le moteur refait une analyse et
refuse la cible si, pour un seul membre :

- son identité a changé, ou il était confirmé et ne l'est plus ;
- une protection est apparue (une connexion ouverte entre l'affichage et le clic) ;
- c'est un service, quoi que dise la référence ;
- un membre nouveau est entré dans la ligne (projet compose, application).

Un membre absent de la nouvelle analyse est vérifié directement : seul un arrêt établi
laisse partir les autres. Vivant mais plus listé (il a ouvert une fenêtre, il a été
exclu), inaccessible ou recréé, il bloque toute la ligne. Les processus reçoivent leur
signal d'arrêt ensemble, avec une seule attente commune ; les conteneurs s'arrêtent en
parallèle. Le résultat est rendu cible par cible.

Vérifié en conditions réelles le 2026-12-24 sur un serveur d'essai : jeton falsifié
refusé ; connexion ouverte entre l'analyse et l'arrêt → refusé (« plus confirmé ») ;
connexion fermée → arrêté ; second envoi → « déjà arrêté ».

## Réglages

Clic droit sur l'applet → **Configurer**. Intervalle d'analyse (60 s par défaut),
seuil « gros consommateur », âges minimaux, délai avant arrêt forcé, surveillance
des conteneurs et durée d'inactivité qui les fait remonter, regroupement.

« Colorer le compteur au-delà de » (500 Mo par défaut) : au-dessus, le chiffre du
panneau passe sur une pastille orange, texte sombre, lisible sur un panneau clair comme
sombre ; il redevient normal en redescendant.

Une analyse coûte environ 0,25 s. Le menu est de toute façon rafraîchi à chaque
ouverture, quel que soit l'intervalle.

## Exclusions

Le bouton « Ne plus signaler » retient une signature **normalisée** : elle survit à
un changement de port aléatoire (OpenDesign tire 40421 puis 36333) tout en distinguant
deux processus différents d'un même projet. Un groupe s'exclut membre par membre, un
projet compose en entier. Chaque exclusion garde le nom de la ligne, son genre et sa
date ; le sous-menu **Exclusions (n)** les liste, chacune avec un bouton « Réactiver ».

Elles vivent dans `~/.config/ghost-processes/ignored.json`. Les exclusions faites avant
le 24 décembre 2026 n'y sont qu'une signature : le menu les nomme dès qu'une analyse
croise la ligne qu'elles visent, et ce nom est enregistré au prochain clic sur une
exclusion. Une analyse n'écrit jamais ce fichier : elle pourrait rétablir une exclusion
qu'on vient de retirer. En ligne de commande :

```bash
ghostscan.py --ignore-list
ghostscan.py --ignore-remove <signature>
ghostscan.py --exclude '{"add": [{"sig": "…", "label": "…"}], "remove": ["…"]}'
```

## Tests

```bash
python3 tests/test_ghostscan.py
```

126 tests sur fixtures simulées, couvrant les cas non reproductibles à la demande :
Slack et Telegram au systray, Syncthing, `cinnamon`, service systemd, build sans
port, dossier inaccessible, absence de `DISPLAY`, conteneur relancé à l'instant,
conteneur en cours d'utilisation, Docker absent, projet compose dont un seul
conteneur sert encore, conteneur recréé entre l'analyse et l'arrêt, session d'agent
dont la consigne cite « vite » ou un chemin `node_modules`, parent et enfant
arrêtés dans le même lot, second démon Docker. Une analyse complète
d'un poste type (serveur oublié dans tmux, services par cgroup ou par MainPID,
Syncthing, Aparté, OpenDesign, sessions d'agents) passe du tableau de processus
jusqu'au JSON.

## Limites connues

- Sans `wmctrl` ou sans `DISPLAY`, le signal « fenêtre » disparaît et **aucun
  processus n'est confirmé** : l'applet devient volontairement prudent plutôt que
  bavard. Les conteneurs, qui n'ont jamais de fenêtre, restent jugés sur leur
  inactivité.
- Une mesure indisponible n'est jamais prise pour de l'inactivité. Un conteneur dont
  le compteur processeur, la date de démarrage ou les connexions sont illisibles reste
  affiché, mais n'est jamais confirmé. Un serveur dont les connexions sont illisibles
  non plus.
- Un serveur auquel quelqu'un est connecté (un onglet ouvert, une autre session qui
  s'en sert) n'est pas confirmé, même lancé depuis un projet sans fenêtre.
- La détection est une heuristique. Un processus atypique peut être manqué, et un
  cas limite signalé à tort — d'où les suspects, jamais comptés au total, et le
  bouton d'exclusion.
- Les seuils ont été calibrés sur un poste. Ils méritent un ajustement après
  quelques jours d'usage sur une machine différente.
- Un conteneur qui travaille sans que personne s'y connecte (une tâche de fond, un
  traitement par lots) est signalé une fois son travail terminé. C'est voulu. En
  revanche, un conteneur dont l'activité est trop discrète pour dépasser le seuil
  de charge peut remonter à tort : le seuil se règle, et le bouton d'exclusion
  reste disponible.

## Licence

GPL-3.0 — voir [LICENSE](LICENSE). C'est la licence de Cinnamon lui-même et des
applets du dépôt officiel Spices.
