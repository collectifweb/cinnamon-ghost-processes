# Plan : précision et ergonomie de l'applet « Processus fantômes »

Établi la nuit du 23 au 24 décembre 2026, après quatre relectures critiques successives.

**Statut : validé et fait.** Les décisions D1, D2 et D3 ont été acceptées le 24 décembre à
0 h 48, et les cinq lots sont faits. Une relecture indépendante a ensuite trouvé cinq
défauts dans l'arrêt par lot et dans la mesure des conteneurs (`0914c16`), et un dans le
second clic du menu (`2a091d4`) : tous corrigés, chacun avec un test qui échouait avant.
Installé dans le panneau le 24 décembre à 9 h 37. Écart de nom : le champ prévu
`ignored_labels` est devenu `exclusions` (liste, avec `label_found`).

## Demande

Une applet plus ergonomique ; arrêter plusieurs lignes d'un coup ; savoir ce que contient
une ligne ; un réglage pour grouper les processus semblables (`claude` par exemple).

## Ce que l'analyse réelle a montré (24 décembre, 0 h)

Le compteur annonçait 524 Mo sur 4 fantômes confirmés. En réalité :

- une session `claude` active (sa consigne contenait le mot « vite »), corrigé depuis ;
- deux services `systemd --user` voulus (un serveur Python, un `vite preview`), en
  attente de D1 ;
- un seul vrai fantôme probable : un serveur vite resté 32 h dans un volet tmux.

Un « arrêter tout » aurait donc tué une session de travail. D'où le principe du plan :
**la précision avant la rapidité d'arrêt.**

Autres points relevés, tous traités depuis : 16 sessions `claude` étaient ouvertes (3,3 Go
de RSS cumulée, mesure qui compte plusieurs fois les pages partagées) ; un serveur PHP
utilisé par une autre session était confirmé ; chaque arrêt fermait le menu, et Cinnamon
repliait alors les sous-menus ; le réglage `warn-mb` ne faisait rien ; les exclusions
n'étaient pas réactivables depuis le menu ; le texte secondaire (`#777` sur `#222226`)
avait un contraste de 3,5:1.

## Décisions laissées à l'utilisateur

- **D1. Services voulus.** Un service `systemd --user` n'est jamais confirmé ni compté ; il
  reste affiché avec son coût, **sans bouton d'arrêt** (exclure reste possible). Arrêter une
  unité proprement (`systemctl --user stop`) serait une autre fonction, plus tard.
- **D2. Sessions d'agents (`claude`, `codex`).** Jamais confirmées, regroupées dans une ligne
  « Sessions Claude » (16 sessions), arrêt par membre seulement une fois le groupe déplié (pas
  d'arrêt collectif de conversations).
- **D3. Arrêter plusieurs lignes.** Une entrée « Sélectionner plusieurs… » fait apparaître
  des cases sur les lignes arrêtables, les confirmés déjà cochés ; en bas « Arrêter la
  sélection (N · X Mo) » et « Annuler ». Entrer dans le mode est le premier temps, le bouton
  le second. Agents cochables à la main, jamais précochés ; services jamais cochables.

## Déjà fait avant le plan

| Commit | Contenu |
|---|---|
| `5e4d4c5` | Un projet compose = une ligne, confirmée seulement si chaque conteneur l'est, jetons tous revalidés avant le premier arrêt |
| `d6442c4` | « Forcer l'arrêt » en tête du menu quand un processus résiste à l'arrêt propre |
| `58851a7`, `0d3de0d`, `6ee2fd6` | Signal « commande de développement » limité au programme lancé : plus de recherche dans le texte libre ; sous-commandes `dev`/`start`/`serve` seulement après un lanceur connu ; options d'interpréteur (`python -c`, `node -e`, `-r`, `-m`…) ; titre de ligne sans mot libre, URL ni code |
| `57bdc24`, `670f62b` | Une mesure indisponible n'est jamais de l'inactivité (compteur processeur, date de démarrage, lecture réseau) ; un serveur avec une connexion établie n'est pas confirmé, orphelin compris ; un conteneur sans date de démarrage vérifiée n'a pas de jeton d'arrêt |

77 tests à ce moment-là ; chaque correctif a un test qui échoue sur la version d'avant.

## Lot 1 : précision du moteur (reste)

- **Origine par cgroup v2** (`/proc/PID/cgroup`, ligne `0::`, dernière composante), lue pour
  les seuls candidats : `app:<id>` (`app.slice/app-*.scope`), `tmux`, `terminal`
  (`vte-spawn-*.scope`), `service:<unité>` (`app.slice/<nom>.service`), `bureau:<unité>`
  (`session.slice/*.service`), sinon `inconnue`. Deux champs distincts : `origin` (ce que
  montre le cgroup) et `is_service` (cgroup **ou** MainPID par `systemctl --user`, gardé en
  repli : le MainPID seul ne donne pas toujours le nom d'unité).
- **D1** appliquée : service jamais confirmé, même s'il remplit la règle serveur. L'invariant 3
  (serveur et orphelin avant « application ») garde son objet : un lanceur `.desktop` n'exempte
  toujours de rien.
- **D2** appliquée, avec un préfiltre dédié aux agents (nom du processus, ou nom de base de
  `argv[0]` ou du script, jamais une recherche dans le texte), pour voir aussi les sessions
  légères. Si l'USS coûte trop (mesurer d'abord), RSS + swap, affichée comme estimation, jamais
  comptée, jamais annoncée comme libérée après un arrêt.
- **Nom affiché** : pour un interpréteur générique, le dossier courant prime sur la racine du
  projet ; pour un service, le nom de l'unité ; pour un agent, `--name`.
- **Tests de bout en bout au niveau `scan()`** (faux processus, ports, cgroups, signal fenêtre)
  jusqu'au JSON : Aparté orphelin avec `.desktop`, OpenDesign, Syncthing enfant de son
  moniteur, deux services, serveur dans tmux, sessions d'agents.

## Lot 2 : contrat des lignes et regroupement

- Champ `kind` sur chaque ligne : `process`, `process_group`, `container` (`members` pour les
  groupes). L'applet aiguille sur `kind`.
- **Regroupement d'application** : même scope `app-*.scope` (un lancement d'une application de
  bureau). Deux `python3` dans deux volets tmux ne sont jamais regroupés. Les interpréteurs
  génériques ne le sont jamais automatiquement.
- **Unité d'arrêt = liste fermée des membres présentés et autorisés.** Jamais d'élargissement
  aux autres PID du scope (un scope Chromium en compte 77, seuls ceux qui passent le préfiltre
  sont présentés). Agents, services et interpréteurs génériques jamais arrêtables
  collectivement par leur scope. Unité impossible à établir → regroupement visuel, actions
  par membre.
- Réglages : « Regrouper les processus d'une même application » (case) ; « Toujours regrouper
  ces programmes » (défaut `claude, codex`), affichage seulement, aucun droit d'arrêt.
- Groupe confirmé seulement si tous ses membres le sont.
- `command_summary` par **liste blanche** : programme, nom de base du script, sous-commande
  reconnue, module après `-m` ; programme inconnu → son nom seul ; agent → programme et nom de
  session, jamais la consigne ; ni valeur d'option, ni URL, ni argument non reconnu. Même
  règle pour les libellés d'exclusion.
- `started_at`, `protections` par membre (lot 3) ; `render()` de la ligne de commande adapté
  aux groupes.

## Lot 3 : menu, sélection, arrêt

**Structure** : résumé (avec l'heure d'analyse) → « Forcer l'arrêt » → « Fantômes confirmés
(n) », sous-menu ouvert automatiquement à chaque ouverture (il hérite du défilement des
sous-menus ; à éprouver de 2 à 20 lignes menu ouvert, repli : 6 lignes + « N autres ») →
« À surveiller (n) » → « Applications, services et sessions (n) » → « Sélectionner
plusieurs… » (D3), « Actualiser », « Exclusions (n) ».

**Contrat d'arrêt** (`--batch '<json>'`, un seul argument argv, jamais de shell) :

- **Une seule voie depuis le menu** : l'arrêt d'une ligne passe aussi par `--batch`, donc par
  les mêmes contrôles. Coût : une analyse (250 à 400 ms) avant l'arrêt.
- L'applet transmet l'**état de référence** de chaque cible, tel que l'analyse l'a produit :
  jetons, `confirmed`, catégorie, membres, et `protections` par membre (`connected`,
  `connections_unreadable`, `unmeasured`, `window`, `window_signal_lost`, `service`).
  Identifiant inconnu → refus.
- Le moteur refait une analyse et refuse une cible, avec une raison lisible, si : identité
  changée ; confirmée et plus confirmée ; `protections_actuelles ⊄ protections_initiales`
  (inclusion au sens large : l'égalité passe) ; protection absolue (service selon D1,
  exclusion, blacklist) ; unité d'arrêt changée. Cocher, décocher, recocher ne change jamais
  la référence : la décision ne dépend pas de l'historique des clics.
- **Membre absent de la nouvelle analyse** : vérifié directement, jamais déduit.
  Processus : `ZombieProcess` (intercepté avant `NoSuchProcess`, dont il hérite) ou
  `NoSuchProcess` = arrêté ; même `create_time` = vivant → refus du groupe ; autre
  `create_time` = identité changée → refus ; `AccessDenied` ou autre erreur = inconnu → refus.
  Conteneur : 404 ou `Running` explicitement faux = arrêté ; en marche mais absent (exclu
  entre-temps) → refus ; `StartedAt` différent → refus ; réponse incomplète ou Docker
  injoignable → refus. Membre nouveau dans l'unité → refus du groupe.
- « Tout ou rien » porte sur la validation. Après le premier signal ou la première requête
  Docker, un échec partiel reste possible et il est rapporté membre par membre.
- SIGTERM à tous les processus valides, une seule attente commune, conteneurs en parallèle ;
  résultat par cible ; les résistants alimentent « Forcer l'arrêt ».
- **Exception, l'arrêt forcé** : il suit un arrêt propre déjà autorisé (le processus peut avoir
  fermé son port sans sortir) ; il garde ses contrôles actuels (jeton revalidé avant SIGKILL,
  blacklist, UID, jeton qui a résisté pendant la session) sans nouvelle classification.
- `revalidate()` distingue « parti » (`NoSuchProcess`) d'« impossible à établir ».

**Interface** : le menu reste ouvert après une action ; la ligne passe « arrêt en cours… » ;
opérations suivies par identité ; analyses demandées pendant une analyse regroupées ; contrôle
de séquence avant le traitement des erreurs. Une seule icône d'arrêt, bulle nommant la cible,
deux temps pour tout ce qui n'est pas confirmé, focus clavier et nom accessible. Ligne de
contexte en mots (« serveur local · port 5181 · lancé il y a 32 h · via tmux ») ; la bulle ne
porte que du détail. Couleurs héritées du thème : texte secondaire = couleur du texte à 72 %
d'opacité (7,0:1 sur Mint-Y sombre, 4,96:1 sur Mint-Y clair, mesurés) ; confirmés distingués
par le gras et un repère graphique d'accent.

**Fixtures** : suspect déjà connecté resté connecté → admis ; suspect nouvellement connecté →
refusé ; compose où A était connecté et B le devient → aucun arrêt ; protection perdue →
admis ; confirmé devenu connecté → refusé, précoché ou recoché ; membre qui gagne une fenêtre
→ aucun arrêt ; membre devenu inaccessible → aucun arrêt ; membre réellement arrêté → les
autres partent ; conteneur exclu entre-temps → aucun arrêt du projet.

## Lot 4 : exclusions et réglages

- `ignored.json` en formats mixtes (anciennes chaînes et nouvelles entrées
  `{sig, label, kind, added_at}`), dédupliqué par signature, signatures compose conservées.
- **Une analyse n'écrit jamais `ignored.json`** : les libellés retrouvés sont rendus dans le
  JSON (`ignored_labels`) et ne sont enregistrés qu'à une action explicite (ajout, retrait,
  réactivation). Sinon, une analyse pourrait rétablir une exclusion que l'utilisateur vient
  de retirer.
- Sous-menu « Exclusions (n) » avec « Réactiver » ; « Gérer les exclusions… » disparaît.
- `warn-mb` mis en œuvre, avec retour à la normale sous le seuil.

## Lot 5 : icône

Fantôme en SVG symbolique recoloré par le thème, trois états (rien à signaler, fantômes
confirmés, erreur), plus une `icon.png` pour la liste des applets. Indépendant des décisions.

## Vérification, pour chaque lot

Tests sur fixtures et au niveau `scan()` ; essai réel sur processus et conteneurs d'essai
nommés, supprimés ensuite par leur nom ; applet exercée hors de Cinnamon (harnais Node) ;
durée d'analyse sous ~250 ms, mesurée machine calme (critère de livraison : les mesures de
cette nuit, sous une charge de 10, ne l'établissent pas) ; README à jour ;
commit poussé. Vérification dans le vrai panneau après réinstallation, sur accord de l'utilisateur.

## Pistes écartées

- Fenêtre GTK dédiée au lieu du menu : sort du panneau, second programme.
- tmux compté comme « fenêtre visible » : masquerait le seul vrai fantôme de la nuit.
- Blacklister `claude` : il disparaîtrait, alors que l'utilisateur veut le voir regroupé.
- Score pondéré : écarté par l'invariant 2.
- Masquer les secrets d'une commande par liste de mots sensibles : on construit le résumé à
  partir de ce qui est reconnu, au lieu de masquer ce qui ne l'est pas.
