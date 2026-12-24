/**
 * Processus fantômes — applet Cinnamon
 *
 * L'applet ne fait que l'interface. Tout le scan et le kill vivent dans
 * ghostscan.py, appelé en asynchrone : un applet GJS s'exécute DANS le processus
 * Cinnamon, donc toute I/O lourde synchrone figerait le bureau entier.
 */

const Applet = imports.ui.applet;
const Settings = imports.ui.settings;
const PopupMenu = imports.ui.popupMenu;
const CheckBox = imports.ui.checkBox;
const Tooltips = imports.ui.tooltips;
const Mainloop = imports.mainloop;
const GLib = imports.gi.GLib;
const Gio = imports.gi.Gio;
const St = imports.gi.St;
const Clutter = imports.gi.Clutter;
const Main = imports.ui.main;

const UUID = "ghost-processes@alexandre";
const HELPER = GLib.get_home_dir() + "/.local/share/cinnamon/applets/" + UUID + "/ghostscan.py";
const MB = 1024 * 1024;

// Sections du moteur, dans l'ordre où elles sont lues.
const SECTIONS = ["server", "orphan", "container", "hog", "desktop_service", "agent"];

// Le menu les répartit en trois groupes : ce qui compte d'abord, c'est
// « confirmé ou pas », pas la catégorie technique.
const GROUPS = [
    { key: "confirmed", title: "Fantômes confirmés" },
    { key: "watch", title: "À surveiller" },
    { key: "apps", title: "Applications, services et sessions" }
];

function groupOf(row, section) {
    if (section === "desktop_service" || section === "agent") return "apps";
    return row.confirmed ? "confirmed" : "watch";
}

// Texte secondaire : la couleur du texte du thème à 72 % d'opacité (7,0:1 sur
// Mint-Y sombre, 4,96:1 sur Mint-Y clair), jamais un gris fixe.
const SECONDARY = 184;
// Repère des confirmés : un trait de couleur, pas du texte coloré (lisible sur
// les thèmes clairs comme sombres).
const ACCENT = "#e07a5f";

// Compteur au-delà du seuil `warn-mb` : une pastille, pas du texte orange
// (2,48:1 sur un panneau clair). Texte sombre sur orange : 5,7:1 sur les deux.
const WARN_STYLE = "background-color: " + ACCENT + "; color: #1d1d21; border-radius: 4px;"
    + " padding: 0 4px;";

const EXCLUSION_KINDS = { process: "processus", container: "conteneur",
    compose: "projet compose", project: "dossier de projet" };

const MONTHS = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août",
    "sept.", "oct.", "nov.", "déc."];

// Lignes de processus, membres des groupes compris : chaque processus garde
// son propre jeton, et c'est lui que l'arrêt revalide.
function processRows(data) {
    let out = [];
    SECTIONS.forEach((key) => {
        (data.sections[key] || []).forEach((row) => {
            if (row.kind === "process") out.push(row);
            else if (row.kind === "process_group") out.push(...row.members);
        });
    });
    return out;
}

// Identité d'une ligne d'un affichage à l'autre. Les jetons en font partie :
// un processus relancé, ou un groupe dont un membre a changé, n'est plus la
// même ligne, et ne garde ni sa sélection ni son arrêt en attente.
function rowKey(row) {
    if (row.kind === "process") return "p:" + row.pid + ":" + row.kill_token;
    if (row.kind === "process_group")
        return "g:" + row.group_key + ":" + row.members.map((m) => m.kill_token).sort().join(",");
    return "c:" + row.members.map((m) => m.id + "@" + m.kill_token).sort().join(",");
}

// Arrêtable depuis le menu. Le moteur décide (service : `stoppable` faux) ; sans
// jeton, l'identité n'est pas établie et il n'y a rien à arrêter.
function isStoppable(row) {
    if (row.kind === "container") return row.members.every((m) => m.kill_token);
    if (row.kind === "process_group")
        return row.stoppable === true && row.members.every((m) => m.kill_token);
    return !!row.kill_token && row.stoppable !== false;
}

// L'état de référence transmis au moteur : la ligne telle qu'elle a été
// présentée. Il ne dépend que de l'analyse affichée, jamais des clics.
function memberRef(m) {
    return { pid: m.pid, token: m.kill_token, confirmed: !!m.confirmed,
             protections: m.protections || [] };
}

function targetOf(row) {
    if (row.kind === "container")
        return { kind: "container", members: row.members.map((m) => ({
            id: m.id, token: m.kill_token, confirmed: !!m.confirmed,
            protections: m.protections || [] })) };
    if (row.kind === "process_group")
        return { kind: "process_group", members: row.members.map(memberRef) };
    return { kind: "process", members: [memberRef(row)] };
}

function formatSize(bytes) {
    if (bytes >= 1024 * MB) return (bytes / (1024 * MB)).toFixed(1).replace(".", ",") + " Go";
    return Math.round(bytes / MB) + " Mo";
}

function formatCost(row) {
    // Mémoire estimée (sessions d'agents) : marquée comme telle.
    return (row.estimated ? "≈ " : "") + formatSize(row.cost);
}

function describeDocker(state) {
    if (!state || !state.enabled) return "surveillance désactivée";
    if (!state.available) return "injoignable";
    if (state.watched === 0) return "aucun conteneur en cours";
    return state.watched + " conteneur" + (state.watched > 1 ? "s surveillés" : " surveillé");
}

function formatAge(seconds) {
    if (seconds >= 86400) return Math.floor(seconds / 86400) + " j";
    if (seconds >= 3600) return Math.floor(seconds / 3600) + " h";
    if (seconds >= 60) return Math.floor(seconds / 60) + " min";
    return seconds + " s";
}

function formatClock(date) {
    let m = date.getMinutes();
    return date.getHours() + " h " + (m < 10 ? "0" : "") + m;
}

function formatStart(epoch) {
    let d = new Date(epoch * 1000);
    return "le " + d.getDate() + " " + MONTHS[d.getMonth()] + " à " + formatClock(d);
}

function kindWord(row) {
    if (row.kind === "container")
        return row.members.length > 1
            ? "projet compose · " + row.members.length + " conteneurs" : "conteneur";
    if (row.kind === "process_group") return row.reasons[0];
    switch (row.category) {
        case "server": return "serveur local";
        case "orphan": return "orphelin";
        case "hog": return "gros consommateur";
        case "agent": return "session d'agent";
        default: return row.unit ? "service " + row.unit : "application";
    }
}

// La ligne de contexte, en mots : ce qui permet de reconnaître la ligne.
function contextLine(row) {
    let bits = [kindWord(row)];
    // Un groupe par nom (sessions) réunit des lancements sans rapport : ports
    // et âge sont ceux de chaque membre, pas du groupe.
    let byName = row.kind === "process_group" && row.group_type === "names";
    if (row.ports && row.ports.length && !byName) {
        let ports = [];
        row.ports.forEach((p) => { if (ports.indexOf(p.port) < 0) ports.push(p.port); });
        bits.push((ports.length > 1 ? "ports " : "port ") + ports.slice(0, 3).join(", ")
            + (ports.length > 3 ? "…" : ""));
    }
    if (row.project_name && row.display_name.indexOf(row.project_name) < 0)
        bits.push(row.project_name);
    if (!byName)
        bits.push((row.kind === "container" ? "démarré" : "lancé") + " il y a " + formatAge(row.age));
    if (row.origin === "tmux") bits.push("dans tmux");
    else if (row.origin === "terminal") bits.push("dans un terminal");
    if (row.swap > 0) bits.push("swap " + formatSize(row.swap));
    return bits.join("  ·  ");
}

// La bulle ne porte que du détail : ce qui ne sert pas à reconnaître la ligne.
function detailText(row) {
    let lines = [];
    if (row.command_summary) lines.push("Commande : " + row.command_summary);
    if (row.started_at) lines.push("Démarré " + formatStart(row.started_at));
    if (row.kind === "process") lines.push("PID " + row.pid);
    else if (row.kind === "process_group")
        lines.push("PID " + row.members.map((m) => m.pid).join(", "));
    else lines.push(row.members.map((m) => (m.service || m.name) + " · " + m.short_id).join("\n"));
    if (row.origin_reason) lines.push("Origine : " + row.origin_reason);
    if (row.estimated) lines.push("Mémoire estimée (RSS + swap), jamais comptée");
    return lines.join("\n");
}

function stopLabel(row) {
    if (row.kind === "container")
        return row.members.length > 1
            ? "Arrêter le projet " + row.display_name + " (" + row.members.length + " conteneurs)"
            : "Arrêter le conteneur " + row.display_name;
    if (row.kind === "process_group")
        return "Arrêter les " + row.members.length + " processus de " + row.display_name;
    return "Arrêter " + row.display_name;
}

// Raisons de refus du moteur, en mots. Une raison inconnue est montrée telle quelle.
const REFUSALS = {
    token_mismatch: "a changé depuis l'analyse",
    plus_confirme: "n'est plus confirmé",
    service: "est un service : il ne s'arrête pas depuis l'applet",
    toujours_en_marche: "un membre n'est plus listé mais fonctionne encore",
    etat_inconnu: "l'état d'un membre est impossible à établir",
    nouveau_membre: "un nouveau membre est apparu",
    unite_changee: "le groupe a changé",
    devenu_groupe: "fait maintenant partie d'un groupe",
    pas_d_arret_collectif: "ne s'arrête que membre par membre",
    cible_invalide: "demande invalide",
    reference_invalide: "demande invalide",
    process_gone: "n'existe plus",
    blacklisted: "est protégé",
    uid_mismatch: "ne vous appartient pas",
    access_denied: "permission refusée",
    docker_unreachable: "Docker ne répond plus",
    inspect_illisible: "réponse de Docker illisible"
};

const PROTECTION_WORDS = {
    connected: "une connexion s'est ouverte",
    connections_unreadable: "les connexions sont devenues illisibles",
    unmeasured: "une mesure est devenue indisponible",
    window: "une fenêtre s'est ouverte",
    window_signal_lost: "le signal fenêtre est perdu",
    service: "c'est un service"
};

function refusalText(res) {
    if (res.error === "nouvelle_protection")
        return (res.detail || []).map((p) => PROTECTION_WORDS[p] || p).join(", ")
            + " depuis l'analyse";
    let key = String(res.error).split(":")[0];
    return REFUSALS[key] || ("refusé (" + res.error + ")");
}

// Cinnamon ferme le menu à l'activation d'un élément, sauf si on le lui
// demande (comme le fait PopupSwitchMenuItem). Le menu reste ouvert après une
// action : on voit le résultat, et on enchaîne.
function keepOpen(item) {
    item.activate = function (event) {
        PopupMenu.PopupBaseMenuItem.prototype.activate.call(this, event, true);
    };
    return item;
}

// Une ligne se met en page elle-même. Cinnamon aligne les éléments d'un menu en
// colonnes communes à tout le menu (popupMenu.js, getColumnWidths) : la case du
// mode sélection prenait la largeur du plus long texte du menu, et la barre de
// défilement d'un sous-menu poussait les boutons hors de la ligne (largeurs
// négatives dans le journal). Tout le contenu va dans une seule boîte, qui
// occupe la largeur de la ligne ; le texte cède la place, jamais les boutons.
function rowBox(item) {
    item.getColumnWidths = () => [];
    item.setColumnWidths = () => {};
    // L'écart que le thème mettait entre les colonnes (popup-menu-item, spacing).
    let line = new St.BoxLayout({ style: "spacing: 6px;" });
    item.addActor(line, { span: -1, expand: true });
    return line;
}
// Case et boutons centrés à leur hauteur naturelle, comme addActor les plaçait.
const CENTERED = { y_fill: false, y_align: St.Align.MIDDLE };

function iconButton(iconName, label, onClick) {
    let btn = new St.Button({
        child: new St.Icon({ icon_name: iconName, icon_type: St.IconType.SYMBOLIC, icon_size: 16 }),
        style: "padding: 4px;", can_focus: true, accessible_name: label
    });
    new Tooltips.Tooltip(btn, label);
    btn.connect("clicked", () => { onClick(); return Clutter.EVENT_STOP; });
    return btn;
}

class GhostProcessesApplet extends Applet.TextIconApplet {
    constructor(metadata, orientation, panelHeight, instanceId) {
        super(orientation, panelHeight, instanceId);

        this.metadata = metadata;
        this._timerId = 0;
        this._scanning = false;
        this._scanAgain = false;    // analyses demandées pendant une analyse : regroupées
        this._scanSeq = 0;          // séquencement : un résultat obsolète ne doit
        this._appliedSeq = -1;      // jamais remplacer un résultat plus récent
        this._destroyed = false;
        this._last = null;          // dernière analyse reçue
        this._shown = null;         // analyse affichée dans le menu : la référence des arrêts
        // Jetons des processus qui ont résisté à l'arrêt propre. Le jeton contient
        // create_time : un PID repris par un autre programme ne correspond plus.
        this._resisted = new Set();
        this._pending = new Set();  // lignes dont l'arrêt est en cours
        this._armed = null;         // { key, state } : ligne non confirmée en attente du second clic
        this._expanded = new Set(); // groupes dépliés (gardés d'une analyse à l'autre)
        this._selecting = false;
        this._selected = new Map(); // clé → état de la ligne quand elle a été cochée
        this._focusAfter = null;

        this.settings = new Settings.AppletSettings(this, UUID, instanceId);
        ["show-label", "warn-mb", "refresh-seconds", "hog-mb",
         "min-age-server", "min-age-orphan", "term-wait",
         "scan-containers", "container-idle", "container-cpu-pct",
         "group-apps", "group-names"].forEach((key) => {
            this.settings.bind(key, key.replace(/-/g, "_"), () => this._onSettingsChanged());
        });

        this._setIcon("idle");
        this.set_applet_tooltip("Processus fantômes — analyse en cours…");

        this.menuManager = new PopupMenu.PopupMenuManager(this);
        this.menu = new Applet.AppletPopupMenu(this, orientation);
        this.menuManager.addMenu(this.menu);

        // Rafraîchissement à l'ouverture : c'est le moment où l'information
        // doit être juste, plutôt que de scanner en permanence.
        this.menu.connect("open-state-changed", (menu, open) => {
            if (open) this._onMenuOpened();
            else this._onMenuClosed();
        });

        this._buildMenu();
        this._scan();
        this._restartTimer();
    }

    // ---------------------------------------------------------------- menu

    _buildMenu() {
        this.menu.removeAll();

        this._summary = new PopupMenu.PopupMenuItem("Analyse en cours…", { reactive: false });
        this.menu.addMenuItem(this._summary);

        // En tête, pas dans une sous-section repliée : la notification renvoie ici.
        this._forceSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._forceSection);
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._groups = {};
        GROUPS.forEach((def) => {
            let sub = new PopupMenu.PopupSubMenuMenuItem(def.title);
            sub.actor.hide();
            this.menu.addMenuItem(sub);
            this._groups[def.key] = sub;
        });

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._selectSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._selectSection);

        let refresh = keepOpen(new PopupMenu.PopupIconMenuItem(
            "Actualiser", "view-refresh", St.IconType.SYMBOLIC));
        refresh.connect("activate", () => this._scan(true));
        this.menu.addMenuItem(refresh);

        this._exclusions = new PopupMenu.PopupSubMenuMenuItem("Exclusions");
        this._exclusions.actor.hide();
        this.menu.addMenuItem(this._exclusions);

        this._renderSelectBar();
    }

    _renderRow(row, depth, unitIsGroup) {
        let key = rowKey(row);
        let item = new PopupMenu.PopupBaseMenuItem({ activate: false });
        let line = rowBox(item);

        let stoppable = !unitIsGroup && isStoppable(row);
        let selectable = stoppable && this._selecting;

        // Mode sélection : une case à gauche. Les services n'en ont jamais (pas
        // arrêtables), les membres d'un groupe d'application non plus : leur
        // unité d'arrêt est le groupe.
        if (selectable) {
            let cb = new CheckBox.CheckButton(this._selected.has(key));
            cb.actor.accessible_name = "Sélectionner " + row.display_name;
            cb.actor.connect("clicked", () => {
                if (cb.actor.checked) this._selected.set(key, this._stateOf(row));
                else this._selected.delete(key);
                this._renderSelectBar();
            });
            line.add(cb.actor, CENTERED);
        }

        // Le trait est dans une boîte horizontale, qui l'étire sur la hauteur de
        // la ligne : posé seul dans l'élément de menu, il serait centré à sa
        // hauteur naturelle, nulle.
        // Un style vide fait crier St (cr_parser_new_from_buf) : null, pas "".
        let outer = new St.BoxLayout({ style: depth ? "padding-left: 18px;" : null });
        outer.add(new St.Bin({
            style: "width: 3px; margin-right: 6px; border-radius: 2px;"
                + (row.confirmed ? " background-color: " + ACCENT + ";" : "")
        }), { y_fill: true });

        // La bulle de détail est sur le texte seul, pas sur toute la ligne : les
        // boutons ont la leur, et les deux ne doivent pas s'afficher ensemble.
        let box = new St.BoxLayout({ vertical: true, reactive: true, style: "padding: 2px 0;" });
        new Tooltips.Tooltip(box, detailText(row));

        let titleBox = new St.BoxLayout();
        if (row.kind === "process_group") {
            let open = this._expanded.has(row.group_key);
            let label = (open ? "Masquer" : "Afficher") + " les " + row.members.length
                + " membres de " + row.display_name;
            let exp = iconButton(open ? "pan-down" : "pan-end", label, () => {
                if (open) this._expanded.delete(row.group_key);
                else this._expanded.add(row.group_key);
                this._focusAfter = "exp:" + row.group_key;
                this._renderRows(this._shown);
            });
            exp.style = "padding: 0 4px 0 0;";
            exp._focusKey = "exp:" + row.group_key;
            titleBox.add(exp);
            this._focusCandidates.push(exp);
        }
        titleBox.add(new St.Label({
            text: row.display_name,
            style: row.confirmed ? "font-weight: bold;" : null
        }));
        titleBox.add(new St.Label({
            text: "   " + formatCost(row),
            style: row.confirmed ? "font-weight: bold;" : null,
            opacity: row.confirmed ? 255 : SECONDARY
        }));
        box.add(titleBox);

        let pending = this._pending.has(key);
        box.add(new St.Label({
            text: pending ? "arrêt en cours…" : contextLine(row),
            style: "font-size: 0.85em;" + (pending ? " font-style: italic;" : ""),
            opacity: SECONDARY
        }));

        // Les raisons du moteur, sans ce que le titre et la ligne de contexte
        // disent déjà (origine, âge, ports, projet, nom de session).
        let reasons = (row.kind === "process_group" ? row.reasons.slice(1) : row.reasons)
            .filter((r) => r !== row.origin_reason
                && !/^(actif depuis|démarré il y a|écoute|publie le port|projet|session) /.test(r));
        if (reasons.length) {
            box.add(new St.Label({
                text: reasons.join(" · "),
                style: "font-size: 0.8em; font-style: italic;",
                opacity: SECONDARY
            }));
        }

        outer.add(box, { expand: true });
        line.add(outer, { expand: true });

        if (pending || this._selecting) return item;

        if (stoppable) {
            let armed = !!this._armed && this._armed.key === key;
            let label = stopLabel(row);
            let stop;
            if (armed) {
                // Second temps pour ce qui n'est pas confirmé : le bouton se
                // nomme, il faut cliquer encore.
                stop = new St.Button({
                    label: "Arrêter ?", can_focus: true,
                    style: "padding: 2px 8px; font-weight: bold; border-radius: 4px;"
                        + " border: 1px solid " + ACCENT + ";",
                    accessible_name: label + " : cliquer encore pour confirmer"
                });
                new Tooltips.Tooltip(stop, "Pas confirmé comme fantôme. Cliquer encore pour "
                    + label.charAt(0).toLowerCase() + label.slice(1) + ".");
                stop.connect("clicked", () => {
                    this._armed = null;
                    this._stop([row], false);
                    return Clutter.EVENT_STOP;
                });
                this._focusCandidates.push(stop);
                stop._focusKey = "arm:" + key;
            } else {
                stop = iconButton("media-playback-stop", label, () => {
                    if (row.confirmed) {
                        this._stop([row], false);
                    } else {
                        this._armed = { key: key, state: this._stateOf(row) };
                        this._focusAfter = "arm:" + key;
                        this._renderRows(this._shown);
                    }
                });
            }
            line.add(stop, CENTERED);
        }

        if (row.ignore_signature || (row.kind === "process_group"
                && row.members.every((m) => m.ignore_signature))) {
            let label = row.kind === "process_group"
                ? "Ne plus signaler les " + row.members.length + " processus de " + row.display_name
                : "Ne plus signaler " + row.display_name;
            line.add(iconButton("list-remove", label, () => this._ignore(row)), CENTERED);
        }

        return item;
    }

    _render(data) {
        if (this._destroyed) return;

        // Oublier un processus résistant qui a fini par s'arrêter, ou dont le PID
        // a été repris : son jeton n'apparaît plus dans l'analyse.
        let tokens = new Set();
        processRows(data).forEach((row) => tokens.add(row.kill_token));
        this._resisted.forEach((t) => { if (!tokens.has(t)) this._resisted.delete(t); });

        let total = data.totals.confirmed_bytes;
        let count = data.totals.confirmed_count;

        if (this.show_label && total > 0) {
            this.set_applet_label(formatSize(total));
        } else {
            this.set_applet_label("");
        }
        // Au-delà du seuil, le compteur passe en alerte ; il redevient normal
        // en redescendant.
        let warn = total > 0 && total > this.warn_mb * MB;
        if (this._applet_label) this._applet_label.set_style(warn ? WARN_STYLE : null);

        this._setIcon(count > 0 ? "found" : "idle");

        // « fantôme » plutôt que « processus » : un conteneur en est un aussi.
        let tip = count === 0
            ? "Aucun fantôme détecté"
            : count + " fantôme" + (count > 1 ? "s" : "")
              + " — " + formatSize(total) + " récupérables";
        if (warn) tip += " (au-delà du seuil d'alerte de " + formatSize(this.warn_mb * MB) + ")";
        if (!data.window_signal_ok)
            tip += "\nSignal fenêtre indisponible : aucun processus n'est confirmé "
                + "(les conteneurs restent jugés).";
        // Sans cette ligne, « aucun conteneur » et « Docker en panne » donnent le
        // même écran vide, et rien ne dit si la surveillance tourne encore.
        tip += "\nDocker : " + describeDocker(data.docker);
        tip += "\nAnalyse en " + data.duration_ms + " ms";
        this.set_applet_tooltip(tip);

        let summary = count === 0
            ? "Rien à récupérer pour le moment"
            : formatSize(total) + " récupérables sur " + count
              + " fantôme" + (count > 1 ? "s" : "");
        if (data.generated_at) summary += "  ·  analyse de " + formatClock(new Date(data.generated_at * 1000));
        if (!data.window_signal_ok) summary += "  —  signal fenêtre indisponible : aucun processus confirmé";
        this._summary.label.text = summary;

        // Le contenu du menu n'est reconstruit que s'il est visible : inutile de
        // fabriquer une douzaine d'acteurs Clutter toutes les 60 s pour personne.
        if (!this.menu.isOpen) return;
        this._renderRows(data);
    }

    _renderForce(data) {
        // L'arrêt forcé n'est proposé qu'au processus qui vient de résister, et
        // seulement tant que l'analyse le voit encore sous le même jeton.
        this._forceSection.removeAll();
        processRows(data).forEach((row) => {
            if (!this._resisted.has(row.kill_token)) return;
            let item = keepOpen(new PopupMenu.PopupIconMenuItem(
                "Forcer l'arrêt : " + row.display_name + ", PID " + row.pid,
                "process-stop", St.IconType.SYMBOLIC));
            item.label.style = "font-weight: bold;";
            item.connect("activate", () => this._forceKill(row));
            this._forceSection.addMenuItem(item);
        });
    }

    // L'état qui, s'il change, fait retirer une ligne de la sélection : on ne
    // garde pas cochée une ligne qui a perdu sa confirmation ou gagné une
    // protection depuis qu'on l'a cochée. Il faut la recocher en la voyant.
    _stateOf(row) {
        let members = row.kind === "process" ? [row] : row.members;
        let prot = [];
        members.forEach((m) => (m.protections || []).forEach((p) => {
            if (prot.indexOf(p) < 0) prot.push(p);
        }));
        return { confirmed: !!row.confirmed, protections: prot };
    }

    _visibleRows(data) {
        let out = [];
        SECTIONS.forEach((section) => {
            (data.sections[section] || []).forEach((row) => out.push({ row: row, section: section }));
        });
        return out;
    }

    // Tout ce qui peut être coché : les lignes, et les membres d'un groupe par
    // nom (sessions), qui s'arrêtent chacun seul. Pas ceux d'un groupe
    // d'application, dont l'unité d'arrêt est le groupe.
    _unitRows(data) {
        let out = [];
        this._visibleRows(data).forEach(({ row }) => {
            out.push(row);
            if (row.kind === "process_group" && row.group_type === "names") out.push(...row.members);
        });
        return out;
    }

    // Une ligne cochée, ou armée par un premier clic, ne tient plus si elle a
    // disparu, perdu sa confirmation ou gagné une protection : la décision avait
    // été prise sur ce qu'on voyait, il faut la reprendre en voyant la nouvelle.
    _stillAsDecided(current, key, before) {
        let row = current.get(key);
        if (!row || !isStoppable(row)) return false;
        let now = this._stateOf(row);
        return !((before.confirmed && !now.confirmed)
            || now.protections.some((p) => before.protections.indexOf(p) < 0));
    }

    _pruneDecisions(data) {
        let current = new Map();
        this._unitRows(data).forEach((row) => current.set(rowKey(row), row));
        this._selected.forEach((before, key) => {
            if (!this._stillAsDecided(current, key, before)) this._selected.delete(key);
        });
        if (this._armed && !this._stillAsDecided(current, this._armed.key, this._armed.state))
            this._armed = null;
    }

    // Cinnamon ferme le menu dès que l'acteur qui a le focus clavier disparaît
    // (popupMenu.js, _onKeyFocusChanged), et l'élément sous la souris prend ce
    // focus. Cliquer « Sélectionner plusieurs… », « Arrêter ? » ou déplier un
    // groupe reconstruisait l'élément cliqué, donc fermait le menu ; une analyse
    // arrivée pendant que la souris était sur une ligne aussi. Avant de
    // reconstruire, le focus qui est dans une partie reconstruite revient au
    // menu lui-même, là où Cinnamon le met à l'ouverture.
    _releaseFocus(parts) {
        let focus = global.stage.key_focus;
        if (!focus || !parts.some((part) => part.actor.contains(focus))) return;
        // Un bouton reconnaissable (« Arrêter ? », déplier) le retrouve ensuite.
        if (focus._focusKey && !this._focusAfter) this._focusAfter = focus._focusKey;
        this.menu.actor.grab_key_focus();
    }

    _renderRows(data) {
        if (!data) return;
        this._shown = data;
        this._focusCandidates = [];
        this._releaseFocus([this._forceSection, this._selectSection, this._exclusions.menu]
            .concat(GROUPS.map((def) => this._groups[def.key].menu)));
        this._renderForce(data);
        this._pruneDecisions(data);

        let buckets = { confirmed: [], watch: [], apps: [] };
        this._visibleRows(data).forEach((entry) => {
            buckets[groupOf(entry.row, entry.section)].push(entry.row);
        });

        GROUPS.forEach((def) => {
            let sub = this._groups[def.key];
            sub.menu.removeAll();
            let rows = buckets[def.key];
            if (!rows.length) {
                sub.actor.hide();
                return;
            }
            sub.actor.show();
            sub.label.text = def.title + "  (" + rows.length + ")";
            rows.forEach((row) => {
                sub.menu.addMenuItem(this._renderRow(row, 0, false));
                if (row.kind === "process_group" && this._expanded.has(row.group_key)) {
                    // Groupe d'application : l'unité d'arrêt est le groupe, ses
                    // membres sont montrés sans bouton. Groupe par nom (sessions) :
                    // affichage seulement, chaque membre s'arrête seul (D2).
                    let unit = row.group_type !== "names";
                    row.members.forEach((m) => sub.menu.addMenuItem(this._renderRow(m, 1, unit)));
                }
            });
        });

        this._renderSelectBar();
        this._renderExclusions(data);

        // Le focus clavier suit l'élément sur lequel on vient d'agir : le menu
        // est reconstruit, l'ancien bouton n'existe plus.
        if (this._focusAfter) {
            let target = this._focusCandidates.find((a) => a._focusKey === this._focusAfter);
            this._focusAfter = null;
            if (target) target.grab_key_focus();
        }
    }

    _renderExclusions(data) {
        let sub = this._exclusions;
        sub.menu.removeAll();
        let list = data.exclusions || [];
        if (!list.length) {
            sub.actor.hide();
            return;
        }
        sub.actor.show();
        sub.label.text = "Exclusions  (" + list.length + ")";
        list.forEach((ex) => {
            let item = new PopupMenu.PopupBaseMenuItem({ activate: false });
            let line = rowBox(item);
            let box = new St.BoxLayout({ vertical: true, style: "padding: 2px 0;" });
            let name = ex.label || "Exclusion sans nom";
            box.add(new St.Label({ text: name }));
            let bits = [EXCLUSION_KINDS[ex.kind] || "commande"];
            if (ex.added_at) bits.push("exclu " + formatStart(ex.added_at));
            // Faite avant que l'applet retienne les noms, et pas croisée depuis :
            // la signature seule permet de la reconnaître.
            if (!ex.label) bits.push("ancienne, signature " + ex.sig.slice(0, 8));
            box.add(new St.Label({ text: bits.join("  ·  "), style: "font-size: 0.85em;",
                opacity: SECONDARY }));
            line.add(box, { expand: true });
            let btn = new St.Button({ label: "Réactiver", can_focus: true,
                style: "padding: 2px 8px;", accessible_name: "Réactiver " + name });
            new Tooltips.Tooltip(btn, "Signaler de nouveau " + name);
            btn.connect("clicked", () => {
                this._exclude({ remove: [ex.sig] }, name + " sera de nouveau signalé.");
                return Clutter.EVENT_STOP;
            });
            line.add(btn, CENTERED);
            sub.menu.addMenuItem(item);
        });
    }

    _selectedRows() {
        if (!this._shown) return [];
        return this._unitRows(this._shown).filter((row) => this._selected.has(rowKey(row)));
    }

    _renderSelectBar() {
        this._releaseFocus([this._selectSection]);
        this._selectSection.removeAll();
        if (!this._selecting) {
            let enter = keepOpen(new PopupMenu.PopupIconMenuItem(
                "Sélectionner plusieurs…", "object-select", St.IconType.SYMBOLIC));
            enter.connect("activate", () => this._enterSelection());
            this._selectSection.addMenuItem(enter);
            return;
        }
        let rows = this._selectedRows();
        let bytes = 0, estimated = false;
        rows.forEach((row) => { bytes += row.cost; estimated = estimated || row.estimated; });
        let label = rows.length
            ? "Arrêter la sélection (" + rows.length + " · " + (estimated ? "≈ " : "")
              + formatSize(bytes) + ")"
            : "Arrêter la sélection (rien de coché)";
        let go = keepOpen(new PopupMenu.PopupIconMenuItem(
            label, "media-playback-stop", St.IconType.SYMBOLIC));
        if (rows.length) {
            go.label.style = "font-weight: bold;";
            go.connect("activate", () => this._stop(this._selectedRows(), true));
        } else {
            go.setSensitive(false);
        }
        this._selectSection.addMenuItem(go);

        let cancel = keepOpen(new PopupMenu.PopupIconMenuItem(
            "Annuler", "window-close", St.IconType.SYMBOLIC));
        cancel.connect("activate", () => this._leaveSelection());
        this._selectSection.addMenuItem(cancel);
    }

    // Entrer dans le mode est le premier temps, « Arrêter la sélection » le
    // second (D3). Les confirmés sont précochés ; le reste se coche à la main.
    _enterSelection() {
        this._selecting = true;
        this._armed = null;
        this._selected.clear();
        if (this._shown) {
            this._unitRows(this._shown).forEach((row) => {
                if (row.confirmed && isStoppable(row))
                    this._selected.set(rowKey(row), this._stateOf(row));
            });
        }
        this._renderRows(this._shown);
    }

    _leaveSelection() {
        this._selecting = false;
        this._selected.clear();
        this._renderRows(this._shown);
    }

    _onMenuOpened() {
        // Afficher immédiatement le dernier résultat connu, puis rafraîchir :
        // le menu ne doit jamais s'ouvrir sur du vide.
        if (this._last) this._renderRows(this._last);
        // Les confirmés sont ce qu'on vient voir : leur sous-menu s'ouvre seul.
        let confirmed = this._groups.confirmed;
        if (confirmed.actor.visible && !confirmed.menu.isOpen) confirmed.menu.open(false);
        this._scan();
    }

    _onMenuClosed() {
        this._armed = null;
        if (this._selecting) {
            this._selecting = false;
            this._selected.clear();
            this._renderSelectBar();
        }
    }

    // ---------------------------------------------------------------- scan

    // Icône propre à l'applet, recolorée par le thème comme une icône symbolique :
    // contour (rien à signaler), silhouette pleine (fantômes confirmés), « ! » (erreur).
    _setIcon(state) {
        this.set_applet_icon_symbolic_path(
            this.metadata.path + "/icons/ghost-" + state + "-symbolic.svg");
    }

    _helperArgs(extra) {
        // argv, jamais une chaîne shell : les chemins de projet et les tokens
        // passent en arguments.
        let argv = ["python3", HELPER,
            "--hog-mb", String(this.hog_mb),
            "--min-age-server", String(this.min_age_server),
            "--min-age-orphan", String(this.min_age_orphan),
            "--container-idle", String(this.container_idle),
            "--container-cpu-pct", String(this.container_cpu_pct)];
        if (!this.scan_containers) argv.push("--no-containers");
        if (!this.group_apps) argv.push("--no-group-apps");
        argv.push("--group-names", String(this.group_names || ""));
        return extra ? argv.concat(extra) : argv.concat(["--json"]);
    }

    _runHelper(argv, onDone) {
        let proc;
        try {
            proc = new Gio.Subprocess({
                argv: argv,
                flags: Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
            });
            proc.init(null);
        } catch (e) {
            global.logError("[" + UUID + "] lancement du helper impossible : " + e);
            onDone(null, String(e));
            return null;
        }

        proc.communicate_utf8_async(null, null, (source, result) => {
            if (this._destroyed) return;
            let ok, stdout, stderr;
            try {
                [ok, stdout, stderr] = source.communicate_utf8_finish(result);
            } catch (e) {
                onDone(null, String(e));
                return;
            }
            if (!stdout) {
                onDone(null, stderr || "sortie vide");
                return;
            }
            try {
                onDone(JSON.parse(stdout), null);
            } catch (e) {
                onDone(null, "JSON illisible : " + e);
            }
        });
        return proc;
    }

    _scan(force) {
        // Une seule analyse à la fois. Une analyse demandée pendant qu'une autre
        // est en cours (après un arrêt, un clic sur « Actualiser ») est gardée et
        // lancée à la fin de celle-ci : elles ne se marchent pas dessus.
        if (this._scanning) {
            if (force) this._scanAgain = true;
            return;
        }
        this._scanning = true;

        let seq = ++this._scanSeq;
        this._runHelper(this._helperArgs(null), (data, err) => {
            this._scanning = false;
            // La séquence d'abord : un résultat obsolète, même en erreur, ne
            // doit rien afficher par-dessus un plus récent.
            if (seq >= this._appliedSeq) this._applyScan(seq, data, err);
            if (this._scanAgain && !this._destroyed) {
                this._scanAgain = false;
                this._scan();
            }
        });
    }

    _applyScan(seq, data, err) {
        if (err || !data) {
            global.logError("[" + UUID + "] analyse échouée : " + err);
            this.set_applet_tooltip("Analyse impossible — voir les journaux");
            this._setIcon("error");
            return;
        }
        if (data.ok === false) {
            this.set_applet_label("");
            this._setIcon("error");
            this.set_applet_tooltip(data.message || "Erreur du helper");
            this._summary.label.text = data.message || "Erreur du helper";
            return;
        }
        this._appliedSeq = seq;
        this._last = data;
        this._render(data);
    }

    // ---------------------------------------------------------------- actions

    // Toute demande d'arrêt du menu, d'une ligne ou d'une sélection, passe par
    // --batch : le moteur refait une analyse et refuse ce qui a changé depuis
    // ce qui était affiché. Le menu reste ouvert, la ligne passe « arrêt en cours ».
    _stop(rows, fromSelection) {
        rows = rows.filter((row) => !this._pending.has(rowKey(row)));
        if (!rows.length) return;
        let keys = rows.map(rowKey);
        keys.forEach((k) => this._pending.add(k));
        if (fromSelection) {
            this._selecting = false;
            this._selected.clear();
        }
        if (this.menu.isOpen) this._renderRows(this._shown);

        let spec = JSON.stringify({ targets: rows.map(targetOf) });
        let args = this._helperArgs(["--batch", spec, "--wait", String(this.term_wait)]);
        this._runHelper(args, (res, err) => {
            keys.forEach((k) => this._pending.delete(k));
            if (err || !res || !res.ok || !res.results || res.results.length !== rows.length) {
                Main.notifyError("Processus fantômes", rows.length > 1
                    ? "Impossible d'arrêter la sélection."
                    : "Impossible d'arrêter " + rows[0].display_name + ".");
                if (err) global.logError("[" + UUID + "] arrêt : " + err);
                this._scan(true);
                return;
            }
            this._report(rows, res.results);
            this._scan(true);
        });
    }

    _memberName(row, failure) {
        if (failure.container) {
            let m = row.members.find((x) => x.id === failure.container);
            return m ? (m.service || m.name) : String(failure.container).slice(0, 12);
        }
        let members = row.kind === "process" ? [row] : row.members;
        let m = members.find((x) => x.pid === failure.pid);
        return (m ? m.display_name : "PID") + " (PID " + failure.pid + ")";
    }

    _report(rows, results) {
        let lines = [], freed = 0, stopped = 0, problems = 0, resisted = false;
        rows.forEach((row, i) => {
            let res = results[i];
            let name = row.display_name;
            if (!res.ok) {
                problems++;
                lines.push(name + " : arrêt refusé, " + refusalText(res) + ". Rien n'a été arrêté.");
                return;
            }
            (res.still_alive || []).forEach((s) => this._resisted.add(s.token));
            let members = row.kind === "process" ? [row] : row.members;
            let done = res.stopped || [];
            let doneBytes = members
                .filter((m) => done.indexOf(row.kind === "container" ? m.id : m.pid) >= 0)
                .reduce((sum, m) => sum + m.cost, 0);
            if (!row.estimated) freed += doneBytes;
            let freedText = row.estimated || !doneBytes ? "" : " — " + formatSize(doneBytes) + " libérés";

            if (res.result === "stopped") {
                stopped++;
                if (row.kind === "container")
                    lines.push(name + " arrêté" + (members.length > 1 ? " (" + members.length
                        + " conteneurs)" : "") + freedText + ". Il peut être relancé.");
                else lines.push(name + " arrêté" + (members.length > 1 ? " (" + members.length
                        + " processus)" : "") + freedText + ".");
            } else if (res.result === "already_gone") {
                lines.push(name + " était déjà arrêté.");
            } else if (res.result === "still_alive") {
                resisted = true;
                lines.push(name + " résiste à l'arrêt propre. « Forcer l'arrêt » est proposé "
                    + "en haut du menu.");
            } else {
                problems++;
                if (done.length) stopped++;
                let failed = (res.failed || []).map((f) => this._memberName(row, f));
                let alive = (res.still_alive || []).map((s) => this._memberName(row, s));
                let text = name + " : " + done.length + " sur " + members.length + " arrêtés" + freedText;
                if (failed.length) text += ". Échec pour : " + failed.join(", ");
                if (alive.length) {
                    resisted = true;
                    text += ". Résiste : " + alive.join(", ") + " (« Forcer l'arrêt » en haut du menu)";
                }
                lines.push(text + ".");
            }
        });

        let body = lines.join("\n");
        if (rows.length > 1) {
            let head = stopped + " sur " + rows.length + " arrêtés";
            if (freed) head += " — " + formatSize(freed) + " libérés";
            body = head + ".\n" + body;
        }
        if (problems) Main.notifyError("Processus fantômes", body);
        else Main.notify("Processus fantômes", body);
    }

    _forceKill(row) {
        // L'arrêt forcé suit un arrêt propre déjà autorisé : il ne repasse pas
        // par une nouvelle analyse (le processus a pu fermer son port sans
        // sortir), mais le jeton est revalidé avant SIGKILL.
        let args = this._helperArgs([
            "--kill", String(row.pid),
            "--token", row.kill_token,
            "--wait", String(this.term_wait),
            "--force"
        ]);
        this._runHelper(args, (res, err) => {
            if (err || !res) {
                Main.notifyError("Processus fantômes",
                    "Impossible d'arrêter " + row.display_name + ".");
                return;
            }
            if (!res.ok) {
                Main.notifyError("Processus fantômes", row.display_name + " : arrêt refusé, "
                    + refusalText(res) + ".");
                this._scan(true);
                return;
            }
            if (res.result === "still_alive") {
                Main.notifyError("Processus fantômes",
                    row.display_name + " (PID " + row.pid + ") est toujours là après "
                    + "l'arrêt forcé. Actualisez dans un moment pour voir s'il a disparu.");
                this._scan(true);
                return;
            }
            this._resisted.delete(row.kill_token);
            Main.notify("Processus fantômes", row.display_name + " arrêté"
                + (row.estimated ? "." : " — " + formatSize(row.cost) + " libérés."));
            this._scan(true);
        });
    }

    _ignore(row) {
        // Portée « commande » : la signature est normalisée, donc elle survit à
        // un changement de port aléatoire tout en distinguant deux process du
        // même projet. Un groupe s'exclut membre par membre.
        let kind = row.kind === "container"
            ? (row.members.length > 1 ? "compose" : "container") : "process";
        let entries = row.kind === "process_group"
            ? row.members.map((m) => ({ sig: m.ignore_signature, label: m.display_name, kind: "process" }))
            : [{ sig: row.ignore_signature, label: row.display_name, kind: kind }];
        this._exclude({ add: entries },
            row.display_name + " ne sera plus signalé. Réactivable dans « Exclusions ».");
    }

    // Seule écriture des exclusions : sur un clic. Les noms retrouvés par
    // l'analyse pour les anciennes exclusions partent avec, pour être retenus ;
    // l'analyse, elle, n'écrit jamais.
    _exclude(spec, message) {
        let labels = {};
        ((this._shown && this._shown.exclusions) || []).forEach((ex) => {
            if (ex.label_found) labels[ex.sig] = ex.label;
        });
        spec.labels = labels;
        this._runHelper(this._helperArgs(["--exclude", JSON.stringify(spec)]), (res, err) => {
            if (err || !res || !res.ok) {
                Main.notifyError("Processus fantômes", "Exclusion impossible");
                return;
            }
            Main.notify("Processus fantômes", message);
            this._scan(true);
        });
    }

    // ---------------------------------------------------------------- cycle de vie

    _restartTimer() {
        this._stopTimer();
        let seconds = Math.max(30, this.refresh_seconds || 60);
        this._timerId = Mainloop.timeout_add_seconds(seconds, () => {
            if (this._destroyed) return false;
            this._scan();
            return true;   // relancer
        });
    }

    _stopTimer() {
        if (this._timerId) {
            Mainloop.source_remove(this._timerId);
            this._timerId = 0;
        }
    }

    _onSettingsChanged() {
        this._restartTimer();
        this._scan(true);
    }

    on_applet_clicked() {
        this.menu.toggle();
    }

    on_applet_removed_from_panel() {
        // Sans ceci, chaque rechargement de Cinnamon empile un timer de plus.
        this._destroyed = true;
        this._stopTimer();
        if (this.settings) this.settings.finalize();
    }
}

function main(metadata, orientation, panelHeight, instanceId) {
    return new GhostProcessesApplet(metadata, orientation, panelHeight, instanceId);
}
