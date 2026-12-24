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
const Mainloop = imports.mainloop;
const GLib = imports.gi.GLib;
const Gio = imports.gi.Gio;
const St = imports.gi.St;
const Clutter = imports.gi.Clutter;
const Main = imports.ui.main;

const UUID = "ghost-processes@alexandre";
const HELPER = GLib.get_home_dir() + "/.local/share/cinnamon/applets/" + UUID + "/ghostscan.py";
const MB = 1024 * 1024;

const SECTIONS = [
    { key: "server", title: "Serveurs locaux oubliés" },
    { key: "orphan", title: "Orphelins" },
    { key: "container", title: "Conteneurs Docker" },
    { key: "hog", title: "Gros consommateurs (suspects)" },
    { key: "desktop_service", title: "Applications et services" },
    { key: "agent", title: "Sessions d'agents" }
];

// Lignes de processus, membres des groupes compris : chaque processus garde
// son propre jeton, et c'est lui que l'arrêt revalide.
function processRows(data) {
    let out = [];
    SECTIONS.forEach((def) => {
        (data.sections[def.key] || []).forEach((row) => {
            if (row.kind === "process") out.push(row);
            else if (row.kind === "process_group") out.push(...row.members);
        });
    });
    return out;
}

function formatSize(bytes) {
    if (bytes >= 1024 * MB) return (bytes / (1024 * MB)).toFixed(1) + " Go";
    return Math.round(bytes / MB) + " Mo";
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

class GhostProcessesApplet extends Applet.TextIconApplet {
    constructor(metadata, orientation, panelHeight, instanceId) {
        super(orientation, panelHeight, instanceId);

        this.metadata = metadata;
        this._timerId = 0;
        this._scanning = false;
        this._scanSeq = 0;          // séquencement : un résultat obsolète ne doit
        this._appliedSeq = -1;      // jamais remplacer un résultat plus récent
        this._destroyed = false;
        this._last = null;
        this._cancellable = null;
        // Jetons des processus qui ont résisté à l'arrêt propre. Le jeton contient
        // create_time : un PID repris par un autre programme ne correspond plus.
        this._resisted = new Set();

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

        this._sections = {};
        SECTIONS.forEach((def) => {
            let sub = new PopupMenu.PopupSubMenuMenuItem(def.title);
            sub.actor.hide();
            this.menu.addMenuItem(sub);
            this._sections[def.key] = sub;
        });

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        let refresh = new PopupMenu.PopupIconMenuItem(
            "Actualiser", "view-refresh", St.IconType.SYMBOLIC);
        refresh.connect("activate", () => this._scan(true));
        this.menu.addMenuItem(refresh);

        let ignoredItem = new PopupMenu.PopupIconMenuItem(
            "Gérer les exclusions…", "edit-clear", St.IconType.SYMBOLIC);
        ignoredItem.connect("activate", () => {
            GLib.spawn_command_line_async(
                "xdg-open " + GLib.get_home_dir() + "/.config/ghost-processes");
        });
        this.menu.addMenuItem(ignoredItem);
    }

    _renderRow(row, sectionKey) {
        let item = new PopupMenu.PopupBaseMenuItem({ activate: false });

        let box = new St.BoxLayout({ vertical: true, style: "padding: 2px 0;" });

        let titleBox = new St.BoxLayout();
        let label = new St.Label({
            text: row.display_name,
            style: row.confirmed ? "font-weight: bold;" : ""
        });
        titleBox.add(label);

        let cost = new St.Label({
            // Mémoire estimée (sessions d'agents) : marquée comme telle.
            text: "   " + (row.estimated ? "≈ " : "") + formatSize(row.cost),
            style: row.confirmed
                ? "color: #e07a5f; font-weight: bold;"
                : "color: #999;"
        });
        titleBox.add(cost);
        box.add(titleBox);

        // Une ligne de contexte : le port et le projet sont ce qui permet de
        // reconnaître le processus, pas son nom (« MainThread »).
        let bits = [];
        if (row.ports && row.ports.length)
            bits.push("port " + row.ports.map((p) => p.port).join(", "));
        // Un projet compose porte déjà son nom en titre : inutile de le répéter.
        if (row.project_name && row.project_name !== row.display_name)
            bits.push(row.project_name);
        if (row.kind === "process") bits.push("PID " + row.pid);
        else if (row.kind === "process_group") bits.push(row.reasons[0]);
        else if (row.members.length > 1) bits.push(row.members.length + " conteneurs");
        else bits.push("conteneur " + row.short_id);
        bits.push(formatAge(row.age));
        if (row.swap > 0) bits.push("swap " + formatSize(row.swap));

        box.add(new St.Label({
            text: bits.join("  ·  "),
            style: "font-size: 0.8em; color: #999;"
        }));

        box.add(new St.Label({
            text: row.reasons.join(" · "),
            style: "font-size: 0.75em; color: #777; font-style: italic;"
        }));

        item.addActor(box, { expand: true });

        // Sans jeton (identité non établie), rien à arrêter : pas de bouton.
        // Le moteur décide : pas de bouton pour un service (D1).
        let stoppable;
        if (row.kind === "container") stoppable = row.members.every((m) => m.kill_token);
        // Groupe de processus : l'arrêt collectif passe par --batch, qui revalide
        // chaque membre ; tant qu'il n'existe pas, pas de bouton.
        else if (row.kind === "process_group") stoppable = false;
        else stoppable = !!row.kill_token && row.stoppable !== false;
        let killBtn = new St.Button({
            visible: stoppable,
            child: new St.Icon({
                icon_name: row.kind === "container" ? "media-playback-stop" : "window-close",
                icon_type: St.IconType.SYMBOLIC, icon_size: 16
            }),
            style: "padding: 4px;"
        });
        killBtn.connect("clicked", () => {
            this.menu.close();
            this._kill(row, false);
            return Clutter.EVENT_STOP;
        });
        item.addActor(killBtn, { expand: false });

        let ignoreBtn = new St.Button({
            child: new St.Icon({
                icon_name: "list-remove", icon_type: St.IconType.SYMBOLIC, icon_size: 16
            }),
            style: "padding: 4px;"
        });
        ignoreBtn.connect("clicked", () => {
            this.menu.close();
            this._ignore(row);
            return Clutter.EVENT_STOP;
        });
        item.addActor(ignoreBtn, { expand: false });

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

        this._setIcon(count > 0 ? "found" : "idle");

        // « fantôme » plutôt que « processus » : un conteneur en est un aussi.
        let tip = count === 0
            ? "Aucun fantôme détecté"
            : count + " fantôme" + (count > 1 ? "s" : "")
              + " — " + formatSize(total) + " récupérables";
        if (!data.window_signal_ok)
            tip += "\nSignal fenêtre indisponible : aucun processus n'est confirmé "
                + "(les conteneurs restent jugés).";
        // Sans cette ligne, « aucun conteneur » et « Docker en panne » donnent le
        // même écran vide, et rien ne dit si la surveillance tourne encore.
        tip += "\nDocker : " + describeDocker(data.docker);
        tip += "\nAnalyse en " + data.duration_ms + " ms";
        this.set_applet_tooltip(tip);

        this._summary.label.text = count === 0
            ? "Rien à récupérer pour le moment"
            : formatSize(total) + " récupérables sur " + count
              + " fantôme" + (count > 1 ? "s" : "");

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
            let item = new PopupMenu.PopupIconMenuItem(
                "Forcer l'arrêt : " + row.display_name + ", PID " + row.pid,
                "process-stop", St.IconType.SYMBOLIC);
            item.label.style = "color: #e07a5f; font-weight: bold;";
            item.connect("activate", () => this._kill(row, true));
            this._forceSection.addMenuItem(item);
        });
    }

    _renderRows(data) {
        this._renderForce(data);
        SECTIONS.forEach((def) => {
            let sub = this._sections[def.key];
            sub.menu.removeAll();
            let rows = data.sections[def.key] || [];
            if (!rows.length) {
                sub.actor.hide();
                return;
            }
            sub.actor.show();
            sub.label.text = def.title + "  (" + rows.length + ")";
            rows.forEach((row) => sub.menu.addMenuItem(this._renderRow(row, def.key)));
        });

        if (!data.window_signal_ok) {
            this._summary.label.text +=
                "  — signal fenêtre indisponible : aucun processus confirmé";
        }
    }

    _onMenuOpened() {
        // Afficher immédiatement le dernier résultat connu, puis rafraîchir :
        // le menu ne doit jamais s'ouvrir sur du vide.
        if (this._last) this._renderRows(this._last);
        this._scan();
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
        // Pas de scans concurrents : ils se marcheraient dessus et coûteraient
        // pour rien.
        if (this._scanning && !force) return;
        this._scanning = true;

        let seq = ++this._scanSeq;
        this._runHelper(this._helperArgs(null), (data, err) => {
            this._scanning = false;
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
            // Un résultat plus ancien ne doit jamais écraser un plus récent.
            if (seq < this._appliedSeq) return;
            this._appliedSeq = seq;
            this._last = data;
            this._render(data);
        });
    }

    // ---------------------------------------------------------------- actions

    _kill(row, force) {
        // Un conteneur ne s'arrête pas par un signal : `docker stop` laisse
        // l'image et les volumes en place, l'arrêt est réversible.
        if (row.kind === "container") {
            this._stopContainer(row);
            return;
        }
        let args = this._helperArgs([
            "--kill", String(row.pid),
            "--token", row.kill_token,
            "--wait", String(this.term_wait)
        ]);
        if (force) args.push("--force");

        this._runHelper(args, (res, err) => {
            if (err || !res) {
                Main.notifyError("Processus fantômes",
                    "Impossible d'arrêter " + row.display_name);
                return;
            }
            if (!res.ok) {
                this._notifyKillRefused(row, res.error);
                return;
            }
            if (res.result === "still_alive" && force) {
                Main.notifyError("Processus fantômes",
                    row.display_name + " (PID " + row.pid + ") est toujours là après "
                    + "l'arrêt forcé. Actualisez dans un moment pour voir s'il a disparu.");
                this._scan(true);
                return;
            }
            if (res.result === "still_alive") {
                // Le SIGKILL revalide le token à son tour : entre les deux, le
                // PID a pu être recyclé.
                this._resisted.add(row.kill_token);
                Main.notify("Processus fantômes",
                    row.display_name + " (PID " + row.pid + ") résiste à l'arrêt propre. "
                    + "« Forcer l'arrêt » est proposé en haut du menu.");
                this._scan(true);
                return;
            }
            this._resisted.delete(row.kill_token);
            // Une mémoire estimée n'est jamais annoncée comme libérée.
            Main.notify("Processus fantômes", row.display_name + " arrêté"
                + (row.estimated ? "." : " — " + formatSize(row.cost) + " libérés."));
            this._scan(true);
        });
    }

    _stopContainer(row) {
        // Tout le projet compose d'un coup : un jeton par conteneur, et le moteur
        // les revalide tous avant le premier arrêt.
        let extra = ["--wait", String(this.term_wait)];
        row.members.forEach((m) => {
            extra.push("--stop-container", m.id, "--token", m.kill_token);
        });
        let group = row.members.length > 1;
        let what = (group ? "projet " : "conteneur ") + row.display_name;

        this._runHelper(this._helperArgs(extra), (res, err) => {
            if (err || !res) {
                Main.notifyError("Processus fantômes", "Impossible d'arrêter le " + what);
                return;
            }
            if (!res.ok) {
                this._notifyKillRefused(row, res.error);
                return;
            }
            if (res.result === "already_gone") {
                Main.notify("Processus fantômes", "Le " + what + " était déjà arrêté.");
            } else if (res.result === "partial") {
                let names = res.failed.map((f) => {
                    let m = row.members.find((x) => x.id === f.container);
                    return m ? (m.service || m.name) : f.container.slice(0, 12);
                });
                Main.notifyError("Processus fantômes",
                    "Le " + what + " : " + res.stopped.length + " sur "
                    + row.members.length + " conteneurs arrêtés. Échec pour : "
                    + names.join(", ") + ".");
            } else {
                Main.notify("Processus fantômes",
                    "Le " + what + " est arrêté" + (group ? " (" + row.members.length
                    + " conteneurs)" : "") + " — " + formatSize(row.cost)
                    + " libérés. Il peut être relancé.");
            }
            this._scan(true);
        });
    }

    _notifyKillRefused(row, error) {
        let messages = {
            token_mismatch: "Le processus a changé depuis l'analyse : arrêt refusé "
                + "par sécurité. Actualisez puis réessayez.",
            process_gone: "Le processus n'existe plus.",
            blacklisted: "Ce processus est protégé et ne peut pas être arrêté.",
            service: "Ce processus appartient à un service : il ne s'arrête pas "
                + "depuis l'applet.",
            uid_mismatch: "Ce processus ne vous appartient pas.",
            access_denied: "Permission refusée.",
            docker_unreachable: "Docker ne répond plus.",
            inspect_illisible: "Réponse de Docker illisible."
        };
        if (row.kind === "container") {
            messages.token_mismatch = (row.members.length > 1
                ? "Un conteneur du projet a changé depuis l'analyse : rien n'a été arrêté. "
                : "Le conteneur a changé depuis l'analyse : arrêt refusé par sécurité. ")
                + "Actualisez puis réessayez.";
        }
        let key = String(error).split(":")[0];
        Main.notifyError("Processus fantômes",
            messages[key] || ("Arrêt refusé (" + error + ")"));
        this._scan(true);
    }

    _ignore(row) {
        // Portée « commande » : la signature est normalisée, donc elle survit à
        // un changement de port aléatoire tout en distinguant deux process du
        // même projet.
        let args = this._helperArgs(["--ignore-add", row.ignore_signature]);
        this._runHelper(args, (res, err) => {
            if (err || !res || !res.ok) {
                Main.notifyError("Processus fantômes", "Exclusion impossible");
                return;
            }
            Main.notify("Processus fantômes",
                row.display_name + " ne sera plus signalé.");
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
