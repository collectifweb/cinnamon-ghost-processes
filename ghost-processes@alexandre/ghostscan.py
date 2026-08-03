#!/usr/bin/env python3
"""Détecte les processus « fantômes » : applications de développement lancées puis
oubliées, qui tournent sans fenêtre et consomment RAM et swap.

Sortie JSON sur stdout, destinée à l'applet Cinnamon ghost-processes@alexandre.

Ordre de scan (impératif — voir docs/plan-ghost-processes.md) :
  1. passe légère sur tous les processus (RSS via statm, VmSwap via /proc/PID/status)
  2. garde-fous non mémoire (blacklist, UID, ancêtres protégés, ignorés)
  3. pré-filtrage : règles serveur/orphelin + pré-filtre glouton sur RSS+VmSwap
  4. memory_full_info() sur les seules lignes retenues
  5. classification finale et totaux sur USS+swap

memory_full_info() lit /proc/PID/smaps_rollup : 1,87 ms par processus, soit 389 ms
pour tous. memory_info() coûte 3,5 ms au total. D'où l'appel tardif et ciblé.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

try:
    import psutil
except ImportError:
    json.dump({"ok": False, "error": "psutil_missing",
               "message": "python3-psutil n'est pas installé (sudo apt install python3-psutil)"},
              sys.stdout)
    sys.stdout.write("\n")
    sys.exit(0)

MB = 1024 * 1024

# --------------------------------------------------------------------------
# Garde-fous : jamais listés, jamais tuables.
# --------------------------------------------------------------------------

BLACKLIST_EXACT = {
    "systemd", "init", "cinnamon", "cinnamon-launch", "cinnamon-sessio",
    "cinnamon-session", "cinnamon-killer-daemon", "Xorg", "X", "lightdm",
    "nemo-desktop", "nemo", "dbus-daemon", "dbus-launch", "pulseaudio",
    "pipewire", "pipewire-pulse", "wireplumber", "dconf-service", "dconf",
    "gnome-keyring-d", "gnome-keyring-daemon", "ssh-agent", "gpg-agent",
    "polkitd", "obexd", "zeitgeist-daemo", "zeitgeist-fts", "upowerd",
    "xdg-permission-", "xdg-document-po", "at-spi-bus-laun", "at-spi2-registr",
    "csd-printer", "ibus-daemon", "ibus-x11", "ibus-memconf", "ibus-engine-simple",
    "ibus-extension-", "ibus-portal", "blueman-applet", "blueman-tray",
    "nm-applet", "mintUpdate", "mintreport-tray", "mintupdate-launc",
}

# Préfixes de nom (comm est tronqué à 15 caractères par le noyau).
BLACKLIST_PREFIXES = (
    "csd-", "gvfs", "gvfsd", "xdg-desktop-por", "evolution-", "ibus-",
    "at-spi", "kworker", "systemd-", "cinnamon-",
)

# Fragments de ligne de commande ou de chemin d'exécutable.
BLACKLIST_SUBSTRINGS = (
    "crashpad_handler", "chrome_crashpad", "/usr/lib/systemd/",
    "cinnamon-settings", "cinnamon-screensaver",
)

# Le helper et l'applet eux-mêmes.
SELF_MARKERS = ("ghostscan.py", "ghost-processes@alexandre")

# --------------------------------------------------------------------------
# Signaux de détection
# --------------------------------------------------------------------------

PROJECT_MARKERS = (
    ".git", "package.json", "pyproject.toml", "Cargo.toml", "go.mod",
    "composer.json", "Gemfile", "requirements.txt", "setup.py", "pom.xml",
    "build.gradle", "Makefile", ".project-root",
)

# Noms trop génériques pour être affichés tels quels.
GENERIC_NAMES = {
    "MainThread", "node", "python", "python3", "python3.10", "python3.11",
    "python3.12", "python3.13", "ruby", "php", "deno", "bun", "java", "sh",
    "bash", "electron", "Thread", "tokio-runtime-w",
}

# Marqueurs d'un exécutable « de développement ».
DEV_EXEC_MARKERS = (
    "/.venv/", "/venv/", "/node_modules/", "/nvm/", "/.nvm/", "/node-versions/",
    "/.local/share/pnpm/", "/.rbenv/", "/.pyenv/", "/target/debug/",
    "/.cargo/", "/.bun/", "/.deno/", "/site-packages/",
)
DEV_EXEC_BASENAMES = {
    "node", "deno", "bun", "python", "python3", "ruby", "php", "dotnet",
    "cargo", "go", "java", "npm", "pnpm", "yarn", "vite", "webpack", "flask",
    "gunicorn", "uvicorn", "django-admin", "rails", "nodemon", "tsx", "ts-node",
}
DEV_CMD_HINTS = (
    "npm", "pnpm", "yarn", "vite", "webpack", "next", "nuxt", "nodemon",
    "flask", "uvicorn", "gunicorn", "django", "rails", "serve", "dev",
    "runserver", "watch", "start",
)

# Arguments volatils retirés de la signature d'ignoré : sans cela, un port
# aléatoire (OpenDesign tire 40421 puis 36333) rendrait la signature instable
# entre deux lancements.
VOLATILE_ARG_RE = re.compile(
    r"^(--?(port|p|inspect|inspect-brk|debug-port|pid|token|session|socket|"
    r"fd|instance|user-data-dir|cache-dir|crash-dumps-dir|log-file)[=:].*|"
    r"--?(port|p|inspect|token|fd)$|"
    r"/(tmp|run|proc|dev)/.*|"
    r"[0-9]{2,6}|"
    r"[0-9a-f]{16,}|"
    r".*\.(sock|pid|lock)$)", re.IGNORECASE)

CONFIG_DIR = os.path.join(
    os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")),
    "ghost-processes")
IGNORED_PATH = os.path.join(CONFIG_DIR, "ignored.json")

_SERVICE_CACHE = {"at": 0.0, "pids": frozenset()}
_DESKTOP_CACHE = {"at": 0.0, "names": frozenset()}

# Chaque scan est un nouveau processus Python : un cache en mémoire ne survit pas
# d'une invocation à l'autre. systemctl coûte 43 ms et la lecture des .desktop
# 6 ms — les persister sur disque évite de les repayer à chaque scan.
CACHE_DIR = os.path.join(
    os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")),
    "ghost-processes")


def _cache_read(name, ttl):
    try:
        path = os.path.join(CACHE_DIR, name)
        if time.time() - os.path.getmtime(path) > ttl:
            return None
        with open(path, "r") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _cache_write(name, value):
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        path = os.path.join(CACHE_DIR, name)
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(value, fh)
        os.replace(tmp, path)
    except OSError:
        pass


# --------------------------------------------------------------------------
# Lectures /proc et signaux système
# --------------------------------------------------------------------------

def read_vmswap(pid):
    """Swap en octets via /proc/PID/status. ~0,03 ms, contre 1,87 ms pour smaps_rollup."""
    try:
        with open("/proc/%d/status" % pid, "rb") as fh:
            for line in fh:
                if line.startswith(b"VmSwap:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def window_pids():
    """PID possédant une fenêtre, via wmctrl.

    Retourne (pids, ok). ok=False si le signal est indisponible (pas de DISPLAY,
    wmctrl absent) : l'appelant doit alors basculer en mode conservateur, car
    « aucune fenêtre » deviendrait vrai pour tout le monde.
    """
    try:
        out = subprocess.run(["wmctrl", "-lp"], capture_output=True, text=True,
                             timeout=3)
    except (OSError, subprocess.SubprocessError):
        return set(), False
    if out.returncode != 0:
        return set(), False
    pids = set()
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) > 2 and parts[2].isdigit():
            pids.add(int(parts[2]))
    return pids, True


def systemd_user_service_pids():
    """MainPID des services systemd --user réellement actifs, avec cache 5 min.

    La remontée d'ancêtres ne convient pas pour ce signal : OpenDesign descend de
    `systemd --user` sans être un service, tandis que Syncthing descend de
    `cinnamon`. Seul systemctl distingue les vrais services.
    """
    now = time.time()
    if now - _SERVICE_CACHE["at"] < 300:
        return _SERVICE_CACHE["pids"]
    cached = _cache_read("services.json", 300)
    if cached is not None:
        _SERVICE_CACHE["at"] = now
        _SERVICE_CACHE["pids"] = frozenset(cached)
        return _SERVICE_CACHE["pids"]
    pids = set()
    try:
        out = subprocess.run(
            ["systemctl", "--user", "show", "--property=MainPID",
             "--property=Id", "--state=running", "--type=service", "*"],
            capture_output=True, text=True, timeout=3)
        for line in out.stdout.splitlines():
            if line.startswith("MainPID="):
                try:
                    pid = int(line.split("=", 1)[1])
                except ValueError:
                    continue
                if pid > 0:
                    pids.add(pid)
    except (OSError, subprocess.SubprocessError):
        pass
    _cache_write("services.json", sorted(pids))
    _SERVICE_CACHE["at"] = now
    _SERVICE_CACHE["pids"] = frozenset(pids)
    return _SERVICE_CACHE["pids"]


def desktop_app_binaries():
    """Basenames des exécutables déclarés par des fichiers .desktop, cache 5 min."""
    now = time.time()
    if now - _DESKTOP_CACHE["at"] < 300 and _DESKTOP_CACHE["names"]:
        return _DESKTOP_CACHE["names"]
    cached = _cache_read("desktop.json", 600)
    if cached is not None:
        _DESKTOP_CACHE["at"] = now
        _DESKTOP_CACHE["names"] = frozenset(cached)
        return _DESKTOP_CACHE["names"]
    names = set()
    dirs = ["/usr/share/applications", "/usr/local/share/applications",
            os.path.expanduser("~/.local/share/applications"),
            "/var/lib/flatpak/exports/share/applications",
            "/var/lib/snapd/desktop/applications"]
    for d in dirs:
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for entry in entries:
            if not entry.endswith(".desktop"):
                continue
            try:
                with open(os.path.join(d, entry), "r", errors="replace") as fh:
                    for line in fh:
                        if line.startswith("Exec="):
                            cmd = line[5:].strip().split()
                            if cmd:
                                names.add(os.path.basename(cmd[0]))
                            break
            except OSError:
                continue
    _cache_write("desktop.json", sorted(names))
    _DESKTOP_CACHE["at"] = now
    _DESKTOP_CACHE["names"] = frozenset(names)
    return _DESKTOP_CACHE["names"]


def is_dev_runtime(info):
    """Le processus tourne-t-il sous un interpréteur ou un outil de développement ?

    Pour un venv Python, `exe` pointe vers l'interpréteur système
    (/usr/bin/python3.12) : le marqueur `.venv` n'apparaît que dans argv[0].
    Il faut donc examiner l'exécutable ET la ligne de commande.
    """
    exe = info.get("exe") or ""
    argv0 = info["argv"][0] if info.get("argv") else ""
    blob = "%s %s" % (exe, info.get("cmdline_raw") or "")
    if any(m in blob for m in DEV_EXEC_MARKERS):
        return True
    for path in (exe, argv0):
        base = os.path.basename(path or "")
        # python3.12 -> python3, node-22 -> node
        base = re.sub(r"[-_]?\d+(\.\d+)*$", "", base)
        if base in DEV_EXEC_BASENAMES:
            return True
    return False


def is_desktop_app(name, exe, desktop_bins):
    """Le processus correspond-il à une application installée ?

    L'exécutable ne sert de clé que s'il n'est pas un interpréteur : `python3.12`
    figure dans les .desktop du système, et matcher dessus exempterait tout script
    Python — dont aparte, le fantôme principal.
    """
    if name and name in desktop_bins:
        return True
    base = os.path.basename(exe or "")
    if not base or base in GENERIC_NAMES or base in DEV_EXEC_BASENAMES:
        return False
    return base in desktop_bins


def find_project_root(path):
    """Remonte jusqu'à 8 niveaux à la recherche d'un marqueur de projet."""
    if not path or path == "/":
        return None
    home = os.path.expanduser("~")
    cur = path
    for _ in range(8):
        if cur in ("/", home) or not cur:
            return None
        try:
            for marker in PROJECT_MARKERS:
                if os.path.exists(os.path.join(cur, marker)):
                    return cur
        except OSError:
            return None
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent
    return None


# --------------------------------------------------------------------------
# Identité des processus
# --------------------------------------------------------------------------

def kill_token(info):
    """Token éphémère et strict, revalidé juste avant chaque signal.

    create_time est indispensable : sans lui, un serveur redémarré avec la même
    commande dans le même dossier produirait un token identique alors que ce
    n'est plus le processus observé au scan.
    """
    raw = "|".join(str(x) for x in (
        info["pid"], "%.3f" % info["create_time"], info["uid"], info["exe"],
        info["cwd"], info["cmdline_raw"], info["ppid"], info["pgid"], info["sid"]))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


def normalize_cmdline(argv):
    """Retire les arguments volatils pour obtenir une commande stable."""
    kept = []
    for i, arg in enumerate(argv):
        if i == 0:
            kept.append(os.path.basename(arg))
            continue
        if VOLATILE_ARG_RE.match(arg):
            kept.append("<var>")
            continue
        if arg.startswith("/") and len(arg) > 60:
            kept.append(os.path.basename(arg))
            continue
        kept.append(arg)
    return " ".join(kept[:12])


def ignore_signature(info):
    """Signature persistante et normalisée, stable entre deux lancements.

    Volontairement distincte du token de kill : celui-ci doit être instable
    d'un lancement à l'autre, celle-ci doit survivre aux redémarrages.
    """
    anchor = info["project"] or info["cwd"] or ""
    family = os.path.basename(info["exe"] or info["name"] or "")
    raw = "%s|%s|%s" % (anchor, family, normalize_cmdline(info["argv"]))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


def display_name(info):
    """Nom lisible : `ps` affiche « MainThread » pour OpenDesign."""
    name = info["name"] or "?"
    if name not in GENERIC_NAMES:
        return name
    if info["project"]:
        base = os.path.basename(info["project"])
    elif info["cwd"] and info["cwd"] != os.path.expanduser("~"):
        base = os.path.basename(info["cwd"])
    else:
        for arg in info["argv"][1:]:
            if not arg.startswith("-"):
                base = os.path.basename(arg)
                break
        else:
            return name
    interp = os.path.basename(info["exe"] or "")
    interp = re.sub(r"[\d.]+$", "", interp)
    return "%s (%s)" % (base, interp) if interp and base else (base or name)


# --------------------------------------------------------------------------
# Liste d'ignorés
# --------------------------------------------------------------------------

def load_ignored():
    try:
        with open(IGNORED_PATH, "r") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"commands": [], "projects": [], "once": []}
    for key in ("commands", "projects", "once"):
        data.setdefault(key, [])
    return data


def save_ignored(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = IGNORED_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, IGNORED_PATH)


def is_ignored(info, ignored):
    if info["ignore_signature"] in ignored["commands"]:
        return "command"
    if info["project"] and info["project"] in ignored["projects"]:
        return "project"
    for entry in ignored["once"]:
        if (entry.get("pid") == info["pid"]
                and abs(entry.get("create_time", 0) - info["create_time"]) < 0.01):
            return "once"
    return None


# --------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------

def blacklisted(name, exe, cmdline):
    if name in BLACKLIST_EXACT:
        return True
    if any(name.startswith(p) for p in BLACKLIST_PREFIXES):
        return True
    blob = "%s %s" % (exe or "", cmdline or "")
    if any(s in blob for s in BLACKLIST_SUBSTRINGS):
        return True
    if any(s in blob for s in SELF_MARKERS):
        return True
    return False


def collect(uid):
    """Passe légère : tous les processus de l'utilisateur, signaux non coûteux."""
    procs = {}
    fields = ["pid", "ppid", "name", "uids", "create_time"]
    for proc in psutil.process_iter(fields):
        try:
            data = proc.info
            if data["uids"].real != uid:
                continue
            procs[data["pid"]] = {
                "pid": data["pid"],
                "ppid": data["ppid"] or 0,
                "name": data["name"] or "",
                "uid": uid,
                "create_time": data["create_time"] or 0.0,
                "_proc": proc,
            }
        except (psutil.Error, KeyError, AttributeError):
            continue
    return procs


def ancestors(pid, procs, limit=24):
    out = []
    cur = procs.get(pid)
    seen = set()
    while cur and len(out) < limit:
        parent = cur["ppid"]
        if parent <= 1 or parent in seen:
            break
        seen.add(parent)
        out.append(parent)
        cur = procs.get(parent)
    return out


def has_window_in_tree(pid, procs, wins):
    if pid in wins:
        return True
    return any(a in wins for a in ancestors(pid, procs))


def listening_ports():
    ports = {}
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.pid:
                ports.setdefault(conn.pid, []).append(
                    {"ip": conn.laddr.ip, "port": conn.laddr.port})
    except (psutil.Error, OSError):
        pass
    return ports


def scan(cfg):
    started = time.time()
    uid = os.getuid()
    self_pid = os.getpid()

    wins, window_ok = window_pids()
    procs = collect(uid)
    ports = listening_ports()
    service_pids = systemd_user_service_pids()
    desktop_bins = desktop_app_binaries()
    ignored = load_ignored()

    protected = set()
    for pid, meta in procs.items():
        if meta["name"] in ("cinnamon", "cinnamon-sessio", "cinnamon-session"):
            protected.update(ancestors(pid, procs))
            protected.add(pid)
    protected.update(ancestors(self_pid, procs))
    protected.add(self_pid)

    now = time.time()
    hog_threshold = cfg["hog_mb"] * MB
    prefilter = hog_threshold * cfg["prefilter_ratio"]

    candidates = []
    for pid, meta in procs.items():
        if pid in protected:
            continue
        proc = meta["_proc"]
        try:
            rss = proc.memory_info().rss
        except psutil.Error:
            continue
        swap = read_vmswap(pid)
        try:
            argv = proc.cmdline()
        except psutil.Error:
            argv = []
        cmdline_raw = " ".join(argv)
        try:
            exe = proc.exe()
        except (psutil.Error, OSError):
            exe = ""
        if blacklisted(meta["name"], exe, cmdline_raw):
            continue
        try:
            cwd = proc.cwd()
        except (psutil.Error, OSError):
            cwd = ""

        visible = has_window_in_tree(pid, procs, wins) if window_ok else True
        proc_ports = ports.get(pid, [])
        age = max(0.0, now - meta["create_time"])

        # Pré-filtrage : les trois règles doivent pouvoir se déclencher.
        # Le pré-filtre glouton porte sur RSS+VmSwap, borne supérieure de
        # USS+swap : un pré-filtre sur RSS seul raterait aparte (RSS 156 Mo,
        # swap 1096 Mo).
        might_serve = bool(proc_ports) and not visible
        might_orphan = meta["ppid"] <= 1 and not visible
        might_hog = (rss + swap) >= prefilter and not visible
        if not (might_serve or might_orphan or might_hog):
            continue

        try:
            pgid = os.getpgid(pid)
        except OSError:
            pgid = 0
        try:
            sid = os.getsid(pid)
        except OSError:
            sid = 0

        info = {
            "pid": pid, "ppid": meta["ppid"], "uid": uid,
            "name": meta["name"], "create_time": meta["create_time"],
            "exe": exe, "cwd": cwd, "argv": argv, "cmdline_raw": cmdline_raw,
            "pgid": pgid, "sid": sid,
            "rss": rss, "swap": swap, "age": age, "ports": proc_ports,
            "visible": visible,
            "project": find_project_root(cwd),
            "is_service": pid in service_pids,
            "is_desktop_app": is_desktop_app(meta["name"], exe, desktop_bins),
            "_proc": proc,
        }
        info["ignore_signature"] = ignore_signature(info)
        skip = is_ignored(info, ignored)
        if skip:
            continue
        candidates.append(info)

    # memory_full_info() uniquement sur les retenus.
    for info in candidates:
        try:
            full = info["_proc"].memory_full_info()
            info["uss"] = full.uss
            info["pss"] = getattr(full, "pss", full.uss)
            info["swap"] = getattr(full, "swap", info["swap"])
        except psutil.Error:
            info["uss"] = info["rss"]
            info["pss"] = info["rss"]

    for info in candidates:
        classify(info, cfg, window_ok)

    entries = [i for i in candidates if i["category"]]
    entries.sort(key=lambda i: -(i["uss"] + i["swap"]))
    return build_output(entries, window_ok, started, cfg)


def classify(info, cfg, window_ok):
    """Règles conjonctives explicites. Le score ne sert qu'au tri et à l'affichage."""
    reasons = []
    cost = info["uss"] + info["swap"]
    dev_exec = is_dev_runtime(info)
    dev_cmd = any(h in (info["cmdline_raw"] or "").lower().split() for h in DEV_CMD_HINTS)
    known_app = info["is_desktop_app"] or info["is_service"]

    info["category"] = None
    info["confirmed"] = False

    if info["ports"]:

        reasons.append("écoute %s" % ", ".join(
            "%s:%d" % (p["ip"], p["port"]) for p in info["ports"][:3]))
    if info["project"]:
        reasons.append("projet %s" % os.path.basename(info["project"]))
    if dev_exec:
        reasons.append("interpréteur de dev")
    if info["ppid"] <= 1:
        reasons.append("orphelin (parent mort)")
    if not info["visible"]:
        reasons.append("aucune fenêtre")
    if info["age"] > 3600:
        reasons.append("actif depuis %dh" % int(info["age"] // 3600))
    if info["is_service"]:
        reasons.append("service systemd --user")
    if info["is_desktop_app"]:
        reasons.append("application de bureau installée")

    # Les règles 1 et 2 priment sur le classement « app de bureau / service ».
    # Aparté installe son propre .desktop, mais l'instance qui traîne est un
    # serveur lancé depuis un projet : la présence d'un lanceur ne l'innocente pas.
    # Le discriminant est l'ancrage dans une racine de projet.

    # 1. Serveur de dev oublié
    if (info["ports"] and info["project"] and (dev_exec or dev_cmd)
            and not info["visible"] and info["age"] >= cfg["min_age_server"]):
        info["category"] = "server"
        info["confirmed"] = window_ok
    # 2. Orphelin de projet
    elif (info["ppid"] <= 1 and info["project"] and (dev_exec or dev_cmd)
            and not info["visible"] and info["age"] >= cfg["min_age_orphan"]):
        info["category"] = "orphan"
        info["confirmed"] = window_ok
    # 3. Section dédiée : affichés avec leur coût, jamais comptés au badge.
    elif known_app:
        info["category"] = "desktop_service"
    # 4. Glouton — suspect, jamais confirmé d'office
    elif cost >= cfg["hog_mb"] * MB and not info["visible"]:
        info["category"] = "hog"
        info["confirmed"] = False
        reasons.append("%.0f Mo mobilisés" % (cost / MB))

    if not window_ok and info["category"]:
        reasons.append("signal fenêtre indisponible — non confirmé")

    info["reasons"] = reasons
    info["score"] = (
        (3 if info["ports"] else 0) + (3 if info["project"] else 0)
        + (2 if dev_exec else 0) + (2 if info["ppid"] <= 1 else 0)
        + (1 if not info["visible"] else 0) + (1 if info["age"] > 7200 else 0))


def build_output(entries, window_ok, started, cfg):
    sections = {"server": [], "orphan": [], "hog": [], "desktop_service": []}
    groups = {}

    for info in entries:
        row = {
            "pid": info["pid"],
            "name": info["name"],
            "display_name": display_name(info),
            "project": info["project"],
            "project_name": os.path.basename(info["project"]) if info["project"] else None,
            "cwd": info["cwd"],
            "exe": info["exe"],
            "cmdline": info["cmdline_raw"][:400],
            "ports": info["ports"],
            "rss": info["rss"],
            "uss": info["uss"],
            "pss": info["pss"],
            "swap": info["swap"],
            "cost": info["uss"] + info["swap"],
            "age": int(info["age"]),
            "category": info["category"],
            "confirmed": info["confirmed"],
            "score": info["score"],
            "reasons": info["reasons"],
            "kill_token": kill_token(info),
            "ignore_signature": info["ignore_signature"],
        }
        sections[info["category"]].append(row)

        if info["confirmed"]:
            key = info["project"] or ("pid:%d" % info["pid"])
            grp = groups.setdefault(key, {
                "key": key,
                "label": (os.path.basename(info["project"]) if info["project"]
                          else display_name(info)),
                "cost": 0, "pids": [], "ports": [],
            })
            grp["cost"] += row["cost"]
            grp["pids"].append(info["pid"])
            grp["ports"].extend(p["port"] for p in info["ports"])

    confirmed = [r for s in sections.values() for r in s if r["confirmed"]]
    total = sum(r["cost"] for r in confirmed)

    return {
        "ok": True,
        "generated_at": time.time(),
        "duration_ms": round((time.time() - started) * 1000, 1),
        "window_signal_ok": window_ok,
        "config": cfg,
        "totals": {
            "confirmed_bytes": total,
            "confirmed_count": len(confirmed),
            "suspect_count": sum(1 for s in sections.values() for r in s
                                 if not r["confirmed"]),
        },
        "groups": sorted(groups.values(), key=lambda g: -g["cost"]),
        "sections": sections,
    }


# --------------------------------------------------------------------------
# Kill
# --------------------------------------------------------------------------

def revalidate(pid, token):
    """Recalcule le token sur le processus vivant et le compare.

    Appelé avant SIGTERM ET avant SIGKILL : entre les deux, le PID peut avoir
    été recyclé par un autre processus.
    """
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            info = {
                "pid": pid,
                "create_time": proc.create_time(),
                "uid": proc.uids().real,
                "exe": _safe(proc.exe),
                "cwd": _safe(proc.cwd),
                "cmdline_raw": " ".join(proc.cmdline()),
                "ppid": proc.ppid(),
            }
        info["pgid"] = os.getpgid(pid)
        info["sid"] = os.getsid(pid)
    except (psutil.Error, OSError) as exc:
        return None, "process_gone: %s" % type(exc).__name__

    if info["uid"] != os.getuid():
        return None, "uid_mismatch"
    if kill_token(info) != token:
        return None, "token_mismatch"
    try:
        name = psutil.Process(pid).name()
    except psutil.Error:
        return None, "process_gone"
    if blacklisted(name, info["exe"], info["cmdline_raw"]):
        return None, "blacklisted"
    return proc, None


def _safe(fn):
    try:
        return fn()
    except (psutil.Error, OSError):
        return ""


def do_kill(pid, token, force, wait):
    proc, err = revalidate(pid, token)
    if err:
        return {"ok": False, "error": err, "pid": pid}

    sig = "SIGKILL" if force else "SIGTERM"
    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
    except psutil.NoSuchProcess:
        return {"ok": True, "pid": pid, "signal": sig, "result": "already_gone"}
    except psutil.AccessDenied:
        return {"ok": False, "error": "access_denied", "pid": pid}

    gone, alive = psutil.wait_procs([proc], timeout=wait)
    if alive:
        return {"ok": True, "pid": pid, "signal": sig, "result": "still_alive",
                "message": "L'arrêt propre a échoué — un arrêt forcé est possible."}
    return {"ok": True, "pid": pid, "signal": sig, "result": "terminated"}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="scan et sortie JSON")
    ap.add_argument("--explain", action="store_true", help="sortie lisible")
    ap.add_argument("--kill", type=int, metavar="PID")
    ap.add_argument("--token", help="token de kill obtenu au scan")
    ap.add_argument("--force", action="store_true", help="SIGKILL au lieu de SIGTERM")
    ap.add_argument("--wait", type=float, default=3.0)
    ap.add_argument("--ignore-add", metavar="SIG")
    ap.add_argument("--ignore-project", metavar="PATH")
    ap.add_argument("--ignore-once", metavar="PID:CREATE_TIME")
    ap.add_argument("--ignore-remove", metavar="SIG")
    ap.add_argument("--ignore-list", action="store_true")
    ap.add_argument("--hog-mb", type=float, default=250.0)
    ap.add_argument("--prefilter-ratio", type=float, default=0.5)
    ap.add_argument("--min-age-server", type=float, default=300.0)
    ap.add_argument("--min-age-orphan", type=float, default=900.0)
    args = ap.parse_args()

    if args.kill is not None:
        if not args.token:
            out(  {"ok": False, "error": "token_required"})
            return
        out(do_kill(args.kill, args.token, args.force, args.wait))
        return

    if args.ignore_list:
        out(load_ignored())
        return

    if args.ignore_add or args.ignore_project or args.ignore_once or args.ignore_remove:
        data = load_ignored()
        if args.ignore_add and args.ignore_add not in data["commands"]:
            data["commands"].append(args.ignore_add)
        if args.ignore_project and args.ignore_project not in data["projects"]:
            data["projects"].append(args.ignore_project)
        if args.ignore_once:
            try:
                pid_s, ct_s = args.ignore_once.split(":", 1)
                data["once"].append({"pid": int(pid_s), "create_time": float(ct_s)})
            except ValueError:
                out({"ok": False, "error": "bad_once_format"})
                return
        if args.ignore_remove:
            data["commands"] = [c for c in data["commands"] if c != args.ignore_remove]
            data["projects"] = [p for p in data["projects"] if p != args.ignore_remove]
        data["once"] = [e for e in data["once"] if psutil.pid_exists(e.get("pid", -1))]
        save_ignored(data)
        out({"ok": True, "ignored": data})
        return

    cfg = {
        "hog_mb": args.hog_mb,
        "prefilter_ratio": args.prefilter_ratio,
        "min_age_server": args.min_age_server,
        "min_age_orphan": args.min_age_orphan,
    }
    result = scan(cfg)

    if args.explain:
        render(result)
    else:
        out(result)


def out(obj):
    json.dump(obj, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


def render(res):
    titles = {"server": "SERVEURS LOCAUX", "orphan": "ORPHELINS",
              "hog": "GLOUTONS (suspects)", "desktop_service": "APPS / SERVICES"}
    print("Scan en %.1f ms — signal fenêtre : %s"
          % (res["duration_ms"], "ok" if res["window_signal_ok"] else "INDISPONIBLE"))
    print("Récupérable (confirmés) : %.0f Mo sur %d process\n"
          % (res["totals"]["confirmed_bytes"] / MB, res["totals"]["confirmed_count"]))
    for key in ("server", "orphan", "hog", "desktop_service"):
        rows = res["sections"][key]
        if not rows:
            continue
        print("=== %s (%d) ===" % (titles[key], len(rows)))
        for r in rows:
            flag = "CONFIRME" if r["confirmed"] else "suspect "
            print("  [%s] %-28s pid=%-7d %6.0f Mo (uss %.0f + swap %.0f)"
                  % (flag, r["display_name"][:28], r["pid"], r["cost"] / MB,
                     r["uss"] / MB, r["swap"] / MB))
            print("           %s" % " · ".join(r["reasons"]))
        print()


if __name__ == "__main__":
    main()
