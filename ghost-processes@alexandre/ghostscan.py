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
import calendar
import hashlib
import json
import os
import re
import socket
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
# Un nom d'outil compte quand il est le programme lancé, ou le script d'un
# interpréteur (`node node_modules/.bin/vite`, `python -m flask`).
DEV_TOOLS = {
    "npm", "pnpm", "yarn", "npx", "bunx", "vite", "webpack", "next", "nuxt",
    "nodemon", "flask", "uvicorn", "gunicorn", "django", "django-admin", "rails",
    "tsx", "ts-node",
}
# Une sous-commande générique ne compte que juste après un lanceur qui en prend
# (`hugo serve`, `manage.py runserver`, `bun run dev`), et telle quelle : après
# un programme quelconque, « dev » ou « start » peut être du texte libre.
DEV_SUBCOMMANDS = {"dev", "start", "serve", "server", "watch", "preview", "runserver"}
DEV_LAUNCHERS = {"manage", "artisan", "hugo", "jekyll", "bun", "deno"}
# Mots qui précèdent le nom du script chez bun et deno : `bun run dev`, `deno task dev`.
SCRIPT_RUNNERS = {"run", "task"}
# Programmes dont le vrai programme est le premier argument (le script).
INTERPRETERS = {"node", "python", "python3", "bun", "deno", "ruby", "php"}
# Par interpréteur : options suivies de code (il n'y a alors pas de script) et
# options suivies d'une valeur, qui n'est pas le script. `-r` veut dire « exécute
# ce code » pour php, « charge ce module » pour node et ruby.
INTERPRETER_OPTIONS = {
    "python": ({"-c"}, {"-W", "-X"}),
    "node": ({"-e", "--eval", "-p", "--print"},
             {"-r", "--require", "--import", "--loader", "--experimental-loader"}),
    "ruby": ({"-e"}, {"-r", "-I", "-C"}),
    "php": ({"-r"}, {"-d", "-c", "-S", "-t"}),
}

# Sessions d'agents (D2, 2026-12-24) : jamais confirmées, mémoire estimée.
AGENT_NAMES = {"claude", "codex"}
# Options qui donnent son nom à une session, dans cet ordre de préférence.
AGENT_NAME_OPTIONS = ("--name", "--remote-control")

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
# Conteneurs Docker
#
# Un conteneur tourne sous root ou sous un compte de service : collect() ne le
# voit jamais, et ses signaux habituels ne veulent rien dire (pas de fenêtre par
# construction, pas de .desktop, cwd sans rapport avec le poste). D'où une source
# séparée, avec sa propre règle : un conteneur oublié est un conteneur dont plus
# personne ne se sert.
# --------------------------------------------------------------------------

DOCKER_SOCKETS = (
    "/var/run/docker.sock",
    "/run/user/%d/docker.sock" % os.getuid(),          # installation rootless
    os.path.expanduser("~/.docker/run/docker.sock"),   # Docker Desktop
)

# Emplacements du suivi noyau d'un conteneur, du plus courant au plus rare.
CGROUP_PATTERNS = (
    "/sys/fs/cgroup/system.slice/docker-%s.scope",  # cgroup v2 piloté par systemd
    "/sys/fs/cgroup/docker/%s",                     # cgroup v2 sans systemd
    "/sys/fs/cgroup/memory/docker/%s",              # cgroup v1
)

CONTAINER_ACTIVITY_CACHE = "containers.json"
CONTAINER_ACTIVITY_TTL = 7 * 86400
# Le seuil processeur est fait pour l'intervalle d'analyse (60 s, 30 au moins).
# Deux analyses à quelques secondes d'écart (menu ouvert, puis clic) gonflent un
# simple contrôle de santé au-dessus du seuil : sous cette fenêtre, le dernier
# taux mesuré sert, et le relevé de départ est gardé.
CONTAINER_MIN_WINDOW = 30.0


def _http_over_unix(sock_path, method, path, timeout):
    """Requête HTTP minimale sur une prise Unix. Retourne (code, en-têtes, corps).

    Volontairement sans dépendance : la commande `docker` coûte un fork complet,
    et le SDK Python n'est pas installé sur le poste. Mesuré à 0,6 ms.
    """
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(sock_path)
        req = ("%s %s HTTP/1.1\r\nHost: docker\r\nAccept: application/json\r\n"
               "Connection: close\r\n\r\n" % (method, path))
        sock.sendall(req.encode("utf-8"))
        chunks = []
        while True:
            block = sock.recv(65536)
            if not block:
                break
            chunks.append(block)
    finally:
        sock.close()

    head, _, body = b"".join(chunks).partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines or not lines[0].startswith(b"HTTP/"):
        raise ValueError("réponse HTTP illisible")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(b":")
        if sep:
            headers[key.strip().lower().decode("latin-1")] = value.strip().decode("latin-1")
    return status, headers, body


def _dechunk(body):
    out = bytearray()
    while body:
        line, sep, rest = body.partition(b"\r\n")
        if not sep:
            break
        try:
            size = int(line.split(b";")[0], 16)
        except ValueError:
            return bytes(body)
        if size == 0:
            break
        out += rest[:size]
        body = rest[size + 2:]
    return bytes(out)


def docker_request(method, path, timeout=1.5):
    """Interroge le démon Docker. Retourne (code, corps), ou (None, b"") s'il est
    hors d'atteinte : démon éteint, ou compte sans accès à la prise."""
    for sock_path in DOCKER_SOCKETS:
        try:
            if not os.path.exists(sock_path):
                continue
            status, headers, body = _http_over_unix(sock_path, method, path, timeout)
        except (FileNotFoundError, ConnectionRefusedError, PermissionError):
            continue     # personne n'écoute ici, ou pas d'accès : le démon est ailleurs
        except (OSError, ValueError, IndexError):
            # Un démon a accepté la connexion, puis a tardé ou mal répondu : c'est
            # lui qui fait foi. Un second démon ne connaît pas ses conteneurs, et
            # son « inconnu » (404) passerait pour « arrêté ».
            return None, b""
        if headers.get("transfer-encoding", "").lower() == "chunked":
            body = _dechunk(body)
        return status, body
    return None, b""


def docker_containers():
    """Conteneurs en cours d'exécution, ou None si Docker est hors d'atteinte.

    None et liste vide veulent dire deux choses différentes : « la surveillance ne
    fonctionne pas » et « elle fonctionne, il n'y a rien à signaler ». L'applet
    doit pouvoir les distinguer, sans quoi l'absence d'affichage est ambiguë.
    """
    status, body = docker_request("GET", "/v1.41/containers/json")
    if status != 200:
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, list) else None


def _read_int(path):
    try:
        with open(path, "rb") as fh:
            return int(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 0


def cgroup_stats(cid):
    """Mémoire et processeur cumulé d'un conteneur, lus dans les compteurs noyau.

    La mémoire suit la formule de `docker stats` — total moins le cache de fichiers
    inactif — pour que le chiffre affiché soit celui qu'Alexandre voit ailleurs.
    """
    for pattern in CGROUP_PATTERNS:
        base = pattern % cid
        if not os.path.isdir(base):
            continue
        current = _read_int(os.path.join(base, "memory.current"))
        inactive = 0
        try:
            with open(os.path.join(base, "memory.stat"), "rb") as fh:
                for line in fh:
                    if line.startswith(b"inactive_file "):
                        inactive = int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pass
        # None et non zéro si le compteur manque : zéro voudrait dire « n'a rien
        # fait », ce que rien ne prouve.
        cpu_usec = None
        try:
            with open(os.path.join(base, "cpu.stat"), "rb") as fh:
                for line in fh:
                    if line.startswith(b"usage_usec "):
                        cpu_usec = int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pass
        return {
            "mem": max(0, current - inactive),
            "swap": _read_int(os.path.join(base, "memory.swap.current")),
            "cpu_usec": cpu_usec,
        }
    return None


def container_token(cid, started_at):
    """Signature d'arrêt. `started_at` distingue un conteneur recréé entre le scan
    et le clic : même identifiant court, mais ce n'est plus la même instance."""
    return hashlib.sha256(
        ("%s|%s" % (cid, started_at)).encode("utf-8", "replace")).hexdigest()[:32]


def container_signature(row):
    """Signature d'exclusion, stable entre deux lancements.

    Ancrée sur le projet compose plutôt que sur le nom du conteneur : wp-env
    recrée ses conteneurs avec un suffixe numérique qui change.
    """
    anchor = row["compose_project"] or row["name"]
    return hashlib.sha256(
        ("docker|%s|%s" % (anchor, row["image"])).encode("utf-8", "replace")
    ).hexdigest()[:32]


def compose_signature(project):
    """Signature d'exclusion d'un projet compose entier : la ligne regroupée
    l'emporte avec elle, y compris les conteneurs qui s'y ajouteront."""
    return hashlib.sha256(
        ("docker-compose|%s" % project).encode("utf-8", "replace")).hexdigest()[:32]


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


def _base(path):
    """Nom de base sans version ni extension : python3.12 -> python3, vite.js -> vite."""
    base = os.path.basename(path or "").lower()
    base = re.sub(r"\.(js|cjs|mjs|ts|py)$", "", base)
    return re.sub(r"[-_]?\d+(\.\d+)*$", "", base)


def _program_index(argv, exe):
    """Position du vrai programme dans argv : 0, ou celle du script quand le
    programme est un interpréteur (le module après `python -m`). None pour un
    interpréteur sans script, dont `python -c` et `node -e` qui reçoivent du code."""
    if not argv:
        return None
    interp = next((b for b in (_base(argv[0]), _base(exe)) if b in INTERPRETERS), None)
    if interp is None:
        return 0
    code_opts, value_opts = INTERPRETER_OPTIONS.get(interp, (set(), set()))
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "-m" and interp == "python":
            return i + 1 if i + 1 < len(argv) else None
        if arg.split("=", 1)[0] in code_opts:
            return None
        if arg in value_opts:
            i += 2
            continue
        if not arg.startswith("-"):
            return i
        i += 1
    return None


def is_dev_runtime(info):
    """Le processus tourne-t-il sous un interpréteur ou un outil de développement ?

    Seuls l'exécutable, argv[0] et le script d'un interpréteur sont examinés,
    jamais le reste de la ligne : une consigne qui cite un chemin `/node_modules/`
    ne fait pas d'une session un programme de développement. Pour un venv Python,
    `exe` pointe vers l'interpréteur système (/usr/bin/python3.12) : le marqueur
    `.venv` n'apparaît que dans argv[0], d'où l'examen des deux.
    """
    exe = info.get("exe") or ""
    argv = info.get("argv") or []
    paths = [exe] + argv[:1]
    idx = _program_index(argv, exe)
    if idx:
        paths.append(argv[idx])
    if any(m in p for p in paths for m in DEV_EXEC_MARKERS):
        return True
    return any(_base(p) in DEV_EXEC_BASENAMES for p in (exe,) + tuple(argv[:1]))


def is_dev_command(argv, exe=""):
    """La commande lance-t-elle un outil de développement (npm run dev, vite, runserver) ?

    Chercher les mots dans toute la ligne faisait d'une session Claude un « serveur
    Vite oublié » : sa consigne, passée en argument, contenait le mot français
    « vite ». On ne regarde donc que le programme (ou le script d'un interpréteur)
    et l'argument qui le suit immédiatement. Un argument avec des espaces est du
    texte libre, jamais une commande.
    """
    idx = _program_index(argv, exe)
    if idx is None or " " in argv[idx]:
        return False
    if _base(argv[idx]) in DEV_TOOLS:
        return True
    # bun et deno prennent une sous-commande à la place d'un script, et eux
    # seuls acceptent `run` ou `task` devant (`bun run dev`, `deno task dev`).
    runner = _base(argv[0]) in ("bun", "deno")
    if runner:
        idx = 0
    if _base(argv[idx]) not in DEV_LAUNCHERS:
        return False
    words = argv[idx + 1:idx + 3]
    if runner and words and words[0] in SCRIPT_RUNNERS:
        words = words[1:]
    return bool(words) and words[0] in DEV_SUBCOMMANDS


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
    if info.get("is_agent"):
        label = agent_label(info["argv"])
        prog = name if name in AGENT_NAMES else _base(info["argv"][0] if info["argv"] else name)
        if not label and info["cwd"] and info["cwd"] != os.path.expanduser("~"):
            label = os.path.basename(info["cwd"])
        return "%s (%s)" % (label, prog) if label else prog
    if info.get("unit") and info.get("origin") == "service":
        return info["unit"]
    if name not in GENERIC_NAMES:
        return name
    # Le dossier courant prime sur la racine du projet : un service lancé dans
    # Projet/sous-outil s'appelle sous-outil, pas Projet.
    if info["cwd"] and info["cwd"] != os.path.expanduser("~"):
        base = os.path.basename(info["cwd"])
    elif info["project"]:
        base = os.path.basename(info["project"])
    else:
        # Seul le script d'un interpréteur sert de titre, et seulement s'il a
        # l'allure d'un nom de fichier ou de module : jamais un mot libre, une
        # URL ou une valeur d'option, qui peuvent porter une donnée privée.
        idx = _program_index(info["argv"], info["exe"])
        arg = info["argv"][idx] if idx else ""
        base = os.path.basename(arg)
        if "://" in arg or not re.fullmatch(r"\w[\w.+-]*", base):
            return name
    interp = os.path.basename(info["exe"] or "")
    interp = re.sub(r"[\d.]+$", "", interp)
    return "%s (%s)" % (base, interp) if interp and base else (base or name)


# --------------------------------------------------------------------------
# Liste d'ignorés
# --------------------------------------------------------------------------

def command_summary(argv, exe=""):
    """Résumé de la commande, construit avec ce qui est reconnu : le programme,
    le script d'un interpréteur, le module après -m, une sous-commande connue.
    Rien d'autre : un argument inconnu peut porter un secret, une URL une clé,
    une consigne d'agent toute une conversation. On ne masque pas l'inconnu,
    on ne le reprend pas."""
    safe = re.compile(r"\w[\w.+-]*")
    prog = os.path.basename(argv[0]) if argv else os.path.basename(exe or "")
    if not safe.fullmatch(prog or ""):
        return "?"
    idx = _program_index(argv, exe)
    if not idx:                       # programme seul, ou interpréteur sans script
        idx = 0
    parts = [prog]
    if idx:
        script = os.path.basename(argv[idx])
        if "://" in argv[idx] or not safe.fullmatch(script):
            return prog
        if argv[idx - 1] == "-m":
            parts.append("-m")
        parts.append(script)
    rest = argv[idx + 1:idx + 3]
    if rest and rest[0] in SCRIPT_RUNNERS:
        parts.append(rest[0])
        rest = rest[1:]
    if rest and rest[0] in DEV_SUBCOMMANDS:
        parts.append(rest[0])
    return " ".join(parts)


def load_ignored():
    try:
        with open(IGNORED_PATH, "r") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"commands": [], "projects": [], "once": []}
    if not isinstance(data, dict):
        data = {}
    for key in ("commands", "projects", "once"):
        if not isinstance(data.get(key), list):
            data[key] = []
    return data


def command_entries(ignored):
    """Exclusions par commande, dans les deux formats qui cohabitent : une
    signature seule (avant le 2026-12-24) ou {sig, label, kind, added_at}."""
    out = []
    for e in ignored["commands"]:
        if isinstance(e, str):
            out.append({"sig": e, "label": None, "kind": None, "added_at": None})
        elif isinstance(e, dict) and isinstance(e.get("sig"), str):
            out.append({"sig": e["sig"], "label": e.get("label"), "kind": e.get("kind"),
                        "added_at": e.get("added_at")})
    return out


def ignored_sigs(ignored):
    return {e["sig"] for e in command_entries(ignored)}


def apply_exclusions(data, spec, now):
    """Seule écriture des exclusions, sur une action explicite : ajout, retrait
    (« Réactiver »), et noms retrouvés pour les anciennes entrées. Une analyse
    n'écrit jamais : elle pourrait rétablir ce qu'on vient de retirer."""
    entries = command_entries(data)
    by_sig = {}
    for e in entries:
        by_sig.setdefault(e["sig"], e)          # dédoublonné par signature
    order = list(dict.fromkeys(e["sig"] for e in entries))
    for sig, label in (spec.get("labels") or {}).items():
        e = by_sig.get(sig)
        if e and not e["label"] and isinstance(label, str):
            e["label"] = label
    for item in spec.get("add") or []:
        sig = item.get("sig") if isinstance(item, dict) else None
        if not isinstance(sig, str) or not sig:
            continue
        old = by_sig.get(sig) or {}
        by_sig[sig] = {"sig": sig, "label": item.get("label") or old.get("label"),
                       "kind": item.get("kind") or old.get("kind"),
                       "added_at": old.get("added_at") or now}
        if sig not in order:
            order.append(sig)
    remove = {r for r in (spec.get("remove") or []) if isinstance(r, str)}
    # Une ancienne entrée restée sans nom reste une chaîne : lisible aussi par
    # une version précédente du moteur.
    data["commands"] = [
        by_sig[s] if (by_sig[s]["label"] or by_sig[s]["kind"] or by_sig[s]["added_at"]) else s
        for s in order if s not in remove]
    data["projects"] = [p for p in data["projects"] if p not in remove]
    return data


KIND_OF_EXCLUSION = ("process", "container", "compose")


def exclusions_view(ignored, found):
    """Les exclusions pour le menu. Le nom d'une ancienne entrée sans nom est
    pris dans l'analyse quand elle l'a croisée (`label_found`), sans l'écrire."""
    out = []
    for e in command_entries(ignored):
        label = e["label"] or found.get(e["sig"])
        out.append({"sig": e["sig"], "label": label,
                    "label_found": not e["label"] and e["sig"] in found,
                    "kind": e["kind"] if e["kind"] in KIND_OF_EXCLUSION else None,
                    "added_at": e["added_at"]})
    for path in ignored["projects"]:
        if isinstance(path, str):
            out.append({"sig": path, "label": os.path.basename(path.rstrip("/")) or path,
                        "label_found": False, "kind": "project", "added_at": None})
    return out


def save_ignored(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = IGNORED_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, IGNORED_PATH)


def is_ignored(info, ignored):
    if info["ignore_signature"] in ignored_sigs(ignored):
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


def read_cgroup(pid):
    """Chemin cgroup v2 du processus (ligne `0::`), None s'il est illisible."""
    try:
        with open("/proc/%d/cgroup" % pid) as fh:
            for line in fh:
                if line.startswith("0::"):
                    return line[3:].strip()
    except OSError:
        pass
    return None


def origin_of(path):
    """Comment le processus a été lancé, d'après la dernière composante de son
    cgroup : (origine, nom). Sans cgroup lisible, « inconnue », sans déduction.

    - app.slice/<nom>.service     → service voulu (systemd --user)
    - <autre>/<nom>.service       → service du bureau (dbus, gvfs, pipewire…)
    - app.slice/app-<id>-<n>.scope → lancement d'une application
    - tmux-spawn-*.scope, vte-spawn-*.scope → volet tmux, terminal
    """
    if not path:
        return ("inconnue", None)
    comps = path.rstrip("/").split("/")
    leaf = comps[-1]
    parent = comps[-2] if len(comps) > 1 else ""
    if leaf.startswith("tmux-spawn-"):
        return ("tmux", None)
    if leaf.startswith("vte-spawn-"):
        return ("terminal", None)
    if leaf.endswith(".service") and not leaf.startswith("user@"):
        unit = leaf[:-len(".service")]
        return ("service", unit) if parent == "app.slice" else ("bureau", unit)
    m = re.match(r"app-(.+?)(?:-\d+)?\.scope$", leaf)
    if m and parent == "app.slice":
        return ("app", m.group(1))
    if re.match(r"session-\w+\.scope$", leaf):
        return ("session", None)
    return ("inconnue", None)


ORIGIN_LABELS = {
    "tmux": "lancé dans tmux",
    "terminal": "lancé dans un terminal",
    "service": "service %s",
    "bureau": "service du bureau %s",
    "app": "application %s",
}


def origin_reason(origin, unit):
    label = ORIGIN_LABELS.get(origin)
    if not label:
        return None
    return label % unit if "%s" in label else label


def is_agent(name, argv, exe):
    """Session d'agent (claude, codex), reconnue par son nom de programme,
    jamais par une recherche dans le texte de la commande."""
    if name in AGENT_NAMES:
        return True
    if argv and _base(argv[0]) in AGENT_NAMES:
        return True
    idx = _program_index(argv, exe)
    return bool(idx) and _base(argv[idx]) in AGENT_NAMES


def agent_label(argv):
    """Nom de la session (`--name`, sinon `--remote-control`), jamais la consigne."""
    for opt in AGENT_NAME_OPTIONS:
        if opt in argv:
            i = argv.index(opt)
            if i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                return argv[i + 1][:60]
    if "--chrome-native-host" in argv:
        return "pont navigateur"
    return None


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
    """Ports en écoute par PID, et connexions établies.

    Tout se lit dans la même passe : net_connections() parcourt déjà /proc/net/tcp
    en entier, le repayer pour les connexions établies serait du gaspillage.

    Retourne (ports, busy) : busy = ports locaux ayant une connexion établie.
    Un serveur dont un port d'écoute y figure est utilisé. On ne demande pas que
    la connexion appartienne au processus : une connexion encore dans la file
    d'attente (pas encore acceptée) n'a pas de PID, et le relais docker-proxy
    des conteneurs tourne sous root. busy vaut None si la lecture a échoué :
    « aucune connexion » ne doit jamais être déduit d'une mesure impossible.
    """
    ports = {}
    busy = set()
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.pid:
                ports.setdefault(conn.pid, []).append(
                    {"ip": conn.laddr.ip, "port": conn.laddr.port})
            elif conn.status == psutil.CONN_ESTABLISHED and conn.laddr:
                busy.add(conn.laddr.port)
    except (psutil.Error, OSError):
        return ports, None
    return ports, busy


def scan(cfg):
    started = time.time()
    uid = os.getuid()
    self_pid = os.getpid()

    wins, window_ok = window_pids()
    procs = collect(uid)
    ports, busy_ports = listening_ports()
    service_pids = systemd_user_service_pids()
    desktop_bins = desktop_app_binaries()
    ignored = load_ignored()
    found = {}      # signature exclue → nom, croisé pendant cette analyse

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
        # Les sessions d'agents passent toutes, légères ou fenêtrées : la
        # demande est de les voir regroupées, pas seulement les grosses.
        agent = is_agent(meta["name"], argv, exe)
        if not (might_serve or might_orphan or might_hog or agent):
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
            "connections_ok": busy_ports is not None,
            "connected": bool(busy_ports and proc_ports and (
                {p["port"] for p in proc_ports} & busy_ports)),
            "project": find_project_root(cwd),
            "is_agent": agent,
            "is_desktop_app": is_desktop_app(meta["name"], exe, desktop_bins),
            "_proc": proc,
        }
        # Origine lue pour les seuls retenus (0,3 ms pour une vingtaine).
        # Service : cgroup d'un service voulu, ou MainPID connu de systemctl,
        # qui ne donne pas toujours le nom de l'unité.
        cgroup = read_cgroup(pid)
        info["origin"], info["origin_name"] = origin_of(cgroup)
        # Un lancement d'application = un scope : clé du regroupement automatique.
        info["scope"] = cgroup.rsplit("/", 1)[-1] if info["origin"] == "app" else None
        info["is_service"] = info["origin"] == "service" or pid in service_pids
        info["unit"] = (info["origin_name"] if info["origin"] in ("service", "bureau")
                        else None)
        info["ignore_signature"] = ignore_signature(info)
        skip = is_ignored(info, ignored)
        if skip:
            if skip == "command":
                found.setdefault(info["ignore_signature"], display_name(info))
            continue
        candidates.append(info)

    # memory_full_info() uniquement sur les retenus. Pas pour les agents :
    # 5,6 ms chacun (16 sessions = 90 ms mesurés le 2026-12-24), pour une
    # mémoire jamais comptée. RSS + swap suffit, annoncée comme estimation.
    for info in candidates:
        info["estimated"] = info["is_agent"]
        if info["is_agent"]:
            info["uss"] = info["pss"] = info["rss"]
            continue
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

    containers = (scan_containers(cfg, busy_ports, ignored, now, found)
                  if cfg["containers"] else [])
    result = build_output(entries, containers, window_ok, started, cfg)
    result["exclusions"] = exclusions_view(ignored, found)
    return result


def docker_state(cfg, containers):
    """Ce que l'applet affiche au survol : la surveillance tourne-t-elle, et sur quoi ?

    Sans cela, « aucun conteneur » et « Docker injoignable » produisent le même
    écran vide, et rien ne distingue une machine au repos d'une fonction en panne.
    """
    if not cfg["containers"]:
        return {"enabled": False, "available": False, "watched": 0}
    if containers is None:
        return {"enabled": True, "available": False, "watched": 0}
    return {"enabled": True, "available": True, "watched": len(containers)}


def _parse_iso(stamp):
    """Horodatage Docker (ISO 8601 UTC, jusqu'à 9 décimales) en secondes Unix."""
    try:
        return float(calendar.timegm(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, TypeError):
        return 0.0


def human_duration(seconds):
    seconds = int(seconds)
    if seconds >= 86400:
        return "%d j" % (seconds // 86400)
    if seconds >= 3600:
        return "%d h" % (seconds // 3600)
    if seconds >= 60:
        return "%d min" % (seconds // 60)
    return "%d s" % seconds


def container_reasons(row):
    reasons = []
    if row["ports"]:
        reasons.append("publie le port %s"
                       % ", ".join(str(p) for p in row["ports"][:3]))
    else:
        reasons.append("aucun port publié")
    if row.get("services"):
        reasons.append("%d conteneurs : %s"
                       % (len(row["services"]), ", ".join(row["services"])))
    elif row["compose_project"]:
        reasons.append("projet %s" % row["compose_project"])
    if "date de démarrage" in row["unmeasured"]:
        reasons.append("date de démarrage inconnue")
    else:
        reasons.append("démarré il y a %s" % human_duration(row["age"]))
    if row["connected"]:
        reasons.append("connexion en cours")
    elif row["measured"] and row["idle_for"] >= 60:
        reasons.append("inutilisé depuis %s" % human_duration(row["idle_for"]))
    if row["cpu_pct"] is not None:
        reasons.append("%.2f %% de processeur" % row["cpu_pct"])
    if not row["measured"]:
        reasons.append("mesure indisponible (%s), jamais confirmé"
                       % ", ".join(row["unmeasured"]))
    return reasons


def scan_containers(cfg, busy_ports, ignored, now, found=None):
    """Conteneurs Docker oubliés.

    Une seule règle, conjonctive : le conteneur tourne, personne n'y est connecté,
    et sa charge processeur reste sous le seuil depuis assez longtemps. La politique
    de redémarrage n'entre pas en compte — `restart: always` sur une base de données
    de développement est un confort, pas une déclaration d'intention.
    """
    containers = docker_containers()
    if containers is None:
        return None
    if not containers:
        return []

    previous = _cache_read(CONTAINER_ACTIVITY_CACHE, CONTAINER_ACTIVITY_TTL) or {}
    fresh = {}
    rows = []

    for entry in containers:
        cid = entry.get("Id") or ""
        if not cid or entry.get("State") != "running":
            continue

        stats = cgroup_stats(cid)
        cpu_usec = stats["cpu_usec"] if stats else None

        # StartedAt plutôt que Created : un conteneur relancé a un compteur
        # processeur remis à zéro, et le dater de sa création ferait conclure à
        # une longue inactivité alors qu'il vient de démarrer. Sans StartedAt,
        # Created ne sert qu'à l'affichage : la date de démarrage reste inconnue.
        started_at = 0.0
        status, body = docker_request("GET", "/v1.41/containers/%s/json" % cid)
        if status == 200:
            try:
                started_at = _parse_iso(json.loads(body)["State"]["StartedAt"])
            except (ValueError, KeyError, TypeError):
                started_at = 0.0
        started_known = bool(started_at)
        if not started_known:
            started_at = float(entry.get("Created") or now)
        age = max(1.0, now - started_at)

        labels = entry.get("Labels") or {}
        names = entry.get("Names") or []
        row = {
            "id": cid,
            "short_id": cid[:12],
            "name": names[0].lstrip("/") if names else cid[:12],
            "image": entry.get("Image") or "",
            "compose_project": labels.get("com.docker.compose.project"),
            "compose_service": labels.get("com.docker.compose.service"),
            "project_dir": labels.get("com.docker.compose.project.working_dir"),
            # IPv4 et IPv6 donnent deux entrées pour la même publication.
            "ports": sorted({p["PublicPort"] for p in (entry.get("Ports") or [])
                             if p.get("PublicPort")}),
            "mem": stats["mem"] if stats else 0,
            "swap": stats["swap"] if stats else 0,
            "age": age,
        }
        row["ignore_signature"] = container_signature(row)
        sigs = ignored_sigs(ignored)
        if found is None:
            found = {}
        if row["ignore_signature"] in sigs:
            found.setdefault(row["ignore_signature"], row["name"])
            continue
        compose_sig = row["compose_project"] and compose_signature(row["compose_project"])
        if compose_sig and compose_sig in sigs:
            found.setdefault(compose_sig, row["compose_project"])
            continue
        if row["project_dir"] and row["project_dir"] in ignored["projects"]:
            continue

        record = previous.get(cid) or {}
        if record.get("started") != started_at:
            record = {}          # conteneur relancé : l'historique ne vaut plus

        # Une mesure indisponible n'est jamais une preuve d'inactivité : le
        # conteneur reste visible, n'est pas confirmé, et aucun faux relevé n'est
        # écrit dans le cache.
        row["unmeasured"] = [label for label, ok in (
            ("processeur", cpu_usec is not None),
            ("date de démarrage", started_known),
            ("connexions", busy_ports is not None)) if not ok]
        row["measured"] = not row["unmeasured"]
        row["connected"] = bool(busy_ports) and any(p in busy_ports for p in row["ports"])
        row["protections"] = (["connected"] if row["connected"] else []) + (
            ["connections_unreadable"] if busy_ports is None else []) + (
            ["unmeasured"] if not row["measured"] else [])
        # Sans date de démarrage vérifiée, l'identité de l'instance n'est pas
        # établie : pas de jeton, donc pas d'arrêt possible.
        row["kill_token"] = container_token(cid, started_at) if started_known else None

        if not row["measured"]:
            row["cpu_pct"] = None
            row["idle_for"] = 0.0
            row["confirmed"] = False
            row["reasons"] = container_reasons(row)
            rows.append(row)
            if record:
                fresh[cid] = record      # l'historique vrai est gardé tel quel
            continue

        last_at, last_cpu = record.get("at"), record.get("cpu")
        short = (last_at and now - last_at < CONTAINER_MIN_WINDOW
                 and record.get("rate") is not None)
        if short:
            rate = record["rate"]
        elif last_at and last_cpu is not None and now > last_at and cpu_usec >= last_cpu:
            rate = (cpu_usec - last_cpu) / 1e6 / (now - last_at)
        else:
            # Premier relevé : le compteur est cumulatif, la moyenne depuis le
            # démarrage sert de repli. Un conteneur qui n'a jamais rien fait est
            # ainsi repérable dès le premier scan, sans attendre le suivant.
            rate = (cpu_usec / 1e6) / age
        working = rate * 100.0 >= cfg["container_cpu_pct"]

        busy_at = record.get("busy_at")
        if busy_at is None:
            busy_at = now if working else started_at
        if row["connected"] or working:
            busy_at = now

        row["cpu_pct"] = round(rate * 100.0, 3)
        row["idle_for"] = max(0.0, now - busy_at)
        row["confirmed"] = row["idle_for"] >= cfg["container_idle"]
        row["reasons"] = container_reasons(row)
        rows.append(row)
        if short:
            fresh[cid] = dict(record, busy_at=busy_at)
        else:
            fresh[cid] = {"cpu": cpu_usec, "at": now, "busy_at": busy_at,
                          "started": started_at, "rate": rate}

    _cache_write(CONTAINER_ACTIVITY_CACHE, fresh)
    rows.sort(key=lambda r: -(r["mem"] + r["swap"]))
    return rows


def _member(row):
    return {"id": row["id"], "short_id": row["short_id"], "name": row["name"],
            "service": row["compose_service"], "kill_token": row["kill_token"],
            "cost": row["mem"] + row["swap"], "confirmed": row["confirmed"],
            "protections": row["protections"]}


def group_containers(rows):
    """Réunit en une seule ligne les conteneurs d'un même projet compose.

    Un wp-env en lance trois à six : on ne travaille jamais sur la moitié d'un
    projet, et les arrêter un par un n'a pas de sens. La ligne n'est confirmée que
    si chaque membre l'est — un seul conteneur utilisé suffit à montrer que le
    projet sert encore. Règle conjonctive, comme pour les processus : d'où
    l'inactivité la plus courte et l'âge le plus jeune, jamais une moyenne.

    Un conteneur lancé hors compose garde sa propre ligne, inchangée.
    """
    order, by_project = [], {}
    for row in rows:
        key = row["compose_project"] or ("container:" + row["id"])
        if key not in by_project:
            by_project[key] = []
            order.append(key)
        by_project[key].append(row)

    lines = []
    for key in order:
        members = by_project[key]
        if len(members) == 1:
            line = dict(members[0], members=[_member(members[0])])
            lines.append(line)
            continue
        first = members[0]
        line = {
            "id": None,
            "short_id": None,
            "name": first["compose_project"],
            "image": "%d conteneurs" % len(members),
            "compose_project": first["compose_project"],
            "compose_service": None,
            "project_dir": first["project_dir"],
            "ports": sorted({p for m in members for p in m["ports"]}),
            "mem": sum(m["mem"] for m in members),
            "swap": sum(m["swap"] for m in members),
            "age": min(m["age"] for m in members),
            "cpu_pct": (round(sum(m["cpu_pct"] for m in members), 3)
                        if all(m["cpu_pct"] is not None for m in members) else None),
            "connected": any(m["connected"] for m in members),
            "measured": all(m["measured"] for m in members),
            "unmeasured": sorted({u for m in members for u in m["unmeasured"]}),
            "idle_for": min(m["idle_for"] for m in members),
            "confirmed": all(m["confirmed"] for m in members),
            "kill_token": None,
            "ignore_signature": compose_signature(first["compose_project"]),
            "services": [m["compose_service"] or m["name"] for m in members],
            "members": [_member(m) for m in members],
        }
        line["reasons"] = container_reasons(line)
        lines.append(line)

    lines.sort(key=lambda r: -(r["mem"] + r["swap"]))
    return lines


def classify(info, cfg, window_ok):
    """Règles conjonctives explicites. Le score ne sert qu'au tri et à l'affichage."""
    reasons = []
    cost = info["uss"] + info["swap"]
    dev_exec = is_dev_runtime(info)
    dev_cmd = is_dev_command(info["argv"], info["exe"])
    known_app = info["is_desktop_app"] or info["is_service"]

    info["category"] = None
    info["confirmed"] = False

    if info["ports"]:

        reasons.append("écoute %s" % ", ".join(
            "%s:%d" % (p["ip"], p["port"]) for p in info["ports"][:3]))
        if info["connected"]:
            reasons.append("connexion en cours")
        elif not info["connections_ok"]:
            reasons.append("connexions illisibles")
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
    origin = origin_reason(info.get("origin"), info.get("origin_name"))
    if origin:
        reasons.append(origin)
    elif info["is_service"]:
        reasons.append("service systemd --user")
    if info["is_desktop_app"]:
        reasons.append("application de bureau installée")

    # Les règles 1 et 2 priment sur le classement « app de bureau / service ».
    # Aparté installe son propre .desktop, mais l'instance qui traîne est un
    # serveur lancé depuis un projet : la présence d'un lanceur ne l'innocente pas.
    # Le discriminant est l'ancrage dans une racine de projet.

    # Un serveur auquel quelqu'un est connecté sert encore, quelle que soit la
    # branche : un serveur connecté dont le parent est mort reste un suspect. Et
    # des connexions illisibles ne prouvent pas qu'il n'y en a aucune.
    unused = info["connections_ok"] and not info["connected"]

    # 0. Décisions d'Alexandre du 2026-12-24, avant les règles 1 et 2 :
    #    une session d'agent porte une conversation (D2) ; un service est lancé
    #    et maintenu exprès (D1). Ni l'une ni l'autre n'est jamais confirmée.
    #    Ce n'est pas l'exemption que l'invariant 3 interdit : un lanceur
    #    .desktop, lui, n'exempte toujours de rien.
    if info.get("is_agent"):
        info["category"] = "agent"
        label = agent_label(info["argv"])
        if label:
            reasons.insert(0, "session %s" % label)
        reasons.append("mémoire estimée")
    elif info["is_service"]:
        info["category"] = "desktop_service"
    # 1. Serveur de dev oublié
    elif (info["ports"] and info["project"] and (dev_exec or dev_cmd)
            and not info["visible"] and info["age"] >= cfg["min_age_server"]):
        info["category"] = "server"
        info["confirmed"] = window_ok and unused
    # 2. Orphelin de projet
    elif (info["ppid"] <= 1 and info["project"] and (dev_exec or dev_cmd)
            and not info["visible"] and info["age"] >= cfg["min_age_orphan"]):
        info["category"] = "orphan"
        # Lecture TCP en échec : la liste de ports vide ne prouve pas qu'il n'en a
        # aucun. On ne confirme pas.
        info["confirmed"] = window_ok and unused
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


# Ce qui protège une cible au moment de l'arrêt. Un identifiant inconnu dans une
# référence envoyée par l'applet fait refuser la cible.
PROTECTIONS = {"connected", "connections_unreadable", "unmeasured", "window",
               "window_signal_lost", "service"}
# Celles-là refusent l'arrêt quelle que soit la référence (D1).
ABSOLUTE_PROTECTIONS = {"service"}


def process_protections(info, window_ok):
    prot = []
    if info["connected"]:
        prot.append("connected")
    if not info["connections_ok"]:
        prot.append("connections_unreadable")
    if not window_ok:
        prot.append("window_signal_lost")
    elif info["visible"]:
        prot.append("window")
    if info["is_service"]:
        prot.append("service")
    return prot


def _program(info):
    """Nom de programme servant au regroupement par nom (claude, slack…)."""
    if info.get("is_agent"):
        prog = info["name"] if info["name"] in AGENT_NAMES else None
        idx = _program_index(info["argv"], info["exe"])
        return prog or (_base(info["argv"][idx]) if idx is not None else info["name"])
    return info["name"]


def _process_group(gtype, ident, members):
    first = members[0]
    agents = first["category"] == "agent"
    projects = {m["project"] for m in members}
    origins = {(m["origin"], m["origin_reason"]) for m in members}
    reasons = ["%d %s" % (len(members), "sessions" if agents else "processus")]
    if len(origins) == 1 and first["origin_reason"]:
        reasons.append(first["origin_reason"])
    if agents:
        reasons.append("mémoire estimée")
    ports = []
    for m in members:
        ports.extend(p for p in m["ports"] if p not in ports)
    return {
        "kind": "process_group",
        "group_type": gtype,
        "group_key": "%s:%s" % (gtype, ident),
        "pid": 0,
        "name": first["name"],
        "display_name": ("Sessions %s" % ident.capitalize()) if agents else (
            ident if gtype == "names" else first["display_name"]),
        "project": first["project"] if len(projects) == 1 else None,
        "project_name": first["project_name"] if len(projects) == 1 else None,
        "ports": ports,
        "rss": sum(m["rss"] for m in members),
        "uss": sum(m["uss"] for m in members),
        "pss": sum(m["pss"] for m in members),
        "swap": sum(m["swap"] for m in members),
        "cost": sum(m["cost"] for m in members),
        "age": min(m["age"] for m in members),
        "category": first["category"],
        # Comme un projet compose : confirmé seulement si chaque membre l'est.
        "confirmed": all(m["confirmed"] for m in members),
        "score": max(m["score"] for m in members),
        "reasons": reasons,
        "kill_token": None,
        "ignore_signature": None,
        "origin": first["origin"] if len(origins) == 1 else None,
        "estimated": any(m["estimated"] for m in members),
        # Arrêt collectif : seulement un lancement d'application dont chaque
        # membre est arrêtable. Jamais par le nom (affichage seulement), jamais
        # pour des sessions d'agents (une conversation chacune).
        "stoppable": gtype == "app" and all(m["stoppable"] and m["kill_token"]
                                            for m in members),
        "members": members,
    }


def group_processes(rows, cfg):
    """Regroupe les lignes d'une même section.

    - par nom : les programmes du réglage « Toujours regrouper » (claude, codex
      par défaut), pour l'affichage seulement ;
    - par lancement : les processus d'un même scope app-*.scope (Slack, Spotify),
      sauf interpréteur générique, si le réglage est actif. Deux python3 dans deux
      volets tmux n'ont jamais le même scope.
    """
    names = set(cfg.get("group_names") or ())
    buckets, out = {}, []
    for row in rows:
        if row["program"] in names:
            key = ("names", row["program"])
        elif (cfg.get("group_apps", True) and row.get("scope")
              and row["name"] not in GENERIC_NAMES
              and _base(row["exe"]) not in INTERPRETERS):
            key = ("app", row["scope"])
        else:
            out.append(row)
            continue
        buckets.setdefault(key, []).append(row)
    for (gtype, ident), members in buckets.items():
        if len(members) == 1:
            out.append(members[0])
        else:
            members.sort(key=lambda m: -m["cost"])
            out.append(_process_group(gtype, ident, members))
    out.sort(key=lambda r: -r["cost"])
    return out


def build_output(entries, containers, window_ok, started, cfg):
    sections = {"server": [], "orphan": [], "hog": [], "desktop_service": [],
                "agent": [], "container": []}
    groups = {}

    for info in entries:
        row = {
            "kind": "process",
            "pid": info["pid"],
            "name": info["name"],
            "display_name": display_name(info),
            "project": info["project"],
            "project_name": os.path.basename(info["project"]) if info["project"] else None,
            "cwd": info["cwd"],
            "exe": info["exe"],
            # Jamais la ligne de commande brute : voir command_summary().
            "command_summary": command_summary(info["argv"], info["exe"]),
            "started_at": info["create_time"],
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
            "origin": info.get("origin"),
            "origin_reason": origin_reason(info.get("origin"), info.get("origin_name")),
            "unit": info.get("unit"),
            "scope": info.get("scope"),
            "program": _program(info),
            "estimated": info.get("estimated", False),
            # D1 : un service ne s'arrête pas d'ici (il serait relancé, ou
            # c'est un service du bureau). L'exclure reste possible.
            "stoppable": not info["is_service"],
            "protections": process_protections(info, window_ok),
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

    for key in ("server", "orphan", "hog", "desktop_service", "agent"):
        sections[key] = group_processes(sections[key], cfg)

    # Le signal fenêtre ne gouverne pas les conteneurs : ils n'en ont jamais par
    # construction. Sans wmctrl, ils restent donc confirmables — la prudence de
    # l'invariant 5 n'a pas d'objet ici.
    for row in group_containers(containers or []):
        crow = {
            "kind": "container",
            "container_id": row["id"],
            "short_id": row["short_id"],
            "pid": 0,
            "name": row["name"],
            "display_name": row["name"],
            "image": row["image"],
            "project": row["project_dir"],
            "project_name": row["compose_project"],
            "cwd": row["project_dir"] or "",
            "exe": "",
            "command_summary": row["image"],
            "started_at": time.time() - row["age"],
            "ports": [{"ip": "", "port": p} for p in row["ports"]],
            "rss": row["mem"], "uss": row["mem"], "pss": row["mem"],
            "swap": row["swap"],
            "cost": row["mem"] + row["swap"],
            "age": int(row["age"]),
            "idle_for": int(row["idle_for"]),
            "cpu_pct": row["cpu_pct"],
            "connected": row["connected"],
            "category": "container",
            "confirmed": row["confirmed"],
            "score": 0,
            "reasons": row["reasons"],
            "kill_token": row["kill_token"],
            "ignore_signature": row["ignore_signature"],
            # L'arrêt passe toujours par les membres, un seul ou tout un projet.
            "members": row["members"],
        }
        sections["container"].append(crow)
        if crow["confirmed"]:
            key = row["project_dir"] or ("container:%s" % row["short_id"])
            grp = groups.setdefault(key, {
                "key": key,
                "label": row["compose_project"] or row["name"],
                "cost": 0, "pids": [], "ports": [],
            })
            grp["cost"] += crow["cost"]
            grp["ports"].extend(row["ports"])

    confirmed = [r for s in sections.values() for r in s if r["confirmed"]]
    total = sum(r["cost"] for r in confirmed)

    return {
        "ok": True,
        "generated_at": time.time(),
        "duration_ms": round((time.time() - started) * 1000, 1),
        "window_signal_ok": window_ok,
        "docker": docker_state(cfg, containers),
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

def live_info(pid):
    """Ce qui entre dans le jeton, lu sur le processus vivant."""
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
    return proc, info


def revalidate(pid, token):
    """Recalcule le token sur le processus vivant et le compare.

    Appelé avant SIGTERM ET avant SIGKILL : entre les deux, le PID peut avoir
    été recyclé par un autre processus.
    """
    try:
        proc, info = live_info(pid)
    except (psutil.NoSuchProcess, ProcessLookupError):
        # ZombieProcess en hérite : mort, en attente d'être ramassé.
        return None, "process_gone"
    except (psutil.Error, OSError) as exc:
        # Accès refusé ou autre : on ne sait pas, ce n'est pas « parti ».
        return None, "unknown: %s" % type(exc).__name__

    if info["uid"] != os.getuid():
        return None, "uid_mismatch"
    if kill_token(info) != token:
        return None, "token_mismatch"
    try:
        name = psutil.Process(pid).name()
    except psutil.NoSuchProcess:
        return None, "process_gone"
    except psutil.Error as exc:
        return None, "unknown: %s" % type(exc).__name__
    if blacklisted(name, info["exe"], info["cmdline_raw"]):
        return None, "blacklisted"
    # D1 : un service ne s'arrête pas d'ici, même avec un jeton valide.
    if origin_of(read_cgroup(pid))[0] == "service" or pid in systemd_user_service_pids():
        return None, "service"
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


def _check_container(cid, token):
    """Revalide le jeton sur le conteneur vivant. Retourne (en_marche, erreur)."""
    status, body = docker_request("GET", "/v1.41/containers/%s/json" % cid)
    if status is None:
        return None, "docker_unreachable"
    if status == 404:
        return False, None
    if status != 200:
        return None, "docker_status_%d" % status
    try:
        detail = json.loads(body)
        started_at = _parse_iso(detail["State"]["StartedAt"])
        running = detail["State"]["Running"]
        if not isinstance(running, bool):
            raise TypeError(running)
    except (ValueError, KeyError, TypeError):
        # Réponse incomplète : état inconnu, jamais « arrêté ».
        return None, "inspect_illisible"
    if not running:
        return False, None
    if container_token(detail.get("Id") or cid, started_at) != token:
        return None, "token_mismatch"
    return True, None


def _stop_container(cid, wait):
    """`docker stop` : signal d'arrêt du conteneur, puis arrêt forcé après `wait` s."""
    status, _ = docker_request(
        "POST", "/v1.41/containers/%s/stop?t=%d" % (cid, int(wait)),
        timeout=int(wait) + 5)
    if status in (204, 304, 404):
        return None
    if status is None:
        return "docker_unreachable"
    return "stop_status_%d" % status


def do_stop_containers(pairs, wait):
    """Arrête un conteneur, ou tout un projet compose, par `docker stop`.

    Jamais par un signal : l'opération est réversible, l'image et les volumes
    restent, le conteneur se relance. Chaque jeton est revalidé AVANT le premier
    arrêt — entre le scan et le clic, un conteneur a pu être recréé sous le même
    nom. Si un seul membre a changé, le projet n'est plus celui qu'on a vu à
    l'écran : rien n'est arrêté.

    Les arrêts partent ensuite en parallèle : un conteneur qui ignore le signal
    d'arrêt fait attendre `wait` secondes, et cette attente ne doit pas
    s'additionner sur les cinq conteneurs d'un wp-env.
    """
    running = []
    for cid, token in pairs:
        alive, err = _check_container(cid, token)
        if err:
            return {"ok": False, "error": err, "container": cid}
        if alive:
            running.append(cid)
    if not running:
        return {"ok": True, "result": "already_gone", "stopped": [], "failed": []}

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(running)) as pool:
        errors = list(pool.map(lambda cid: _stop_container(cid, wait), running))

    stopped = [cid for cid, err in zip(running, errors) if not err]
    failed = [{"container": cid, "error": err}
              for cid, err in zip(running, errors) if err]
    if not stopped:
        return {"ok": False, "error": failed[0]["error"],
                "container": failed[0]["container"], "stopped": [], "failed": failed}
    return {"ok": True, "result": "partial" if failed else "stopped",
            "stopped": stopped, "failed": failed}


# --------------------------------------------------------------------------
# Arrêt par lot : la seule voie depuis le menu
# --------------------------------------------------------------------------
#
# L'applet envoie, pour chaque cible, l'état de référence que l'analyse lui avait
# donné : jetons, `confirmed` et `protections` de chaque membre. Le moteur refait
# une analyse et refuse une cible si, pour un seul membre, l'identité a changé,
# une protection est apparue, une protection absolue s'applique, ou si elle était
# confirmée et ne l'est plus. Un membre absent de la nouvelle analyse est vérifié
# directement : seul un arrêt établi laisse partir les autres. La référence ne
# vient jamais de l'applet elle-même : cocher, décocher, recocher n'y change rien.

def _absent_process_state(pid, token):
    """Membre absent de la nouvelle analyse : arrêté, changé, encore là, ou inconnu."""
    try:
        if psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
            return "gone"
    except psutil.ZombieProcess:       # avant NoSuchProcess, dont il hérite
        return "gone"
    except psutil.NoSuchProcess:
        return "gone"
    except psutil.Error:
        return "unknown"
    _, err = revalidate(pid, token)
    if err == "process_gone":
        return "gone"
    if err == "token_mismatch":
        return "changed"
    # Vivant et identique, mais plus dans l'analyse : fenêtre gagnée, exclu,
    # passé sous le pré-filtre… ou protégé (service, blacklist) : on n'y touche pas.
    return "unknown" if err else "alive"


def _absent_container_state(cid, token):
    alive, err = _check_container(cid, token)
    if err == "token_mismatch":
        return "changed"
    if err:
        return "unknown"
    return "alive" if alive else "gone"


ABSENT_REFUSALS = {"alive": "toujours_en_marche", "changed": "token_mismatch",
                   "unknown": "etat_inconnu"}


def batch_index(result):
    """Membres de la nouvelle analyse : clé → (membre, ligne qui le contient)."""
    procs, conts = {}, {}
    for section in result["sections"].values():
        for row in section:
            if row["kind"] == "process":
                procs[row["pid"]] = (row, None)
            elif row["kind"] == "process_group":
                for m in row["members"]:
                    procs[m["pid"]] = (m, row)
            else:
                for m in row["members"]:
                    conts[m["id"]] = (m, row)
    return procs, conts


def validate_target(target, index, absent_state=None):
    """Décide si une cible peut être arrêtée. Retourne un résultat de refus, ou
    les membres à arrêter et ceux déjà arrêtés. Pure : rien n'est envoyé ici."""
    def refuse(error, member=None, detail=None):
        out = {"ok": False, "result": "refused", "error": error}
        if member is not None:
            out["member"] = member
        if detail:
            out["detail"] = detail
        return out

    kind = target.get("kind") if isinstance(target, dict) else None
    members = target.get("members") if kind else None
    if kind not in ("process", "process_group", "container") or not isinstance(
            members, list) or not members or (kind == "process" and len(members) != 1):
        return refuse("cible_invalide")
    key_name = "id" if kind == "container" else "pid"
    for m in members:
        if (not isinstance(m, dict) or m.get(key_name) is None
                or not isinstance(m.get("token"), str)
                or not set(m.get("protections") or []) <= PROTECTIONS):
            return refuse("reference_invalide")

    procs, conts = index
    table = conts if kind == "container" else procs
    if absent_state is None:
        absent_state = _absent_container_state if kind == "container" else _absent_process_state
    present, gone, parents = [], [], []
    for m in members:
        key = m[key_name]
        cur = table.get(key)
        if cur is None:
            state = absent_state(key, m["token"])
            if state == "gone":
                gone.append(key)
                continue
            return refuse(ABSENT_REFUSALS[state], key)
        row, parent = cur
        if row.get("kill_token") != m["token"]:
            return refuse("token_mismatch", key)
        prot = set(row.get("protections") or [])
        if prot & ABSOLUTE_PROTECTIONS or row.get("stoppable") is False:
            return refuse("service", key)
        if m.get("confirmed") and not row.get("confirmed"):
            return refuse("plus_confirme", key)
        new = prot - set(m.get("protections") or [])
        if new:
            return refuse("nouvelle_protection", key, sorted(new))
        present.append(key)
        parents.append(parent)

    # L'unité d'arrêt : la liste fermée des membres présentés. Un membre nouveau
    # dans la ligne, et ce n'est plus celle qu'on a vue.
    ref_keys = {m[key_name] for m in members}
    if kind == "process" and present and parents[0] is not None \
            and parents[0].get("group_type") != "names":
        # Montré seul, il fait maintenant partie d'un lancement d'application :
        # l'unité d'arrêt est devenue le groupe. Seul un groupe par nom laisse
        # chaque membre s'arrêter seul (D2).
        return refuse("devenu_groupe", present[0])
    if kind != "process" and present:
        lines = {id(p): p for p in parents}
        if len(lines) != 1:
            return refuse("unite_changee")
        line = parents[0]
        if line is None:
            if kind == "container" or len(present) > 1:
                return refuse("unite_changee")
        else:
            if kind == "process_group" and not line.get("stoppable"):
                return refuse("pas_d_arret_collectif")
            if not {m[key_name] for m in line["members"]} <= ref_keys:
                return refuse("nouveau_membre")
    return {"ok": True, "stop": [(k, m["token"]) for k in present
                                 for m in members if m[key_name] == k],
            "gone": gone, "kind": kind}


def do_batch(spec, cfg, wait):
    targets = spec.get("targets") if isinstance(spec, dict) else None
    if not isinstance(targets, list) or not targets:
        return {"ok": False, "error": "batch_invalide"}
    started = time.time()
    index = batch_index(scan(cfg))
    plans = [validate_target(t, index) for t in targets]

    # Processus : tous les jetons revalidés d'abord, puis SIGTERM à tous, puis une
    # seule attente commune. Conteneurs en parallèle pendant ce temps.
    # Revalider et signaler membre par membre arrêterait un groupe à moitié : le
    # jeton contient le parent, et un enfant dont le parent vient de mourir a
    # changé de parent. Entre la revalidation et le signal, psutil revérifie
    # l'identité (numéro et heure de création) : jamais un numéro recyclé.
    results = []
    checked = []
    sent = []
    for plan in plans:
        res = {"ok": plan["ok"]}
        if not plan["ok"]:
            results.append(plan)
            continue
        res.update(stopped=[], still_alive=[], failed=[], gone=list(plan["gone"]))
        results.append(res)
        if plan["kind"] == "container":
            continue
        for pid, token in plan["stop"]:
            proc, err = revalidate(pid, token)
            if err == "process_gone":
                res["gone"].append(pid)
            elif err:
                res["failed"].append({"pid": pid, "error": err})
            else:
                checked.append((res, pid, token, proc))
    for res, pid, token, proc in checked:
        try:
            proc.terminate()
            sent.append((res, pid, token, proc))
        except psutil.NoSuchProcess:
            res["gone"].append(pid)
        except psutil.AccessDenied:
            res["failed"].append({"pid": pid, "error": "access_denied"})

    from concurrent.futures import ThreadPoolExecutor
    container_plans = [(res, plan) for res, plan in zip(results, plans)
                       if plan["ok"] and plan["kind"] == "container" and plan["stop"]]
    with ThreadPoolExecutor(max_workers=max(1, len(container_plans))) as pool:
        futures = [(res, pool.submit(do_stop_containers, plan["stop"], wait))
                   for res, plan in container_plans]
        if sent:
            _, alive = psutil.wait_procs([p for _, _, _, p in sent], timeout=wait)
            alive = set(alive)
            for res, pid, token, proc in sent:
                if proc in alive:
                    res["still_alive"].append({"pid": pid, "token": token})
                else:
                    res["stopped"].append(pid)
        for res, fut in futures:
            out = fut.result()
            if not out.get("ok") and "stopped" not in out:
                res["failed"].append({"container": out.get("container"),
                                      "error": out.get("error")})
            else:
                res["stopped"].extend(out.get("stopped", []))
                res["failed"].extend(out.get("failed", []))

    for res in results:
        if not res["ok"]:
            continue
        done = res["stopped"]
        if res["failed"] or res["still_alive"]:
            res["result"] = "partial" if done else (
                "still_alive" if res["still_alive"] and not res["failed"] else "failed")
        elif done:
            res["result"] = "stopped"
        else:
            res["result"] = "already_gone"
    return {"ok": True, "results": results,
            "duration_ms": round((time.time() - started) * 1000, 1)}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="scan et sortie JSON")
    ap.add_argument("--explain", action="store_true", help="sortie lisible")
    ap.add_argument("--kill", type=int, metavar="PID")
    ap.add_argument("--token", action="append",
                    help="jeton obtenu au scan : un par --kill ou --stop-container")
    ap.add_argument("--force", action="store_true", help="SIGKILL au lieu de SIGTERM")
    ap.add_argument("--wait", type=float, default=3.0)
    ap.add_argument("--ignore-add", metavar="SIG")
    ap.add_argument("--ignore-project", metavar="PATH")
    ap.add_argument("--ignore-once", metavar="PID:CREATE_TIME")
    ap.add_argument("--ignore-remove", metavar="SIG")
    ap.add_argument("--exclude", metavar="JSON",
                    help='exclusions, en une demande : {"add": [{"sig", "label", "kind"}], '
                         '"remove": [sig], "labels": {sig: nom}} (voie du menu)')
    ap.add_argument("--ignore-list", action="store_true")
    ap.add_argument("--hog-mb", type=float, default=250.0)
    ap.add_argument("--prefilter-ratio", type=float, default=0.5)
    ap.add_argument("--min-age-server", type=float, default=300.0)
    ap.add_argument("--min-age-orphan", type=float, default=900.0)
    ap.add_argument("--stop-container", metavar="ID", action="append",
                    help="répétable : un projet compose s'arrête en entier")
    ap.add_argument("--container-idle", type=float, default=14400.0,
                    help="inactivité avant de signaler un conteneur (défaut 4 h)")
    ap.add_argument("--container-cpu-pct", type=float, default=0.5,
                    help="charge sous laquelle un conteneur est jugé au repos")
    ap.add_argument("--no-containers", action="store_true",
                    help="ne pas interroger Docker")
    ap.add_argument("--no-group-apps", action="store_true",
                    help="ne pas regrouper les processus d'un même lancement d'application")
    ap.add_argument("--group-names", default="claude,codex",
                    help="programmes toujours regroupés, séparés par des virgules")
    ap.add_argument("--batch", metavar="JSON",
                    help="arrêt de plusieurs cibles, chacune revalidée sur une "
                         "nouvelle analyse (voie unique du menu)")
    args = ap.parse_args()

    cfg = {
        "hog_mb": args.hog_mb,
        "prefilter_ratio": args.prefilter_ratio,
        "min_age_server": args.min_age_server,
        "min_age_orphan": args.min_age_orphan,
        "containers": not args.no_containers,
        "container_idle": args.container_idle,
        "container_cpu_pct": args.container_cpu_pct,
        "group_apps": not args.no_group_apps,
        "group_names": [n.strip() for n in args.group_names.split(",") if n.strip()],
    }

    if args.batch is not None:
        try:
            spec = json.loads(args.batch)
        except ValueError:
            out({"ok": False, "error": "batch_invalide"})
            return
        out(do_batch(spec, cfg, args.wait))
        return

    if args.stop_container:
        # Un jeton par conteneur, dans le même ordre.
        if not args.token or len(args.token) != len(args.stop_container):
            out({"ok": False, "error": "token_required"})
            return
        out(do_stop_containers(list(zip(args.stop_container, args.token)),
                               args.wait))
        return

    if args.kill is not None:
        if not args.token or len(args.token) != 1:
            out(  {"ok": False, "error": "token_required"})
            return
        out(do_kill(args.kill, args.token[0], args.force, args.wait))
        return

    if args.ignore_list:
        out(load_ignored())
        return

    if (args.ignore_add or args.ignore_project or args.ignore_once or args.ignore_remove
            or args.exclude is not None):
        data = load_ignored()
        spec = {"add": [{"sig": args.ignore_add}] if args.ignore_add else [],
                "remove": [args.ignore_remove] if args.ignore_remove else []}
        if args.exclude is not None:
            try:
                spec = json.loads(args.exclude)
                if not isinstance(spec, dict):
                    raise ValueError
            except ValueError:
                out({"ok": False, "error": "exclude_invalide"})
                return
        data = apply_exclusions(data, spec, time.time())
        if args.ignore_project and args.ignore_project not in data["projects"]:
            data["projects"].append(args.ignore_project)
        if args.ignore_once:
            try:
                pid_s, ct_s = args.ignore_once.split(":", 1)
                data["once"].append({"pid": int(pid_s), "create_time": float(ct_s)})
            except ValueError:
                out({"ok": False, "error": "bad_once_format"})
                return
        data["once"] = [e for e in data["once"] if psutil.pid_exists(e.get("pid", -1))]
        save_ignored(data)
        out({"ok": True, "ignored": data})
        return

    result = scan(cfg)

    if args.explain:
        render(result)
    else:
        out(result)


def out(obj):
    json.dump(obj, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


def describe_docker(state):
    if not state["enabled"]:
        return "surveillance désactivée"
    if not state["available"]:
        return "injoignable"
    n = state["watched"]
    if n == 0:
        return "aucun conteneur en cours"
    return "%d conteneur%s surveillé%s" % (n, "s" if n > 1 else "", "s" if n > 1 else "")


def render(res):
    titles = {"server": "SERVEURS LOCAUX", "orphan": "ORPHELINS",
              "hog": "GLOUTONS (suspects)", "desktop_service": "APPS / SERVICES",
              "agent": "SESSIONS D'AGENTS", "container": "CONTENEURS DOCKER"}
    print("Scan en %.1f ms — signal fenêtre : %s"
          % (res["duration_ms"], "ok" if res["window_signal_ok"] else "INDISPONIBLE"))
    count = res["totals"]["confirmed_count"]
    print("Récupérable (confirmés) : %.0f Mo sur %d fantôme%s"
          % (res["totals"]["confirmed_bytes"] / MB, count, "s" if count > 1 else ""))
    print("Docker : %s\n" % describe_docker(res["docker"]))
    for key in ("server", "orphan", "container", "hog", "desktop_service", "agent"):
        rows = res["sections"][key]
        if not rows:
            continue
        print("=== %s (%d) ===" % (titles[key], len(rows)))
        for r in rows:
            flag = "CONFIRME" if r["confirmed"] else "suspect "
            if r["kind"] == "process_group":
                ident = "%d %s" % (len(r["members"]),
                                   "sessions" if key == "agent" else "processus")
            elif key != "container":
                ident = "pid=%d" % r["pid"]
            elif len(r["members"]) > 1:
                ident = "%d conteneurs" % len(r["members"])
            else:
                ident = "id=%s" % r["short_id"]
            print("  [%s] %-30s %-16s %6.0f Mo (%s %.0f + swap %.0f)"
                  % (flag, r["display_name"][:30], ident, r["cost"] / MB,
                     "rss" if r.get("estimated") else "uss",
                     r["uss"] / MB, r["swap"] / MB))
            print("           %s" % " · ".join(r["reasons"]))
            if r["kind"] == "process_group":
                print("           membres : %s" % ", ".join(
                    "%s (pid %d)" % (m["display_name"], m["pid"]) for m in r["members"]))
        print()


if __name__ == "__main__":
    main()
