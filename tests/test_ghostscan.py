#!/usr/bin/env python3
"""Tests de classification sur fixtures simulées.

Tester uniquement sur la machine vivante ne suffit pas : les processus changent,
et les cas dangereux (cinnamon, apps au systray) ne sont pas reproductibles à la
demande. Chaque fixture correspond à un cas réel observé ou redouté.

Lancement : python3 tests/test_ghostscan.py
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "ghost-processes@alexandre"))

import ghostscan as gs  # noqa: E402

MB = 1024 * 1024
HOUR = 3600

CFG = {"hog_mb": 250.0, "prefilter_ratio": 0.5,
       "min_age_server": 300.0, "min_age_orphan": 900.0,
       "containers": True, "container_idle": 4 * HOUR, "container_cpu_pct": 0.5}

NO_IGNORE = {"commands": [], "projects": [], "once": []}


def make(name, exe="", cwd="", argv=None, ports=None, ppid=100, rss=50 * MB,
         swap=0, uss=None, age=10 * HOUR, visible=False, project=None,
         is_service=False, is_desktop_app=False, connected=False,
         connections_ok=True):
    """Construit une fixture de processus prête pour classify()."""
    argv = argv if argv is not None else [exe or name]
    info = {
        "pid": 4242, "ppid": ppid, "uid": 1000, "name": name,
        "create_time": time.time() - age,
        "exe": exe, "cwd": cwd, "argv": argv, "cmdline_raw": " ".join(argv),
        "pgid": 4242, "sid": 4242,
        "rss": rss, "swap": swap, "uss": rss if uss is None else uss,
        "pss": rss, "age": age, "ports": ports or [],
        "visible": visible, "project": project,
        "is_service": is_service, "is_desktop_app": is_desktop_app,
        "connected": connected, "connections_ok": connections_ok,
    }
    return info


def classify(info, window_ok=True):
    gs.classify(info, CFG, window_ok)
    return info


class TestRealGhosts(unittest.TestCase):
    """Les cas qui motivent le projet doivent être confirmés."""

    def test_aparte_orphelin_venv_avec_port(self):
        # Cas réel : PID 228575, 1,22 Go de swap, 46 h, port 8765.
        # Piège : aparte installe son propre .desktop.
        info = classify(make(
            "aparte", exe="/usr/bin/python3.12",
            cwd="/home/alexandre/Apps-coding/Murmur",
            argv=["/home/alexandre/murmur/.venv/bin/python",
                  "/home/alexandre/murmur/.venv/bin/aparte", "desktop", "--no-browser"],
            ports=[{"ip": "127.0.0.1", "port": 8765}], ppid=1,
            rss=156 * MB, swap=1096 * MB, uss=146 * MB, age=46 * HOUR,
            project="/home/alexandre/Apps-coding/Murmur", is_desktop_app=True))
        self.assertEqual(info["category"], "server")
        self.assertTrue(info["confirmed"],
                        "aparte doit être confirmé malgré son lanceur .desktop")

    def test_opendesign_node_nomme_mainthread(self):
        # Cas réel : ps affiche « MainThread », port aléatoire.
        info = classify(make(
            "MainThread",
            exe="/home/alexandre/.local/share/nvm/node-versions/v24.15.0/bin/node",
            cwd="/home/alexandre/open-design",
            argv=["node", "server.js"],
            ports=[{"ip": "127.0.0.1", "port": 40421}],
            rss=2947 * MB, uss=1986 * MB, swap=910 * MB,
            project="/home/alexandre/open-design"))
        self.assertEqual(info["category"], "server")
        self.assertTrue(info["confirmed"])

    def test_nom_lisible_remplace_mainthread(self):
        info = make("MainThread", exe="/home/alexandre/.nvm/versions/node/v24/bin/node",
                    cwd="/home/alexandre/open-design",
                    project="/home/alexandre/open-design")
        self.assertEqual(gs.display_name(info), "open-design (node)")

    def test_orphelin_de_projet_sans_port(self):
        info = classify(make(
            "python3", exe="/home/alexandre/proj/.venv/bin/python3",
            cwd="/home/alexandre/proj", argv=["python3", "worker.py"],
            ppid=1, rss=80 * MB, age=5 * HOUR, project="/home/alexandre/proj"))
        self.assertEqual(info["category"], "orphan")
        self.assertTrue(info["confirmed"])


class TestFalsePositives(unittest.TestCase):
    """Les faux positifs du prototype naïf ne doivent jamais être confirmés."""

    def test_cinnamon_jamais_liste(self):
        # Le tuer détruit la session : il doit être écarté en amont.
        self.assertTrue(gs.blacklisted("cinnamon", "/usr/bin/cinnamon", "cinnamon"))
        self.assertTrue(gs.blacklisted("cinnamon-sessio", "", ""))
        self.assertTrue(gs.blacklisted("Xorg", "", ""))

    def test_crashpad_jamais_liste(self):
        self.assertTrue(gs.blacklisted(
            "chrome_crashpad", "/opt/brave.com/brave/chrome_crashpad_handler", ""))

    def test_helper_ne_se_liste_pas(self):
        self.assertTrue(gs.blacklisted("python3", "/usr/bin/python3",
                                       "python3 ghostscan.py --json"))

    def test_slack_systray_non_confirme(self):
        # Minimisé au systray : aucune fenêtre wmctrl, mais parfaitement légitime.
        info = classify(make("slack", exe="/usr/lib/slack/slack",
                             cwd="/home/alexandre", rss=396 * MB, swap=120 * MB,
                             is_desktop_app=True))
        self.assertEqual(info["category"], "desktop_service")
        self.assertFalse(info["confirmed"])

    def test_syncthing_service_non_confirme(self):
        info = classify(make("syncthing", exe="/usr/bin/syncthing",
                             cwd="/home/alexandre",
                             ports=[{"ip": "127.0.0.1", "port": 8384}],
                             rss=212 * MB, is_desktop_app=True))
        self.assertEqual(info["category"], "desktop_service")
        self.assertFalse(info["confirmed"])

    def test_service_systemd_user_non_confirme(self):
        info = classify(make("gvfsd", exe="/usr/libexec/gvfsd",
                             cwd="/home/alexandre", rss=300 * MB, is_service=True))
        self.assertEqual(info["category"], "desktop_service")
        self.assertFalse(info["confirmed"])

    def test_serveur_hors_projet_non_confirme(self):
        # Un port sans ancrage projet ne suffit pas.
        info = classify(make("someserver", exe="/usr/bin/someserver",
                             cwd="/home/alexandre",
                             ports=[{"ip": "0.0.0.0", "port": 9000}],
                             rss=60 * MB))
        self.assertIsNone(info["category"])

    def test_build_sans_port_ni_fenetre_reste_suspect(self):
        info = classify(make("node", exe="/usr/bin/node",
                             cwd="/home/alexandre/proj", argv=["node", "build.js"],
                             rss=400 * MB, project="/home/alexandre/proj"))
        self.assertEqual(info["category"], "hog")
        self.assertFalse(info["confirmed"], "un glouton est suspect, jamais confirmé")

    def test_processus_visible_jamais_retenu(self):
        info = classify(make("code", exe="/usr/share/code/code",
                             cwd="/home/alexandre/proj", visible=True,
                             ports=[{"ip": "127.0.0.1", "port": 35387}],
                             rss=900 * MB, project="/home/alexandre/proj"))
        self.assertIsNone(info["category"])


class TestConservativeMode(unittest.TestCase):
    def test_signal_fenetre_indisponible_ne_confirme_rien(self):
        # Sans DISPLAY, « aucune fenêtre » serait vrai pour tout le monde.
        info = classify(make(
            "aparte", exe="/usr/bin/python3.12", cwd="/home/alexandre/proj",
            argv=["/home/alexandre/proj/.venv/bin/python", "srv.py"],
            ports=[{"ip": "127.0.0.1", "port": 8765}], ppid=1,
            project="/home/alexandre/proj"), window_ok=False)
        self.assertEqual(info["category"], "server")
        self.assertFalse(info["confirmed"])
        self.assertIn("signal fenêtre indisponible — non confirmé", info["reasons"])


class TestSignatures(unittest.TestCase):
    def test_token_kill_change_avec_create_time(self):
        """Sans create_time, un redémarrage produirait un token identique."""
        base = make("node", exe="/usr/bin/node", cwd="/p", argv=["node", "s.js"])
        a = gs.kill_token(base)
        restarted = dict(base, create_time=base["create_time"] + 500)
        self.assertNotEqual(a, gs.kill_token(restarted))

    def test_token_kill_change_avec_pid(self):
        base = make("node", exe="/usr/bin/node", cwd="/p", argv=["node", "s.js"])
        self.assertNotEqual(gs.kill_token(base),
                            gs.kill_token(dict(base, pid=base["pid"] + 1)))

    def test_signature_ignore_stable_malgre_port_aleatoire(self):
        """OpenDesign tire 40421 puis 36333 : la signature doit survivre."""
        a = make("MainThread", exe="/usr/bin/node", cwd="/home/a/open-design",
                 argv=["node", "server.js", "--port=40421"],
                 project="/home/a/open-design")
        b = make("MainThread", exe="/usr/bin/node", cwd="/home/a/open-design",
                 argv=["node", "server.js", "--port=36333"],
                 project="/home/a/open-design")
        self.assertEqual(gs.ignore_signature(a), gs.ignore_signature(b))

    def test_signature_ignore_distingue_deux_process_du_meme_projet(self):
        """Un front et un back dans le même projet ne doivent pas collisionner."""
        front = make("node", exe="/usr/bin/node", cwd="/home/a/proj",
                     argv=["node", "front.js"], project="/home/a/proj")
        back = make("node", exe="/usr/bin/node", cwd="/home/a/proj",
                    argv=["node", "back.js"], project="/home/a/proj")
        self.assertNotEqual(gs.ignore_signature(front), gs.ignore_signature(back))

    def test_signature_ignore_change_avec_le_projet(self):
        a = make("node", exe="/usr/bin/node", cwd="/home/a/p1",
                 argv=["node", "s.js"], project="/home/a/p1")
        b = make("node", exe="/usr/bin/node", cwd="/home/a/p2",
                 argv=["node", "s.js"], project="/home/a/p2")
        self.assertNotEqual(gs.ignore_signature(a), gs.ignore_signature(b))


class TestDevRuntime(unittest.TestCase):
    def test_venv_detecte_via_argv_et_non_exe(self):
        """Pour un venv, exe pointe vers l'interpréteur système."""
        info = make("aparte", exe="/usr/bin/python3.12",
                    argv=["/home/a/proj/.venv/bin/python", "/home/a/proj/.venv/bin/aparte"])
        self.assertTrue(gs.is_dev_runtime(info))

    def test_interpreteur_versionne_normalise(self):
        self.assertTrue(gs.is_dev_runtime(
            make("x", exe="/usr/bin/python3.12", argv=["/usr/bin/python3.12"])))

    def test_binaire_quelconque_non_dev(self):
        self.assertFalse(gs.is_dev_runtime(
            make("syncthing", exe="/usr/bin/syncthing", argv=["/usr/bin/syncthing"])))

    def test_interpreteur_generique_pas_cle_desktop(self):
        """python3.12 figure dans les .desktop : matcher dessus exempterait tout."""
        bins = {"python3.12", "spotify"}
        self.assertFalse(gs.is_desktop_app("aparte", "/usr/bin/python3.12", bins))
        self.assertTrue(gs.is_desktop_app("spotify", "/usr/share/spotify/spotify", bins))


class TestDevCommand(unittest.TestCase):
    """Le signal « commande de développement » ne lit que le programme et ses
    premiers arguments, jamais le texte libre passé en argument."""

    def test_vraies_commandes_de_dev_reconnues(self):
        for argv in (["npm", "run", "dev"], ["pnpm", "dev"], ["yarn", "start"],
                     ["npx", "vite"], ["node", "node_modules/.bin/vite"],
                     ["node", "/p/node_modules/vite/bin/vite.js", "preview"],
                     ["node", "--max-old-space-size=4096", "--inspect",
                      "node_modules/.bin/vite"],
                     ["python3", "manage.py", "runserver"], ["bun", "run", "dev"],
                     ["python3", "-m", "flask", "run"]):
            self.assertTrue(gs.is_dev_command(argv), argv)

    def test_texte_libre_ignore(self):
        consigne = ("Consigne du chef. Fais-le vite : lance le serveur de dev, "
                    "start puis watch, et serve le résultat.")
        self.assertFalse(gs.is_dev_command(
            ["/home/u/.local/bin/claude", "--remote-control", "Projet : tâche",
             "--name", "Projet : tâche", "--session-id", "6f0d9e69", consigne]))
        self.assertFalse(gs.is_dev_command(["vim", "notes.md"]))

    def test_sous_commande_seulement_apres_un_lanceur(self):
        for argv in (["hugo", "serve"], ["hugo", "server"],
                     ["python3", "manage.py", "runserver"], ["php", "artisan", "serve"],
                     ["/home/u/.bun/bin/bun", "dev"], ["deno", "task", "dev"]):
            self.assertTrue(gs.is_dev_command(argv), argv)
        for argv in (["outil", "dev"], ["outil", "start"], ["outil", "/tmp/serve"],
                     ["hugo", "/tmp/serve"], ["bun", "run", "build"],
                     ["hugo", "task", "dev"], ["python3", "manage.py", "run", "dev"]):
            self.assertFalse(gs.is_dev_command(argv), argv)
        self.assertTrue(gs.is_dev_command(["python3", "manage.py", "runserver"]))
        self.assertFalse(gs.is_dev_command(["outil", "--name", "dev"]),
                         "« dev » est la valeur d'une option, pas une sous-commande")
        self.assertFalse(gs.is_dev_command(
            ["/usr/bin/python3", "-I", "serveur.py", "--port", "8737"]))

    def test_options_d_interpreteur(self):
        """Le premier argument sans tiret n'est pas toujours le script."""
        idx = gs._program_index
        self.assertIsNone(idx(["python3", "-c", "import vite"], "/usr/bin/python3.12"))
        self.assertIsNone(idx(["python3", "-c", "pass"], ""))
        self.assertIsNone(idx(["node", "-e", "require('vite')"], ""))
        self.assertIsNone(idx(["node", "--eval=1"], ""))
        self.assertIsNone(idx(["php", "-r", "echo 1;"], ""))
        self.assertIsNone(idx(["php", "-S", "127.0.0.1:8080", "-t", "public"], ""))
        self.assertEqual(idx(["node", "-r", "dotenv/config", "server.js"], ""), 3)
        self.assertEqual(idx(["python3", "-W", "ignore", "manage.py", "runserver"], ""), 3)
        self.assertEqual(idx(["python3", "-m", "uvicorn", "app:app"], ""), 2)
        self.assertEqual(idx(["ruby", "-r", "json", "app.rb"], ""), 3)
        self.assertTrue(gs.is_dev_command(["python3", "-W", "ignore", "manage.py", "runserver"]))
        self.assertFalse(gs.is_dev_command(["python3", "-c", "vite"]))

    def test_titre_sans_mot_libre_ni_url(self):
        def title(argv, exe="/usr/bin/python3.12", name="python3"):
            return gs.display_name(make(name, exe=exe, cwd=None, argv=argv))
        self.assertEqual(title(["python3", "/opt/outils/serveur.py"]), "serveur.py (python)")
        self.assertEqual(title(["python3", "-m", "http.server"]), "http.server (python)")
        self.assertEqual(title(["python3", "-c", "print('jeton-secret')"]), "python3")
        self.assertEqual(title(["python3", "https://h/x?cle=secret"]), "python3")
        self.assertEqual(title(["bash", "-c", "curl -H 'Authorization: x'"],
                               "/bin/bash", "bash"), "bash")

    def test_chemin_cite_dans_une_consigne_ne_fait_pas_un_runtime_de_dev(self):
        consigne = "Relis /home/u/projet/node_modules/vite/dist et le .venv/ du projet"
        info = make("claude", exe="/home/u/.local/share/claude/versions/2.1",
                    argv=["/home/u/.local/bin/claude", "--name", "Projet", consigne])
        self.assertFalse(gs.is_dev_runtime(info))
        info = make("node", exe="/usr/bin/node",
                    argv=["node", "/home/u/p/node_modules/.bin/vite"])
        self.assertTrue(gs.is_dev_runtime(info), "le script d'un interpréteur compte")

    def test_session_avec_chemin_de_dev_dans_la_consigne_jamais_confirmee(self):
        info = classify(make(
            "claude", exe="/home/u/.local/share/claude/versions/2.1", cwd="/home/u/p",
            argv=["/home/u/.local/bin/claude", "--remote-control", "Projet",
                  "Consigne : vérifie /home/u/p/node_modules/.bin/ avant de livrer"],
            ports=[{"ip": "127.0.0.1", "port": 37073}], ppid=6148,
            rss=122 * MB, age=50 * 60, project="/home/u/p"))
        self.assertIsNone(info["category"])

    def test_session_claude_avec_vite_dans_la_consigne_jamais_confirmee(self):
        # Cas réel du 2026-12-24 : session lancée par un autre agent dans tmux,
        # port de contrôle à distance, dossier de projet, consigne avec « vite ».
        # Elle était classée « serveur oublié » et comptée au panneau.
        info = classify(make(
            "claude", exe="/home/u/.local/bin/claude", cwd="/home/u/projet",
            argv=["/home/u/.local/bin/claude", "--remote-control", "Projet : tâche",
                  "--name", "Projet : tâche", "Consigne : fais-le vite puis relis le dev en cours"],
            ports=[{"ip": "127.0.0.1", "port": 37073}], ppid=6148,
            rss=122 * MB, age=50 * 60, project="/home/u/projet"))
        self.assertIsNone(info["category"])
        self.assertFalse(info["confirmed"])


class TestServerInUse(unittest.TestCase):
    """Un serveur auquel quelqu'un est connecté n'est pas oublié (cas réel du
    2026-12-24 : un serveur PHP lancé par une autre session, utilisé, confirmé
    au bout de 5 min)."""

    def server(self, **kw):
        base = dict(exe="/usr/bin/php8.3", cwd="/home/u/site",
                    argv=["php", "-S", "127.0.0.1:8080"],
                    ports=[{"ip": "127.0.0.1", "port": 8080}],
                    age=20 * 60, project="/home/u/site")
        base.update(kw)
        return classify(make("php8.3", **base))

    def test_serveur_connecte_reste_suspect(self):
        info = self.server(connected=True)
        self.assertEqual(info["category"], "server")
        self.assertFalse(info["confirmed"])
        self.assertIn("connexion en cours", info["reasons"])

    def test_serveur_sans_connexion_confirme(self):
        self.assertTrue(self.server()["confirmed"])

    def test_connexions_illisibles_ne_confirment_pas(self):
        info = self.server(connections_ok=False)
        self.assertFalse(info["confirmed"])
        self.assertIn("connexions illisibles", info["reasons"])

    def orphan(self, **kw):
        # Seuil serveur au-dessus de l'âge : seule la branche orphelin s'applique.
        cfg = dict(CFG, min_age_server=3 * HOUR)
        base = dict(exe="/home/u/p/.venv/bin/python3", cwd="/home/u/p",
                    argv=["python3", "worker.py"], ppid=1, age=2 * HOUR,
                    project="/home/u/p")
        base.update(kw)
        info = make("python3", **base)
        gs.classify(info, cfg, True)
        return info

    def test_orphelin_connecte_reste_suspect(self):
        info = self.orphan(ports=[{"ip": "127.0.0.1", "port": 8080}], connected=True)
        self.assertEqual(info["category"], "orphan")
        self.assertFalse(info["confirmed"])

    def test_orphelin_sans_port_confirme(self):
        info = self.orphan()
        self.assertEqual(info["category"], "orphan")
        self.assertTrue(info["confirmed"])

    def test_orphelin_lecture_tcp_en_echec_jamais_confirme(self):
        """Lecture TCP en échec : sa liste de ports vide ne prouve rien."""
        info = self.orphan(connections_ok=False)
        self.assertEqual(info["category"], "orphan")
        self.assertFalse(info["confirmed"])

    def test_connexion_pas_encore_acceptee(self):
        """Une connexion dans la file d'attente n'a pas de PID : elle compte
        quand même (cas trouvé en essai réel le 2026-12-24)."""
        conn = lambda status, port, pid: type("C", (), {
            "status": status, "laddr": type("A", (), {"ip": "127.0.0.1", "port": port})(),
            "pid": pid})()
        saved = gs.psutil.net_connections
        gs.psutil.net_connections = lambda kind="tcp": [
            conn(gs.psutil.CONN_LISTEN, 8973, 4242),
            conn(gs.psutil.CONN_ESTABLISHED, 8973, None)]
        try:
            ports, busy = gs.listening_ports()
        finally:
            gs.psutil.net_connections = saved
        self.assertEqual(busy, {8973})
        self.assertEqual(ports[4242][0]["port"], 8973)

    def test_lecture_des_connexions_en_echec(self):
        saved = gs.psutil.net_connections
        def boom(kind="tcp"):
            raise gs.psutil.AccessDenied()
        gs.psutil.net_connections = boom
        try:
            ports, busy = gs.listening_ports()
        finally:
            gs.psutil.net_connections = saved
        self.assertIsNone(busy)


class TestEdgeCases(unittest.TestCase):
    def test_cwd_inaccessible(self):
        info = classify(make("node", exe="/usr/bin/node", cwd="",
                             ports=[{"ip": "127.0.0.1", "port": 3000}],
                             rss=50 * MB, project=None))
        self.assertIsNone(info["category"], "sans projet, pas de confirmation")

    def test_projet_trop_jeune_non_confirme(self):
        info = classify(make("node", exe="/usr/bin/node", cwd="/home/a/proj",
                             argv=["node", "s.js"], age=30,
                             ports=[{"ip": "127.0.0.1", "port": 3000}],
                             project="/home/a/proj"))
        self.assertIsNone(info["category"], "un serveur lancé il y a 30 s est actif")

    def test_find_project_root_sur_repertoire_sans_marqueur(self):
        self.assertIsNone(gs.find_project_root("/"))
        self.assertIsNone(gs.find_project_root(""))

    def test_normalisation_tronque_les_lignes_longues(self):
        argv = ["node"] + ["--flag%d" % i for i in range(50)]
        self.assertLessEqual(len(gs.normalize_cmdline(argv).split()), 12)


class ContainerHarness(unittest.TestCase):
    """Substitue Docker et les compteurs noyau par des fixtures.

    Un conteneur ne se reproduit pas à la demande dans l'état voulu — inactif
    depuis cinq jours, ou relancé à l'instant. Le cache d'activité est gardé en
    mémoire pour que deux scans successifs se voient l'un l'autre.
    """

    NOW = 1_800_000_000.0

    def setUp(self):
        self.containers = []
        self.stats = {}
        self.cache = None
        self.posts = []
        self._saved = (gs.docker_containers, gs.cgroup_stats,
                       gs.docker_request, gs._cache_read, gs._cache_write)
        gs.docker_containers = lambda: self.containers
        gs.cgroup_stats = lambda cid: self.stats.get(cid)
        gs.docker_request = self._fake_request
        gs._cache_read = lambda name, ttl: self.cache
        gs._cache_write = self._fake_write

    def tearDown(self):
        (gs.docker_containers, gs.cgroup_stats, gs.docker_request,
         gs._cache_read, gs._cache_write) = self._saved

    def _fake_write(self, name, value):
        self.cache = value

    def _fake_request(self, method, path, timeout=1.5):
        if method == "POST":
            self.posts.append(path)
            return 204, b""
        for entry in self.containers:
            if entry["Id"] in path:
                return 200, ('{"State": {"StartedAt": "%s", "Running": true}, '
                             '"Id": "%s"}' % (entry["_started_iso"],
                                              entry["Id"])).encode()
        return 404, b""

    def add(self, name, cid=None, started_ago=5 * 86400, cpu_sec=0.0,
            ports=(3306,), mem=100 * MB, swap=0, project="djmtl_crm",
            image="mariadb:11", service=None):
        cid = cid or (name * 8)[:64].ljust(64, "0")
        started = self.NOW - started_ago
        self.containers.append({
            "Id": cid,
            "Names": ["/" + name],
            "Image": image,
            "State": "running",
            "Created": started,
            "_started_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                          time.gmtime(started)),
            "Labels": {"com.docker.compose.project": project,
                       "com.docker.compose.service": service or name,
                       "com.docker.compose.project.working_dir":
                           "/home/alexandre/%s" % project} if project else {},
            "Ports": [{"PublicPort": p, "PrivatePort": 80, "Type": "tcp"}
                      for p in ports],
        })
        self.stats[cid] = {"mem": mem, "swap": swap,
                           "cpu_usec": int(cpu_sec * 1e6)}
        return cid

    def scan(self, busy_ports=(), ignored=None, now=None):
        rows = gs.scan_containers(CFG, set(busy_ports), ignored or NO_IGNORE,
                                  now or self.NOW)
        return {r["name"]: r for r in (rows or [])}

    def lines(self, busy_ports=(), ignored=None):
        rows = gs.scan_containers(CFG, set(busy_ports), ignored or NO_IGNORE,
                                  self.NOW)
        return {r["name"]: r for r in gs.group_containers(rows or [])}

    def wp_env(self, project="wp-env-siteweb-9d5bbd42", **kw):
        """Les trois conteneurs d'un wp-env réel : wordpress, mysql, cli."""
        cids = {}
        for service, port, mem in (("wordpress", (8888,), 180 * MB),
                                   ("mysql", (), 220 * MB),
                                   ("cli", (), 10 * MB)):
            opts = dict(ports=port, mem=mem, project=project, service=service,
                        image="%s-%s" % (project, service))
            opts.update(kw.get(service, {}))
            cids[service] = self.add("%s-%s-1" % (project, service),
                                     cid=(service[0] * 64), **opts)
        return cids


class TestContainerGhosts(ContainerHarness):
    """Les conteneurs oubliés doivent être confirmés."""

    def test_mariadb_de_projet_inactif_cinq_jours(self):
        # Cas réel : djmtl_crm_mariadb, 19 s de processeur en 5 jours, personne
        # connecté. Le `restart: always` ne l'innocente pas.
        self.add("djmtl_crm_mariadb", cpu_sec=19.2, ports=(3309,),
                 mem=13 * MB, swap=93 * MB)
        row = self.scan()["djmtl_crm_mariadb"]
        self.assertTrue(row["confirmed"])
        self.assertGreaterEqual(row["idle_for"], 4 * HOUR)
        self.assertEqual(row["mem"] + row["swap"], 106 * MB)

    def test_conteneur_sans_port_publie_reste_visible(self):
        # Un worker ne publie rien : seule la charge processeur le juge.
        self.add("wp-env-cli", ports=(), cpu_sec=0.0)
        row = self.scan()["wp-env-cli"]
        self.assertTrue(row["confirmed"])
        self.assertIn("aucun port publié", row["reasons"])


class TestContainerFalsePositives(ContainerHarness):
    """Ce qui sert ne doit jamais être confirmé."""

    def test_conteneur_tout_juste_lance(self):
        self.add("wp-env-wordpress", started_ago=120, cpu_sec=3.0)
        row = self.scan()["wp-env-wordpress"]
        self.assertFalse(row["confirmed"],
                         "un conteneur lancé il y a 2 min n'est pas oublié")

    def test_connexion_en_cours_annule_l_inactivite(self):
        self.add("djmtl_crm_mariadb", cpu_sec=19.2, ports=(3309,))
        row = self.scan(busy_ports=(3309,))["djmtl_crm_mariadb"]
        self.assertFalse(row["confirmed"], "quelqu'un y est connecté")
        self.assertEqual(row["idle_for"], 0.0)
        self.assertIn("connexion en cours", row["reasons"])

    def test_conteneur_qui_travaille_nest_pas_confirme(self):
        # 5 jours d'existence mais 40 % d'un cœur en moyenne : il produit.
        self.add("build-runner", cpu_sec=0.40 * 5 * 86400)
        row = self.scan()["build-runner"]
        self.assertFalse(row["confirmed"])
        self.assertGreater(row["cpu_pct"], CFG["container_cpu_pct"])

    def test_conteneur_relance_ne_herite_pas_de_son_passe(self):
        """Le piège : compteur processeur remis à zéro, historique périmé.

        Sans invalidation, un conteneur relancé à l'instant serait daté de son
        ancien démarrage et déclaré inutilisé depuis des jours.
        """
        cid = self.add("djmtl_crm_mariadb", cpu_sec=19.2)
        self.assertTrue(self.scan()["djmtl_crm_mariadb"]["confirmed"])

        self.containers, self.stats = [], {}
        self.add("djmtl_crm_mariadb", cid=cid, started_ago=90, cpu_sec=0.2)
        row = self.scan()["djmtl_crm_mariadb"]
        self.assertFalse(row["confirmed"],
                         "il vient de redémarrer, son passé ne compte plus")
        self.assertLess(row["idle_for"], 120)


class TestContainerPlumbing(ContainerHarness):
    def test_aucun_conteneur_ne_casse_rien(self):
        self.assertEqual(self.scan(), {})

    def test_fenetre_courte_ne_compte_pas_un_pic(self):
        # Menu ouvert, puis clic sur « Arrêter » 3 s plus tard : deux analyses.
        # Un contrôle de santé de 30 ms y fait 1 %, au-dessus du seuil de 0,5 %,
        # alors qu'il pèse 0,05 % sur la minute pour laquelle le seuil est fait.
        # Compté, il refuserait l'arrêt et effacerait 5 jours d'inactivité.
        cid = self.add("db", cpu_sec=1.0)
        self.assertTrue(self.scan(now=self.NOW - 3)["db"]["confirmed"])
        self.stats[cid]["cpu_usec"] += 30_000
        self.assertTrue(self.scan()["db"]["confirmed"])
        self.assertEqual(self.cache[cid]["at"], self.NOW - 3, "le relevé de départ est gardé")
        # Sur une fenêtre assez longue, le pic compte, à son vrai poids.
        later = self.scan(now=self.NOW + 60)["db"]
        self.assertTrue(later["confirmed"])
        self.assertAlmostEqual(later["cpu_pct"], 0.03 / 63 * 100, places=3)

    def test_fenetre_courte_n_efface_pas_une_activite_reelle(self):
        cid = self.add("db", cpu_sec=1.0)
        self.scan(now=self.NOW - 3)
        self.stats[cid]["cpu_usec"] += 30_000
        # Une connexion reste un fait instantané : elle compte tout de suite.
        self.assertFalse(self.scan(busy_ports=(3306,))["db"]["confirmed"])
        self.assertEqual(self.cache[cid]["busy_at"], self.NOW)

    def test_docker_injoignable_se_distingue_de_zero_conteneur(self):
        """Les deux cas donnent un menu vide : l'infobulle doit les séparer.

        Sans cette distinction, rien ne dit à l'utilisateur si la surveillance
        tourne encore ou si elle est tombée.
        """
        gs.docker_containers = lambda: None
        self.assertIsNone(gs.scan_containers(CFG, set(), NO_IGNORE, self.NOW))
        panne = gs.docker_state(CFG, None)
        self.assertTrue(panne["enabled"])
        self.assertFalse(panne["available"])

        gs.docker_containers = lambda: []
        repos = gs.docker_state(CFG, gs.scan_containers(CFG, set(), NO_IGNORE,
                                                        self.NOW))
        self.assertTrue(repos["available"], "Docker répond, il n'y a rien à voir")
        self.assertEqual(repos["watched"], 0)

    def test_surveillance_desactivee(self):
        cfg = dict(CFG, containers=False)
        self.assertFalse(gs.docker_state(cfg, None)["enabled"])

    def test_conteneurs_comptes_dans_l_infobulle(self):
        self.add("a", cid="a" * 64)
        self.add("b", cid="b" * 64)
        state = gs.docker_state(CFG, gs.scan_containers(CFG, set(), NO_IGNORE,
                                                        self.NOW))
        self.assertEqual(state["watched"], 2)

    def test_taux_mesure_entre_deux_relevés(self):
        """Le compteur noyau est cumulatif : un seul relevé ne donne pas un taux."""
        cid = self.add("worker", cpu_sec=0.0, started_ago=10 * HOUR)
        self.scan()
        self.stats[cid]["cpu_usec"] = int(60 * 1e6)     # 60 s de plus…
        row = self.scan(now=self.NOW + 100)["worker"]   # …en 100 s
        self.assertAlmostEqual(row["cpu_pct"], 60.0, delta=1.0)
        self.assertFalse(row["confirmed"])

    def test_exclusion_par_signature(self):
        self.add("djmtl_crm_mariadb")
        sig = self.scan()["djmtl_crm_mariadb"]["ignore_signature"]
        ignored = {"commands": [sig], "projects": [], "once": []}
        self.assertEqual(self.scan(ignored=ignored), {})

    def test_signature_stable_malgre_le_suffixe_de_wp_env(self):
        """wp-env recrée ses conteneurs : le nom change, le projet non."""
        base = {"compose_project": "wp-env-lc_academie", "image": "wp:latest"}
        a = gs.container_signature(dict(base, name="wp-env-lc_academie-1"))
        b = gs.container_signature(dict(base, name="wp-env-lc_academie-2"))
        self.assertEqual(a, b)

    def test_cgroup_illisible_laisse_le_conteneur_liste(self):
        cid = self.add("opaque")
        del self.stats[cid]
        row = self.scan()["opaque"]
        self.assertEqual(row["mem"], 0)
        self.assertIn("opaque", self.scan())

    def test_activite_illisible_jamais_confirmee(self):
        """Sans compteurs, la charge vaut zéro par défaut : un conteneur ancien
        paraîtrait inactif sans que rien ne le prouve."""
        cid = self.add("opaque", started_ago=5 * 86400)
        del self.stats[cid]
        row = self.scan()["opaque"]
        self.assertFalse(row["confirmed"])
        self.assertIn("mesure indisponible (processeur), jamais confirmé", row["reasons"])

    def test_un_membre_illisible_garde_tout_le_projet(self):
        cids = self.wp_env()
        del self.stats[cids["cli"]]
        line = self.lines()["wp-env-siteweb-9d5bbd42"]
        self.assertFalse(line["confirmed"])
        self.assertIn("mesure indisponible (processeur), jamais confirmé", line["reasons"])

    def test_compteur_processeur_partiel_jamais_confirme(self):
        """cpu.stat illisible : le compteur valait zéro, donc « n'a rien fait »."""
        cid = self.add("partiel", started_ago=5 * 86400)
        self.stats[cid]["cpu_usec"] = None
        row = self.scan()["partiel"]
        self.assertFalse(row["confirmed"])
        self.assertIsNone(row["cpu_pct"])
        self.assertNotIn(cid, self.cache or {}, "aucun faux relevé dans le cache")

    def test_historique_vrai_garde_quand_la_mesure_manque(self):
        cid = self.add("partiel", started_ago=5 * 86400, cpu_sec=19.0)
        self.scan()
        before = dict(self.cache[cid])
        self.stats[cid]["cpu_usec"] = None
        self.scan(now=self.NOW + 60)
        self.assertEqual(self.cache[cid], before)

    def test_date_de_demarrage_illisible_jamais_confirmee(self):
        """Repli sur Created : un conteneur relancé paraîtrait vieux et inactif."""
        self.add("sans-date", started_ago=5 * 86400)
        self.containers[0]["_started_iso"] = "illisible"
        row = self.scan()["sans-date"]
        self.assertFalse(row["confirmed"])
        self.assertIn("date de démarrage inconnue", row["reasons"])
        self.assertIsNone(row["kill_token"], "identité non établie : pas d'arrêt")

    def test_connexions_illisibles_aucun_conteneur_confirme(self):
        self.add("djmtl_crm_mariadb", cpu_sec=19.2)
        rows = gs.scan_containers(CFG, None, NO_IGNORE, self.NOW)
        self.assertFalse(rows[0]["confirmed"])
        self.assertIn("mesure indisponible (connexions), jamais confirmé",
                      rows[0]["reasons"])

    def test_ports_ipv4_et_ipv6_ne_comptent_qu_une_fois(self):
        cid = self.add("web", ports=())
        self.containers[0]["Ports"] = [
            {"PublicPort": 8971, "PrivatePort": 80},
            {"PublicPort": 8971, "PrivatePort": 80},
        ]
        self.assertEqual(self.scan()["web"]["ports"], [8971])

    def test_token_change_si_le_conteneur_est_relance(self):
        self.assertNotEqual(gs.container_token("abc", 1000.0),
                            gs.container_token("abc", 2000.0))


class TestContainerGroups(ContainerHarness):
    """Un projet compose est une seule ligne : on ne travaille pas sur la moitié
    d'un projet. Il n'est confirmé que si tous ses conteneurs le sont."""

    def test_wp_env_tient_sur_une_ligne(self):
        self.wp_env()
        lines = self.lines()
        self.assertEqual(list(lines), ["wp-env-siteweb-9d5bbd42"])
        line = lines["wp-env-siteweb-9d5bbd42"]
        self.assertEqual(len(line["members"]), 3)
        self.assertEqual(line["mem"], 410 * MB)
        self.assertEqual(line["ports"], [8888])
        self.assertTrue(line["confirmed"])
        # Du plus gros au plus petit, comme le reste du menu.
        self.assertIn("3 conteneurs : mysql, wordpress, cli", line["reasons"])

    def test_un_membre_connecte_garde_tout_le_projet(self):
        # On consulte le site : la base, elle, ne reçoit rien de l'extérieur.
        self.wp_env()
        line = self.lines(busy_ports=(8888,))["wp-env-siteweb-9d5bbd42"]
        self.assertFalse(line["confirmed"])
        self.assertEqual(line["idle_for"], 0.0)
        self.assertIn("connexion en cours", line["reasons"])

    def test_un_membre_qui_travaille_garde_tout_le_projet(self):
        self.wp_env(mysql={"cpu_sec": 0.40 * 5 * 86400})
        line = self.lines()["wp-env-siteweb-9d5bbd42"]
        self.assertFalse(line["confirmed"])
        self.assertGreater(line["cpu_pct"], CFG["container_cpu_pct"])

    def test_le_plus_jeune_membre_date_le_projet(self):
        # Un seul conteneur relancé il y a 2 min : le projet vient de resservir.
        self.wp_env(wordpress={"started_ago": 120, "cpu_sec": 1.0})
        line = self.lines()["wp-env-siteweb-9d5bbd42"]
        self.assertFalse(line["confirmed"])
        self.assertLess(line["age"], 200)

    def test_projets_distincts_et_conteneurs_isoles_restent_separes(self):
        self.wp_env()
        self.add("djmtl_crm_mariadb", cid="d" * 64)
        self.add("caboche-pg", cid="e" * 64, project=None, image="postgres:16")
        lines = self.lines()
        self.assertEqual(set(lines), {"wp-env-siteweb-9d5bbd42",
                                      "djmtl_crm_mariadb", "caboche-pg"})
        seul = lines["caboche-pg"]
        self.assertEqual(len(seul["members"]), 1)
        self.assertEqual(seul["members"][0]["id"], "e" * 64)
        self.assertEqual(seul["members"][0]["kill_token"], seul["kill_token"])

    def test_exclure_le_projet_exclut_tous_ses_conteneurs(self):
        self.wp_env()
        sig = self.lines()["wp-env-siteweb-9d5bbd42"]["ignore_signature"]
        ignored = {"commands": [sig], "projects": [], "once": []}
        self.assertEqual(self.lines(ignored=ignored), {})

    def test_une_exclusion_deja_enregistree_reste_valable(self):
        # Avant le regroupement, une exclusion visait un seul conteneur.
        self.wp_env()
        old = self.scan()["wp-env-siteweb-9d5bbd42-mysql-1"]["ignore_signature"]
        ignored = {"commands": [old], "projects": [], "once": []}
        line = self.lines(ignored=ignored)["wp-env-siteweb-9d5bbd42"]
        self.assertEqual([m["service"] for m in line["members"]],
                         ["wordpress", "cli"])

    def test_exclusion_au_nouveau_format_et_nom_retrouve(self):
        self.wp_env()
        sig = self.lines()["wp-env-siteweb-9d5bbd42"]["ignore_signature"]
        ignored = {"commands": [{"sig": sig, "label": None, "kind": "compose",
                                 "added_at": 1.0}], "projects": [], "once": []}
        found = {}
        rows = gs.scan_containers(CFG, set(), ignored, self.NOW, found)
        self.assertEqual(rows, [])
        self.assertEqual(found, {sig: "wp-env-siteweb-9d5bbd42"})

    def test_un_projet_compte_pour_un_fantome(self):
        self.wp_env()
        rows = gs.scan_containers(CFG, set(), NO_IGNORE, self.NOW)
        out = gs.build_output([], rows, True, time.time(), CFG)
        self.assertEqual(out["totals"]["confirmed_count"], 1)
        self.assertEqual(out["totals"]["confirmed_bytes"], 410 * MB)
        self.assertEqual(out["docker"]["watched"], 3,
                         "l'infobulle compte les conteneurs, pas les lignes")
        self.assertEqual(len(out["sections"]["container"][0]["members"]), 3)


class TestContainerStop(ContainerHarness):
    """L'arrêt d'un projet : tout ou rien à la revalidation, puis docker stop."""

    def pairs(self):
        line = self.lines()["wp-env-siteweb-9d5bbd42"]
        return [(m["id"], m["kill_token"]) for m in line["members"]]

    def test_arret_du_projet_entier(self):
        self.wp_env()
        res = gs.do_stop_containers(self.pairs(), 3)
        self.assertTrue(res["ok"])
        self.assertEqual(res["result"], "stopped")
        self.assertEqual(len(res["stopped"]), 3)
        self.assertEqual(len(self.posts), 3)

    def test_un_membre_recree_bloque_tout_le_projet(self):
        """Un conteneur recréé depuis l'analyse : le projet n'est plus celui
        qu'on a vu à l'écran, aucun arrêt ne part."""
        self.wp_env()
        pairs = self.pairs()
        self.containers[1]["_started_iso"] = "2030-01-01T00:00:00Z"
        res = gs.do_stop_containers(pairs, 3)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "token_mismatch")
        self.assertEqual(self.posts, [], "aucun docker stop ne doit partir")

    def test_membre_deja_arrete_ignore(self):
        self.wp_env()
        pairs = self.pairs()
        del self.containers[2]          # le cli s'est arrêté entre-temps
        res = gs.do_stop_containers(pairs, 3)
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["stopped"]), 2)

    def test_tout_deja_arrete(self):
        self.wp_env()
        pairs = self.pairs()
        self.containers = []
        res = gs.do_stop_containers(pairs, 3)
        self.assertEqual(res["result"], "already_gone")
        self.assertEqual(self.posts, [])


def prow(pid, name="slack", category="desktop_service", cost=100 * MB, confirmed=False,
         scope=None, program=None, exe="/usr/lib/slack/slack", stoppable=True,
         origin=None, estimated=False):
    """Ligne de processus telle que build_output() la produit, pour le regroupement."""
    return {"kind": "process", "pid": pid, "name": name, "display_name": name,
            "project": None, "project_name": None, "ports": [], "rss": cost,
            "uss": cost, "pss": cost, "swap": 0, "cost": cost, "age": 3600,
            "category": category, "confirmed": confirmed, "score": 1, "reasons": [],
            "kill_token": "t%d" % pid, "ignore_signature": "s%d" % pid,
            "origin": origin, "origin_reason": None, "estimated": estimated,
            "stoppable": stoppable, "scope": scope, "program": program or name,
            "exe": exe}


class TestDockerSocket(unittest.TestCase):
    """Deux démons sur le poste (installation système et rootless, par exemple) :
    un conteneur inconnu de l'un n'est pas arrêté chez l'autre."""

    def setUp(self):
        import tempfile
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp))
        self.socks = (os.path.join(tmp, "a.sock"), os.path.join(tmp, "b.sock"))
        for path in self.socks:
            open(path, "w").close()
        self.calls = []
        saved = (gs.DOCKER_SOCKETS, gs._http_over_unix)
        self.addCleanup(lambda: (setattr(gs, "DOCKER_SOCKETS", saved[0]),
                                 setattr(gs, "_http_over_unix", saved[1])))
        gs.DOCKER_SOCKETS = self.socks

    def first_fails(self, exc):
        def fake(sock_path, method, path, timeout):
            self.calls.append(sock_path)
            if sock_path == self.socks[0]:
                raise exc
            return 404, {}, b""
        gs._http_over_unix = fake

    def test_demon_lent_ne_cede_pas_la_parole(self):
        # Le démon a accepté la connexion puis tardé : c'est lui qui fait foi.
        # Le 404 de l'autre démon passerait pour « arrêté ».
        self.first_fails(TimeoutError("timed out"))
        self.assertEqual(gs._check_container("abc", "t"), (None, "docker_unreachable"))
        self.assertEqual(self.calls, [self.socks[0]])

    def test_prise_sans_demon_passe_a_la_suivante(self):
        # Personne n'écoute, ou pas d'accès : le démon est ailleurs.
        for exc in (ConnectionRefusedError(), PermissionError(), FileNotFoundError()):
            self.calls = []
            self.first_fails(exc)
            self.assertEqual(gs.docker_request("GET", "/x")[0], 404)
            self.assertEqual(self.calls, list(self.socks))


class TestExclusions(unittest.TestCase):
    """Deux formats cohabitent ; seule une action explicite écrit le fichier."""

    def data(self):
        return {"commands": ["ancienne", {"sig": "nommee", "label": "vite (projet)",
                                          "kind": "process", "added_at": 5.0},
                             "ancienne", {"pas": "valide"}],
                "projects": ["/home/u/projet"], "once": []}

    def test_lecture_des_deux_formats(self):
        d = self.data()
        self.assertEqual(gs.ignored_sigs(d), {"ancienne", "nommee"})
        for sig in ("ancienne", "nommee"):
            self.assertEqual(gs.is_ignored({"ignore_signature": sig, "project": None,
                                            "pid": 1, "create_time": 1.0}, d), "command")

    def test_ajout_nomme_et_ancienne_entree_completee_en_place(self):
        d = gs.apply_exclusions(self.data(), {
            "add": [{"sig": "neuve", "label": "chrome", "kind": "process"},
                    {"sig": "ancienne", "label": "serveur (python)", "kind": "process"},
                    {"sig": 42}]}, 100.0)
        self.assertEqual([e if isinstance(e, str) else e["sig"] for e in d["commands"]],
                         ["ancienne", "nommee", "neuve"], "dédoublonné, ordre gardé")
        self.assertEqual(d["commands"][0], {"sig": "ancienne", "label": "serveur (python)",
                                            "kind": "process", "added_at": 100.0})
        self.assertEqual(d["commands"][1]["added_at"], 5.0, "date d'origine gardée")

    def test_entree_sans_nom_reste_une_chaine(self):
        d = gs.apply_exclusions(self.data(), {"add": [{"sig": "neuve"}]}, 100.0)
        self.assertEqual(d["commands"][0], "ancienne",
                         "lisible aussi par une version précédente du moteur")

    def test_noms_retrouves_sans_ecraser_un_nom_enregistre(self):
        d = gs.apply_exclusions(self.data(), {"labels": {
            "ancienne": "vite (visionneuse)", "nommee": "autre chose"}}, 100.0)
        self.assertEqual(d["commands"][0]["label"], "vite (visionneuse)")
        self.assertEqual(d["commands"][1]["label"], "vite (projet)")

    def test_reactiver(self):
        d = gs.apply_exclusions(self.data(), {"remove": ["nommee", "/home/u/projet"]}, 100.0)
        self.assertEqual(gs.ignored_sigs(d), {"ancienne"})
        self.assertEqual(d["projects"], [])

    def test_vue_du_menu(self):
        view = gs.exclusions_view(self.data(), {"ancienne": "vite (visionneuse)"})
        self.assertEqual([(v["sig"], v["label"], v["label_found"], v["kind"]) for v in view], [
            ("ancienne", "vite (visionneuse)", True, None),
            ("nommee", "vite (projet)", False, "process"),
            ("ancienne", "vite (visionneuse)", True, None),
            ("/home/u/projet", "projet", False, "project")])

    def test_fichier_illisible_ou_mal_forme(self):
        saved = gs.IGNORED_PATH
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            gs.IGNORED_PATH = os.path.join(tmp, "ignored.json")
            try:
                with open(gs.IGNORED_PATH, "w") as fh:
                    fh.write('{"commands": "pas une liste", "once": null}')
                self.assertEqual(gs.load_ignored(), {"commands": [], "projects": [], "once": []})
                with open(gs.IGNORED_PATH, "w") as fh:
                    fh.write("[1, 2]")
                self.assertEqual(gs.load_ignored()["commands"], [])
            finally:
                gs.IGNORED_PATH = saved


class TestProcessGroups(unittest.TestCase):
    CFG = dict(CFG, group_apps=True, group_names=["claude", "codex"])

    def test_un_lancement_d_application_regroupe_et_arretable(self):
        rows = gs.group_processes([prow(1, scope="app-slack-12.scope", cost=300 * MB),
                                   prow(2, scope="app-slack-12.scope"),
                                   prow(3, scope="app-slack-12.scope")], self.CFG)
        self.assertEqual(len(rows), 1)
        grp = rows[0]
        self.assertEqual(grp["kind"], "process_group")
        self.assertEqual(grp["group_type"], "app")
        self.assertEqual(grp["cost"], 500 * MB)
        self.assertEqual([m["pid"] for m in grp["members"]], [1, 2, 3])
        self.assertTrue(grp["stoppable"])
        self.assertIn("3 processus", grp["reasons"])

    def test_deux_lancements_ou_interpreteur_generique_jamais_regroupes(self):
        rows = gs.group_processes([
            prow(1, scope="app-slack-12.scope"), prow(2, scope="app-slack-13.scope"),
            prow(3, name="python3", exe="/usr/bin/python3.12", scope="app-x-1.scope"),
            prow(4, name="python3", exe="/usr/bin/python3.12", scope="app-x-1.scope"),
            prow(5, name="vite", scope=None), prow(6, name="vite", scope=None)], self.CFG)
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(r["kind"] == "process" for r in rows))

    def test_sessions_d_agents_regroupees_sans_arret_collectif(self):
        rows = gs.group_processes([
            prow(i, name="claude", category="agent", estimated=True,
                 scope="tmux-spawn-%d.scope" % i) for i in range(1, 5)], self.CFG)
        self.assertEqual(len(rows), 1)
        grp = rows[0]
        self.assertEqual(grp["display_name"], "Sessions Claude")
        self.assertFalse(grp["stoppable"], "une conversation par session")
        self.assertTrue(all(m["stoppable"] for m in grp["members"]),
                        "chaque session reste arrêtable seule")
        self.assertTrue(grp["estimated"])
        self.assertIn("4 sessions", grp["reasons"])

    def test_groupe_confirme_seulement_si_chaque_membre_l_est(self):
        rows = gs.group_processes([prow(1, scope="app-a-1.scope", confirmed=True),
                                   prow(2, scope="app-a-1.scope", confirmed=False)],
                                  self.CFG)
        self.assertFalse(rows[0]["confirmed"])

    def test_un_membre_non_arretable_retire_l_arret_collectif(self):
        rows = gs.group_processes([prow(1, scope="app-a-1.scope"),
                                   prow(2, scope="app-a-1.scope", stoppable=False)],
                                  self.CFG)
        self.assertFalse(rows[0]["stoppable"])

    def test_reglages_desactives(self):
        cfg = dict(CFG, group_apps=False, group_names=[])
        rows = gs.group_processes([prow(1, scope="app-a-1.scope"),
                                   prow(2, scope="app-a-1.scope"),
                                   prow(3, name="claude", category="agent"),
                                   prow(4, name="claude", category="agent")], cfg)
        self.assertEqual(len(rows), 4)

    def test_regroupement_par_nom_du_reglage(self):
        cfg = dict(CFG, group_apps=False, group_names=["slack"])
        rows = gs.group_processes([prow(1, scope="app-slack-1.scope"),
                                   prow(2, scope="app-slack-2.scope")], cfg)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["group_type"], "names")
        self.assertFalse(rows[0]["stoppable"], "un nom ne donne aucun droit d'arrêt")


class TestCommandSummary(unittest.TestCase):
    def test_ce_qui_est_reconnu(self):
        cases = [
            (["npm", "run", "dev"], "", "npm run dev"),
            (["python3", "-m", "flask", "run"], "", "python3 -m flask run"),
            (["node", "/p/node_modules/.bin/vite", "preview", "--port", "5182"], "",
             "node vite preview"),
            (["python3", "manage.py", "runserver", "0.0.0.0:8000"], "",
             "python3 manage.py runserver"),
            (["/usr/bin/syncthing", "serve", "--no-browser"], "", "syncthing serve"),
        ]
        for argv, exe, expected in cases:
            self.assertEqual(gs.command_summary(argv, exe), expected, argv)

    def test_rien_de_ce_qui_ne_l_est_pas(self):
        cases = [
            (["/home/u/.local/bin/claude", "--remote-control", "Chef CW",
              "Consigne : relis le contrat du client X"], "claude"),
            (["curl", "-H", "Authorization: Bearer abc", "https://h/x?cle=1"], "curl"),
            (["python3", "-c", "print('jeton-secret')"], "python3"),
            (["python3", "https://h/x?cle=secret"], "python3"),
            (["outil", "--token", "abc123", "jeton-en-clair"], "outil"),
            (["npm", "run", "mon-script-prive"], "npm run"),
        ]
        for argv, expected in cases:
            self.assertEqual(gs.command_summary(argv, ""), expected, argv)


def mrow(pid, token=None, confirmed=False, protections=(), stoppable=True):
    """Membre d'une analyse, réduit à ce que l'arrêt par lot compare."""
    return {"kind": "process", "pid": pid, "kill_token": token or "t%d" % pid,
            "confirmed": confirmed, "protections": list(protections),
            "stoppable": stoppable}


def ref(pid, token=None, confirmed=False, protections=()):
    return {"pid": pid, "token": token or "t%d" % pid, "confirmed": confirmed,
            "protections": list(protections)}


def cref(cid, confirmed=False, protections=()):
    return {"id": cid, "token": "t" + cid, "confirmed": confirmed,
            "protections": list(protections)}


def cmember(cid, confirmed=False, protections=()):
    return {"id": cid, "kill_token": "t" + cid, "confirmed": confirmed,
            "protections": list(protections)}


class TestBatchValidation(unittest.TestCase):
    """Les cas convenus avec Codex (rounds 3 et 4) : la décision ne dépend que de
    la référence présentée et de la nouvelle analyse."""

    def index(self, *rows, containers=()):
        procs, conts = {}, {}
        for row in rows:
            if row["kind"] == "process_group":
                for m in row["members"]:
                    procs[m["pid"]] = (m, row)
            else:
                procs[row["pid"]] = (row, None)
        for line in containers:
            for m in line["members"]:
                conts[m["id"]] = (m, line)
        return procs, conts

    def check(self, target, index, absent="gone"):
        return gs.validate_target(target, index, lambda key, token: absent)

    def one(self, reference, current):
        return self.check({"kind": "process", "members": [reference]}, self.index(current))

    def test_suspect_deja_connecte_reste_admis(self):
        res = self.one(ref(1, protections=["connected"]), mrow(1, protections=["connected"]))
        self.assertTrue(res["ok"])

    def test_suspect_nouvellement_connecte_refuse(self):
        res = self.one(ref(1), mrow(1, protections=["connected"]))
        self.assertEqual((res["error"], res["detail"]), ("nouvelle_protection", ["connected"]))

    def test_protection_perdue_admise(self):
        self.assertTrue(self.one(ref(1, protections=["connected"]), mrow(1))["ok"])

    def test_confirme_qui_ne_l_est_plus_refuse(self):
        res = self.one(ref(1, confirmed=True), mrow(1, confirmed=False))
        self.assertEqual(res["error"], "plus_confirme")

    def test_service_refuse_quelle_que_soit_la_reference(self):
        res = self.one(ref(1, protections=["service"]), mrow(1, protections=["service"]))
        self.assertEqual(res["error"], "service")

    def test_jeton_change_refuse(self):
        self.assertEqual(self.one(ref(1, token="ancien"), mrow(1))["error"], "token_mismatch")

    def test_reference_invalide(self):
        res = self.one(ref(1, protections=["inventee"]), mrow(1))
        self.assertEqual(res["error"], "reference_invalide")

    def test_membre_absent_arrete_les_autres_partent(self):
        grp = {"kind": "process_group", "stoppable": True,
               "members": [mrow(2), mrow(3)]}
        res = self.check({"kind": "process_group",
                          "members": [ref(1), ref(2), ref(3)]}, self.index(grp), "gone")
        self.assertTrue(res["ok"])
        self.assertEqual(res["gone"], [1])
        self.assertEqual([k for k, _ in res["stop"]], [2, 3])

    def test_membre_absent_mais_vivant_ou_inconnu_bloque_le_groupe(self):
        grp = {"kind": "process_group", "stoppable": True, "members": [mrow(2), mrow(3)]}
        target = {"kind": "process_group", "members": [ref(1), ref(2), ref(3)]}
        # Fenêtre gagnée, exclu, sous le pré-filtre : vivant et identique.
        self.assertEqual(self.check(target, self.index(grp), "alive")["error"],
                         "toujours_en_marche")
        # Devenu inaccessible : état impossible à établir.
        self.assertEqual(self.check(target, self.index(grp), "unknown")["error"],
                         "etat_inconnu")
        self.assertEqual(self.check(target, self.index(grp), "changed")["error"],
                         "token_mismatch")

    def test_nouveau_membre_dans_le_groupe_refuse(self):
        grp = {"kind": "process_group", "stoppable": True,
               "members": [mrow(1), mrow(2), mrow(9)]}
        res = self.check({"kind": "process_group", "members": [ref(1), ref(2)]},
                         self.index(grp))
        self.assertEqual(res["error"], "nouveau_membre")

    def test_ligne_devenue_groupe_d_application_refusee(self):
        # Affichée seule, puis un second processus du même lancement a dépassé
        # le seuil : l'unité d'arrêt est maintenant le groupe. N'arrêter que le
        # premier laisserait l'autre, sans que personne l'ait décidé.
        grp = {"kind": "process_group", "group_type": "app", "stoppable": True,
               "members": [mrow(1), mrow(2)]}
        self.assertEqual(self.one(ref(1), grp)["error"], "devenu_groupe")

    def test_sessions_d_agents_jamais_arretees_ensemble(self):
        grp = {"kind": "process_group", "group_type": "names", "stoppable": False,
               "members": [mrow(1), mrow(2)]}
        res = self.check({"kind": "process_group", "members": [ref(1), ref(2)]},
                         self.index(grp))
        self.assertEqual(res["error"], "pas_d_arret_collectif")
        # Une session seule, elle, s'arrête (D2).
        self.assertTrue(self.check({"kind": "process", "members": [ref(1)]},
                                   self.index(grp))["ok"])

    def test_compose_b_nouvellement_connecte_aucun_arret(self):
        line = {"kind": "container", "members": [
            cmember("a", protections=["connected"]), cmember("b", protections=["connected"])]}
        res = self.check({"kind": "container", "members": [
            cref("a", protections=["connected"]), cref("b")]},
            self.index(containers=[line]))
        self.assertEqual((res["error"], res["member"]), ("nouvelle_protection", "b"))

    def test_conteneur_exclu_entre_temps_aucun_arret_du_projet(self):
        line = {"kind": "container", "members": [cmember("a")]}
        res = self.check({"kind": "container", "members": [cref("a"), cref("b")]},
                         self.index(containers=[line]), "alive")
        self.assertEqual((res["error"], res["member"]), ("toujours_en_marche", "b"))

    def test_conteneur_recree_dans_le_projet_refuse(self):
        line = {"kind": "container", "members": [cmember("a"), cmember("c")]}
        res = self.check({"kind": "container", "members": [cref("a"), cref("b")]},
                         self.index(containers=[line]), "gone")
        self.assertEqual(res["error"], "nouveau_membre")


class TestBatchRun(unittest.TestCase):
    """Exécution réelle sur des processus créés pour l'essai, jamais sur le poste."""

    def spawn(self, argv, ready=False):
        import subprocess
        child = subprocess.Popen(argv, stdout=subprocess.PIPE if ready else None)
        self.addCleanup(lambda: child.stdout and child.stdout.close())
        self.addCleanup(child.wait)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        if ready:
            child.stdout.readline()
        return child

    def setUp(self):
        self.saved = (gs.scan, gs.systemd_user_service_pids)
        gs.systemd_user_service_pids = lambda: set()
        self.addCleanup(lambda: setattr(gs, "scan", self.saved[0]))
        self.addCleanup(lambda: setattr(gs, "systemd_user_service_pids", self.saved[1]))

    def analysis(self, *pids):
        rows = [mrow(pid, gs.kill_token(gs.live_info(pid)[1])) for pid in pids]
        gs.scan = lambda cfg: {"sections": {"server": rows}}
        return {r["pid"]: r for r in rows}

    def test_arret_de_plusieurs_cibles_et_resistance(self):
        a = self.spawn(["sleep", "30"])
        b = self.spawn(["sleep", "30"])
        # Il annonce qu'il ignore SIGTERM avant qu'on le lui envoie : sans ça,
        # un démarrage lent de Python rendrait le test aléatoire.
        tenace = self.spawn([sys.executable, "-c", "import signal, sys, time; "
                             "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                             "print('pret', flush=True); time.sleep(30)"], ready=True)
        rows = self.analysis(a.pid, b.pid, tenace.pid)
        targets = [{"kind": "process", "members": [ref(p, rows[p]["kill_token"])]}
                   for p in (a.pid, b.pid, tenace.pid)]
        targets.append({"kind": "process", "members": [ref(a.pid, "faux")]})
        res = gs.do_batch({"targets": targets}, CFG, 0.5)
        r = res["results"]
        self.assertEqual([x["result"] for x in r[:3]], ["stopped", "stopped", "still_alive"])
        self.assertEqual(r[2]["still_alive"][0]["token"], rows[tenace.pid]["kill_token"])
        self.assertEqual(r[3]["error"], "token_mismatch")
        self.assertIsNotNone(a.wait(timeout=2))
        self.assertIsNone(tenace.poll(), "il a résisté : l'arrêt forcé reste à proposer")

    def test_parent_et_enfant_dans_le_meme_lot(self):
        # Le jeton contient le parent. Si le parent reçoit son signal et meurt
        # avant que l'enfant soit revalidé, l'enfant change de parent, donc de
        # jeton : il serait refusé à tort, et le groupe arrêté à moitié. La
        # revalidation est ralentie pour que le cas se produise à chaque fois.
        import subprocess
        parent = subprocess.Popen([sys.executable, "-c",
                                   "import subprocess, time; "
                                   "c = subprocess.Popen(['sleep', '30']); "
                                   "print(c.pid, flush=True); time.sleep(30)"],
                                  stdout=subprocess.PIPE)
        self.addCleanup(parent.stdout.close)
        self.addCleanup(parent.wait)
        self.addCleanup(lambda: parent.poll() is None and parent.kill())
        child = gs.psutil.Process(int(parent.stdout.readline()))
        # is_running() compare aussi l'heure de création : jamais un autre.
        self.addCleanup(lambda: child.is_running() and child.kill())
        members = [mrow(p, gs.kill_token(gs.live_info(p)[1])) for p in (parent.pid, child.pid)]
        line = {"kind": "process_group", "group_type": "app", "stoppable": True,
                "members": members}
        gs.scan = lambda cfg: {"sections": {"hog": [line]}}
        real = gs.revalidate

        def slow(pid, token):
            time.sleep(0.3)
            return real(pid, token)
        gs.revalidate = slow
        self.addCleanup(lambda: setattr(gs, "revalidate", real))
        target = {"kind": "process_group",
                  "members": [ref(m["pid"], m["kill_token"]) for m in members]}
        res = gs.do_batch({"targets": [target]}, CFG, 1.0)["results"][0]
        self.assertEqual((res["result"], res["failed"]), ("stopped", []))
        self.assertEqual(sorted(res["stopped"]), sorted([parent.pid, child.pid]))

    def test_nom_illisible_n_est_pas_un_depart(self):
        # « Parti » laisse partir les autres membres d'un groupe : il ne se dit
        # que d'un processus qui n'existe plus, jamais d'une lecture refusée.
        p = self.spawn(["sleep", "30"])
        token = gs.kill_token(gs.live_info(p.pid)[1])
        saved = gs.psutil.Process.name

        def denied(proc):
            raise gs.psutil.AccessDenied(proc.pid)
        gs.psutil.Process.name = denied
        try:
            _, err = gs.revalidate(p.pid, token)
        finally:
            gs.psutil.Process.name = saved
        self.assertEqual(err, "unknown: AccessDenied")

    def test_batch_invalide(self):
        self.assertEqual(gs.do_batch({"targets": []}, CFG, 0.5)["error"], "batch_invalide")
        self.assertEqual(gs.do_batch([], CFG, 0.5)["error"], "batch_invalide")


class FakeProc:
    """Processus imité pour scan() : seuls les appels réellement faits par le
    moteur existent. Les PID sont au-delà de pid_max : os.getpgid() échoue."""

    def __init__(self, pid, name, argv, exe="", cwd="", ppid=5000000, rss=50 * MB,
                 uss=None, swap=0, age=10 * HOUR):
        self.pid = pid
        self.info = {"pid": pid, "ppid": ppid, "name": name,
                     "uids": type("U", (), {"real": os.getuid()})(),
                     "create_time": time.time() - age}
        self._argv, self._exe, self._cwd = argv, exe, cwd
        self.rss, self.swap = rss, swap
        self.uss = rss if uss is None else uss
        self.full_calls = 0

    def memory_info(self):
        return type("M", (), {"rss": self.rss})()

    def cmdline(self):
        return self._argv

    def exe(self):
        return self._exe

    def cwd(self):
        return self._cwd

    def memory_full_info(self):
        self.full_calls += 1
        return type("F", (), {"uss": self.uss, "pss": self.uss, "swap": self.swap})()


class TestScanEndToEnd(unittest.TestCase):
    """Du tableau de processus jusqu'au JSON, comme le reçoit l'applet : le
    pré-filtre, l'origine, la classification et les totaux ensemble."""

    APP = "/user.slice/user-1000.slice/user@1000.service/app.slice/"
    TMUX = "/user.slice/user-1000.slice/user@1000.service/tmux-spawn-6c2b5146-6b8a.scope"
    VTE = APP + "app-org.gnome.Terminal.slice/vte-spawn-1f2e3d4c-aaaa.scope"

    def setUp(self):
        self.procs, self.cgroups, self.ports, self.busy = [], {}, {}, set()
        self.wins, self.window_ok, self.main_pids, self.desktop = set(), True, set(), set()
        self.projects = {}
        saved = {}
        def patch(name, value, mod=gs):
            saved[(mod, name)] = getattr(mod, name)
            setattr(mod, name, value)
        patch("process_iter", lambda fields=None: list(self.procs), gs.psutil)
        patch("read_vmswap", lambda pid: self.by_pid[pid].swap)
        patch("window_pids", lambda: (self.wins, self.window_ok))
        patch("listening_ports", lambda: (self.ports, self.busy))
        patch("systemd_user_service_pids", lambda: self.main_pids)
        patch("desktop_app_binaries", lambda: self.desktop)
        patch("load_ignored", lambda: {"commands": [], "projects": [], "once": []})
        patch("read_cgroup", lambda pid: self.cgroups.get(pid))
        patch("find_project_root", lambda cwd: next(
            (p for p in self.projects if cwd and cwd.startswith(p)), None))
        self.addCleanup(lambda: [setattr(m, n, v) for (m, n), v in saved.items()])

    def add(self, *args, cgroup=None, port=None, **kw):
        proc = FakeProc(5000000 + len(self.procs) + 1, *args, **kw)
        self.procs.append(proc)
        if cgroup:
            self.cgroups[proc.pid] = cgroup
        if port:
            self.ports[proc.pid] = [{"ip": "127.0.0.1", "port": port}]
        return proc

    def scan(self):
        self.by_pid = {p.pid: p for p in self.procs}
        res = gs.scan(dict(CFG, containers=False))
        self.rows = {r["pid"]: r for s in res["sections"].values() for r in s}
        return res

    def test_une_analyse_n_ecrit_jamais_les_exclusions(self):
        self.projects = {"/home/u/visionneuse": 1}
        vite = self.add("node", ["node", "/home/u/visionneuse/node_modules/.bin/vite"],
                        exe="/usr/bin/node", cwd="/home/u/visionneuse", port=5181,
                        age=32 * HOUR, cgroup=self.TMUX)
        self.scan()
        sig = self.rows[vite.pid]["ignore_signature"]
        writes = []
        saved = (gs.load_ignored, gs.save_ignored)
        gs.load_ignored = lambda: {"commands": [sig], "projects": [], "once": []}
        gs.save_ignored = lambda data: writes.append(data)
        try:
            res = self.scan()
        finally:
            gs.load_ignored, gs.save_ignored = saved
        self.assertNotIn(vite.pid, self.rows)
        self.assertEqual(writes, [])
        self.assertEqual(res["exclusions"], [{"sig": sig, "label": "visionneuse (node)",
                                              "label_found": True, "kind": None,
                                              "added_at": None}])

    def test_poste_type(self):
        self.projects = {"/home/u/visionneuse": 1, "/home/u/aparte": 1,
                         "/home/u/open-design": 1, "/home/u/CW_chef": 1}
        vite = self.add("node", ["node", "/home/u/visionneuse/node_modules/.bin/vite"],
                        exe="/usr/bin/node", cwd="/home/u/visionneuse", port=5181,
                        age=32 * HOUR, cgroup=self.TMUX)
        preview = self.add("node", ["node", "/home/u/visionneuse/node_modules/.bin/vite",
                                    "preview"], exe="/usr/bin/node",
                           cwd="/home/u/visionneuse", port=5182,
                           cgroup=self.APP + "visionneuse-lien.service")
        restaurant = self.add("python3", ["/usr/bin/python3", "-I", "serveur.py"],
                              exe="/usr/bin/python3.12",
                              cwd="/home/u/CW_chef/vue-restaurant", port=8737,
                              cgroup=None)
        self.main_pids = {restaurant.pid}
        syncthing = self.add("syncthing", ["/usr/bin/syncthing", "serve"],
                             exe="/usr/bin/syncthing", port=8384, rss=400 * MB,
                             cgroup=self.APP + "syncthing.service")
        self.desktop = {"syncthing", "aparte"}
        aparte = self.add("python3", ["/home/u/aparte/.venv/bin/python", "app.py"],
                          exe="/usr/bin/python3.12", cwd="/home/u/aparte", ppid=1,
                          rss=156 * MB, swap=1096 * MB, cgroup=self.APP + "app-aparte-31.scope")
        design = self.add("MainThread", ["node", "server.js", "--port", "40421"],
                          exe="/home/u/.nvm/versions/node/v24/bin/node",
                          cwd="/home/u/open-design", port=40421,
                          cgroup=self.APP + "app-open-design-12.scope")
        chef = self.add("claude", ["/home/u/.local/bin/claude", "--remote-control",
                                   "Chef CW", "Consigne : fais-le vite, lance le dev"],
                        exe="/home/u/.local/share/claude/versions/2.1", cwd="/home/u/CW_chef",
                        port=37073, rss=120 * MB, cgroup=self.TMUX)
        fenetre = self.add("claude", ["/home/u/.local/bin/claude"],
                           exe="/home/u/.local/share/claude/versions/2.1",
                           cwd="/home/u/notes", ppid=5000999, rss=40 * MB, cgroup=self.VTE)
        self.wins = {fenetre.pid}
        res = self.scan()

        # Le vrai fantôme : confirmé, origine dite.
        self.assertTrue(self.rows[vite.pid]["confirmed"])
        self.assertIn("lancé dans tmux", self.rows[vite.pid]["reasons"])
        # D1 : services, par cgroup ou par MainPID, jamais confirmés ni arrêtables.
        for proc in (preview, restaurant, syncthing):
            row = self.rows[proc.pid]
            self.assertEqual(row["category"], "desktop_service", row["display_name"])
            self.assertFalse(row["confirmed"])
            self.assertFalse(row["stoppable"])
        self.assertEqual(self.rows[preview.pid]["display_name"], "visionneuse-lien")
        self.assertEqual(self.rows[restaurant.pid]["display_name"], "vue-restaurant (python)",
                         "MainPID seul : pas de nom d'unité, le dossier courant prime")
        # Invariant 3 : le lanceur .desktop n'exempte pas Aparté.
        self.assertEqual(self.rows[aparte.pid]["category"], "orphan")
        self.assertTrue(self.rows[aparte.pid]["confirmed"])
        self.assertTrue(self.rows[design.pid]["confirmed"])
        self.assertEqual(self.rows[design.pid]["display_name"], "open-design (node)")
        # D2 : sessions jamais confirmées, mémoire estimée sans memory_full_info,
        # celle d'un terminal visible comprise.
        for proc in (chef, fenetre):
            row = self.rows[proc.pid]
            self.assertEqual(row["category"], "agent")
            self.assertFalse(row["confirmed"])
            self.assertTrue(row["estimated"])
            self.assertEqual(proc.full_calls, 0)
        self.assertEqual(self.rows[chef.pid]["display_name"], "Chef CW (claude)")
        self.assertEqual(self.rows[fenetre.pid]["display_name"], "notes (claude)")
        # Le compteur ne totalise que les confirmés.
        confirmed = {vite.pid, aparte.pid, design.pid}
        self.assertEqual(res["totals"]["confirmed_count"], len(confirmed))
        self.assertEqual(res["totals"]["confirmed_bytes"],
                         sum(self.rows[p]["cost"] for p in confirmed))

    def test_sessions_regroupees_par_le_reglage(self):
        for name in ("Chef CW", "Chef Carange"):
            self.add("claude", ["/home/u/.local/bin/claude", "--name", name],
                     exe="/home/u/.local/share/claude/versions/2.1", cgroup=self.TMUX)
        self.by_pid = {p.pid: p for p in self.procs}
        res = gs.scan(dict(CFG, containers=False, group_names=["claude", "codex"]))
        agents = res["sections"]["agent"]
        self.assertEqual(len(agents), 1)
        self.assertEqual(agents[0]["kind"], "process_group")
        self.assertEqual(sorted(m["display_name"] for m in agents[0]["members"]),
                         ["Chef CW (claude)", "Chef Carange (claude)"])
        self.assertNotIn("cmdline", agents[0]["members"][0],
                         "jamais la ligne de commande brute dans le JSON")

    def test_serveur_utilise_par_une_autre_session(self):
        self.projects = {"/home/u/site": 1}
        php = self.add("php8.3", ["php", "-S", "127.0.0.1:8080"], exe="/usr/bin/php8.3",
                       cwd="/home/u/site", port=8080, age=20 * 60, cgroup=self.TMUX)
        self.busy = {8080}
        self.scan()
        self.assertFalse(self.rows[php.pid]["confirmed"])
        self.assertIn("connexion en cours", self.rows[php.pid]["reasons"])

    def test_sans_signal_fenetre_aucun_processus_confirme(self):
        self.projects = {"/home/u/p": 1}
        vite = self.add("node", ["node", "node_modules/.bin/vite"], exe="/usr/bin/node",
                        cwd="/home/u/p", port=5173, cgroup=self.TMUX)
        self.window_ok = False
        res = self.scan()
        # Mode prudent : tout est réputé visible, le serveur n'est même pas listé.
        self.assertNotIn(vite.pid, self.rows)
        self.assertEqual(res["totals"]["confirmed_count"], 0)


class TestOrigin(unittest.TestCase):
    def test_lecture_du_cgroup(self):
        base = "/user.slice/user-1000.slice/user@1000.service/"
        cases = {
            base + "app.slice/syncthing.service": ("service", "syncthing"),
            base + "session.slice/dbus.service": ("bureau", "dbus"),
            base + "app.slice/app-org.gnome.Terminal.slice/gnome-terminal-server.service":
                ("bureau", "gnome-terminal-server"),
            base + "app.slice/app-org.chromium.Chromium-388240.scope":
                ("app", "org.chromium.Chromium"),
            base + "tmux-spawn-175d2ed5-f015-43e2.scope": ("tmux", None),
            base + "app.slice/app-org.gnome.Terminal.slice/vte-spawn-1f2e.scope":
                ("terminal", None),
            "/user.slice/user-1000.slice/session-c2.scope": ("session", None),
            "/user.slice/user-1000.slice/user@1000.service": ("inconnue", None),
            base + "init.scope": ("inconnue", None),
            None: ("inconnue", None),
        }
        for path, expected in cases.items():
            self.assertEqual(gs.origin_of(path), expected, path)

    def test_nom_de_session(self):
        self.assertEqual(gs.agent_label(["claude", "--name", "Chef Carange"]), "Chef Carange")
        self.assertEqual(gs.agent_label(["claude", "--remote-control", "Chef CW", "x"]),
                         "Chef CW")
        self.assertEqual(gs.agent_label(["claude", "--chrome-native-host"]),
                         "pont navigateur")
        self.assertIsNone(gs.agent_label(["claude", "--resume"]))
        self.assertIsNone(gs.agent_label(["claude", "--remote-control", "--name"]))

    def test_agents_reconnus_par_le_programme(self):
        self.assertTrue(gs.is_agent("claude", ["/home/u/.local/bin/claude"], ""))
        self.assertTrue(gs.is_agent("node", ["node", "/opt/codex/bin/codex.js"],
                                    "/usr/bin/node"))
        self.assertFalse(gs.is_agent("python3", ["python3", "-c", "import claude"], ""))
        self.assertFalse(gs.is_agent("vim", ["vim", "claude.md"], "/usr/bin/vim"))

    def test_arret_d_un_service_refuse(self):
        import subprocess
        child = subprocess.Popen(["sleep", "30"])
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        saved = (gs.read_cgroup, gs.kill_token)
        gs.read_cgroup = lambda pid: "/x/user@1000.service/app.slice/vue-restaurant.service"
        gs.kill_token = lambda info: "jeton"
        try:
            proc, err = gs.revalidate(child.pid, "jeton")
        finally:
            gs.read_cgroup, gs.kill_token = saved
        self.assertIsNone(proc)
        self.assertEqual(err, "service")


if __name__ == "__main__":
    unittest.main(verbosity=2)
