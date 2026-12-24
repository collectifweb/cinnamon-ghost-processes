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

    def test_lecture_des_connexions_en_echec(self):
        saved = gs.psutil.net_connections
        def boom(kind="tcp"):
            raise gs.psutil.AccessDenied()
        gs.psutil.net_connections = boom
        try:
            ports, busy, served = gs.listening_ports()
        finally:
            gs.psutil.net_connections = saved
        self.assertIsNone(busy)
        self.assertIsNone(served)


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
