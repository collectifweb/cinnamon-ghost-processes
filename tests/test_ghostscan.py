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
       "min_age_server": 300.0, "min_age_orphan": 900.0}


def make(name, exe="", cwd="", argv=None, ports=None, ppid=100, rss=50 * MB,
         swap=0, uss=None, age=10 * HOUR, visible=False, project=None,
         is_service=False, is_desktop_app=False):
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
