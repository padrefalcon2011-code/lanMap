"""VPN в командной строке (V6): коды выхода, `vpn status --json`, set / add / remove / history.
Только выдуманные данные: адреса RFC 5737. Сеть не трогаем."""
import argparse
import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

if "LANMAP_DATA" not in os.environ:
    _TMP = tempfile.TemporaryDirectory()
    os.environ["LANMAP_DATA"] = _TMP.name

from lanmap import cli, vpn
from lanmap.journal import Journal
from lanmap.util import UserError, read_json, write_json

TARGET = "192.0.2.77"
SERVER = "198.51.100.5"


def tun(state, watch=True, tid="router:Wireguard0", **kw):
    return {"id": tid, "where": "router", "kind": "wireguard", "role": "client", "label": None, "watch": watch,
            "state": state, "cause": None, "must_be_up": False, "target": {"host": TARGET, "port": 443},
            "server": {"host": SERVER, "port": 51820}, "private_key": "SECRET",
            "users": {"users": [{"mac": "00:00:5E:00:53:01", "name": "SECRETNAME"}]}, **kw}


def report(*states):
    return {"at": 1.0, "tunnels": [tun(s, tid=f"router:W{i}") for i, s in enumerate(states)],
            "router": {"state": "up", "cause": None, "extra": 1}, "router_error": None,
            "internet": {"internet": "ok", "cause": None}, "pc_errors": {}}


def ns(action, **kw):
    base = dict(action=action, id=None, host=None, json=False, every=30, days=7, label=None, target=None,
                no_target=False, watch=None, must_be_up=None, notify=None, sensitivity=None, name=None, server=None)
    base.update(kw)
    return argparse.Namespace(**base)


def run(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.cmd_vpn(args)
    return code, out.getvalue()


class ExitCodeTest(unittest.TestCase):
    def test_table(self):
        cases = [
            ((), 0), (("up",), 0), (("up", "idle", "off"), 0), (("degraded",), 1), (("up", "degraded"), 1),
            (("down",), 2), (("degraded", "down", "unknown"), 2), (("unknown",), 3), (("up", "unknown"), 3),
            (("degraded", "unknown"), 1),
        ]
        for states, code in cases:
            self.assertEqual(vpn.exit_code(report(*states)), code, states)

    def test_only_watched(self):
        rep = {"tunnels": [tun("down", watch=False, tid="router:A"), tun("up", tid="router:B")]}
        self.assertEqual(vpn.exit_code(rep), 0)
        rep = {"tunnels": [tun("down", watch=False, tid="router:A"), tun("unknown", tid="router:B")]}
        self.assertEqual(vpn.exit_code(rep), 3)

    def test_empty_report(self):
        self.assertEqual(vpn.exit_code({}), 0)


class StatusCommandTest(unittest.TestCase):
    def test_json_has_exit_and_no_addresses(self):
        with mock.patch.object(vpn, "status", return_value=report("up", "down")):
            code, out = run(ns("status", json=True))
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertEqual(data["exit"], 2)
        self.assertEqual([t["state"] for t in data["tunnels"]], ["up", "down"])
        for secret in (TARGET, SERVER, "SECRET", "private_key", "extra", "00:00:5E", "users"):
            self.assertNotIn(secret, out)

    def test_text_mode_code(self):
        with mock.patch.object(vpn, "status", return_value=report("degraded")):
            code, out = run(ns("status"))
        self.assertEqual(code, 1)
        self.assertIn("VPN", out)

    def test_error_gives_3(self):
        with mock.patch.object(vpn, "status", side_effect=RuntimeError("boom")):
            code, out = run(ns("status", json=True))
        self.assertEqual((code, out), (3, ""))
        with mock.patch.object(vpn, "status", side_effect=UserError("плохой vpn.json")):
            self.assertEqual(run(ns("status"))[0], 3)


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "vpn.json"
        patcher = mock.patch.object(vpn, "settings_path", return_value=self.path)
        patcher.start()
        self.addCleanup(patcher.stop)

    def saved(self):
        return read_json(self.path, {})

    def test_set_merges_with_current(self):
        write_json(self.path, {"tunnels": {"router:Wireguard0": {
            "label": "Дом", "target": {"host": TARGET, "port": 443}, "must_be_up": True,
            "sensitivity": "fast", "notify": False}}})
        code, out = run(ns("set", id="router:Wireguard0", watch="no"))
        self.assertEqual(code, 0)
        cfg = self.saved()["tunnels"]["router:Wireguard0"]
        self.assertEqual(cfg["label"], "Дом")
        self.assertEqual(cfg["target"], {"host": TARGET, "port": 443})
        self.assertIs(cfg["must_be_up"], True)
        self.assertIs(cfg["notify"], False)
        self.assertEqual(cfg["sensitivity"], "fast")
        self.assertIs(cfg["watch"], False)
        self.assertIn("Дом", out)

    def test_set_target_and_remove_target(self):
        run(ns("set", id="pc:Office", target="198.51.100.9:8443", label="Офис"))
        cfg = self.saved()["tunnels"]["pc:Office"]
        self.assertEqual(cfg["target"], {"host": "198.51.100.9", "port": 8443})
        self.assertEqual(cfg["label"], "Офис")
        run(ns("set", id="pc:Office", no_target=True))
        cfg = self.saved()["tunnels"]["pc:Office"]
        self.assertNotIn("target", cfg)
        self.assertEqual(cfg["label"], "Офис")

    def test_set_errors(self):
        with self.assertRaises(UserError):
            run(ns("set"))
        with self.assertRaises(UserError):
            run(ns("set", id="pc:X", watch="maybe"))
        with self.assertRaises(UserError):
            run(ns("set", id="pc:X", sensitivity="turbo"))
        with self.assertRaises(UserError):
            run(ns("set", id="pc:X", target="192.0.2.1", no_target=True))
        with self.assertRaises(UserError):
            run(ns("set", id="pc:X", target="224.0.0.1"))  # сторож Р1: групповой адрес
        self.assertFalse(self.path.exists())

    def test_add_set_remove_manual(self):
        code, out = run(ns("add", name="Филиал", target=f"{TARGET}:443", server=SERVER))
        self.assertEqual(code, 0)
        self.assertIn("manual:1", out)
        item = self.saved()["manual"][0]
        self.assertEqual((item["label"], item["target"]["host"], item["server"]["host"]),
                         ("Филиал", TARGET, SERVER))
        run(ns("set", id="manual:1", notify="no"))
        item = self.saved()["manual"][0]
        self.assertIs(item["notify"], False)
        self.assertEqual(item["label"], "Филиал")
        self.assertEqual(item["server"]["host"], SERVER)  # сервер не потерялся
        run(ns("remove", id="manual:1"))
        self.assertEqual(self.saved()["manual"], [])

    def test_add_remove_errors(self):
        with self.assertRaises(UserError):
            run(ns("add", name="Без цели"))
        with self.assertRaises(UserError):
            run(ns("remove", id="router:W0"))
        with self.assertRaises(UserError):
            run(ns("remove", id="manual:9"))
        with self.assertRaises(UserError):
            run(ns("set", id="manual:9", label="x"))


class HistoryTest(unittest.TestCase):
    def test_no_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = cli.vpn_history_lines("router:W0", 7, Journal(Path(tmp)))
        self.assertEqual(text, "Присмотр за этим туннелем ещё не копил данных.")

    def test_with_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time()
            j = Journal(Path(tmp), clock=lambda: now)
            j.write(vpn.JOB, "router:W0", "down", state="down", text="VPN «Дом» не работает")
            j.write(vpn.JOB, "router:Other", "down", state="down", text="чужой")
            text = cli.vpn_history_lines("router:W0", 7, j, now + 60)
        self.assertIn("не работает", text)
        self.assertNotIn("чужой", text)

    def test_days_range(self):
        for days in (0, 32):
            with self.assertRaises(UserError):
                run(ns("history", id="router:W0", days=days))
        with self.assertRaises(UserError):
            run(ns("history"))


class ParserTest(unittest.TestCase):
    def test_help_lists_subcommands(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["vpn", "--help"])
        for word in ("watch", "history", "remove", "--json", "--no-target"):
            self.assertIn(word, out.getvalue())


if __name__ == "__main__":
    unittest.main()
