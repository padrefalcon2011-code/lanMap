"""Присмотр за VPN (V4): задание vpn в планировщике, события и уведомления, доступность и полоса суток,
значок трея и подсказка. Без сети: источники подменные, время — свои часы. Данные выдуманные."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "LANMAP_DATA" not in os.environ:
    _TMP = tempfile.TemporaryDirectory()
    os.environ["LANMAP_DATA"] = _TMP.name

from lanmap import health, monitor as monitor_mod, report_vpn, vpn, vpn_watch
from lanmap.journal import Journal


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def pc_tun(link=True, uptime=600, tid="pc:wg:home", label="home", rx=1000, tx=1000):
    return {"id": tid, "kind": "openvpn", "label": label, "enabled": True, "link": link, "uptime_s": uptime,
            "if_index": 9, "confidence": "known", "default_route": False, "rx": rx, "tx": tx, "peers": []}


class Rig:
    """Планировщик с журналом во временной папке, задание vpn с подменным сбором."""

    def __init__(self, settings=None):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.mono, self.wall = Clock(1000.0), Clock(1_767_225_600.0)
        self.sent = []
        self.mon = monitor_mod.Monitor(self.sent.extend, poll=lambda: None, path=root / "monitor.json",
                                       journal=Journal(root, clock=self.wall), clock=self.mono, wall=self.wall)
        self.src = {"pc": {"tunnels": [pc_tun()], "checked": ["services", "adapters"], "errors": {}},
                    "router": None, "internet": {"internet": "ok", "cause": None}, "anchor": "198.51.100.1",
                    "lan_if": 7, "pc_route": lambda ip: None}
        cfg = settings or {"tunnels": {}, "manual": []}
        with mock.patch.object(vpn, "state_path", lambda: root / "vpn_state.json"):
            self.watch = vpn_watch.VpnWatch(settings=lambda: cfg, gather=lambda m: self.src,
                                            wall=self.wall, clock=self.mono)
        vpn_watch.attach(self.mon, self.watch)

    def tick(self, link=None, uptime=None, step=30.0):
        if link is not None or uptime is not None:
            t = self.src["pc"]["tunnels"][0]
            t["link"] = t["link"] if link is None else link
            t["uptime_s"] = t["uptime_s"] if uptime is None else uptime
        self.mono.t += step
        self.wall.t += step
        self.watch(self.mon)

    def events(self, kind=None):
        return [e for e in self.mon.journal.read(job="vpn", until=self.wall.t + 1)
                if kind is None or e["kind"] == kind]

    def close(self):
        self.tmp.cleanup()


class EventTextTest(unittest.TestCase):
    def test_texts(self):
        s = health.Step(state="down", prev="up", kind="down", cause="Включён, но канал не поднят")
        self.assertEqual(vpn_watch.event_text("Работа", s), "VPN «Работа» не работает: Включён, но канал не поднят")
        s = health.Step(state="up", prev="down", kind="up", lasted=180)
        self.assertEqual(vpn_watch.event_text("Работа", s), "VPN «Работа» снова работает, лежал 3 мин")
        s = health.Step(state="down", prev="up", kind="unstable")
        self.assertEqual(vpn_watch.event_text("Работа", s), "VPN «Работа» работает нестабильно")
        s = health.Step(state="down", prev="up", kind="down")
        self.assertIn("Роутер недоступен", vpn_watch.event_text(None, s, router=True))

    def test_tip(self):
        self.assertEqual(vpn_watch.tip(None), "LanMap · Присмотр за сетью")
        st = {"at": 1.0, "ok": 2, "live": 3, "down": ["Дания"]}
        self.assertEqual(vpn_watch.tip(st), "LanMap · VPN: 2 из 3 работают · не работает: Дания")
        self.assertLessEqual(len(vpn_watch.tip({**st, "down": ["x" * 60] * 5})), 127)


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()

    def tearDown(self):
        self.rig.close()

    def test_down_then_up_with_notification(self):
        r = self.rig
        r.tick()
        self.assertEqual(r.watch.status()["level"], "ok")
        r.tick(link=False)
        self.assertEqual(r.watch.job.next_at, r.mono.t + 5.0)   # быстрая перепроверка через 5 с
        r.tick(step=5)
        self.assertEqual(r.sent, [])                             # две неудачи — ещё не падение
        r.tick(step=15)
        downs = r.events("down")
        self.assertEqual(len(downs), 1)
        self.assertIn("VPN «home» не работает", downs[0]["text"])
        self.assertEqual([e["id"] for e in r.sent], [downs[0]["id"]])
        st = r.watch.status()
        self.assertEqual((st["level"], st["down"], st["ok"], st["live"]), ("down", ["home"], 0, 1))
        r.tick(link=True, step=150)
        r.tick()
        ups = r.events("up")
        self.assertEqual([e["text"] for e in ups], ["VPN «home» работает", "VPN «home» снова работает, лежал 3 мин"])
        self.assertEqual(len(r.sent), 2)

    def test_quiet_when_notify_off(self):
        self.rig.close()
        self.rig = r = Rig({"tunnels": {"pc:wg:home": {"notify": False, "watch": True, "must_be_up": False,
                                                       "sensitivity": "fast", "label": "Офис", "target": None}},
                            "manual": []})
        r.tick()
        r.tick(link=False)
        r.tick(step=5)
        downs = r.events("down")
        self.assertEqual(len(downs), 1)
        self.assertEqual(downs[0]["fields"]["alarm"], False)
        self.assertIn("«Офис»", downs[0]["text"])
        self.assertEqual(r.sent, [])
        self.assertEqual(r.watch.status()["level"], "warn")      # красный — только у тех, о ком уведомлять

    def test_warmup_after_sleep_no_false_alarm(self):
        r = self.rig
        r.tick()
        r.mon.warm()
        for _ in range(3):
            r.tick(link=False, step=5)
        self.assertEqual(r.events("down"), [])

    def test_reconnect_only_in_journal(self):
        r = self.rig
        r.tick()
        r.tick(uptime=5)
        rec = r.events("reconnect")
        self.assertEqual(len(rec), 1)
        self.assertFalse(rec[0]["fields"]["alarm"])
        self.assertEqual(r.sent, [])

    def test_server_clients_only_in_journal(self):
        r = self.rig
        r.src["router"] = {"tunnels": [{"id": "Wireguard3", "kind": "wireguard", "role": "server", "enabled": True,
                                        "link": True, "uptime_s": 100, "address": "192.0.2.1",
                                        "peers": [{"fp": "aa", "online": True, "last_handshake_s": 10,
                                                   "handshake": "seen", "rx": 1, "tx": 1},
                                                  {"fp": "bb", "online": False, "last_handshake_s": None,
                                                   "handshake": "never", "rx": 0, "tx": 0}]}],
                           "error": None, "routes": None, "policy": None}
        r.tick()
        r.src["router"]["tunnels"][0]["peers"][1].update(online=True, last_handshake_s=3, handshake="seen")
        r.tick()
        ev = r.events("clients")
        self.assertEqual(len(ev), 1)
        self.assertIn("подключился клиент, в сети 2 из 2", ev[0]["text"])

    def test_raw_has_state_since_and_no_addresses(self):
        r = self.rig
        r.tick()
        raw = r.watch.raw()
        t = raw["tunnels"][0]
        self.assertAlmostEqual(t["state_since"], r.wall.t, delta=1)
        self.assertNotIn("192.0.2", str(raw))

    def test_paused_monitor_skips(self):
        r = self.rig
        r.mon.settings({"paused": True})
        r.tick()
        self.assertIsNone(r.watch.raw())
        self.assertEqual(r.watch.done, 1)

    def test_history_and_cards(self):
        r = self.rig
        for _ in range(4):
            r.tick()
        r.tick(link=False)
        r.mon.journal.flush()
        hist = report_vpn.history(r.mon.journal, ["pc:wg:home"], now=r.wall.t)["pc:wg:home"]
        self.assertEqual((hist["day"]["ok"], hist["day"]["fail"]), (4, 1))
        self.assertEqual(hist["strip"][-1][0], "y")              # час с перерывом — жёлтый
        self.assertEqual(hist["strip"][0][0], "")                # сутки назад — не наблюдали
        model = {"vpn": r.watch.raw(), "vpn_settings": {"tunnels": {}, "manual": []},
                 "vpn_history": {"pc:wg:home": hist}, "router": None}
        html = report_vpn.body(model, live=True)
        self.assertIn("80 %", html)
        self.assertIn('class="y"', html)

    def test_ops_state_and_check_use_watch(self):
        from lanmap import ops
        r = self.rig
        self.assertEqual(ops.vpn_state(r.mon), {"running": True})
        r.tick()
        with mock.patch.object(ops, "latest", side_effect=ops.OpError("нет срезов")):
            st = ops.vpn_state(r.mon)
            self.assertTrue(st["running"])
            self.assertIn('id="vpn-pc:wg:home"', st["html"])
            # «Проверить сейчас» при включённом присмотре — его задание вне очереди, а не второй движок
            done = r.watch.done
            with mock.patch.object(r.mon, "kick", lambda name: r.tick()), \
                 mock.patch.object(vpn, "status", side_effect=AssertionError("второй движок")):
                out = ops.vpn_check(r.mon)
            self.assertGreater(r.watch.done, done)
            self.assertIn("html", out)
        self.assertEqual(ops.vpn_state(None), {"running": False})

    def test_monitor_page_pill(self):
        from lanmap import monitor_page
        r = self.rig
        r.tick()
        html = monitor_page._vpn(r.watch.status())
        self.assertIn("VPN: 1 из 1 работают", html)
        self.assertEqual(monitor_page._vpn(None), "")


class IconsTest(unittest.TestCase):
    def test_icons_exist(self):
        from lanmap import tray
        for path in tray.LEVEL_ICONS.values():
            self.assertTrue(path.is_file(), path)
            self.assertEqual(path.read_bytes()[:4], b"\0\0\1\0")


if __name__ == "__main__":
    unittest.main()
