"""A3 «Уведомления только о важном»: настройки, важное из среза, диспетчер, присмотр, сервер, командная строка."""
import contextlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from lanmap import changes, cli, importance, monitor, notify, server
from lanmap.journal import Journal
from lanmap.util import UserError, is_private_mac, write_json

GW = "00:00:5E:00:53:01"
MAC_A = "00:00:5E:00:53:02"
MAC_B = "00:00:5E:00:53:03"
PRIV_A = "02:00:5E:00:53:0A"
PRIV_B = "02:00:5E:00:53:0B"


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"LANMAP_DATA": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        self.root = Path(self.tmp.name)


class SettingsTest(Tmp):
    def test_private_mac_fixture(self):
        self.assertTrue(is_private_mac(PRIV_A))
        self.assertFalse(is_private_mac(MAC_A))

    def test_defaults(self):
        d = importance.defaults()
        self.assertEqual(d["internet_minutes"], 5)
        self.assertFalse(d["categories"]["returns"])
        self.assertTrue(all(v for k, v in d["categories"].items() if k != "returns"))
        self.assertEqual(importance.load(), d)

    def test_save_merges(self):
        importance.save({"categories": {"doors": False}})
        s = importance.save({"internet_minutes": 15})
        self.assertFalse(s["categories"]["doors"])
        self.assertEqual(s["internet_minutes"], 15)
        self.assertEqual(importance.load(), s)
        self.assertTrue((self.root / "notify.json").exists())

    def test_save_rejects(self):
        for bad in ({"categories": {"nope": True}}, {"categories": {"doors": 1}},
                    {"categories": {"doors": "yes"}}, {"foo": 1}, {"internet_minutes": 7},
                    {"internet_minutes": True}, {"internet_minutes": "5"}, {"categories": []}, []):
            with self.assertRaises(UserError, msg=str(bad)):
                importance.save(bad)
        self.assertFalse((self.root / "notify.json").exists())

    def test_load_ignores_garbage(self):
        write_json(importance.settings_path(), {"categories": {"doors": False, "zzz": False, "vpn": 0},
                                                "internet_minutes": 99})
        s = importance.load()
        self.assertFalse(s["categories"]["doors"])
        self.assertTrue(s["categories"]["vpn"])
        self.assertNotIn("zzz", s["categories"])
        self.assertEqual(s["internet_minutes"], 5)
        write_json(importance.settings_path(), [1, 2])
        self.assertEqual(importance.load(), importance.defaults())

    def test_load_broken_json(self):
        importance.settings_path().write_text("{oops", encoding="utf-8")
        try:
            res = importance.load()
        except UserError:
            res = None   # зафиксировано: испорченный файл — понятная ошибка (трей ловит и берёт умолчания)
        else:
            self.assertEqual(res, importance.defaults())
        backups = [p for p in self.root.iterdir() if "broken" in p.name]
        self.assertEqual(len(backups), 1)

    def test_dispatcher_settings(self):
        ds = importance.dispatcher_settings(importance.save({"internet_minutes": 15}))
        self.assertEqual(ds["internet_delay"], 900)
        self.assertTrue(ds["devices"])
        self.assertFalse(ds["returns"])


def dev(key, mac=None, dev_type="Камера", vendor="Acme", **extra):
    return {"key": key, "mac": mac or key, "ips": ["192.0.2.50"], "identity": {"type_label": dev_type, "vendor": vendor},
            **extra}


def model(devices, by_key=None, **ch):
    return {"devices": devices, "changes": {"by_key": by_key or {}, **ch}}


NEW = [{"what": "new"}]


class ScanEventsTest(unittest.TestCase):
    def test_no_comparison(self):
        self.assertEqual(importance.scan_events({"devices": [dev(MAC_A)]}), [])
        self.assertEqual(importance.scan_events({"devices": [], "changes": {"error": "x", "by_key": {MAC_A: NEW}}}), [])

    def test_new_device(self):
        ev = importance.scan_events(model([dev(MAC_A)], {MAC_A: NEW}))
        self.assertEqual(len(ev), 1)
        e = ev[0]
        self.assertEqual((e["kind"], e["category"], e["anchor"]), ("new", "devices", f"d-{MAC_A}"))
        self.assertIn("Камера", e["text"])
        self.assertIn("Acme", e["text"])
        for secret in ("192.0.2", "00:00:5E"):
            self.assertNotIn(secret, e["text"])

    def test_changed_not_new(self):
        self.assertEqual(importance.scan_events(model([dev(MAC_A)], {MAC_A: [{"what": "ip"}]})), [])

    def test_signed_device_silent(self):
        d = dev(MAC_A, registry={"confirmed": True})
        self.assertEqual(importance.scan_events(model([d], {MAC_A: NEW})), [])
        d = dev(MAC_A, registry={"confirmed": False})
        self.assertEqual(len(importance.scan_events(model([d], {MAC_A: NEW}))), 1)

    def test_familiar_private_mac(self):
        old = dev(MAC_B, router={"hostname": "Phone-1"})
        new = dev(PRIV_A, private_mac=True, router={"hostname": "phone-1"})
        self.assertEqual(importance.scan_events(model([old, new], {PRIV_A: NEW})), [])
        for field in ({"router": {"label": "Phone-1"}}, {"facts": {"netbios": {"computer": "PHONE-1"}}},
                      {"facts": {"mdns_hosts": ["phone-1.local"]}}):
            new = dev(PRIV_A, private_mac=True, **field)
            self.assertEqual(importance.scan_events(model([old, new], {PRIV_A: NEW})), [], str(field))

    def test_familiar_needs_private_and_name(self):
        old = dev(MAC_B, router={"hostname": "Phone-1"})
        same_public = dev(MAC_A, router={"hostname": "Phone-1"})
        self.assertEqual(len(importance.scan_events(model([old, same_public], {MAC_A: NEW}))), 1)
        nameless = dev(PRIV_A, private_mac=True)
        self.assertEqual(len(importance.scan_events(model([old, nameless], {PRIV_A: NEW}))), 1)
        other_name = dev(PRIV_A, private_mac=True, router={"hostname": "Other"})
        self.assertEqual(len(importance.scan_events(model([old, other_name], {PRIV_A: NEW}))), 1)

    def test_private_mac_derived_from_mac(self):
        old = dev(MAC_B, router={"hostname": "Phone-1"})
        new = dev(PRIV_A, router={"hostname": "Phone-1"})   # без флага private_mac — по самому MAC
        self.assertEqual(importance.scan_events(model([old, new], {PRIV_A: NEW})), [])

    def test_name_match_with_other_new_does_not_hush(self):
        a = dev(PRIV_A, private_mac=True, router={"hostname": "Phone-1"})
        b = dev(PRIV_B, private_mac=True, router={"hostname": "Phone-1"})
        ev = importance.scan_events(model([a, b], {PRIV_A: NEW, PRIV_B: NEW}))
        self.assertEqual(len(ev), 2)

    def test_findings(self):
        from lanmap import security
        cid = next(iter(security.BY_ID))
        added = [{"id": cid, "priority": 1, "status": "open"}, {"id": cid, "priority": 2},
                 {"id": cid, "priority": 3, "status": "open"}, {"id": cid, "priority": 1, "status": "accepted"},
                 {"id": cid, "priority": 2, "status": "fixed_verified"}]
        ev = importance.scan_events(model([], findings_added=added))
        self.assertEqual([e["kind"] for e in ev], ["finding", "finding"])
        self.assertIn("срочная", ev[0]["text"])
        self.assertIn("важная", ev[1]["text"])
        self.assertEqual(ev[0]["anchor"], f"sec-{cid}")
        self.assertTrue(all(e["category"] == "findings" for e in ev))

    def test_regress_and_doors(self):
        from lanmap import security
        cid = next(iter(security.BY_ID))
        ev = importance.scan_events(model([], regressed=[{"id": cid}],
                                          forwards_added=[{"port": 8080, "ip": "192.0.2.9"}, {}]))
        self.assertEqual([(e["kind"], e["category"]) for e in ev],
                         [("regress", "findings"), ("door", "doors"), ("door", "doors")])
        self.assertIn("8080", ev[1]["text"])
        self.assertNotIn("192.0.2", ev[1]["text"])
        self.assertEqual(ev[2]["text"], "Новая дверь из интернета")
        self.assertEqual(ev[1]["anchor"], "doors")


class FakeMonitor:
    def __init__(self, root):
        self.journal = Journal(root)
        self.sent = []

    def notify(self, events):
        self.sent.append(events)


class AnnounceTest(Tmp):
    def test_announce_writes_and_notifies_once(self):
        m = FakeMonitor(self.root)
        evs = [{"kind": "new", "category": "devices", "text": "Новое устройство: X", "anchor": "d-1"},
               {"kind": "door", "category": "doors", "text": "Новая дверь", "anchor": "doors"}]
        written = importance.announce(m, evs, "snap1")
        self.assertEqual(len(written), 2)
        self.assertEqual(len(m.sent), 1)
        self.assertEqual(len(m.sent[0]), 2)
        for w, e in zip(written, evs):
            self.assertEqual(w["job"], "scan")
            self.assertEqual(w["kind"], e["kind"])
            self.assertEqual(w["fields"], {"alarm": True, "category": e["category"], "anchor": e["anchor"],
                                           "snapshot": "snap1"})
        self.assertEqual(len(m.journal.read(job="scan")), 2)

    def test_announce_empty(self):
        m = FakeMonitor(self.root)
        self.assertEqual(importance.announce(m, [], "s"), [])
        self.assertEqual(m.sent, [])


# --- диспетчер ---------------------------------------------------------------------------------------

class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class FakeTimer:
    def __init__(self):
        self.calls = []

    def __call__(self, delay, fn, key):
        t = mock.Mock()
        self.calls.append((delay, fn, key, t))
        return t


def pres(kind="new", mac=MAC_A, id=1):
    return {"id": id, "kind": kind, "at": 100.0, "mac": mac, "name": "X", "ip": "192.0.2.2"}


def jev(kind="down", job="internet", subject="internet", id="18f00aabbcc", text=None, **fields):
    return {"id": id, "at": 200.0, "job": job, "subject": subject, "kind": kind, "text": text,
            "fields": {"alarm": True, **fields}}


class DispatcherTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.clock.now = 1000.0
        self.sent = []
        self.timer = FakeTimer()
        self.d = notify.Dispatcher(self.sent.append, self.clock, timer=self.timer)

    def test_category_of(self):
        self.assertEqual(notify.category_of(pres("new")), "devices")
        self.assertEqual(notify.category_of(pres("return")), "returns")
        self.assertEqual(notify.category_of(jev(job="scan", category="doors")), "doors")
        self.assertIsNone(notify.category_of(jev(job="scan", category="zzz")))
        self.assertIsNone(notify.category_of(jev(job="scan")))
        self.assertEqual(notify.category_of(jev(job="vpn_home")), "vpn")
        self.assertEqual(notify.category_of(jev(job="internet")), "internet")

    def test_quiet_event_hidden(self):
        self.d.submit([{**pres(), "quiet": True}])
        self.assertEqual(self.sent, [])
        self.d.submit([pres(id=2, mac=MAC_B)])
        self.assertEqual(len(self.sent), 1)

    def test_returns_switch(self):
        self.d.configure({"returns": False})
        self.d.submit([pres("return")])
        self.assertEqual(self.sent, [])
        self.d.submit([pres("new")])
        self.assertEqual(len(self.sent), 1)
        self.d.configure({"returns": True})
        self.d.submit([pres("return", mac=MAC_B, id=3)])
        self.assertEqual(len(self.sent), 2)

    def test_outage_waits_for_threshold(self):
        self.d.configure({"internet_delay": 300})
        self.d.submit([jev("down")])
        self.assertEqual(self.sent, [])
        self.assertEqual(len(self.timer.calls), 1)
        delay, fn, key, t = self.timer.calls[0]
        self.assertEqual(delay, 300)
        # повторный down — второго таймера нет
        self.d.submit([jev("down", id="18f00aabbcd")])
        self.assertEqual(len(self.timer.calls), 1)
        fn(key)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0][0]["title"], "Не работает")
        # после объявления повторный down — тоже нет нового таймера
        self.d.submit([jev("down", id="18f00aabbce")])
        self.assertEqual(len(self.timer.calls), 1)
        # up внутри десятиминутного окна — всё равно показывается
        self.clock.now += 10
        self.d.submit([jev("up", id="18f00aabbcf")])
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[1][0]["title"], "Снова работает")

    def test_short_outage_cancelled(self):
        self.d.configure({"internet_delay": 300})
        self.d.submit([jev("down")])
        t = self.timer.calls[0][3]
        self.d.submit([jev("up", id="18f00aabbcd")])
        t.cancel.assert_called_once()
        self.assertEqual(self.sent, [])
        # сработавший позже таймер ничего не шлёт
        self.timer.calls[0][1](self.timer.calls[0][2])
        self.assertEqual(self.sent, [])

    def test_up_without_outage_silent(self):
        self.d.configure({"internet_delay": 300})
        self.d.submit([jev("up")])
        self.assertEqual(self.sent, [])

    def test_unstable_and_degraded_only_journal(self):
        self.d.configure({"internet_delay": 300})
        self.d.submit([jev("unstable"), jev("degraded", id="18f00aabbcd")])
        self.assertEqual(self.sent, [])
        self.assertEqual(self.timer.calls, [])

    def test_other_subject_or_zero_delay_immediate(self):
        self.d.configure({"internet_delay": 300})
        self.d.submit([jev("down", subject="внешний")])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.timer.calls, [])
        d2 = notify.Dispatcher(self.sent.append, self.clock, timer=self.timer)
        d2.configure({"internet_delay": 0})
        d2.submit([jev("down", id="18f00aabbd0")])
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.timer.calls, [])

    def test_internet_off_category_ignored_before_timer(self):
        self.d.configure({"internet_delay": 300, "internet": False})
        self.d.submit([jev("down")])
        self.assertEqual(self.timer.calls, [])
        self.assertEqual(self.sent, [])

    def test_anchor_in_item(self):
        self.d.submit([jev(job="scan", subject="d-1", kind="new", category="devices", anchor="d-1", text="Новое")])
        self.assertEqual(self.sent[0][0]["anchor"], "d-1")
        self.assertEqual(self.sent[0][0]["title"], "Новое")
        self.d.submit([pres(mac=MAC_B, id=7)])
        self.assertNotIn("anchor", self.sent[1][0])

    def test_scan_category_off(self):
        self.d.configure({"doors": False})
        self.d.submit([jev(job="scan", subject="doors", kind="door", category="doors", anchor="doors")])
        self.assertEqual(self.sent, [])


# --- присмотр -----------------------------------------------------------------------------------------

NET = ("192.0.2.0/24", GW)
OWNER_SIGNED = {"devices": {MAC_A: {"name": "Принтер", "confirmed": True}}}
EMPTY_OWNER = {"devices": {}}


def observe(state, clients, at, owner=EMPTY_OWNER, baseline=None):
    return monitor.observe(state, NET, "router", clients, at, owner, lambda _: baseline)


def started_state(known):
    state = monitor._initial()
    observe(state, [], 1000, baseline=known)   # baseline не None → исходная точка не тихая
    return state


class ObserveQuietTest(unittest.TestCase):
    def test_signed_new_is_quiet(self):
        state = started_state({MAC_B: {"seen": 1000, "source": "router"}})
        ev = observe(state, [{"mac": MAC_A, "ip": "192.0.2.2", "hostname": "p"}], 1120, OWNER_SIGNED)
        self.assertEqual([e["kind"] for e in ev], ["new"])
        self.assertTrue(ev[0].get("quiet"))
        self.assertEqual(state["networks"]["|".join(NET)][MAC_A]["name"], "p")

    def test_plain_new_not_quiet(self):
        state = started_state({MAC_B: {"seen": 1000, "source": "router"}})
        ev = observe(state, [{"mac": MAC_A, "ip": "192.0.2.2"}], 1120)
        self.assertNotIn("quiet", ev[0])
        self.assertNotIn("name", state["networks"]["|".join(NET)][MAC_A])

    def test_familiar_private_is_quiet(self):
        state = started_state({MAC_B: {"seen": 1000, "source": "router", "name": "Phone-1"}})
        ev = observe(state, [{"mac": PRIV_A, "ip": "192.0.2.3", "hostname": "phone-1"}], 1120)
        self.assertTrue(ev[0].get("quiet"))

    def test_same_name_but_public_mac_not_quiet(self):
        state = started_state({MAC_B: {"seen": 1000, "source": "router", "name": "Phone-1"}})
        ev = observe(state, [{"mac": MAC_A, "ip": "192.0.2.3", "hostname": "Phone-1"}], 1120)
        self.assertNotIn("quiet", ev[0])

    def test_private_other_name_not_quiet(self):
        state = started_state({MAC_B: {"seen": 1000, "source": "router", "name": "Phone-1"}})
        ev = observe(state, [{"mac": PRIV_A, "ip": "192.0.2.3", "hostname": "Tablet"}], 1120)
        self.assertNotIn("quiet", ev[0])

    def test_familiar_helper_ignores_self(self):
        known = {PRIV_A: {"name": "x"}}
        self.assertFalse(monitor._familiar(PRIV_A, PRIV_A, "x", known))
        self.assertFalse(monitor._familiar(PRIV_A, PRIV_A, "", known))


# --- changes._regressed ---------------------------------------------------------------------------------

def sec(*items):
    return {"security": {"findings": [{"id": i, "key": k, "status": s} for i, k, s in items]}}


class RegressedTest(unittest.TestCase):
    pairs = [({"key": "old1"}, {"key": "new1"})]

    def test_new_regress_only(self):
        old = sec(("A", "old1", "open"))
        new = sec(("A", "new1", "regress"))
        self.assertEqual([f["id"] for f in changes._regressed(old, new, self.pairs)], ["A"])

    def test_absent_in_old(self):
        self.assertEqual(len(changes._regressed(sec(), sec(("A", "new1", "regress")), self.pairs)), 1)

    def test_regress_in_both(self):
        old = sec(("A", "old1", "regress"))
        new = sec(("A", "new1", "regress"))
        self.assertEqual(changes._regressed(old, new, self.pairs), [])

    def test_unpaired_key_matches_itself(self):
        old = sec(("A", "same", "regress"))
        new = sec(("A", "same", "regress"))
        self.assertEqual(changes._regressed(old, new, []), [])

    def test_not_regress_ignored_and_empty(self):
        self.assertEqual(changes._regressed({}, sec(("A", "new1", "open")), self.pairs), [])
        self.assertEqual(changes._regressed({}, {}, []), [])


# --- сервер -------------------------------------------------------------------------------------------

class ServerTest(Tmp):
    def setUp(self):
        super().setUp()
        self.httpd = server.make_server(0, token="tok-notify")
        self.httpd.RequestHandlerClass.log_message = lambda *a: None
        self.port = self.httpd.server_address[1]
        t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        t.start()
        self.addCleanup(lambda: (self.httpd.shutdown(), self.httpd.server_close(), t.join(3)))

    def req(self, method, body=None, token="tok-notify"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            h["X-LanMap-Token"] = token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, "/api/notify", body=data, headers=h)
        r = c.getresponse()
        text = r.read().decode()
        c.close()
        return r.status, (json.loads(text) if text.startswith(("{", "[")) else text)

    def test_get_needs_token(self):
        self.assertEqual(self.req("GET", token="bad")[0], 403)
        code, view = self.req("GET")
        self.assertEqual(code, 200)
        self.assertEqual(view["internet_minutes"], 5)
        self.assertEqual([c["key"] for c in view["categories"]], list(importance.CATEGORIES))
        self.assertEqual(view["choices"], list(importance.MINUTE_CHOICES))

    def test_post_saves(self):
        code, view = self.req("POST", {"categories": {"returns": True}, "internet_minutes": 30})
        self.assertEqual(code, 200)
        self.assertEqual(view["internet_minutes"], 30)
        self.assertTrue(next(c for c in view["categories"] if c["key"] == "returns")["on"])
        self.assertTrue(importance.load()["categories"]["returns"])
        self.assertEqual(self.req("POST", {}, token="bad")[0], 403)

    def test_post_bad_input(self):
        for bad in ({"categories": {"zzz": True}}, {"internet_minutes": 3}, {"x": 1}):
            self.assertEqual(self.req("POST", bad)[0], 400, str(bad))
        self.assertFalse((self.root / "notify.json").exists())

    def test_post_configures_dispatcher(self):
        disp = mock.Mock()
        self.httpd.state.tray = mock.Mock(dispatcher=disp)
        self.req("POST", {"internet_minutes": 15, "categories": {"vpn": False}})
        disp.configure.assert_called_once()
        cfg = disp.configure.call_args[0][0]
        self.assertEqual(cfg["internet_delay"], 900)
        self.assertFalse(cfg["vpn"])

    def test_post_without_dispatcher(self):
        self.httpd.state.tray = mock.Mock(dispatcher=None)
        self.assertEqual(self.req("POST", {"internet_minutes": 1})[0], 200)


class ImportantEventsTest(Tmp):
    def test_no_monitor(self):
        state = mock.Mock(monitor=None)
        with mock.patch.object(importance, "announce") as ann:
            server._important_events(state, model([dev(MAC_A)], {MAC_A: NEW}), "s")
        ann.assert_not_called()

    def test_with_monitor(self):
        m = FakeMonitor(self.root)
        server._important_events(mock.Mock(monitor=m), model([dev(MAC_A)], {MAC_A: NEW}), "snap9")
        self.assertEqual(len(m.sent), 1)
        self.assertEqual(m.sent[0][0]["fields"]["snapshot"], "snap9")

    def test_errors_swallowed(self):
        m = mock.Mock()
        m.journal.write.side_effect = RuntimeError("boom")
        server._important_events(mock.Mock(monitor=m), model([dev(MAC_A)], {MAC_A: NEW}), "s")


# --- командная строка -----------------------------------------------------------------------------------

class CliTest(Tmp):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["notify", *args])
        return code, out.getvalue()

    def test_show(self):
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("[x] devices", out)
        self.assertIn("[ ] returns", out)
        self.assertNotIn("Сохранено", out)
        self.assertFalse((self.root / "notify.json").exists())

    def test_off_and_minutes(self):
        code, out = self.run_cli("--off", "doors", "--minutes", "15")
        self.assertEqual(code, 0)
        self.assertIn("[ ] doors", out)
        self.assertIn("(дольше 15 мин)", out)
        self.assertIn("Сохранено", out)
        saved = json.loads((self.root / "notify.json").read_text(encoding="utf-8"))
        self.assertFalse(saved["categories"]["doors"])
        self.assertEqual(saved["internet_minutes"], 15)

    def test_on(self):
        code, out = self.run_cli("--on", "returns")
        self.assertIn("[x] returns", out)
        self.assertTrue(importance.load()["categories"]["returns"])

    def test_bad_args(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_cli("--off", "nope")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_cli("--minutes", "7")


if __name__ == "__main__":
    unittest.main()
