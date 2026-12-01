"""VPN в интерфейсе (V5): запись настроек из окна «Настроить», раздел и карточки отчёта, плитка сводки, маршруты
сервера. Только выдуманные данные: адреса RFC 5737, ключи и имена выдуманы."""
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "LANMAP_DATA" not in os.environ:
    _TMP = tempfile.TemporaryDirectory()
    os.environ["LANMAP_DATA"] = _TMP.name

from lanmap import report, report_vpn, vpn
from lanmap.util import UserError, read_json, write_json

TARGET = "192.0.2.77"
OTHER = "198.51.100.88"


def raw_tun(**kw) -> dict:
    """Туннель в форме raw/vpn.json."""
    base = {"id": "router:Wireguard1", "where": "router", "kind": "amneziawg", "role": "client", "label": None,
            "src_label": None, "confidence": "known", "enabled": True, "link": True, "uptime_s": 3600,
            "handshake": "seen", "handshake_s": 40, "peers": 1, "peers_online": 1, "rx": 5 * 2 ** 20, "tx": 2 ** 20,
            "default_route": False, "missing": None, "watch": True, "must_be_up": False, "target_set": False,
            "result": "ok", "state": "up", "cause": None, "diagnosis": None, "notes": [], "route": None,
            "carries_internet": False, "notify": True, "rtt_ms": None, "echo_ok": None}
    base.update(kw)
    return base


def vmodel(tunnels, settings=None, router=None, vpn_raw=True) -> dict:
    return {"snapshot": "2026-01-01_000000", "meta": {"started": "2026-01-01T00:00:00"}, "router": router,
            "devices": [], "vpn": {"at": 1767225600.0, "tunnels": tunnels, "router": {"state": "up", "cause": None},
                                   "router_error": None, "internet": {"internet": "ok", "cause": None},
                                   "pc_errors": {}} if vpn_raw else None,
            "vpn_settings": settings or {"tunnels": {}, "manual": []}}


class SettingsWriteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "vpn.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_set_tunnel_roundtrip(self):
        vpn.set_tunnel("router:Wireguard1", {"label": "  Нидерланды  ", "target": {"host": TARGET, "port": "443"},
                                             "sensitivity": "patient", "watch": True, "must_be_up": True,
                                             "notify": False}, self.path)
        got = vpn.load_settings(self.path)["tunnels"]["router:Wireguard1"]
        self.assertEqual(got["label"], "Нидерланды")
        self.assertEqual(got["target"], {"host": TARGET, "port": 443})
        self.assertEqual((got["sensitivity"], got["must_be_up"], got["notify"]), ("patient", True, False))

    def test_empty_target_means_none_and_port_ping(self):
        vpn.set_tunnel("pc:wg:wg0", {"target": {"host": "", "port": ""}, "label": ""}, self.path)
        got = vpn.load_settings(self.path)["tunnels"]["pc:wg:wg0"]
        self.assertIsNone(got["target"])
        self.assertIsNone(got["label"])
        vpn.set_tunnel("pc:wg:wg0", {"target": {"host": "Intranet.Example.", "port": None}}, self.path)
        self.assertEqual(vpn.load_settings(self.path)["tunnels"]["pc:wg:wg0"]["target"],
                         {"host": "intranet.example", "port": None})

    def test_guard_refuses_bad_targets(self):
        """Цель проверяет сторож Р1: диапазоны, широковещательные, групповые и служебные адреса — отказ."""
        for host in ("255.255.255.255", "224.0.0.1", "192.0.2.0/24", "192.0.2.1-9", "0.0.0.0", "127.0.0.1",
                     "a b", "192.0.2.1,192.0.2.2"):
            with self.subTest(host=host), self.assertRaises(UserError):
                vpn.set_tunnel("router:Wireguard1", {"target": {"host": host}}, self.path)
        for port in ("0", "65536", "abc", -1, True):
            with self.subTest(port=port), self.assertRaises(UserError):
                vpn.set_tunnel("router:Wireguard1", {"target": {"host": TARGET, "port": port}}, self.path)
        self.assertFalse(self.path.exists())  # отказ — ничего не записано

    def test_bad_fields(self):
        for fields in ({"watch": "yes"}, {"sensitivity": "turbo"}, {"label": 5}, {"target": "x"}, []):
            with self.subTest(fields=fields), self.assertRaises(UserError):
                vpn.set_tunnel("router:Wireguard1", fields, self.path)
        for tid in ("Wireguard1", "", None, "x" * 300):
            with self.subTest(tid=tid), self.assertRaises(UserError):
                vpn.set_tunnel(tid, {}, self.path)

    def test_keeps_other_tunnels(self):
        write_json(self.path, {"tunnels": {"pc:wg:wg0": {"label": "Дом"}},
                               "manual": [{"label": "Офис", "target": TARGET}]})
        vpn.set_tunnel("router:Wireguard1", {"watch": False}, self.path)
        got = vpn.load_settings(self.path)
        self.assertEqual(got["tunnels"]["pc:wg:wg0"]["label"], "Дом")
        self.assertFalse(got["tunnels"]["router:Wireguard1"]["watch"])
        self.assertEqual(got["manual"][0]["id"], "manual:1")

    def test_manual_add_edit_remove(self):
        with self.assertRaises(UserError):
            vpn.add_manual({"label": "Без цели"}, self.path)
        a = vpn.add_manual({"label": "Офис", "target": {"host": TARGET},
                            "server": {"host": OTHER, "port": "1194"}}, self.path)
        b = vpn.add_manual({"label": "Склад", "target": {"host": OTHER}}, self.path)
        self.assertEqual((a, b), ("manual:1", "manual:2"))
        got = vpn.load_settings(self.path)["manual"]
        self.assertEqual(got[0]["server"], {"host": OTHER, "port": 1194})
        vpn.remove_manual(a, self.path)
        self.assertEqual(vpn.add_manual({"target": {"host": TARGET}}, self.path), "manual:1")  # номер свободен
        vpn.set_tunnel(b, {"label": "Склад-2", "target": {"host": TARGET}}, self.path)
        got = {m["id"]: m for m in vpn.load_settings(self.path)["manual"]}
        self.assertEqual(got[b]["label"], "Склад-2")
        with self.assertRaises(UserError):
            vpn.set_tunnel(b, {"label": "без цели"}, self.path)  # у ручного цель обязательна
        with self.assertRaises(UserError):
            vpn.remove_manual("manual:9", self.path)

    def test_manual_without_ids_keep_numbers(self):
        """Ручные туннели без id (записаны руками): удаление первого не переименовывает второй."""
        write_json(self.path, {"manual": [{"label": "A", "target": TARGET}, {"label": "B", "target": OTHER}]})
        vpn.remove_manual("manual:1", self.path)
        self.assertEqual([m["id"] for m in vpn.load_settings(self.path)["manual"]], ["manual:2"])

    def test_broken_file_is_not_overwritten(self):
        self.path.write_text("{oops", "utf-8")
        with self.assertRaises(UserError):
            vpn.set_tunnel("router:Wireguard1", {"watch": False}, self.path)
        self.assertEqual(self.path.read_text("utf-8"), "{oops")


class SectionTest(unittest.TestCase):
    def test_settings_apply_to_cards(self):
        settings = {"tunnels": {"router:Wireguard1": {"label": "Нидерланды", "watch": True, "must_be_up": True,
                                                      "notify": True, "sensitivity": "normal",
                                                      "target": {"host": TARGET, "port": None}}}, "manual": []}
        m = vmodel([raw_tun(label="старое имя", rtt_ms=152)], settings)
        t = report_vpn.merged(m)[0]
        self.assertEqual(t["name"], "Нидерланды")
        self.assertTrue(t["target_set"])
        html = report_vpn.section(m)
        self.assertIn("Нидерланды", html)
        self.assertIn("152 мс", html)
        self.assertIn("цель задана", html)
        self.assertIn("должен работать всегда", html)
        self.assertNotIn("старое имя", html)

    def test_default_names(self):
        self.assertEqual(report_vpn.default_name({"id": "router:Wireguard2"}), "Wireguard2")
        self.assertEqual(report_vpn.default_name({"id": "pc:wg:home"}), "home")
        self.assertEqual(report_vpn.default_name({"id": "pc:if:{X}", "label": "Ethernet 4"}), "Ethernet 4")
        self.assertEqual(report_vpn.default_name({"id": "router:W", "src_label": "Подпись роутера"}), "Подпись роутера")

    def test_counts_and_kpi(self):
        m = vmodel([raw_tun(), raw_tun(id="router:Wireguard2", label="Дания", src_label="Дания", state="down",
                                       result="fail", cause=vpn.CAUSE_HS_NEVER, diagnosis=vpn.DIAG_SERVER_UP),
                    raw_tun(id="router:Wireguard0", state="off", result="off", enabled=False),
                    raw_tun(id="pc:if:{G}", where="pc", kind="openvpn", watch=False, confidence="maybe")])
        c = report_vpn.counts(report_vpn.merged(m))
        self.assertEqual((c["ok"], c["live"], len(c["down"]), c["off"]), (1, 2, 1, 1))
        cls, inner = report_vpn.kpi(m)
        self.assertEqual(cls, "crit")
        self.assertIn("1 <small>из 2</small>", inner)
        self.assertIn("«Дания» не работает", inner)
        self.assertIn('class="nb crit"', report_vpn.nav_badge(m))
        html = report_vpn.section(m)
        self.assertIn(report.e(vpn.DIAG_SERVER_UP), html)
        self.assertIn("Выключенные и неотслеживаемые", html)
        # «возможно, VPN» по умолчанию не отслеживается и в счёт не идёт
        self.assertEqual(html.count('class="vt '), 4)

    def test_html_escaped(self):
        m = vmodel([raw_tun(src_label='<img src=x onerror=alert(1)>')])
        html = report_vpn.section(m)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;img src=x", html)

    def test_advice_without_names_and_addresses(self):
        settings = {"tunnels": {"router:Wireguard1": {"label": "Секретный офис", "watch": True, "must_be_up": False,
                                                      "notify": True, "sensitivity": "normal",
                                                      "target": {"host": TARGET, "port": None}}}, "manual": []}
        m = vmodel([raw_tun(state="down", result="fail", cause=vpn.CAUSE_TARGET, diagnosis=vpn.DIAG_TARGET,
                            label="Секретный офис", src_label="Wg Дом")], settings,
                   router={"kind": "keenetic", "vpn": [{"id": "Wireguard1", "address": "192.0.2.5"}]})
        t = report_vpn.merged(m)[0]
        a = report_vpn.advice(t, m)
        text = a["task"] + a["context"]
        for bad in ("Секретный", "Wg Дом", TARGET, "192.0.2.5", "Wireguard1"):
            self.assertNotIn(bad, text)
        self.assertIn(vpn.DIAG_TARGET, text)
        self.assertIn("AmneziaWG", text)

    def test_dialog_data_and_candidates(self):
        m = vmodel([raw_tun()], router={"vpn": [{"id": "Wireguard1", "address": "192.0.2.5"}]})
        t = report_vpn.merged(m)[0]
        d = report_vpn._dialog_data(t, m)
        self.assertEqual(d["cands"][0]["host"], "192.0.2.1")
        self.assertEqual((d["id"], d["target"], d["manual"]), ("router:Wireguard1", "", False))

    def test_server_peers(self):
        m = vmodel([raw_tun(role="server", peers=3, peers_online=1)],
                   router={"vpn": [{"id": "Wireguard1", "peers": [
                       {"fp": "ab12cd34ef56", "label": "Телефон", "online": True, "last_handshake_s": 20},
                       {"fp": "0011aa22bb33", "label": None, "online": False, "last_handshake_s": 86400 * 120},
                       {"fp": "ffeeddccbbaa", "label": None, "online": False, "handshake": "never",
                        "last_handshake_s": None}]}]})
        html = report_vpn.section(m)
        self.assertIn("в сети 1 из 3", html)
        self.assertIn("ключ 0011aa22bb33", html)
        self.assertIn("был 120 дн. назад", html)
        self.assertIn("не подключался", html)

    def test_empty_and_absent(self):
        self.assertIn("Туннелей VPN не видно", report_vpn.section(vmodel([])))
        self.assertIsNone(report_vpn.kpi(vmodel([])))
        self.assertFalse(report_vpn.has_section(vmodel([], vpn_raw=False)))
        bad = vmodel([raw_tun()], {"tunnels": {}, "manual": [], "error": "vpn.json: испорчен"})
        self.assertIn("Настройки VPN не прочитаны", report_vpn.section(bad))


class UsersTest(unittest.TestCase):
    """Кто ходит через туннель роутера — в карточке и в `vpn status`."""
    MAC = "00:00:5E:00:53:01"
    USERS = {"policies": [{"id": "Policy1", "name": "VPN", "mode": "full", "routes": 0}],
             "users": [{"mac": MAC, "name": "из роутера", "active": True, "policy": "VPN", "mode": "full"},
                       {"mac": "00:00:5E:00:53:02", "name": None, "active": False, "policy": "VPN", "mode": "full"}],
             "rest": {"mode": "part", "routes": 3, "count": 40, "online": 12}}

    def test_card_lists_devices(self):
        m = vmodel([raw_tun(users=self.USERS)])
        m["devices"] = [{"key": "k1", "mac": self.MAC, "title": "Ноутбук", "identity": {"type": "computer"}}]
        html = report_vpn.section(m)
        self.assertIn("2 устройства", html)
        self.assertIn("Через туннель: 2, в сети 1 · политика «VPN»", html)
        self.assertIn('data-goto="k1"', html)        # имя из среза — кнопка к плитке
        self.assertNotIn("из роутера", html)
        self.assertIn("00:00:5E:00:53:02", html)      # нет в срезе и нет имени — MAC
        self.assertIn("Остальные 40 устройств без своей политики — сюда только к 3 адресам", html)

    def test_nobody_and_unknown(self):
        empty = {"policies": [], "users": [], "rest": None}
        self.assertIn("никто не ходит", report_vpn.section(vmodel([raw_tun(users=empty)])))
        self.assertNotIn("никто не ходит", report_vpn.section(vmodel([raw_tun(users=empty, state="off")])))
        html = report_vpn.section(vmodel([raw_tun(users=None)]))
        self.assertNotIn("Через туннель", html)
        self.assertNotIn("никто не ходит", html)

    def test_rest_full_chip(self):
        users = {"policies": [], "users": [], "rest": {"mode": "full", "routes": 0, "count": 5, "online": 2}}
        html = report_vpn.section(vmodel([raw_tun(users=users)]))
        self.assertIn("все устройства", html)
        self.assertIn("тоже сюда, весь интернет", html)

    def test_advice_has_no_names(self):
        m = vmodel([raw_tun(users=self.USERS)])
        t = report_vpn.merged(m)[0]
        text = json.dumps(report_vpn.advice(t, m), ensure_ascii=False)
        self.assertNotIn("из роутера", text)
        self.assertNotIn("00:00:5E", text)

    def test_cli_lines(self):
        from lanmap.cli import vpn_users_lines
        lines = vpn_users_lines({"state": "up", "users": self.USERS})
        self.assertIn("ходят: 2, в сети 1 (политика «VPN»)", lines[0])
        self.assertIn("● из роутера", lines[1])
        self.assertIn("остальные 40 устройств", lines[2])
        self.assertIn("никто не ходит", vpn_users_lines({"state": "up", "users": {"users": [], "rest": None}})[0])
        self.assertEqual(vpn_users_lines({"state": "off", "users": self.USERS}), [])
        self.assertEqual(vpn_users_lines({"state": "up", "users": None}), [])


class RenderTest(unittest.TestCase):
    def nav(self, m) -> list[str]:
        return re.findall(r'<a class="nav" href="#([a-z]+)"', report.render(m))

    def test_vpn_right_after_overview(self):
        self.assertEqual(self.nav(vmodel([raw_tun()]))[:2], ["overview", "vpn"])

    def test_no_watched_vpn_goes_last(self):
        nav = self.nav(vmodel([raw_tun(watch=False, confidence="maybe")]))
        self.assertEqual(nav[-1], "vpn")
        self.assertNotEqual(nav[1], "vpn")

    def test_old_snapshot_without_vpn(self):
        page = report.render(vmodel([], vpn_raw=False))
        self.assertNotIn('href="#vpn"', page)
        self.assertNotIn('data-kpi="vpn">', page)

    def test_summary_tile(self):
        page = report.render(vmodel([raw_tun()]))
        self.assertIn('data-kpi="vpn">', page)
        self.assertIn('<div id="vpn"', page)


class ServerTest(unittest.TestCase):
    """Маршруты /api/vpn/*: токен, проверка ввода, запись в data/vpn.json."""

    @classmethod
    def setUpClass(cls):
        import threading
        from lanmap import server
        cls.httpd = server.make_server(0, token="vpn-token")
        cls.httpd.RequestHandlerClass.log_message = lambda *a: None
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def api(self, path, body=None, token="vpn-token", method="POST"):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}", "X-LanMap-Token": token}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        out = r.status, json.loads(r.read().decode("utf-8") or "{}")
        conn.close()
        return out

    def test_token_needed(self):
        for route in ("/api/vpn/check", "/api/vpn/settings", "/api/vpn/add", "/api/vpn/remove"):
            self.assertEqual(self.api(route, {}, token="wrong")[0], 403)
        self.assertEqual(self.api("/api/vpn/check", token="wrong", method="GET")[0], 403)

    def test_settings_saved_and_checked(self):
        from lanmap import ops
        with mock.patch.object(ops, "rebuild", lambda: {}):
            code, out = self.api("/api/vpn/settings", {"id": "router:Wireguard1",
                                                        "fields": {"target": {"host": "224.0.0.1"}}})
            self.assertEqual(code, 400)
            self.assertIn("Цель за VPN", out["error"])
            code, out = self.api("/api/vpn/settings", {"id": "router:Wireguard1",
                                                        "fields": {"label": "Тест", "target": {"host": TARGET}}})
            self.assertEqual(code, 200, out)
            saved = read_json(vpn.settings_path())
            self.assertEqual(saved["tunnels"]["router:Wireguard1"]["target"], {"host": TARGET, "port": None})
            code, out = self.api("/api/vpn/add", {"fields": {"label": "Офис", "target": {"host": OTHER}}})
            self.assertEqual(code, 200, out)
            code, _ = self.api("/api/vpn/remove", {"id": out["id"]})
            self.assertEqual(code, 200)
            self.assertEqual(self.api("/api/vpn/settings", {"id": "router:Wireguard1"})[0], 400)

    def test_check_runs_in_background(self):
        from lanmap import ops
        done = {"html": "<p>ok</p>", "kpi": None, "badge": "", "at": 1.0}
        with mock.patch.object(ops, "vpn_check", lambda monitor=None: done):
            code, _ = self.api("/api/vpn/check", {})
            self.assertIn(code, (202, 409))
            import time
            for _ in range(50):
                code, st = self.api("/api/vpn/check", method="GET")
                if not st.get("running"):
                    break
                time.sleep(0.05)
            self.assertEqual(st["result"], done)


if __name__ == "__main__":
    unittest.main()
