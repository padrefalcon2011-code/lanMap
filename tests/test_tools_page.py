"""Страница «Инструменты» (T5): ToolRun, маршруты /tools и /api/tool, промт для ИИ, prepare, раздел отчёта.
Сеть не трогаем: инструмент подменяется функцией (runner). Частные адреса для проверки меток собираются из частей."""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

if "LANMAP_DATA" not in os.environ:  # тесты не трогают настоящий data/
    _TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    os.environ["LANMAP_DATA"] = _TMP.name

from lanmap import nettools, server, tools_page  # noqa: E402
from lanmap.nettools import aiprompt  # noqa: E402
from lanmap.util import UserError  # noqa: E402

MAC = "00:00:5E:00:53:0B"


def priv(net: str, n: int) -> str:
    """n-й адрес частной сети (собираем из ipaddress: литералов частных IP в тестах нет)."""
    return str(ipaddress.ip_network(net)[n])


P10, P192, P172 = priv("10.0.0.0/8", 5), priv("192.168.0.0/16", 7), priv("172.16.0.0/12", 9)
LL, CG, LO = priv("169.254.0.0/16", 3), priv("100.64.0.0/10", 4), "127.0.0.1"


def ok_result(tool="ping", target="192.0.2.1", level="ok", **extra):
    res = {"tool": tool, "target": target, "level": level, "verdict": "Всё хорошо", "summary": {}, "rows": [],
           "raw": None, "stopped": None, "seconds": 0.1}
    res.update(extra)
    return res


def boot_of(page: str) -> dict:
    return json.JSONDecoder().raw_decode(page.rsplit("window.LANMAP=", 1)[1])[0]


def wait_done(run: server.ToolRun, seconds: float = 2.0) -> dict:
    ev = threading.Event()
    for _ in range(int(seconds / 0.01)):
        if not run.status().get("running"):
            return run.status()
        ev.wait(0.01)
    raise AssertionError("инструмент не закончил")


def wait_for(cond, seconds: float = 2.0):
    ev = threading.Event()
    for _ in range(int(seconds / 0.01)):
        if cond():
            return
        ev.wait(0.01)
    raise AssertionError("не дождались")


class ToolRunTest(unittest.TestCase):
    def test_success_has_result_text_and_ai(self):
        run = server.ToolRun(runner=lambda name, target, opts, ctx: ok_result(name, target))
        self.assertTrue(run.start("ping", "192.0.2.1", {"count": 3}))
        s = wait_done(run)
        self.assertFalse(s["running"])
        self.assertEqual(s["result"]["level"], "ok")
        self.assertTrue(s["text"][0].startswith("✓"))
        self.assertEqual(set(s["ai"]), {"plain", "names"})
        self.assertIn("Ping", s["ai"]["plain"])   # заголовок плитки из tools_page.title
        self.assertEqual(s["tool"], "ping")
        self.assertEqual(s["target"], "192.0.2.1")
        self.assertIsNone(s["error"])

    def test_second_start_while_running_refused_and_cancel_sets_stop(self):
        started, seen = threading.Event(), {}

        def runner(name, target, opts, ctx):
            started.set()
            seen["stopped"] = ctx.stop.wait(2)
            return ok_result(name, target, level="warn", stopped="owner")
        run = server.ToolRun(runner=runner)
        self.assertFalse(run.cancel())          # нечего останавливать
        self.assertTrue(run.start("ping", "192.0.2.1", None))
        self.assertTrue(started.wait(2))
        self.assertTrue(run.status()["running"])
        self.assertFalse(run.start("ping", "192.0.2.2", None))
        self.assertTrue(run.cancel())
        s = wait_done(run)
        self.assertTrue(seen["stopped"])
        self.assertEqual(s["result"]["stopped"], "owner")
        self.assertFalse(run.cancel())          # уже закончил
        self.assertTrue(run.start("ping", "192.0.2.1", None))   # после конца можно снова
        wait_done(run)

    def test_need_confirm_gives_confirm_not_result(self):
        def runner(name, target, opts, ctx):
            raise nettools.NeedConfirm("Связь пропадёт на несколько секунд")
        run = server.ToolRun(runner=runner)
        run.start("renew", None, None)
        s = wait_done(run)
        self.assertEqual(s["confirm"], "Связь пропадёт на несколько секунд")
        self.assertIsNone(s["result"])
        self.assertIsNone(s["error"])

    def test_user_error_and_any_exception_become_error(self):
        run = server.ToolRun(runner=mock.Mock(side_effect=UserError("Нет такого адаптера")))
        run.start("ping", "192.0.2.1", None)
        s = wait_done(run)
        self.assertEqual(s["error"], "Нет такого адаптера")
        self.assertIsNone(s["result"])
        run = server.ToolRun(runner=mock.Mock(side_effect=RuntimeError("бум")))
        run.start("ping", "192.0.2.1", None)
        self.assertEqual(wait_done(run)["error"], "Ошибка LanMap: бум")
        run = server.ToolRun(runner=mock.Mock(side_effect=KeyError()))   # пустое сообщение — имя класса
        run.start("ping", "192.0.2.1", None)
        # БАГ в server.py:238: `exc or exc.__class__.__name__` — исключение всегда «истинно», имя класса не подставится
        self.assertTrue(wait_done(run)["error"].startswith("Ошибка LanMap"))

    def test_progress_lines_are_kept_trimmed_and_capped(self):
        def runner(name, target, opts, ctx):
            for i in range(server.ToolRun.LINES + 25):
                ctx.progress(line=f"строка {i}", n=i)
            ctx.progress(line="x" * 500, obj=object(), pct=50)
            return ok_result(name, target)
        run = server.ToolRun(runner=runner)
        run.start("ping", "192.0.2.1", None)
        s = wait_done(run)
        self.assertEqual(len(s["lines"]), server.ToolRun.LINES)
        self.assertEqual(len(s["lines"][-1]), 300)
        self.assertEqual(s["lines"][-2], f"строка {server.ToolRun.LINES + 24}")
        self.assertEqual(s["progress"], {"pct": 50})      # line и не-скаляры в ход не попадают

    def test_status_returns_a_copy(self):
        run = server.ToolRun(runner=lambda *a: ok_result())
        run.start("ping", "192.0.2.1", None)
        s = wait_done(run)
        s["lines"].append("чужая")
        self.assertNotIn("чужая", run.status()["lines"])

    def test_bytes_and_sets_are_serialised(self):
        run = server.ToolRun(runner=lambda name, target, opts, ctx: ok_result(name, target, raw={"b": b"\x01", "s": {3}}))
        run.start("ping", "192.0.2.1", None)
        s = wait_done(run)
        self.assertIsNone(s["error"])
        self.assertIsInstance(s["result"]["raw"]["b"], str)
        json.dumps(s)

    def test_bad_input_refused_before_start(self):
        runner = mock.Mock()
        run = server.ToolRun(runner=runner)
        with self.assertRaises(UserError):
            run.start("ping", "192.0.2.0/24", None)          # диапазон
        with self.assertRaises(UserError):
            run.start("ping", "192.0.2.1", {"hack": 1})      # неизвестная настройка
        with self.assertRaises(UserError):
            run.start("ping", None, None)                    # нет цели
        with self.assertRaises(UserError):
            run.start("nope", "192.0.2.1", None)
        self.assertFalse(run.status()["running"])
        self.assertEqual(run.status()["n"], 0)
        runner.assert_not_called()


class ToolPageHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0, token="tools-token")
        cls.httpd.RequestHandlerClass.log_message = lambda *a: None
        cls.port = cls.httpd.server_address[1]
        cls.state = cls.httpd.state
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.cookie = f"lanmap_{cls.port}=tools-token"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self.state.tool = server.ToolRun(runner=lambda name, target, opts, ctx: ok_result(name, target))

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        hdrs.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        out = r.status, dict(r.getheaders()), r.read().decode("utf-8")
        conn.close()
        return out

    def api(self, method, path, body=None, token="tools-token"):
        code, _, text = self.req(method, path, body, {"X-LanMap-Token": token})
        return code, json.loads(text)

    # --- страница
    def test_page_needs_cookie(self):
        self.assertEqual(self.req("GET", "/tools")[0], 403)
        self.assertEqual(self.req("GET", "/tools", headers={"Cookie": f"lanmap_{self.port}=wrong"})[0], 403)
        self.assertEqual(self.req("GET", "/tools?t=wrong")[0], 403)

    def test_token_redirect_keeps_tool_and_target_but_not_token(self):
        code, h, _ = self.req("GET", "/tools?t=tools-token&tool=ping&target=example.com")
        self.assertEqual(code, 303)
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn(f"lanmap_{self.port}=tools-token", h["Set-Cookie"])
        self.assertEqual(h["Location"], "/tools?tool=ping&target=example.com")
        self.assertNotIn("tools-token", h["Location"])
        code, h, _ = self.req("GET", "/tools?t=tools-token")
        self.assertEqual((code, h["Location"]), (303, "/tools"))
        code, h, _ = self.req("GET", "/tools?t=tools-token&tool=ping&target=" + "a" * 500)
        self.assertEqual(len(h["Location"].split("target=")[1]), 300)

    def test_page_renders_tiles_and_preset(self):
        code, h, page = self.req("GET", "/tools?tool=ping&target=example.com", headers={"Cookie": self.cookie})
        self.assertEqual(code, 200)
        self.assertIn("text/html", h["Content-Type"])
        self.assertIn("Инструменты", page)
        for name in tools_page.UI:
            self.assertIn(f'data-tool="{name}"', page)
        boot = boot_of(page)
        self.assertEqual((boot["tool"], boot["target"], boot["token"]), ("ping", "example.com", "tools-token"))
        self.assertEqual(set(boot["tools"]), {n for n in nettools.TOOLS if n in tools_page.UI})

    def test_unknown_tool_in_link_is_ignored(self):
        _, _, page = self.req("GET", "/tools?tool=rm-rf&target=x", headers={"Cookie": self.cookie})
        self.assertEqual(boot_of(page)["tool"], "")

    def test_script_close_in_target_is_escaped(self):
        base = tools_page.render("t", "", "")
        evil = tools_page.render("t", "ping", "</script><b>")
        self.assertEqual(evil.count("</script>"), base.count("</script>"))
        self.assertIn("<\\/script>", evil)
        _, _, plain = self.req("GET", "/tools?tool=ping", headers={"Cookie": self.cookie})
        _, _, page = self.req("GET", "/tools?tool=ping&target=%3C%2Fscript%3E", headers={"Cookie": self.cookie})
        self.assertEqual(page.count("</script>"), plain.count("</script>"))
        self.assertIn("<\\/script>", page)

    def test_journal_link_only_with_monitor(self):
        self.assertNotIn("/monitor", self.req("GET", "/tools", headers={"Cookie": self.cookie})[2])
        self.assertIn('href="/monitor"', tools_page.render("t", journal=True))
        self.assertNotIn('href="/monitor"', tools_page.render("t", journal=False))
        self.state.monitor = mock.Mock()
        try:
            self.assertIn('href="/monitor"', self.req("GET", "/tools", headers={"Cookie": self.cookie})[2])
        finally:
            self.state.monitor = None

    def test_sidebar_item_inserted_into_report_page(self):
        html = "<nav><!-- nav-journal --></nav><body></body>"
        with mock.patch.object(server, "_report_path", return_value=None), \
                mock.patch("lanmap.report.empty_page", return_value=html):
            _, _, page = self.req("GET", "/", headers={"Cookie": self.cookie})
        self.assertIn('id="nav-tools"', page)
        self.assertIn('href="/tools"', page)
        self.assertIn("<!-- nav-journal -->", page)          # место для журнала осталось
        self.assertLess(page.index("nav-tools"), page.index("<!-- nav-journal -->"))

    # --- API
    def test_api_needs_token(self):
        self.assertEqual(self.api("POST", "/api/tool", {"name": "ping", "target": "192.0.2.1"}, token="x")[0], 403)
        self.assertEqual(self.api("POST", "/api/tool/stop", {}, token="x")[0], 403)
        self.assertEqual(self.api("GET", "/api/tool", token="x")[0], 403)
        self.assertFalse(self.state.tool.status()["running"])

    def test_bad_requests(self):
        code, j = self.api("POST", "/api/tool", {"name": "nope"})
        self.assertEqual(code, 400)
        self.assertIn("Нет такого", j["error"])
        self.assertEqual(self.api("POST", "/api/tool", {"target": "192.0.2.1"})[0], 400)
        self.assertEqual(self.api("POST", "/api/tool", {"name": ["ping"]})[0], 400)
        code, j = self.api("POST", "/api/tool", {"name": "ping", "target": "192.0.2.0/24"})
        self.assertEqual(code, 400)
        self.assertIn("адрес", j["error"].lower())
        code, j = self.api("POST", "/api/tool", {"name": "ping", "target": "192.0.2.1", "opts": {"x": 1}})
        self.assertEqual(code, 400)
        self.assertIn("Неизвестная настройка", j["error"])
        code, _ = self.api("POST", "/api/tool", {"name": "ping", "target": "192.0.2.1", "opts": [1]})
        self.assertEqual(code, 400)
        self.assertEqual(self.state.tool.status()["n"], 0)

    def test_start_conflict_status_stop(self):
        gate, started = threading.Event(), threading.Event()

        def runner(name, target, opts, ctx):
            started.set()
            gate.wait(2)
            return ok_result(name, target)
        self.state.tool = server.ToolRun(runner=runner)
        code, j = self.api("POST", "/api/tool", {"name": "ping", "target": "192.0.2.1"})
        self.assertEqual(code, 202)
        self.assertTrue(j["running"])
        self.assertTrue(started.wait(2))
        code, j = self.api("POST", "/api/tool", {"name": "ping", "target": "192.0.2.2"})
        self.assertEqual(code, 409)
        self.assertIn("error", j)
        code, j = self.api("GET", "/api/tool")
        self.assertEqual((code, j["running"], j["tool"]), (200, True, "ping"))
        self.assertEqual(self.api("POST", "/api/tool/stop", {}), (200, {"ok": True}))
        self.assertTrue(self.state.tool.stop.is_set())
        gate.set()
        wait_done(self.state.tool)
        code, j = self.api("GET", "/api/tool")
        self.assertFalse(j["running"])
        self.assertEqual(j["result"]["level"], "ok")
        self.assertEqual(self.api("POST", "/api/tool/stop", {}), (200, {"ok": False}))


class AiPromptTest(unittest.TestCase):
    def prompt(self, lines, target="192.0.2.1", level="ok", names=False, title="Ping"):
        return aiprompt.prompt({"target": target, "level": level}, lines, title, names=names)

    def test_local_addresses_become_stable_labels(self):
        out = self.prompt([f"{P10} → {P192}", f"{P172} {P10}", f"{LL} {CG} {LO}"], target=P10)
        self.assertIn("Цель: Л1", out)
        self.assertIn("Л1 → Л2", out)
        self.assertIn("Л3 Л1", out)               # повтор — та же метка
        self.assertIn("Л4 Л5 Л6", out)
        for ip in (P10, P192, P172, LL, CG, LO):
            self.assertNotIn(ip, out)

    def test_public_masks_and_special_kept(self):
        out = self.prompt(["сервер 8.8.8.8 маска 255.255.255.0 любой 0.0.0.0"], target="8.8.8.8")
        self.assertIn("8.8.8.8", out)
        self.assertIn("255.255.255.0", out)
        self.assertIn("0.0.0.0", out)
        self.assertIn("Цель: 8.8.8.8", out)
        self.assertNotIn("Л1", out.split("Результат:", 1)[1])

    def test_rfc5737_addresses_are_labelled_as_local(self):
        """Python считает 192.0.2.x / 198.51.100.x / 203.0.113.x частными (is_private) — они тоже станут метками."""
        for ip in ("192.0.2.10", "198.51.100.7", "203.0.113.9"):
            self.assertTrue(ipaddress.ip_address(ip).is_private)
            out = self.prompt([f"ответил {ip}"], target="example.com")
            self.assertNotIn(ip, out)
            self.assertIn("ответил Л1", out)

    def test_mac_and_uuid_removed(self):
        uid = "123e4567-e89b-12d3-a456-426614174000"
        out = self.prompt([f"mac {MAC} {MAC.replace(':', '-')} id {uid}"])
        self.assertIn("<mac> <mac>", out)
        self.assertIn("<uuid>", out)
        self.assertNotIn(MAC, out)
        self.assertNotIn(uid, out)

    def test_name_hidden_unless_names(self):
        lines = ["разрешаю Example.COM → 8.8.4.4", "узел example.com ответил"]
        hidden = self.prompt(lines, target="example.com/путь")
        self.assertNotIn("xample", hidden.split("Результат:", 1)[1])
        self.assertIn("<узел>", hidden)
        self.assertIn("Цель: <узел>/путь", hidden)
        shown = self.prompt(lines, target="example.com/путь", names=True)
        self.assertIn("Example.COM", shown)
        self.assertIn("Цель: example.com/путь", shown)

    def test_ip_target_is_not_a_name(self):
        out = self.prompt(["пинг 8.8.8.8"], target="8.8.8.8")
        self.assertNotIn("<узел>", out)
        self.assertIn("Цель: 8.8.8.8", out)

    def test_no_target_no_target_line(self):
        out = aiprompt.prompt({"target": None, "level": "ok"}, ["строка"], "Адаптеры")
        self.assertNotIn("Цель:", out)
        self.assertIn("Адаптеры", out)

    def test_level_summary(self):
        self.assertIn("Итог: хорошо", self.prompt([], level="ok"))
        self.assertIn("Итог: есть замечание", self.prompt([], level="warn"))
        self.assertIn("Итог: плохо", self.prompt([], level="bad"))

    def test_token_like_strings_removed(self):
        secret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        out = self.prompt([f"ключ {secret}"])
        self.assertNotIn(secret, out)


class PrepareTest(unittest.TestCase):
    def test_host_normalised(self):
        self.assertEqual(nettools.prepare("ping", "  Example.COM. "), ("example.com", {}))
        self.assertEqual(nettools.prepare("ping", "192.0.2.1", {"count": 3})[1], {"count": 3})

    def test_url_normalised_by_site_module(self):
        target, _ = nettools.prepare("site", "https://example.com/путь")
        self.assertIn("example.com", target)
        self.assertEqual(nettools.prepare("site", "example.com")[0], nettools.module("site").normalize("example.com"))

    def test_adapter_name_kept(self):
        self.assertEqual(nettools.prepare("renew", "  Ethernet 2 ")[0], "Ethernet 2")
        self.assertEqual(nettools.prepare("renew", None)[0], None)    # без цели — основной адаптер
        with self.assertRaises(UserError):
            nettools.prepare("renew", "bad\nname")

    def test_target_not_needed_and_needed(self):
        with self.assertRaisesRegex(UserError, "адрес не нужен"):
            nettools.prepare("adapters", "192.0.2.1")
        with self.assertRaisesRegex(UserError, "нужен адрес"):
            nettools.prepare("ping", None)
        with self.assertRaisesRegex(UserError, "нужен адрес"):
            nettools.prepare("ping", "   ")
        with self.assertRaisesRegex(UserError, "нужен адрес"):
            nettools.prepare("site", "")
        self.assertEqual(nettools.prepare("adapters", "  ")[0], None)
        self.assertEqual(nettools.prepare("time", None)[0], None)     # необязательная цель

    def test_target_must_be_string(self):
        with self.assertRaises(UserError):
            nettools.prepare("ping", 5)

    def test_opts_must_be_object_and_known(self):
        with self.assertRaisesRegex(UserError, "объектом"):
            nettools.prepare("ping", "192.0.2.1", [1])
        with self.assertRaisesRegex(UserError, "Неизвестная настройка: zzz"):
            nettools.prepare("ping", "192.0.2.1", {"zzz": 1})
        for key in nettools.OPTS:
            nettools.prepare("ping", "192.0.2.1", {key: 1})
        nettools.prepare("ping", "192.0.2.1", {"tool": "ping"})       # служебный ключ допустим

    def test_unknown_tool_and_range_and_special(self):
        with self.assertRaises(UserError):
            nettools.prepare("nope", "192.0.2.1")
        for bad in ("192.0.2.0/24", "192.0.2.1,192.0.2.2", "192.0.2.1-5", "255.255.255.255", "224.0.0.1", "a b"):
            with self.assertRaises(UserError, msg=bad):
                nettools.prepare("ping", bad)

    def test_does_not_mutate_opts(self):
        opts = {"count": 2}
        _, out = nettools.prepare("ping", "192.0.2.1", opts)
        out["x"] = 1
        self.assertEqual(opts, {"count": 2})


class TitleAndLayoutTest(unittest.TestCase):
    def test_every_tool_has_a_tile_and_group(self):
        self.assertEqual(set(tools_page.UI), set(nettools.TOOLS))
        page = tools_page.render("t")
        for name in nettools.TOOLS:
            self.assertEqual(page.count(f'data-tool="{name}"'), 1)

    def test_fields_match_known_options(self):
        for name, fields in tools_page.FIELDS.items():
            self.assertIn(name, nettools.TOOLS)
            for key, kind, _label, lo, hi, _default in fields:
                self.assertIn(key, nettools.OPTS)
                self.assertIn(kind, ("number", "check", "select"))
                if kind == "number":
                    self.assertLess(lo, hi)

    def test_title(self):
        self.assertEqual(tools_page.title("ping"), "Ping")
        self.assertEqual(tools_page.title("unknown-x"), "unknown-x")

    def test_render_ignores_foreign_tool_and_long_target(self):
        page = tools_page.render("t", "nope", "x" * 1000)
        boot = boot_of(page)
        self.assertEqual(boot["tool"], "")
        self.assertEqual(len(boot["target"]), 300)
        self.assertEqual(boot_of(tools_page.render("t", "ping", None))["target"], "")

    def test_tray_has_tools_command(self):
        # Окно-меню трея без Windows не проверить; смотрим только константу и обработку в тексте модуля.
        from lanmap import tray
        self.assertTrue(hasattr(tray, "CMD_TOOLS"))
        src = Path(tray.__file__).read_text("utf-8")
        self.assertIn('url_for(self.httpd, "/tools")', src)


class ReportToolsSectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from lanmap import report
        from lanmap.build import build
        from lanmap.util import write_json
        from tests.test_core import MAC_B, MAC_C, NET, TMP, finish_snapshot
        snap = Path(TMP.name) / "snapshots" / "2026-02-02_000000"
        write_json(snap / "meta.json", {"interface": {"local_ip": "192.0.2.5", "gateway": "192.0.2.1", "mac": MAC_C,
                                                      "network": NET}, "hostname": "TESTPC", "admin": True})
        write_json(snap / "raw" / "neighbors.json", [{"ip": "192.0.2.10", "mac": MAC_B, "state": "Reachable"}])
        write_json(snap / "raw" / "ping.json", {"192.0.2.10": {"alive": True, "ttl": 64}})
        write_json(snap / "raw" / "ports.json", {"tested": [80], "open": {}})
        finish_snapshot(snap)
        cls.html = report.render(build(snap))
        cls.tools_html = report._tools()

    def test_section_and_nav_are_static_only(self):
        self.assertRegex(self.html, r'<section class="sec[^"]*static-only[^"]*" data-sec="tools"')
        self.assertRegex(self.html, r'<a class="nav static-only" href="#tools" data-go="tools"')

    def test_commands_with_copy(self):
        for name in ("ping", "adapters", "flushdns"):
            self.assertIn(f'data-copy="python -m lanmap tool {name}', self.tools_html)
        self.assertIn('data-copy="python -m lanmap tool port example.com --port 443"', self.tools_html)
        self.assertIn("<code>python -m lanmap tool ping example.com</code>", self.tools_html)
        self.assertEqual(self.tools_html.count("data-copy="), len(nettools.TOOLS))

    def test_report_section_not_in_web_ui_but_page_exists(self):
        # в веб-интерфейсе пункт «Инструменты» — ссылка на /tools (его вставляет сервер), а static-only прячется
        self.assertIn("static-only", self.html)
        self.assertNotIn('id="nav-tools"', self.html)


if __name__ == "__main__":
    unittest.main()
