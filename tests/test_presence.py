"""Открытые вкладки (server.Presence): второй запуск и «Открыть LanMap» в трее зовут открытую вкладку, а не новую."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

if "LANMAP_DATA" not in os.environ:  # тесты не трогают настоящий data/
    _TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    os.environ["LANMAP_DATA"] = _TMP.name

from lanmap import cli, instance, server  # noqa: E402
from lanmap.report_assets import PRESENCE_JS  # noqa: E402

PID = "tab0001"


def in_thread(fn, *args):
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("out", fn(*args)), daemon=True)
    t.start()
    return t, box


def wait_for(cond, seconds=3.0):
    end = time.monotonic() + seconds
    while not cond():
        if time.monotonic() > end:
            raise AssertionError("не дождались")
        time.sleep(0.01)


class PresenceTest(unittest.TestCase):
    def test_first_request_answers_at_once(self):
        p = server.Presence()
        self.assertEqual(p.wait(PID, None), {"n": 0, "attention": False})

    def test_no_tabs_no_attention(self):
        p = server.Presence()
        t0 = time.monotonic()
        self.assertFalse(p.attention(ack=2))
        self.assertLess(time.monotonic() - t0, 0.5)  # вкладок нет — не ждём

    def test_open_tab_answers_and_acks(self):
        p = server.Presence()
        t, box = in_thread(p.wait, PID, 0, 5)
        wait_for(lambda: PID in p.waiting)

        def tab():  # вкладка получила зов и сразу переспрашивает с новым номером
            t.join()
            p.wait(PID, box["out"]["n"], 0.2)
        threading.Thread(target=tab, daemon=True).start()
        self.assertTrue(p.attention(ack=2))
        self.assertEqual(box["out"], {"n": 1, "attention": True})

    def test_tab_closed_without_bye_is_not_trusted(self):
        p = server.Presence()
        t, box = in_thread(p.wait, PID, 0, 5)
        wait_for(lambda: PID in p.waiting)
        self.assertFalse(p.attention(ack=0.3))  # зов ушёл, а переспроса нет — открыть новую
        t.join()
        self.assertTrue(box["out"]["attention"])

    def test_bye_forgets_tab(self):
        p = server.Presence()
        t, _ = in_thread(p.wait, PID, 0, 0.5)
        wait_for(lambda: PID in p.waiting)
        p.bye(PID)
        t.join()
        t0 = time.monotonic()
        self.assertFalse(p.attention(ack=2))
        self.assertLess(time.monotonic() - t0, 0.5)

    def test_missed_call_is_reported_on_next_request(self):
        p = server.Presence()
        p.waiting[PID] = 1  # вкладка как будто ждёт
        p.attention(ack=0)
        p.waiting.clear()
        self.assertEqual(p.wait(PID, 0), {"n": 1, "attention": True})

    def test_hold_times_out(self):
        p = server.Presence()
        self.assertEqual(p.wait(PID, 0, 0.1), {"n": 0, "attention": False})
        self.assertNotIn(PID, p.waiting)


class PresenceHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0, token="here-token")
        cls.httpd.RequestHandlerClass.log_message = lambda *a: None
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _call(self, method, path, body=None, token="here-token"):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": f"127.0.0.1:{self.port}", "X-LanMap-Token": token}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        out = r.status, r.read()
        conn.close()
        return out

    def test_here_checks_input_and_token(self):
        self.assertEqual(self._call("GET", f"/api/here?id={PID}")[0], 200)
        self.assertEqual(self._call("GET", "/api/here?id=BAD!")[0], 400)
        self.assertEqual(self._call("GET", f"/api/here?id={PID}&n=-1")[0], 400)
        self.assertEqual(self._call("GET", f"/api/here?id={PID}", token="wrong")[0], 403)
        self.assertEqual(self._call("POST", "/api/bye", {"id": PID})[0], 200)

    def test_second_launch_calls_open_tab(self):
        info = {"port": self.port, "token": "here-token"}
        self.assertFalse(instance.attention(info))  # вкладок нет
        presence = self.httpd.state.presence

        def tab():
            status, raw = self._call("GET", f"/api/here?id={PID}&n=0")
            n = json.loads(raw)["n"]
            self._call("GET", f"/api/here?id={PID}&n={n}")  # переспрос = «я здесь»
        threading.Thread(target=tab, daemon=True).start()
        wait_for(lambda: PID in presence.waiting)
        self.assertTrue(instance.attention(info))
        self.assertFalse(instance.attention({"port": self.port, "token": "wrong"}))

    def test_pages_carry_presence_script(self):
        html = server._with_presence("<html><head></head><body>x</body></html>", "tok")
        self.assertIn('window.LANMAP={"token": "tok"}', html)
        self.assertIn(PRESENCE_JS, html)
        self.assertLess(html.index("window.LANMAP"), html.index(PRESENCE_JS))
        self.assertIn("navigator.locks", PRESENCE_JS)  # долгий запрос держит одна вкладка
        self.assertIn("/api/bye", PRESENCE_JS)


class SecondLaunchTest(unittest.TestCase):
    def _serve(self, page: bool):
        args = argparse.Namespace(no_open=False)

        @contextlib.contextmanager
        def single():
            yield False
        with mock.patch.object(instance, "single", single), \
                mock.patch.object(instance, "find_running", return_value={"port": 1, "token": "t"}), \
                mock.patch.object(instance, "attention", return_value=page), \
                mock.patch.object(cli.webbrowser, "open") as opened, \
                mock.patch("builtins.print"):
            self.assertEqual(cli.cmd_serve(args), 0)
        return opened

    def test_open_tab_no_new_one(self):
        self.assertFalse(self._serve(page=True).called)

    def test_no_tab_opens_browser(self):
        self.assertTrue(self._serve(page=False).called)


if __name__ == "__main__":
    unittest.main()
