"""Автозапуск (A1): задача Планировщика, один LanMap на папку данных, run.json, лог режима трея."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

if "LANMAP_DATA" not in os.environ:  # тесты не трогают настоящий data/
    _TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    os.environ["LANMAP_DATA"] = _TMP.name

from lanmap import autostart, instance, server  # noqa: E402

WANT = {"command": r"C:\Programs\LanMap & Co\python\pythonw.exe", "arguments": autostart.ARGUMENTS,
        "workdir": r"C:\Programs\LanMap & Co"}


def proc(code=0, out=b"", err=b""):
    return subprocess.CompletedProcess([], code, out, err)


class TaskXmlTest(unittest.TestCase):
    def test_settings_from_plan(self):
        xml = autostart.task_xml(WANT["command"], WANT["arguments"], WANT["workdir"], "PC\\owner")
        for part in ("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", "<RunLevel>HighestAvailable</RunLevel>",
                     "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
                     "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
                     "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", "<Count>3</Count>",
                     "<Interval>PT1M</Interval>", "<LogonTrigger>", "<UserId>PC\\owner</UserId>",
                     "<LogonType>InteractiveToken</LogonType>"):
            self.assertIn(part, xml)
        self.assertIn("LanMap &amp; Co", xml)  # амперсанд в пути не ломает XML

    def test_parse_roundtrip(self):
        xml = autostart.task_xml(WANT["command"], WANT["arguments"], WANT["workdir"], "owner")
        task = autostart.parse_task("\ufeff" + xml)
        self.assertEqual(task, {**WANT, "enabled": True})
        off = autostart.parse_task(xml.replace("<Enabled>true</Enabled>\n    <Hidden>", "<Enabled>false</Enabled>\n    <Hidden>"))
        self.assertFalse(off["enabled"])


class StatusTest(unittest.TestCase):
    def xml(self, **over):
        w = {**WANT, **over}
        return autostart.task_xml(w["command"], w["arguments"], w["workdir"], "owner")

    def test_no_task_is_off(self):
        st = autostart.status(run=lambda *a, **k: proc(1, err="ОШИБКА".encode("cp866")), want=WANT)
        self.assertEqual(st["state"], "off")

    def test_same_paths_on(self):
        run = mock.Mock(return_value=proc(0, self.xml().encode("utf-8")))
        st = autostart.status(run=run, want=WANT)
        self.assertEqual(st["state"], "on")
        argv = run.call_args.args[0]
        self.assertTrue(argv[0].lower().endswith("schtasks.exe"))
        self.assertEqual(argv[1:], ["/Query", "/TN", "LanMap", "/XML"])
        self.assertEqual(run.call_args.kwargs.get("creationflags"), autostart.NO_WINDOW)

    def test_case_and_slashes_do_not_matter(self):
        out = self.xml(workdir=WANT["workdir"].lower() + "\\").encode("utf-8")
        self.assertEqual(autostart.status(run=lambda *a, **k: proc(0, out), want=WANT)["state"], "on")

    def test_moved_folder(self):
        out = self.xml(workdir=r"D:\Old\LanMap", command=r"D:\Old\LanMap\python\pythonw.exe").encode("utf-8")
        st = autostart.status(run=lambda *a, **k: proc(0, out), want=WANT)
        self.assertEqual(st["state"], "moved")
        self.assertIn("путь изменился", st["text"])
        self.assertEqual(st["workdir"], r"D:\Old\LanMap")

    def test_disabled_task(self):
        out = self.xml().replace("<Enabled>true</Enabled>\n    <Hidden>", "<Enabled>false</Enabled>\n    <Hidden>")
        st = autostart.status(run=lambda *a, **k: proc(0, out.encode("utf-8")), want=WANT)
        self.assertEqual(st["state"], "moved")
        self.assertIn("отключена", st["text"])

    def test_oem_output_with_cyrillic_path(self):
        want = {**WANT, "command": r"C:\Программы\LanMap\python\pythonw.exe", "workdir": r"C:\Программы\LanMap"}
        out = autostart.task_xml(want["command"], want["arguments"], want["workdir"], "owner").encode("cp866")
        with mock.patch.object(autostart, "_oem", return_value="cp866"):
            st = autostart.status(run=lambda *a, **k: proc(0, out), want=want)
        self.assertEqual(st["state"], "on")

    def test_symbols_outside_oem_become_question_marks(self):
        want = {**WANT, "command": "C:\\Ω\\python\\pythonw.exe", "workdir": "C:\\Ω"}
        out = autostart.task_xml(want["command"], want["arguments"], want["workdir"], "owner")
        out = out.encode("cp866", "replace")  # кириллица описания в cp866 — не UTF-8 → читается как OEM
        with mock.patch.object(autostart, "_oem", return_value="cp866"):
            st = autostart.status(run=lambda *a, **k: proc(0, out), want=want)
        self.assertEqual(st["state"], "on")

    def test_broken_xml_is_moved(self):
        st = autostart.status(run=lambda *a, **k: proc(0, b"<Task"), want=WANT)
        self.assertEqual(st["state"], "moved")


class EnableTest(unittest.TestCase):
    def test_needs_admin(self):
        with mock.patch.object(autostart, "_is_admin", return_value=False), \
                mock.patch.object(autostart.os, "name", "nt"):
            with self.assertRaises(autostart.AutostartError):
                autostart.enable(run=mock.Mock())

    def test_create_from_utf16_file_then_cleanup(self):
        seen = {}

        def run(argv, **kw):
            if "/Create" in argv:
                path = Path(argv[argv.index("/XML") + 1])
                raw = path.read_bytes()
                seen["bom"] = raw[:2]
                seen["xml"] = raw.decode("utf-16")
                seen["path"] = path
                return proc(0)
            return proc(0, seen["xml"].encode("utf-8"))

        with mock.patch.object(autostart, "_is_admin", return_value=True), \
                mock.patch.object(autostart.os, "name", "nt"), \
                mock.patch.object(autostart, "expected", return_value=WANT), \
                mock.patch.object(autostart, "user_name", return_value="PC\\owner"):
            st = autostart.enable(run=run)
        self.assertEqual(seen["bom"], b"\xff\xfe")
        self.assertIn("<Command>C:\\Programs\\LanMap &amp; Co\\python\\pythonw.exe</Command>", seen["xml"])
        self.assertFalse(seen["path"].exists())
        self.assertEqual(st["state"], "on")

    def test_create_error_is_readable(self):
        with mock.patch.object(autostart, "_is_admin", return_value=True), \
                mock.patch.object(autostart.os, "name", "nt"), \
                mock.patch.object(autostart, "expected", return_value=WANT), \
                mock.patch.object(autostart, "user_name", return_value="owner"), \
                mock.patch.object(autostart, "_oem", return_value="cp866"):
            with self.assertRaisesRegex(autostart.AutostartError, "Отказано"):
                autostart.enable(run=lambda *a, **k: proc(1, err="Отказано в доступе.".encode("cp866")))

    def test_disable_only_existing(self):
        run = mock.Mock(return_value=proc(1))
        self.assertEqual(autostart.disable(run=run)["state"], "off")
        self.assertEqual(run.call_count, 1)  # только запрос, без /Delete
        calls = []

        def run2(argv, **kw):
            calls.append(argv[1])
            return proc(0, b"<Task/>") if argv[1] == "/Query" else proc(0)
        autostart.disable(run=run2)
        self.assertEqual(calls, ["/Query", "/Delete"])


class PythonwTest(unittest.TestCase):
    def test_portable_first_then_beside_python(self):
        with tempfile.TemporaryDirectory() as d:
            root, other = Path(d) / "app", Path(d) / "py"
            (root / "python").mkdir(parents=True)
            other.mkdir()
            (other / "python.exe").write_bytes(b"")
            (other / "pythonw.exe").write_bytes(b"")
            self.assertEqual(autostart.pythonw(root, str(other / "python.exe")), (other / "pythonw.exe").resolve())
            (root / "python" / "pythonw.exe").write_bytes(b"")
            self.assertEqual(autostart.pythonw(root, str(other / "python.exe")),
                             (root / "python" / "pythonw.exe").resolve())
            (other / "pythonw.exe").unlink()
            (root / "python" / "pythonw.exe").unlink()
            with self.assertRaises(autostart.AutostartError):
                autostart.expected(root, str(other / "python.exe"))


class RunFileTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = Path(self.dir.name) / "run.json"

    def tearDown(self):
        self.dir.cleanup()

    def test_publish_read_withdraw(self):
        self.assertEqual(instance.publish(7480, "tok", self.path, protect=lambda p: None), self.path)
        info = instance.read(self.path)
        self.assertEqual((info["port"], info["token"], info["pid"]), (7480, "tok", os.getpid()))
        self.assertEqual(list(Path(self.dir.name).iterdir()), [self.path])  # временный файл не остался
        instance.withdraw(self.path)
        self.assertFalse(self.path.exists())

    def test_not_ours_is_kept(self):
        self.path.write_text(json.dumps({"pid": os.getpid() + 1, "port": 1, "token": "x"}), "utf-8")
        instance.withdraw(self.path)
        self.assertTrue(self.path.exists())

    def test_no_file_without_protection(self):
        def fail(p):
            raise PermissionError("нет")
        self.assertIsNone(instance.publish(7480, "tok", self.path, protect=fail))
        self.assertEqual(list(Path(self.dir.name).iterdir()), [])

    def test_broken_file(self):
        self.path.write_text("{", "utf-8")
        self.assertIsNone(instance.read(self.path))
        self.path.write_text('{"port": "1", "token": "x"}', "utf-8")
        self.assertIsNone(instance.read(self.path))

    @unittest.skipUnless(os.name == "nt", "права файлов Windows")
    def test_real_acl(self):
        self.assertEqual(instance.publish(7480, "tok", self.path), self.path)
        self.assertEqual(instance.read(self.path)["token"], "tok")
        out = subprocess.run(["icacls", str(self.path)], capture_output=True).stdout.decode("cp866", "replace")
        self.assertNotIn("(I)", out)  # без унаследованных прав
        grants = out.split(str(self.path), 1)[1]  # без пути: в нём бывает «C:\Users»
        self.assertEqual(grants.count(":(F)"), 3)  # SYSTEM, администраторы, этот пользователь
        self.assertNotRegex(grants, r"(?i)\\(Пользователи|Users|Все|Everyone|Прошедшие|Authenticated)")

    def test_url(self):
        self.assertEqual(instance.url({"port": 7481, "token": "a-b_c"}), "http://127.0.0.1:7481/?t=a-b_c")


class SingleTest(unittest.TestCase):
    def test_second_holder_sees_first(self):
        with tempfile.TemporaryDirectory() as d:
            with instance.single(Path(d)) as first:
                with instance.single(Path(d)) as second:
                    self.assertTrue(first)
                    self.assertEqual(second, os.name != "nt")
            with instance.single(Path(d)) as again:
                self.assertTrue(again)


class PingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0, token="ping-token")
        cls.httpd.RequestHandlerClass.log_message = lambda *a: None
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_alive_only_with_token(self):
        self.assertTrue(instance.alive({"port": self.port, "token": "ping-token"}))
        self.assertFalse(instance.alive({"port": self.port, "token": "wrong"}))

    def test_find_running_waits_for_file(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            path = Path(d) / "run.json"
            calls = []

            def sleep(_):
                calls.append(1)
                instance.publish(self.port, "ping-token", path, protect=lambda p: None)
            info = instance.find_running(wait=5, path=path, sleep=sleep)
            self.assertEqual(info["port"], self.port)
            self.assertEqual(len(calls), 1)
            path.write_text(json.dumps({"port": self.port, "token": "old"}), "utf-8")
            self.assertIsNone(instance.find_running(path=path))

    def _call(self, method, path, body=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": f"127.0.0.1:{self.port}", "X-LanMap-Token": "ping-token"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        out = r.status, json.loads(r.read())
        conn.close()
        return out

    @unittest.skipUnless(os.name == "nt", "автозапуск — только Windows")
    def test_api_autostart(self):
        with mock.patch.object(autostart, "status", return_value={"state": "moved", "text": "путь изменился",
                                                                  "command": "секрет"}):
            code, j = self._call("GET", "/api/autostart")
        self.assertEqual((code, j), (200, {"state": "moved", "text": "путь изменился"}))
        self.assertEqual(self._call("POST", "/api/autostart", {"on": "yes"})[0], 400)
        with mock.patch.object(autostart, "set_enabled", return_value={"state": "on", "text": "включён"}) as m:
            code, j = self._call("POST", "/api/autostart", {"on": True})
        m.assert_called_once_with(True)
        self.assertEqual(j["state"], "on")
        with mock.patch.object(autostart, "set_enabled", side_effect=autostart.AutostartError("нужны права")):
            code, j = self._call("POST", "/api/autostart", {"on": False})
        self.assertEqual((code, j["error"]), (400, "нужны права"))


class LogTest(unittest.TestCase):
    def test_stream_splits_lines(self):
        logger = logging.getLogger("lanmap.test.stream")
        with self.assertLogs(logger, logging.INFO) as cm:
            s = instance.LogStream(logger)
            s.write("раз\nдва")
            s.write(" три\n\n")
        self.assertEqual([r.getMessage() for r in cm.records], ["раз", "два три"])

    def test_log_file_rotates(self):
        import sys
        old = sys.stdout, sys.stderr
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            try:
                with mock.patch.object(instance, "LOG_MAX", 200):
                    path = instance.log_to_file(Path(d))
                for i in range(30):
                    print(f"строка {i:02d}")
            finally:
                sys.stdout, sys.stderr = old
                for h in logging.getLogger("lanmap.run").handlers:
                    h.close()
            self.assertIn("строка 29", path.read_text("utf-8"))
            self.assertTrue((Path(d) / "lanmap.log.1").exists())
            self.assertLessEqual(len(list(Path(d).glob("lanmap.log*"))), 1 + instance.LOG_KEEP)


if __name__ == "__main__":
    unittest.main()
