"""Действия на этом ПК (Р6): flushdns, renew, fixnet, winexec, подтверждение и журнал. Без сети и без ipconfig:
программа, список адаптеров и dnsapi подменяются. Журнал — во временной папке. Адреса RFC 5737, MAC 00:00:5E:00:53:xx."""
import argparse
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from lanmap import cli, nettools, notify, probe
from lanmap.collectors import vpn_local
from lanmap.journal import Journal
from lanmap.nettools import fixnet, flushdns, renew, winexec
from lanmap.util import UserError

EXE = "C:\\Windows\\System32\\ipconfig.exe"
IP_OLD = "192.0.2.10"
IP_NEW = "192.0.2.77"
LEASE_1 = "2026-12-02T10:00:00"
LEASE_2 = "2026-12-02T20:00:00"
GUID = "{11111111-2222-3333-4444-555555555555}"


def row(name="Ethernet", ip=IP_OLD, lease=LEASE_1, up=True, dhcp=True, description="Intel Ethernet Controller",
        if_type=6, if_index=7, guid=GUID):
    return {"name": name, "description": description, "type": "Ethernet", "up": up, "mac": "00:00:5E:00:53:01",
            "ipv4": [f"{ip}/24"] if ip else [], "ipv6": [], "gateway": ["192.0.2.1"], "dns": ["192.0.2.1"],
            "dhcp": {"enabled": dhcp, "server": "192.0.2.1", "lease_until": lease}, "speed": None, "mtu": 1500,
            "dns_suffix": None, "if_index": if_index, "guid": guid, "if_type": if_type}


def make_ctx(journal):
    t = [1000.0]

    def sleep(s):
        t[0] += s
    return nettools.Context(clock=lambda: t[0], sleep=sleep, guard=probe.Guard(clock=lambda: t[0]), journal=journal)


class Proc:
    def __init__(self, code=0, out=b""):
        self.returncode, self.stdout = code, out


class Runner:
    def __init__(self, code=0, out=b"", exc=None):
        self.proc, self.exc, self.calls = Proc(code, out), exc, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        if self.exc:
            raise self.exc
        return self.proc


class Collect:
    """Первый вызов — адаптеры «до», следующие — «после»."""
    def __init__(self, before, after):
        self.seq = [before, after]

    def __call__(self):
        return self.seq.pop(0) if len(self.seq) > 1 else self.seq[0]


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.journal = Journal(root=Path(tmp.name))
        self.ctx = make_ctx(self.journal)
        self.rules = vpn_local.load_rules()

    def events(self):
        return self.journal.read(since=0, until=4e9, job="tools")


class WinexecTest(unittest.TestCase):
    def test_argv_whitelist(self):
        self.assertEqual(winexec.argv("flushdns", exe=EXE), [EXE, "/flushdns"])
        self.assertEqual(winexec.argv("renew", "Ethernet", exe=EXE), [EXE, "/renew", "Ethernet"])

    def test_argv_refuses(self):
        for bad in ("Eth*", "Wi?Fi", "a\nb", "a\x00b", ""):
            with self.assertRaises(UserError, msg=repr(bad)):
                winexec.argv("renew", bad, exe=EXE)
        with self.assertRaises(ValueError):
            winexec.argv("netsh", exe=EXE)
        with self.assertRaises(ValueError):
            winexec.argv("flushdns", "Ethernet", exe=EXE)

    def test_execute_flags_and_errors(self):
        r = Runner(0, "ok".encode("cp866"))
        self.assertEqual(winexec.execute([EXE, "/flushdns"], 5, r), (0, "ok"))
        cmd, kw = r.calls[0]
        self.assertIsInstance(cmd, list)
        self.assertIs(kw["shell"], False)
        self.assertEqual(kw["creationflags"], winexec.NO_WINDOW)
        self.assertEqual(winexec.execute([EXE], 5, Runner(exc=subprocess.TimeoutExpired("x", 5))), (None, ""))
        code, text = winexec.execute([EXE], 5, Runner(exc=OSError("boom")))
        self.assertEqual(code, -1)
        self.assertIn("OSError", text)

    def test_decode_last_line_admin(self):
        text = winexec.decode("Запрошенная операция требует повышения.".encode("cp866"))
        self.assertTrue(winexec.needs_admin(text))
        self.assertFalse(winexec.needs_admin("всё хорошо"))
        self.assertEqual(winexec.last_line("a\n\n  b  \n\n"), "b")
        self.assertIsNone(winexec.last_line(""))
        self.assertEqual(len(winexec.last_line("x" * 1000)), winexec.MESSAGE_LIMIT)


class ConfirmTest(unittest.TestCase):
    def test_confirm_and_adapter_name(self):
        self.assertTrue(issubclass(nettools.NeedConfirm, UserError))
        with self.assertRaises(nettools.NeedConfirm) as cm:
            nettools.confirm({}, "будет так")
        self.assertEqual(str(cm.exception), "будет так")
        with self.assertRaises(nettools.NeedConfirm):
            nettools.confirm({"confirm": "yes"}, "x")  # только настоящий True
        nettools.confirm({"confirm": True}, "x")
        self.assertEqual(nettools.adapter_name("  Беспроводная сеть 2 "), "Беспроводная сеть 2")
        for bad in (None, "", "   ", "a\tb", "x" * 300, 5):
            with self.assertRaises(UserError, msg=repr(bad)):
                nettools.adapter_name(bad)

    def test_job_name(self):
        self.assertEqual(notify.job_name("tools"), "Действия на этом ПК")
        self.assertEqual(nettools.ACTIONS, {"flushdns": False, "renew": True})


class PickTest(Base):
    def setUp(self):
        super().setUp()
        self.rows = [row(), row("Wi-Fi", "192.0.2.20", if_index=9, guid="{AAAAAAAA-0000-0000-0000-000000000001}"),
                     row("wg0", "198.51.100.2", description="WireGuard Tunnel", if_index=11, guid="{3}"),
                     row("Unknown VPN", "198.51.100.3", if_type=131, if_index=12, guid="{4}"),
                     row("Off", None, up=False, if_index=13, guid="{5}"),
                     row("Static", "192.0.2.30", dhcp=False, if_index=14, guid="{6}")]

    def pick(self, target, idx=None):
        return renew.pick(target, self.rows, self.rules, idx)

    def test_vpn_rules_loaded(self):
        self.assertEqual(vpn_local.classify({"description": "WireGuard Tunnel", "alias": "wg0", "if_type": 6},
                                            self.rules)[1], "known")
        self.assertEqual(vpn_local.classify({"description": "x", "alias": "y", "if_type": 131}, self.rules)[1],
                         "maybe")

    def test_refuses(self):
        for name, part in (("wg0", "VPN"), ("Unknown VPN", "VPN"), ("Off", "отключён"), ("Static", "вручную")):
            with self.assertRaises(UserError, msg=name) as cm:
                self.pick(name)
            self.assertIn(part, str(cm.exception))

    def test_unknown_lists_renewable(self):
        with self.assertRaises(UserError) as cm:
            self.pick("nope")
        msg = str(cm.exception)
        self.assertIn("«Ethernet»", msg)
        self.assertIn("«Wi-Fi»", msg)
        self.assertNotIn("«wg0»", msg)
        self.assertNotIn("«Static»", msg)

    def test_by_name_guid_primary(self):
        self.assertEqual(self.pick("ETHERNET")["name"], "Ethernet")
        self.assertEqual(self.pick(GUID.upper())["name"], "Ethernet")
        self.assertEqual(self.pick(GUID.strip("{}").lower())["name"], "Ethernet")
        self.assertEqual(self.pick(None, 9)["name"], "Wi-Fi")
        with self.assertRaises(UserError):
            self.pick(None, 999)
        with self.assertRaises(UserError):
            self.pick(None, None)

    def test_renewable(self):
        self.assertEqual([r["name"] for r in renew.renewable(self.rows, self.rules)], ["Ethernet", "Wi-Fi"])


class RenewTest(Base):
    def go(self, before, after, runner, target="ethernet", opts=None):
        opts = {"confirm": True} if opts is None else opts
        return renew.run(target, opts, self.ctx, collect=Collect(before, after), runner=runner, rules=self.rules)

    def check_event(self, level):
        ev = self.events()
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]["job"], ev[0]["kind"], ev[0]["subject"]), ("tools", "action", "Ethernet"))
        self.assertEqual(ev[0]["fields"]["level"], level)
        self.assertTrue(self.ctx.logged)

    def test_needs_confirm_nothing_done(self):
        r = Runner()
        for opts in ({}, None, {"confirm": False}):
            with self.assertRaises(nettools.NeedConfirm):
                renew.run("Ethernet", opts, self.ctx, collect=Collect([row()], [row()]), runner=r, rules=self.rules)
        self.assertEqual(r.calls, [])
        self.assertEqual(self.events(), [])

    def test_argv_from_system_row(self):
        r = Runner(0)
        with mock.patch.object(winexec, "ipconfig", return_value=EXE):
            self.go([row()], [row(lease=LEASE_2)], r, target="ethernet")
        self.assertEqual(r.calls[0][0], [EXE, "/renew", "Ethernet"])

    def test_same_ip_lease_moved(self):
        res = self.go([row()], [row(lease=LEASE_2)], Runner(0))
        self.assertEqual(res["level"], "ok")
        self.assertIn("остался прежним", res["verdict"])
        self.check_event("ok")

    def test_new_ip(self):
        res = self.go([row()], [row(ip=IP_NEW, lease=LEASE_2)], Runner(0))
        self.assertEqual(res["level"], "ok")
        self.assertIn("Новый адрес", res["verdict"])
        self.assertIn(IP_NEW, res["verdict"])
        self.check_event("ok")

    def test_nothing_changed_warn(self):
        res = self.go([row()], [row()], Runner(0))
        self.assertEqual(res["level"], "warn")
        self.check_event("warn")

    def test_timeout_bad(self):
        res = self.go([row()], [row()], Runner(exc=subprocess.TimeoutExpired("x", 90)))
        self.assertEqual(res["level"], "bad")
        self.assertIn("не выдал", res["verdict"])
        self.check_event("bad")

    def test_apipa_bad(self):
        res = self.go([row()], [row(ip="169.254.3.4", lease=LEASE_2)], Runner(0))
        self.assertEqual(res["level"], "bad")
        self.assertIn("169.254", res["verdict"])
        self.check_event("bad")

    def test_admin_bad(self):
        out = "Запрошенная операция требует повышения.".encode("cp866")
        res = self.go([row()], [row()], Runner(1, out))
        self.assertEqual(res["level"], "bad")
        self.assertIn("администратора", res["verdict"])
        self.check_event("bad")

    def test_via_run_logged_and_text(self):
        with mock.patch.object(renew.adapters, "collect", Collect([row()], [row(lease=LEASE_2)])), \
                mock.patch.object(renew.winexec, "execute", return_value=(0, "")), \
                mock.patch.object(renew.vpn_local, "load_rules", return_value=self.rules):
            res = nettools.run("renew", "Ethernet", {"confirm": True}, self.ctx)
        self.assertIs(res["logged"], True)
        self.assertTrue(any("адаптер: Ethernet" in ln for ln in nettools.text(res)))


class FlushDnsTest(Base):
    @staticmethod
    def api(value=1, exc=None):
        fn = mock.Mock(return_value=value, side_effect=exc)
        return mock.Mock(dnsapi=mock.Mock(DnsFlushResolverCache=fn))

    def test_api_ok(self):
        r = Runner()
        res = flushdns.run(None, {}, self.ctx, api=self.api(1), runner=r)
        self.assertEqual((res["level"], res["summary"]["how"]), ("ok", "dnsapi"))
        self.assertEqual(r.calls, [])
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(self.events()[0]["subject"], "Кэш DNS")

    def test_fallbacks(self):
        for api in (self.api(0), self.api(exc=OSError("x"))):
            r = Runner(0, b"ok")
            with mock.patch.object(winexec, "ipconfig", return_value=EXE):
                res = flushdns.run(None, {}, self.ctx, api=api, runner=r)
            self.assertEqual((res["level"], res["summary"]["how"]), ("ok", "ipconfig"))
            self.assertEqual(r.calls[0][0], [EXE, "/flushdns"])

    def test_both_fail(self):
        with mock.patch.object(winexec, "ipconfig", return_value=EXE):
            res = flushdns.run(None, {}, self.ctx, api=self.api(0), runner=Runner(1, b"fail"))
        self.assertEqual(res["level"], "bad")
        self.assertEqual(self.events()[-1]["fields"]["level"], "bad")

    def test_admin_message(self):
        out = "Запрошенная операция требует повышения.".encode("cp866")
        with mock.patch.object(winexec, "ipconfig", return_value=EXE):
            res = flushdns.run(None, {}, self.ctx, api=self.api(0), runner=Runner(1, out))
        self.assertIn("администратора", res["verdict"])


class RunTest(Base):
    def test_journal_failure(self):
        bad = mock.Mock()
        bad.write.side_effect = OSError("disk")
        ctx = make_ctx(bad)
        with mock.patch.object(flushdns, "flush_api", return_value=True):
            res = nettools.run("flushdns", None, {}, ctx)
        self.assertIs(res["logged"], False)
        self.assertEqual(res["level"], "ok")
        self.assertTrue(any("в журнал не удалось" in ln for ln in nettools.text(res)))

    def test_renew_target_is_adapter_name(self):
        seen = {}

        def fake(target, opts, ctx):
            seen["t"] = target
            return nettools.result("renew", target, "ok", "x", ctx=ctx)
        with mock.patch.object(renew, "run", fake):
            nettools.run("renew", " Беспроводная сеть 2 ", {}, self.ctx)
            self.assertEqual(seen["t"], "Беспроводная сеть 2")
            with self.assertRaises(UserError):
                nettools.run("renew", "a\x01b", {}, self.ctx)

    def test_no_target_for_flushdns_fixnet(self):
        for name in ("flushdns", "fixnet"):
            with self.assertRaisesRegex(UserError, "адрес не нужен"):
                nettools.run(name, "192.0.2.1", {}, self.ctx)

    def test_logged_only_for_actions(self):
        res = nettools.run("fixnet", None, {}, self.ctx)
        self.assertNotIn("logged", res)
        self.assertEqual(self.events(), [])

    def test_fixnet(self):
        res = nettools.run("fixnet", None, {}, self.ctx)
        self.assertEqual(res["level"], "ok")
        self.assertEqual(len(res["rows"]), len(fixnet.STEPS))
        self.assertTrue(any("netsh winsock reset" in ln for ln in nettools.text(res)))


class CmdToolTest(unittest.TestCase):
    def args(self, **kw):
        base = {k: None for k in nettools.OPTS}
        base.update(name="renew", target="Ethernet", json=False, confirm=False)
        base.update(kw)
        return argparse.Namespace(**base)

    def fake_run(self, calls):
        def run(name, target, opts, ctx):
            calls.append(dict(opts))
            if opts.get("confirm") is not True:
                raise nettools.NeedConfirm("Связь пропадёт")
            return nettools.result(name, target, "ok", "готово", summary={"adapter": "Ethernet"})
        return run

    def call(self, args, tty=True, answer="y"):
        calls = []
        buf = io.StringIO()
        with mock.patch.object(nettools, "run", self.fake_run(calls)), \
                mock.patch.object(sys.stdin, "isatty", return_value=tty), \
                mock.patch("builtins.input", return_value=answer), redirect_stdout(buf):
            try:
                rc = cli.cmd_tool(args)
            except SystemExit as exc:
                return exc, calls, buf.getvalue()
        return rc, calls, buf.getvalue()

    def test_yes_flag(self):
        rc, calls, _ = self.call(self.args(confirm=True), tty=False)
        self.assertEqual((rc, len(calls)), (0, 1))

    def test_non_tty_and_json_need_yes(self):
        for kw, tty in (({}, False), ({"json": True}, True)):
            exc, calls, _ = self.call(self.args(**kw), tty=tty)
            self.assertIsInstance(exc, SystemExit)
            self.assertIn("--yes", str(exc))
            self.assertEqual(len(calls), 1)

    def test_interactive_yes(self):
        for answer in ("y", "д"):
            rc, calls, _ = self.call(self.args(), answer=answer)
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 2)
            self.assertIs(calls[1]["confirm"], True)

    def test_interactive_no(self):
        rc, calls, out = self.call(self.args(), answer="n")
        self.assertEqual(rc, 1)
        self.assertEqual(len(calls), 1)
        self.assertIn("Отменено", out)


class GuardTest(unittest.TestCase):
    def test_no_shell_in_modules(self):
        root = Path(nettools.__file__).parent
        for name in ("winexec", "flushdns", "renew", "fixnet"):
            src = (root / f"{name}.py").read_text(encoding="utf-8")
            for bad in ("shell=True", "os.system", "os.popen"):
                self.assertNotIn(bad, src, f"{name}: {bad}")


if __name__ == "__main__":
    unittest.main()
