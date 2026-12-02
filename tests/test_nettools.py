"""Каркас сетевых инструментов (lanmap/nettools/__init__.py, settings.py) и новые функции probe:
echo (ICMP с TTL/DF), udp_exchange (DNS/SNTP), reverse."""
import socket
import threading
import unittest
from unittest import mock

from lanmap import nettools, probe
from lanmap.nettools import settings
from lanmap.util import UserError


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def make_ctx(**kw):
    clock = FakeClock()
    guard = probe.Guard(clock=clock)
    return nettools.Context(clock=clock, sleep=clock.sleep, guard=guard, **kw), clock, guard


class HostTest(unittest.TestCase):
    def test_good(self):
        self.assertEqual(nettools.host("Example.COM."), "example.com")
        self.assertEqual(nettools.host(" 203.0.113.5 "), "203.0.113.5")
        self.assertEqual(nettools.host("2001:db8::1"), "2001:db8::1")

    def test_bad(self):
        for bad in (None, "", "  ", 5, "a b", "192.0.2.1-9", "192.0.2.0/24", "192.0.2.1,192.0.2.2", "x" * 300,
                    "127.0.0.1", "224.0.0.1", "255.255.255.255", "-bad.example", "ex_ample.com", "a;b", "*"):
            with self.subTest(bad=bad), self.assertRaises(UserError):
                nettools.host(bad)

    def test_resolve_v4(self):
        self.assertEqual(nettools.resolve_v4("203.0.113.5"), ("203.0.113.5", None))
        with self.assertRaises(UserError):
            nettools.resolve_v4("2001:db8::1")
        fake = mock.Mock(return_value=[(socket.AF_INET6, 0, 0, "", ("2001:db8::5", 0, 0, 0)),
                                       (socket.AF_INET, 0, 0, "", ("198.51.100.7", 0))])
        self.assertEqual(nettools.resolve_v4("example.com", resolver=fake), ("198.51.100.7", "example.com"))
        loop = mock.Mock(return_value=[(socket.AF_INET, 0, 0, "", ("127.0.0.1", 0))])
        with self.assertRaises(UserError):  # имя, которое ведёт на сам компьютер, — отказ
            nettools.resolve_v4("example.com", resolver=loop)

    def test_option_flag(self):
        self.assertEqual(nettools.option({}, "count", 1, 10, 4), 4)
        self.assertEqual(nettools.option({"count": 7}, "count", 1, 10, 4), 7)
        for bad in (0, 11, "5", True, 2.5):
            with self.subTest(bad=bad), self.assertRaises(UserError):
                nettools.option({"count": bad}, "count", 1, 10, 4)
        self.assertTrue(nettools.flag({"df": True}, "df"))
        with self.assertRaises(UserError):
            nettools.flag({"df": "yes"}, "df")


class ContextTest(unittest.TestCase):
    def test_deadline_capped(self):
        ctx, clock, _ = make_ctx(seconds=10_000)
        self.assertEqual(ctx.deadline - ctx.started, nettools.MAX_SECONDS)
        clock.t += nettools.MAX_SECONDS
        self.assertTrue(ctx.should_stop())
        self.assertEqual(ctx.stopped, "time")

    def test_stop_flag(self):
        stop = threading.Event()
        ctx, _, _ = make_ctx(stop=stop)
        self.assertTrue(ctx.wait(1.0))
        stop.set()
        self.assertFalse(ctx.wait(1.0))
        self.assertEqual(ctx.stopped, "owner")
        with self.assertRaises(nettools.Stopped):
            ctx.check()

    def test_turn_paces_once_per_second(self):
        ctx, clock, guard = make_ctx()
        sent = []
        for _ in range(3):
            self.assertTrue(ctx.turn("203.0.113.5"))
            guard.admit("203.0.113.5", "tool")
            sent.append(clock.t)
        self.assertGreaterEqual(sent[1] - sent[0], probe.TOOL_GAP - 1e-9)
        self.assertGreaterEqual(sent[2] - sent[1], probe.TOOL_GAP - 1e-9)

    def test_turn_denied_target(self):
        ctx, _, _ = make_ctx()
        with self.assertRaises(probe.Denied):
            ctx.turn("224.0.0.1")

    def test_progress_errors_swallowed(self):
        ctx, _, _ = make_ctx(on_progress=mock.Mock(side_effect=RuntimeError("boom")))
        ctx.progress(line="x")  # не падает


class RunTest(unittest.TestCase):
    def test_unknown_and_target_rules(self):
        with self.assertRaises(UserError):
            nettools.run("nope")
        with self.assertRaises(UserError):
            nettools.run("ping")            # нужна цель
        with self.assertRaises(UserError):
            nettools.run("proxy", "example.com")  # цель не нужна
        with self.assertRaises(UserError):
            nettools.run("ping", "192.0.2.1-9")

    def test_result_shape(self):
        ctx, _, _ = make_ctx()
        r = nettools.result("ping", "example.com", "ok", "всё хорошо", summary={"a": 1}, rows=[{"x": 1}], ctx=ctx)
        self.assertEqual(set(r), {"tool", "target", "level", "verdict", "summary", "rows", "raw", "stopped", "seconds"})
        with self.assertRaises(ValueError):
            nettools.result("ping", None, "great", "x")

    def test_text_generic(self):
        fake = mock.Mock(spec=["run"])
        with mock.patch.object(nettools, "module", return_value=fake):
            lines = nettools.text({"tool": "ping", "level": "warn", "verdict": "так себе", "stopped": "owner",
                                   "summary": {"sent": 3}, "rows": [{"n": 1, "ok": True}, {"n": 2, "ok": None}]})
        self.assertEqual(lines[0], "! так себе")
        self.assertIn("остановлено", lines[1])
        self.assertTrue(any("да" in ln for ln in lines) and any("—" in ln for ln in lines))

    def test_all_tools_have_modules(self):
        for name in nettools.TOOLS:
            with self.subTest(name=name):
                mod = nettools.module(name)
                self.assertTrue(callable(getattr(mod, "run", None)))


class SettingsTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        self.dir = tempfile.TemporaryDirectory()
        self.file = Path(self.dir.name) / "tools.json"

    def tearDown(self):
        self.dir.cleanup()

    def write(self, text):
        self.file.write_text(text, "utf-8")

    def test_defaults_and_windows_time(self):
        s = settings.load(self.file, time_reader=lambda *_: "time.example.com,0x9 ntp2.example.com,0x9")
        self.assertEqual(s["public_dns"], list(settings.DEFAULT_PUBLIC_DNS))
        self.assertEqual((s["time_server"], s["time_source"]), ("time.example.com", "windows"))

        def broken(*_):
            raise OSError
        s = settings.load(self.file, time_reader=broken)
        self.assertEqual((s["time_server"], s["time_source"]), (settings.DEFAULT_TIME_SERVER, "default"))

    def test_own(self):
        self.write('{"public_dns": ["203.0.113.53", "203.0.113.53"], "time_server": "Clock.Example.com"}')
        s = settings.load(self.file)
        self.assertEqual(s["public_dns"], ["203.0.113.53"])
        self.assertEqual((s["time_server"], s["time_source"]), ("clock.example.com", "settings"))

    def test_bad(self):
        for text in ('{"public_dns": []}', '{"public_dns": ["224.0.0.1"]}', '{"public_dns": ["2001:db8::1"]}',
                     '{"public_dns": "203.0.113.1"}', '{"time_server": "a b"}', '[]'):
            with self.subTest(text=text):
                self.write(text)
                with self.assertRaises(UserError):
                    settings.load(self.file)


class EchoTest(unittest.TestCase):
    def test_options_validated(self):
        g = probe.Guard(clock=FakeClock())
        send = mock.Mock(return_value={"status": "ok", "code": 0, "rtt_ms": 5, "from": "203.0.113.5"})
        for kw in ({"ttl": 0}, {"ttl": 65}, {"ttl": True}, {"size": -1}, {"size": probe.MAX_PAYLOAD + 1},
                   {"timeout_ms": 50}):
            with self.subTest(kw=kw), self.assertRaises(probe.Denied):
                probe.echo("203.0.113.5", "tool", guard=g, send=send, **kw)
        with self.assertRaises(probe.Denied):
            probe.echo("2001:db8::1", "tool", guard=g, send=send)
        send.assert_not_called()

    def test_passes_options_and_guard(self):
        clock = FakeClock()
        g = probe.Guard(clock=clock)
        send = mock.Mock(return_value={"status": "ttl_expired", "code": 11013, "rtt_ms": 3, "from": "198.51.100.1"})
        r = probe.echo("203.0.113.5", "tool", 800, ttl=3, df=True, size=1400, guard=g, send=send)
        send.assert_called_once_with("203.0.113.5", 800, 3, True, 1400)
        self.assertEqual(r["from"], "198.51.100.1")
        with self.assertRaises(probe.Denied):  # раз в секунду
            probe.echo("203.0.113.5", "tool", guard=g, send=send)
        clock.t += 1
        probe.echo("203.0.113.5", "tool", guard=g, send=send)

    def test_status_table(self):
        self.assertEqual(probe.ICMP_STATUS[11013], "ttl_expired")
        self.assertEqual(probe.ICMP_STATUS[11009], "too_big")
        self.assertEqual(probe.ICMP_STATUS[11010], "timeout")


class FakeUdp:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []
        self.closed = False

    def __call__(self, family, kind):
        self.family, self.kind = family, kind
        return self

    def settimeout(self, t):
        pass

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def recvfrom(self, n):
        if not self.replies:
            raise socket.timeout
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed = True


class UdpTest(unittest.TestCase):
    def guard(self):
        return probe.Guard(clock=FakeClock())

    def test_ports_and_payload(self):
        sock = FakeUdp([])
        for port in (22, 80, 0, 161, 1900):
            with self.subTest(port=port), self.assertRaises(probe.Denied):
                probe.udp_exchange("203.0.113.5", port, b"x", "tool", guard=self.guard(), sock_factory=sock)
        for payload in (b"", b"x" * (probe.UDP_MAX_PAYLOAD + 1), "text"):
            with self.subTest(payload=payload), self.assertRaises(probe.Denied):
                probe.udp_exchange("203.0.113.5", 53, payload, "tool", guard=self.guard(), sock_factory=sock)
        with self.assertRaises(probe.Denied):
            probe.udp_exchange("255.255.255.255", 53, b"x", "tool", guard=self.guard(), sock_factory=sock)
        self.assertEqual(sock.sent, [])

    def test_only_reply_from_target(self):
        sock = FakeUdp([(b"spoof", ("198.51.100.9", 53)), (b"wrongport", ("203.0.113.5", 5353)),
                        (b"other-id", ("203.0.113.5", 53)), (b"mine", ("203.0.113.5", 53))])
        got = probe.udp_exchange("203.0.113.5", 53, b"q", "tool", guard=self.guard(), sock_factory=sock,
                                 accept=lambda d: d == b"mine")
        self.assertEqual(got, b"mine")
        self.assertEqual(sock.sent, [(b"q", ("203.0.113.5", 53))])
        self.assertEqual(sock.kind, socket.SOCK_DGRAM)
        self.assertTrue(sock.closed)

    def test_silence_and_reset(self):
        self.assertIsNone(probe.udp_exchange("203.0.113.5", 123, b"q", "tool", guard=self.guard(),
                                             sock_factory=FakeUdp([])))
        self.assertIsNone(probe.udp_exchange("203.0.113.5", 53, b"q", "tool", guard=self.guard(),
                                             sock_factory=FakeUdp([ConnectionResetError()])))

    def test_guard_rate(self):
        g = self.guard()
        probe.udp_exchange("203.0.113.5", 53, b"q", "tool", guard=g, sock_factory=FakeUdp([]))
        with self.assertRaises(probe.Denied):
            probe.udp_exchange("203.0.113.5", 53, b"q", "tool", guard=g, sock_factory=FakeUdp([]))


class ReverseTest(unittest.TestCase):
    def test_reverse(self):
        self.assertEqual(probe.reverse("203.0.113.5", lookup=lambda ip: ("host.example.com", [], [ip])),
                         "host.example.com")

        def missing(ip):
            raise socket.herror
        self.assertIsNone(probe.reverse("203.0.113.5", lookup=missing))
        self.assertIsNone(probe.reverse("203.0.113.5", lookup=lambda ip: ("bad name!", [], [])))
        with self.assertRaises(probe.Denied):
            probe.reverse("224.0.0.1", lookup=missing)


if __name__ == "__main__":
    unittest.main()
