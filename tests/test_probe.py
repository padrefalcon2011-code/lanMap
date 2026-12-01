"""Тесты сторожа Р1 (lanmap/probe.py) и охранный тест: какие модули вообще шлют пакеты."""
import ctypes
import ipaddress
import re
import socket
import threading
import time
import unittest
from pathlib import Path

from lanmap import probe
from lanmap.util import UserError

PKG = Path(probe.__file__).resolve().parent

BAD_TARGETS = [
    None, 5, b"192.0.2.1", [], "", "   ", "example.test", "192.0.2.0/24", "192.0.2.1-5",
    "192.0.2.1,192.0.2.2", "192.0.2.1 192.0.2.2", "192.0.2.*", "*",
    "224.0.0.1", "239.255.255.250", "255.255.255.255", "0.0.0.0", "127.0.0.1", "169.254.1.1", "240.0.0.1",
    "ff02::1", "::", "::1", "fe80::1", "::ffff:127.0.0.1",
]


def make_guard():
    t = [1000.0]
    return probe.Guard(clock=lambda: t[0]), t


class ParseTest(unittest.TestCase):
    def test_bad_targets(self):
        for bad in BAD_TARGETS:
            with self.subTest(bad=bad), self.assertRaises(probe.Denied):
                probe.parse_target(bad)

    def test_good_targets(self):
        self.assertEqual(str(probe.parse_target("203.0.113.5")), "203.0.113.5")
        self.assertEqual(str(probe.parse_target("2001:db8::1")), "2001:db8::1")
        self.assertEqual(str(probe.parse_target("[2001:db8::1]")), "2001:db8::1")

    def test_mapped_v4(self):
        ip = probe.parse_target("::ffff:203.0.113.5")
        self.assertIsInstance(ip, ipaddress.IPv4Address)
        self.assertEqual(str(ip), "203.0.113.5")

    def test_ports(self):
        for bad in (0, 65536, -1, True, "443", [443], 1.5, None):
            with self.subTest(bad=bad), self.assertRaises(probe.Denied):
                probe.parse_port(bad)
        self.assertEqual(probe.parse_port(1), 1)
        self.assertEqual(probe.parse_port(65535), 65535)


class GuardTest(unittest.TestCase):
    def test_reasons(self):
        g, _ = make_guard()
        with self.assertRaises(probe.Denied):
            g.admit("203.0.113.5", "whatever")
        for i, r in enumerate(("owner", "config", "anchor", "tool")):
            self.assertEqual(g.admit(f"203.0.113.{i + 1}", r), f"203.0.113.{i + 1}")
        self.assertEqual(set(probe.REASONS), {"owner", "config", "anchor", "tool"})

    def test_rate(self):
        g, t = make_guard()
        g.admit("203.0.113.5", "owner")
        t[0] += 9
        with self.assertRaises(probe.Denied):
            g.admit("203.0.113.5", "owner")
        g.admit("203.0.113.6", "owner")  # другой адрес не задет
        t[0] += 1
        g.admit("203.0.113.5", "owner")

    def test_tool_gap(self):
        g, t = make_guard()
        g.admit("203.0.113.5", "tool")
        t[0] += 0.5
        with self.assertRaises(probe.Denied):
            g.admit("203.0.113.5", "tool")
        t[0] += 0.5
        g.admit("203.0.113.5", "tool")
        self.assertEqual(probe.TOOL_GAP, 1.0)

    def test_retry(self):
        g, t = make_guard()
        g.admit("203.0.113.5", "owner")
        t[0] += 0.5
        with self.assertRaises(probe.Denied):
            g.admit("203.0.113.5", "owner", retry=True)
        for _ in range(probe.FAST_RETRIES):
            t[0] += probe.RETRY_GAP
            g.admit("203.0.113.5", "owner", retry=True)
        t[0] += probe.RETRY_GAP
        with self.assertRaises(probe.Denied):
            g.admit("203.0.113.5", "owner", retry=True)
        # обычная проверка после GAP сбрасывает серию
        t[0] += probe.GAP
        g.admit("203.0.113.5", "owner")
        t[0] += probe.RETRY_GAP
        g.admit("203.0.113.5", "owner", retry=True)

    def test_allowed_does_not_record(self):
        g, _ = make_guard()
        for _ in range(50):
            self.assertTrue(g.allowed("203.0.113.5", "owner"))
        g.admit("203.0.113.5", "owner")
        self.assertFalse(g.allowed("203.0.113.5", "owner"))

    def test_allowed_false_for_bad(self):
        g, _ = make_guard()
        for bad in BAD_TARGETS:
            with self.subTest(bad=bad):
                self.assertFalse(g.allowed(bad, "owner"))
        self.assertFalse(g.allowed("203.0.113.5", "nope"))
        self.assertFalse(g.allowed("203.0.113.5", "owner", port=0))

    def test_local_networks(self):
        g, _ = make_guard()
        g.set_local_networks(["192.0.2.0/24", "garbage", None])
        self.assertFalse(g.allowed("192.0.2.0", "owner"))
        self.assertFalse(g.allowed("192.0.2.255", "owner"))
        self.assertTrue(g.allowed("192.0.2.10", "owner"))
        for net in ("192.0.2.0/31", "192.0.2.0/32"):
            g.set_local_networks([net])
            self.assertTrue(g.allowed("192.0.2.0", "owner"), net)
        g.set_local_networks(["192.0.2.0/24"])
        g.set_local_networks([])
        self.assertTrue(g.allowed("192.0.2.0", "owner"))

    def test_targets_forget_reset(self):
        g, t = make_guard()
        g.admit("203.0.113.5", "owner")
        g.admit("203.0.113.6", "config")
        got = {r["ip"]: r["reason"] for r in g.targets()}
        self.assertEqual(got, {"203.0.113.5": "owner", "203.0.113.6": "config"})
        t[0] += probe.FORGET_AFTER + 1
        g.admit("203.0.113.7", "anchor")
        self.assertEqual([r["ip"] for r in g.targets()], ["203.0.113.7"])
        g.reset()
        self.assertEqual(g.targets(), [])

    def test_threads(self):
        g, _ = make_guard()
        ok, bad = [], []
        barrier = threading.Barrier(20)

        def work():
            barrier.wait()
            try:
                g.admit("203.0.113.5", "owner")
                ok.append(1)
            except probe.Denied:
                bad.append(1)

        ts = [threading.Thread(target=work) for _ in range(20)]
        for th in ts:
            th.start()
        for th in ts:
            th.join()
        self.assertEqual((len(ok), len(bad)), (1, 19))

    def test_module_allowed_uses_global_guard(self):
        self.assertFalse(probe.allowed("127.0.0.1", "owner"))


class IcmpTest(unittest.TestCase):
    def test_ok(self):
        g, _ = make_guard()
        calls = []

        def echo(ip, t):
            calls.append((ip, t))
            return 12
        self.assertEqual(probe.icmp("203.0.113.5", "owner", 700, guard=g, echo=echo), 12)
        self.assertEqual(calls, [("203.0.113.5", 700)])

    def test_none(self):
        g, _ = make_guard()
        self.assertIsNone(probe.icmp("203.0.113.5", "owner", guard=g, echo=lambda ip, t: None))

    def test_denied_never_calls_echo(self):
        g, _ = make_guard()
        calls = []

        def echo(ip, t):
            calls.append(ip)
            return 1
        for bad in ("127.0.0.1", "224.0.0.1", "example.test", "2001:db8::1", "192.0.2.1,192.0.2.2"):
            with self.subTest(bad=bad), self.assertRaises(probe.Denied):
                probe.icmp(bad, "owner", guard=g, echo=echo)
        for ms in (99, 5001, 0):
            with self.subTest(ms=ms), self.assertRaises(probe.Denied):
                probe.icmp("203.0.113.5", "owner", ms, guard=g, echo=echo)
        with self.assertRaises(probe.Denied):
            probe.icmp("203.0.113.5", "bad-reason", guard=g, echo=echo)
        self.assertEqual(calls, [])

    def test_rate_blocks_second(self):
        g, _ = make_guard()
        calls = []
        probe.icmp("203.0.113.5", "owner", guard=g, echo=lambda ip, t: calls.append(ip) or 1)
        with self.assertRaises(probe.Denied):
            probe.icmp("203.0.113.5", "owner", guard=g, echo=lambda ip, t: calls.append(ip) or 1)
        self.assertEqual(len(calls), 1)

    def test_global_guard_checked_before_network(self):
        old = probe.GUARD
        probe.GUARD = probe.Guard()
        try:
            calls = []
            with self.assertRaises(probe.Denied):
                probe.icmp("127.0.0.1", "owner", echo=lambda ip, t: calls.append(ip))
            self.assertEqual(calls, [])
        finally:
            probe.GUARD = old


class FakeSock:
    instances = []

    def __init__(self, family=None, kind=None, connect_exc=None):
        self.family, self.kind = family, kind
        self.connect_exc = connect_exc
        self.closed = 0
        self.connected = None
        self.sent = []
        FakeSock.instances.append(self)

    def settimeout(self, t):
        self.timeout = t

    def connect(self, addr):
        self.connected = addr
        if self.connect_exc:
            raise self.connect_exc

    def close(self):
        self.closed += 1

    def send(self, *a, **k):
        self.sent.append("send")
        raise AssertionError("send")

    sendall = sendto = write = send


def factory(exc=None):
    FakeSock.instances = []
    return lambda family, kind: FakeSock(family, kind, exc)


class TcpTest(unittest.TestCase):
    def run_tcp(self, exc=None, ip="203.0.113.5", port=443, **kw):
        g, _ = make_guard()
        res = probe.tcp_connect(ip, port, "owner", guard=g, sock_factory=factory(exc), **kw)
        self.assertEqual(len(FakeSock.instances), 1)
        s = FakeSock.instances[0]
        self.assertEqual(s.sent, [])
        self.assertEqual(s.closed, 1)
        return res, s

    def test_success(self):
        res, s = self.run_tcp()
        self.assertTrue(res["ok"])
        self.assertIsInstance(res["rtt_ms"], float)
        self.assertIsNone(res["why"])
        self.assertEqual(s.connected, ("203.0.113.5", 443))
        self.assertEqual(s.family, socket.AF_INET)

    def test_errors(self):
        w1 = OSError(); w1.winerror = 10051
        w2 = OSError(); w2.winerror = 10065
        cases = [
            (ConnectionRefusedError(), "refused"), (socket.timeout(), "timeout"), (TimeoutError(), "timeout"),
            (w1, "unreachable"), (w2, "unreachable"), (OSError(), "error"), (OSError("x"), "error"),
        ]
        for exc, why in cases:
            with self.subTest(exc=repr(exc), why=why):
                res, _ = self.run_tcp(exc)
                self.assertFalse(res["ok"])
                self.assertEqual(res["why"], why)

    def test_ipv6(self):
        res, s = self.run_tcp(ip="2001:db8::1")
        self.assertTrue(res["ok"])
        self.assertEqual(s.family, socket.AF_INET6)

    def test_denied_never_creates_socket(self):
        g, _ = make_guard()
        FakeSock.instances = []
        f = factory()
        for ip, port, kw in [("127.0.0.1", 80, {}), ("example.test", 80, {}), ("203.0.113.5", 0, {}),
                             ("203.0.113.5", 65536, {}), ("203.0.113.5", True, {}),
                             ("203.0.113.5", 80, {"timeout": 0.05}), ("203.0.113.5", 80, {"timeout": 11}),
                             ("ff02::1", 80, {})]:
            with self.subTest(ip=ip, port=port, kw=kw), self.assertRaises(probe.Denied):
                probe.tcp_connect(ip, port, "owner", guard=g, sock_factory=f, **kw)
        self.assertEqual(FakeSock.instances, [])

    def test_global_guard_checked_before_network(self):
        old = probe.GUARD
        probe.GUARD = probe.Guard()
        try:
            FakeSock.instances = []
            with self.assertRaises(probe.Denied):
                probe.tcp_connect("169.254.1.1", 80, "owner", sock_factory=factory())
            self.assertEqual(FakeSock.instances, [])
        finally:
            probe.GUARD = old


class ResolveTest(unittest.TestCase):
    def test_literal(self):
        def boom(*a):
            raise AssertionError("resolver called")
        self.assertEqual(probe.resolve("203.0.113.5", resolver=boom), ["203.0.113.5"])
        self.assertEqual(probe.resolve("2001:db8::1", resolver=boom), ["2001:db8::1"])

    def test_invalid_names(self):
        calls = []

        def res(*a):
            calls.append(a)
            return []
        for bad in ("bad name", "-a.test", "a" * 300, "a..b", 5, "", "12345"):
            with self.subTest(bad=bad), self.assertRaises(UserError):
                probe.resolve(bad, resolver=res)
        self.assertEqual(calls, [])

    def test_order_unique_scope(self):
        v4, v6 = socket.AF_INET, socket.AF_INET6

        def res(name, port, fam, kind):
            return [
                (v6, 1, 6, "", ("2001:db8::1%12", 0, 0, 0)),
                (v4, 1, 6, "", ("203.0.113.5", 0)),
                (v6, 1, 6, "", ("2001:db8::1", 0, 0, 0)),
                (v4, 1, 6, "", ("203.0.113.5", 0)),
                (v4, 1, 6, "", ("203.0.113.6", 0)),
            ]
        self.assertEqual(probe.resolve("example.test", resolver=res),
                         ["203.0.113.5", "203.0.113.6", "2001:db8::1"])

    def test_gaierror(self):
        def res(*a):
            raise socket.gaierror(11001, "x")
        with self.assertRaisesRegex(UserError, "Имя не найдено"):
            probe.resolve("example.test", resolver=res)

    def test_slow(self):
        def res(*a):
            time.sleep(2)
            return []
        started = time.monotonic()
        with self.assertRaises(UserError):
            probe.resolve("example.test", timeout=0.2, resolver=res)
        self.assertLess(time.monotonic() - started, 1.5)


class FakeApi:
    def __init__(self, next_hop=None, err=0, alias="Ethernet 7", with_alias=True):
        self.next_hop, self.err, self.alias = next_hop, err, alias
        if not with_alias:
            self.ConvertInterfaceLuidToAlias = None
            del self.ConvertInterfaceLuidToAlias

    def GetBestRoute2(self, luid, idx, src, dest_ref, opts, row_ref, src_ref):
        self.dest = dest_ref._obj
        if self.err:
            return self.err
        row = row_ref._obj
        row.InterfaceLuid = 1234
        row.InterfaceIndex = 7
        row.DestinationPrefix.Prefix.si_family = socket.AF_INET
        row.DestinationPrefix.Prefix.Ipv4.sin_addr[:] = list(ipaddress.IPv4Address("203.0.113.0").packed)
        row.DestinationPrefix.PrefixLength = 24
        if self.next_hop:
            row.NextHop.si_family = socket.AF_INET
            row.NextHop.Ipv4.sin_addr[:] = list(ipaddress.IPv4Address(self.next_hop).packed)
        s = src_ref._obj
        s.si_family = socket.AF_INET
        s.Ipv4.sin_addr[:] = list(ipaddress.IPv4Address("192.0.2.50").packed)
        return 0

    def ConvertInterfaceLuidToAlias(self, luid_ref, buf, n):
        buf.value = self.alias
        return 0


class RouteTest(unittest.TestCase):
    def test_size(self):
        self.assertEqual(ctypes.sizeof(probe._IpForwardRow2), 104)

    def test_via_gateway(self):
        api = FakeApi("192.0.2.1")
        r = probe.route("203.0.113.5", api=api)
        self.assertEqual(r["next_hop"], "192.0.2.1")
        self.assertTrue(r["via_gateway"])
        self.assertEqual(r["if_index"], 7)
        self.assertEqual(r["luid"], 1234)
        self.assertEqual(r["alias"], "Ethernet 7")
        self.assertEqual(r["source"], "192.0.2.50")
        self.assertEqual(r["prefix"], "203.0.113.0/24")
        self.assertEqual(bytes(api.dest.Ipv4.sin_addr), ipaddress.IPv4Address("203.0.113.5").packed)

    def test_on_link(self):
        r = probe.route("203.0.113.5", api=FakeApi("0.0.0.0"))
        self.assertIsNone(r["next_hop"])
        self.assertFalse(r["via_gateway"])
        r = probe.route("203.0.113.5", api=FakeApi(None))
        self.assertIsNone(r["next_hop"])
        self.assertFalse(r["via_gateway"])

    def test_error(self):
        with self.assertRaises(UserError):
            probe.route("203.0.113.5", api=FakeApi(err=1231))

    def test_bad_target(self):
        for bad in ("2001:db8::1", "example.test", None, 5):
            with self.subTest(bad=bad), self.assertRaises(UserError):
                probe.route(bad, api=FakeApi("192.0.2.1"))

    def test_no_alias_function(self):
        class NoAlias(FakeApi):
            def __getattribute__(self, name):
                if name == "ConvertInterfaceLuidToAlias":
                    raise AttributeError(name)
                return super().__getattribute__(name)
        r = probe.route("203.0.113.5", api=NoAlias("192.0.2.1"))
        self.assertIsNone(r["alias"])
        self.assertEqual(r["next_hop"], "192.0.2.1")


# Модули пакета, которые шлют пакеты. Всё, что выходит за локальные подсети, — только через lanmap.probe.
NET_MODULES = {
    "lanmap/collectors/discovery.py": "ARP/SSDP/mDNS/WS-Discovery в своей подсети и link-local multicast",
    "lanmap/collectors/live.py": "ICMP только в своей подсети (Prober.in_scope)",
    "lanmap/collectors/onvif.py": "камера: адрес сверен по ARP, только своя подсеть",
    "lanmap/collectors/protocols.py": "опросы протоколов у адресов из ScanContext (url_in_scope, свои подсети)",
    "lanmap/collectors/tcp.py": "сканирование портов узлов своих подсетей",
    "lanmap/instance.py": "второй запуск: GET /api/ping только на 127.0.0.1, без прокси",
    "lanmap/internet.py": "присмотр за интернетом: ICMP и ARP до шлюза своей подсети (in_scope); якоря — probe.icmp",
    "lanmap/launch.py":"Wake-on-LAN широковещательно в своей подсети; проверенный IPv4 из неё",
    "lanmap/linktest.py": "тест связи: ops.link_target пускает только свою подсеть",
    "lanmap/monitor.py": "присмотр: Prober, только своя подсеть",
    "lanmap/oui.py": "скачивание базы производителей по кнопке владельца — не перебор адресов",
    "lanmap/recheck.py": "перепроверка находки через ScanContext (свои подсети)",
    "lanmap/routers/keenetic.py": "только шлюз сети, без переходов по редиректам",
    "lanmap/server.py": "живой опрос «Найти устройство»: Prober, своя подсеть",
    "lanmap/probe.py": "единственный модуль, которому можно выходить за подсеть — через GUARD",
}

NET_PATTERNS = [re.compile(p) for p in (
    r"IcmpSendEcho", r"socket\.socket\(", r"create_connection", r"urlopen", r"build_opener", r"\.sendto\(",
    r"open_connection", r"SendARP", r"getaddrinfo",
    r"live\.icmp_rtt", r"live\.icmp_echo", r"live\.Prober\(", r"icmp_echo\(", r"icmp_rtt\(",
)]


def scan_net_modules() -> set:
    found = set()
    for path in PKG.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(p.search(text) for p in NET_PATTERNS):
            found.add(path.relative_to(PKG.parent).as_posix())
    return found


class NetworkGuardTest(unittest.TestCase):
    def test_only_known_modules_send_packets(self):
        found = scan_net_modules()
        new = sorted(found - set(NET_MODULES))
        gone = sorted(set(NET_MODULES) - found)
        self.assertFalse(
            new, f"Модуль шлёт пакеты, а его нет в NET_MODULES: {new}. Добавь его с причиной (только своя подсеть), "
                 f"а если он выходит за подсеть — пусть идёт через lanmap.probe (Р1).")
        self.assertFalse(gone, f"В NET_MODULES есть модули, которые больше не шлют пакеты: {gone}. Убери их.")
        self.assertEqual(found, set(NET_MODULES))
        for mod, why in NET_MODULES.items():
            self.assertTrue(why.strip(), mod)


if __name__ == "__main__":
    unittest.main()
