"""Сетевые инструменты про этот ПК: dns, mydns, adapters, proxy, conns/listen, time. Без сети и без таблиц Windows.

Пакеты — подменные сокеты (probe.udp_exchange с sock_factory), системные чтения — подмена функций модулей.
Адреса только RFC 5737 (и 0.0.0.0 / 127.0.0.1 как «служебные»)."""
import ctypes
import json
import socket
import struct
import sys
import unittest
from unittest import mock

from lanmap import nettools, probe
from lanmap.collectors import dnswire
from lanmap.nettools import adapters, clock, dns, mydns, pcfmt, proxy, settings, sockets
from lanmap.util import UserError

PUBLIC_A = "203.0.113.5"
PC_DNS = "192.0.2.53"
ROUTER = "192.0.2.1"
PUB_DNS = "203.0.113.53"


def make_ctx():
    t = [1000.0]

    def sleep(s):
        t[0] += s
    guard = probe.Guard(clock=lambda: t[0])
    return nettools.Context(clock=lambda: t[0], sleep=sleep, guard=guard), t


def sock_class(responder):
    """Подменный UDP-сокет: responder(ip, port, payload) → байты ответа или None (тишина)."""
    class FakeSock:
        sent = []

        def __init__(self, *a, **k):
            self._reply, self._addr = None, None

        def settimeout(self, t):
            pass

        def sendto(self, data, addr):
            FakeSock.sent.append((addr, data))
            self._addr = addr
            self._reply = responder(addr[0], addr[1], data)

        def recvfrom(self, n):
            if self._reply is None:
                raise socket.timeout()
            reply, self._reply = self._reply, None
            return reply, self._addr

        def close(self):
            pass
    return FakeSock


def with_sockets(responder):
    real = probe.udp_exchange
    fake = sock_class(responder)
    return mock.patch.object(probe, "udp_exchange", lambda *a, **k: real(*a, sock_factory=fake, **k)), fake


# --- DNS-пакеты ---------------------------------------------------------------------------------

def dns_reply(query: bytes, rcode=0, answers=(), extra=()):
    """answers/extra — [(тип, rdata)]; имя в записи — сжатая ссылка на вопрос."""
    header = query[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(answers), 0, len(extra))
    body = query[12:]
    for section in (answers, extra):
        for rtype, rdata in section:
            body += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return header + body


def a_rec(ip):
    return dnswire.TYPE_A, socket.inet_aton(ip)


def qtype_of(query: bytes) -> int:
    return struct.unpack("!H", query[-4:-2])[0]


class Server:
    """Поведение DNS-серверов по адресам: ответы по типам, rcode, тишина."""

    def __init__(self):
        self.a = {}           # ip → [адреса A]
        self.rcode = {}       # ip → rcode
        self.silent = set()
        self.other = {}       # (ip, тип) → [(тип, rdata)]

    def __call__(self, ip, port, payload):
        if ip in self.silent:
            return None
        qt = qtype_of(payload)
        if (ip, qt) in self.other:
            return dns_reply(payload, 0, self.other[(ip, qt)])
        if qt == dnswire.TYPE_A and ip in self.a:
            return dns_reply(payload, self.rcode.get(ip, 0), [a_rec(x) for x in self.a[ip]])
        return dns_reply(payload, self.rcode.get(ip, 0), [])


def run_dns(server, target="example.test", opts=None, dns_ips=(PC_DNS,), gateway=ROUTER, public=(PUB_DNS,),
            system=None):
    ctx, _ = make_ctx()
    system = system or {"ok": False, "answers": []}
    rows = [{"if_index": 7, "name": "Ethernet", "dns": list(dns_ips)}]
    patcher, fake = with_sockets(server)
    with patcher, \
            mock.patch.object(settings, "load", return_value={"public_dns": list(public), "time_server": "x",
                                                              "time_source": "default"}), \
            mock.patch.object(adapters, "default_route", return_value={"if_index": 7, "next_hop": gateway}), \
            mock.patch.object(adapters, "collect", return_value=rows),             mock.patch.object(dns, "system_lookup", return_value=system):
        return nettools.run("dns", target, opts, ctx), fake


def all_servers(addrs=(PUBLIC_A,)):
    s = Server()
    for ip in (PC_DNS, ROUTER, PUB_DNS):
        s.a[ip] = list(addrs)
    return s


class DnsWireTest(unittest.TestCase):
    def test_parse_answer_types(self):
        q = dnswire.build_query("example.test", dnswire.TYPE_MX, qid=7, rd=True)
        mx = struct.pack("!H", 10) + dnswire.encode_name("mail.example.test")
        soa = (dnswire.encode_name("ns1.example.test") + dnswire.encode_name("admin.example.test") +
               struct.pack("!5I", 2024, 3600, 600, 86400, 300))
        ns = dnswire.encode_name("ns1.example.test")
        txt = bytes([5]) + b"v=spf" + bytes([4]) + b"1 -a"
        extra = [a_rec("192.0.2.9")]
        data = dns_reply(q, 0, [(dnswire.TYPE_MX, mx), (dnswire.TYPE_SOA, soa), (dnswire.TYPE_NS, ns),
                                (dnswire.TYPE_TXT, txt)], extra)
        got = dnswire.parse_answer(data)
        self.assertEqual(got["rcode"], 0)
        self.assertEqual(got["id"], 7)
        by_type = {a["type"]: a["value"] for a in got["answers"]}
        self.assertEqual(by_type[dnswire.TYPE_MX], {"pref": 10, "host": "mail.example.test"})
        self.assertEqual(by_type[dnswire.TYPE_SOA]["serial"], 2024)
        self.assertEqual(by_type[dnswire.TYPE_SOA]["mname"], "ns1.example.test")
        self.assertEqual(by_type[dnswire.TYPE_NS], "ns1.example.test")
        self.assertEqual(by_type[dnswire.TYPE_TXT], "v=spf1 -a")
        self.assertEqual(len(got["answers"]), 4)        # additional не берётся
        old = {r["type"] for r in dnswire.parse_records(data)}
        self.assertEqual(old, {dnswire.TYPE_TXT, dnswire.TYPE_A})   # старый разбор не тронут: MX/NS/SOA пропускает

    def test_rcode_and_truncated(self):
        q = dnswire.build_query("example.test", 1, qid=1, rd=True)
        self.assertEqual(dnswire.parse_answer(dns_reply(q, 3))["rcode"], 3)
        cut = dns_reply(q, 0, [a_rec(PUBLIC_A)])[:-2]
        self.assertTrue(dnswire.parse_answer(cut)["truncated"])
        with self.assertRaises(ValueError):
            dnswire.parse_answer(b"\0\1")


class DnsTest(unittest.TestCase):
    def test_all_agree(self):
        res, fake = run_dns(all_servers())
        self.assertEqual(res["level"], "ok")
        self.assertIn("одинаково", res["verdict"])
        self.assertIn(PUBLIC_A, res["verdict"])
        labels = {r["source"] for r in res["rows"]}
        self.assertEqual(labels, {"этот ПК", "роутер", "публичный"})
        self.assertTrue(all(r["server"] for r in res["rows"]))
        self.assertTrue(all(addr[1] == 53 for addr, _ in fake.sent))

    def test_merged_sources(self):
        res, _ = run_dns(all_servers(), dns_ips=(ROUTER,))
        labels = {r["source"] for r in res["rows"]}
        self.assertEqual(labels, {"этот ПК и роутер", "публичный"})

    def test_spoof_unspecified(self):
        s = all_servers()
        s.a[ROUTER] = ["0.0.0.0"]
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "bad")
        self.assertIn("подмену или блокировку", res["verdict"])
        self.assertIn("роутера", res["verdict"])

    def test_spoof_loopback(self):
        s = all_servers()
        s.a[PC_DNS] = ["127.0.0.1"]
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "bad")
        self.assertIn("этого ПК", res["verdict"])

    def test_different_public_sets_warn(self):
        s = all_servers()
        s.a[ROUTER] = ["198.51.100.7"]
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "warn")
        self.assertIn("CDN", res["verdict"])

    def test_overlapping_sets_ok(self):
        s = all_servers()
        s.a[ROUTER] = [PUBLIC_A, "198.51.100.7"]
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "ok")

    def test_nxdomain_at_one(self):
        s = all_servers()
        s.a[ROUTER] = []
        s.rcode[ROUTER] = 3
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "bad")
        self.assertIn("имени нет", res["verdict"])
        self.assertIn("NXDOMAIN", {r["rcode"] for r in res["rows"]})

    def test_nxdomain_everywhere_is_warn(self):
        s = Server()
        for ip in (PC_DNS, ROUTER, PUB_DNS):
            s.rcode[ip] = 3
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "warn")

    def test_router_silent(self):
        s = all_servers()
        s.silent.add(ROUTER)
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "warn")
        self.assertEqual(res["verdict"], "DNS роутера не отвечает")
        self.assertIn("нет ответа", {r["rcode"] for r in res["rows"]})

    def test_all_silent(self):
        s = Server()
        s.silent.update((PC_DNS, ROUTER, PUB_DNS))
        res, _ = run_dns(s)
        self.assertEqual(res["level"], "bad")

    def test_all_silent_but_windows_resolves(self):
        """Прямые запросы режет антивирус или провайдер, а служба DNS Windows работает — так и говорим."""
        s = Server()
        s.silent.update((PC_DNS, ROUTER, PUB_DNS))
        res, _ = run_dns(s, system={"ok": True, "answers": [PUBLIC_A]})
        self.assertEqual(res["level"], "warn")
        self.assertIn("антивирус", res["verdict"])
        self.assertIn(PUBLIC_A, res["verdict"])
        self.assertEqual(res["rows"][-1]["source"], "система Windows")

    def test_system_lookup(self):
        with mock.patch.object(probe, "resolve", return_value=[PUBLIC_A]):
            self.assertEqual(dns.system_lookup("example.test", False), {"ok": True, "answers": [PUBLIC_A]})
        with mock.patch.object(probe, "resolve", side_effect=UserError("Имя не найдено")):
            self.assertFalse(dns.system_lookup("example.test", False)["ok"])
        with mock.patch.object(probe, "reverse", return_value="host.example.test") as rev:
            got = dns.system_lookup(dnswire.ptr_name(PUBLIC_A), True)
        rev.assert_called_once_with(PUBLIC_A, 3.0)
        self.assertEqual(got["answers"], ["host.example.test"])

    def test_mx_and_soa(self):
        s = all_servers()
        mx = struct.pack("!H", 10) + dnswire.encode_name("mail.example.test")
        soa = (dnswire.encode_name("ns1.example.test") + dnswire.encode_name("admin.example.test") +
               struct.pack("!5I", 2024, 3600, 600, 86400, 300))
        for ip in (PC_DNS, ROUTER, PUB_DNS):
            s.other[(ip, dnswire.TYPE_MX)] = [(dnswire.TYPE_MX, mx)]
            s.other[(ip, dnswire.TYPE_SOA)] = [(dnswire.TYPE_SOA, soa)]
        res, _ = run_dns(s, opts={"type": "mx"})
        self.assertEqual(res["level"], "ok")
        self.assertIn("10 mail.example.test", res["rows"][0]["answers"])
        res, _ = run_dns(s, opts={"type": "Soa"})
        self.assertIn("ns1.example.test", res["rows"][0]["answers"][0])
        self.assertEqual({r["type"] for r in res["rows"]}, {"SOA"})

    def test_ptr_for_ip(self):
        s = all_servers()
        name = dnswire.encode_name("host.example.test")
        for ip in (PC_DNS, ROUTER, PUB_DNS):
            s.other[(ip, dnswire.TYPE_PTR)] = [(dnswire.TYPE_PTR, name)]
        res, fake = run_dns(s, target=PUBLIC_A)
        self.assertEqual(res["level"], "ok")
        self.assertEqual({r["type"] for r in res["rows"]}, {"PTR"})
        self.assertIn(b"in-addr", fake.sent[0][1])
        self.assertIn("host.example.test", res["verdict"])

    def test_all_types_and_bad_type(self):
        res, _ = run_dns(all_servers(), opts={"type": "all"})
        self.assertEqual({r["type"] for r in res["rows"]}, set(dns.ALL_TYPES))
        with self.assertRaises(UserError):
            run_dns(all_servers(), opts={"type": "ANY"})
        with self.assertRaises(UserError):
            run_dns(all_servers(), target=PUBLIC_A, opts={"type": "A"})

    def test_one_query_per_second_per_address(self):
        res, fake = run_dns(all_servers(), opts={"type": "all"})
        per_ip = {}
        for addr, _ in fake.sent:
            per_ip[addr[0]] = per_ip.get(addr[0], 0) + 1
        self.assertTrue(all(n == len(dns.ALL_TYPES) for n in per_ip.values()))
        self.assertGreaterEqual(res["seconds"], len(dns.ALL_TYPES) - 1)

    def test_foreign_reply_ignored(self):
        """Ответ с чужим номером запроса не принимается."""
        def server(ip, port, payload):
            reply = dns_reply(payload, 0, [a_rec(PUBLIC_A)])
            return bytes([reply[0] ^ 0xFF]) + reply[1:]
        res, _ = run_dns(server)
        self.assertEqual(res["level"], "bad")


class PcfmtTest(unittest.TestCase):
    def test_service_addresses(self):
        for ip in ("0.0.0.0", "127.0.0.1", "100.64.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1"):
            self.assertTrue(pcfmt.is_service(ip), ip)
        for ip in (PUBLIC_A, "198.51.100.7", "2001:db8::1"):
            self.assertFalse(pcfmt.is_service(ip), ip)

    def test_plural_and_seconds(self):
        self.assertEqual(pcfmt.count(1, "адаптер", "адаптера", "адаптеров"), "1 адаптер")
        self.assertEqual(pcfmt.count(3, "адаптер", "адаптера", "адаптеров"), "3 адаптера")
        self.assertEqual(pcfmt.count(11, "адаптер", "адаптера", "адаптеров"), "11 адаптеров")
        self.assertEqual(pcfmt.seconds_text(0.3), "0,3 с")
        self.assertEqual(pcfmt.seconds_text(300), "5 мин")


# --- hosts / mydns ---------------------------------------------------------------------------

ADAPTER_ROWS = [
    {"name": "Ethernet", "up": True, "dns": [ROUTER, "2001:db8::53"], "dns_suffix": "lan.example.test"},
    {"name": "Wi-Fi", "up": False, "dns": [], "dns_suffix": None},
]


def run_mydns(hosts_text):
    ctx, _ = make_ctx()
    return mydns.run(None, {}, ctx, rows=ADAPTER_ROWS, hosts_reader=lambda: hosts_text)


class MyDnsTest(unittest.TestCase):
    def test_clean(self):
        res = run_mydns("# пример\n127.0.0.1 localhost\n::1 localhost  # петля\n")
        self.assertEqual(res["level"], "ok")
        self.assertIn(ROUTER, res["verdict"])
        self.assertIn("hosts чистый", res["verdict"])

    def test_some_entries(self):
        res = run_mydns("192.0.2.77 nas.example.test\n")
        self.assertEqual(res["level"], "ok")
        self.assertIn("1 запись", res["verdict"])

    def test_block(self):
        res = run_mydns("0.0.0.0 vk.com\n127.0.0.1 ads.example.test\n")
        self.assertEqual(res["level"], "warn")
        self.assertIn("hosts блокирует vk.com", res["verdict"])

    def test_redirect_popular(self):
        res = run_mydns("203.0.113.9 www.google.com\n0.0.0.0 ads.example.test\n")
        self.assertEqual(res["level"], "bad")
        self.assertIn("www.google.com", res["verdict"])
        self.assertIn("так делают вирусы", res["verdict"])

    def test_not_popular_lookalike(self):
        res = run_mydns("203.0.113.9 notgoogle.com\n")
        self.assertEqual(res["level"], "ok")

    def test_parse_hosts(self):
        got = mydns.parse_hosts("# c\n\nbad line\n192.0.2.1 a.test B.test # x\nzzz host.test\n")
        self.assertEqual(got, [{"ip": "192.0.2.1", "names": ["a.test", "b.test"]}])

    def test_rows(self):
        res = run_mydns("192.0.2.77 nas.example.test\n")
        kinds = [r["kind"] for r in res["rows"]]
        self.assertEqual(kinds.count("adapter"), 1)
        self.assertEqual(kinds.count("hosts"), 1)
        self.assertTrue(nettools.text(res))


# --- adapters --------------------------------------------------------------------------------

def raw_adapter(**kw):
    base = {"if_index": 7, "guid": "{AAAA}", "name": "Ethernet", "description": "Контроллер", "if_type": 6,
            "up": True, "mac": bytes([0, 0, 0x5E, 0, 0x53, 1]), "mtu": 1500, "speed_bps": 1_000_000_000,
            "dns_suffix": None, "dhcp_flag": True, "unicast": [("192.0.2.10", 24), ("fe80::1", 64), ("2001:db8::10", 64)],
            "gateways": [ROUTER], "dns": [ROUTER, "fec0:0:0:ffff::1"], "dhcp_server": ROUTER}
    base.update(kw)
    return base


class AdaptersTest(unittest.TestCase):
    def run_tool(self, raw, route=None, leases=None):
        ctx, _ = make_ctx()
        route = {"if_index": 7, "next_hop": ROUTER} if route is None else route
        with mock.patch.object(adapters, "read_adapters", return_value=raw), \
                mock.patch.object(adapters, "read_leases", return_value=leases or {}), \
                mock.patch.object(adapters, "default_route", return_value=route), \
                mock.patch.object(settings, "load", return_value={"public_dns": [PUB_DNS]}):
            return nettools.run("adapters", None, {}, ctx)

    def test_build_row(self):
        raw = [raw_adapter(), raw_adapter(if_index=1, if_type=24, name="Loopback", unicast=[("127.0.0.1", 8)]),
               raw_adapter(if_index=9, name="Wi-Fi", if_type=71, up=False, unicast=[], gateways=[], dns=[])]
        lease = {"{AAAA}": {"dhcp": True, "obtained": 1_700_000_000, "expires": 1_700_086_400}}
        rows = adapters.build(raw, lease)
        self.assertEqual([r["name"] for r in rows], ["Ethernet", "Wi-Fi"])      # петли нет, включённые первыми
        r = rows[0]
        self.assertEqual(r["type"], "Ethernet")
        self.assertEqual(rows[1]["type"], "Wi-Fi")
        self.assertEqual(r["mac"], "00:00:5E:00:53:01")
        self.assertEqual(r["ipv4"], ["192.0.2.10/24"])
        self.assertEqual(r["ipv6"], ["2001:db8::10/64"])                        # fe80 скрыт
        self.assertEqual(r["dns"], [ROUTER])                                     # заглушка fec0 скрыта
        self.assertEqual(r["speed"], 1000)
        self.assertTrue(r["dhcp"]["enabled"])
        self.assertEqual(r["dhcp"]["server"], ROUTER)
        self.assertRegex(r["dhcp"]["lease_until"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")
        self.assertEqual(adapters.build(raw[:1], link_local=True)[0]["ipv6"][0][:4], "fe80")

    def test_ok(self):
        res = self.run_tool([raw_adapter(), raw_adapter(if_index=9, name="Wi-Fi", up=False)])
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "1 адаптер в сети, основной — Ethernet")
        self.assertTrue(res["rows"][0]["primary"])
        self.assertTrue(any("MAC: 00:00:5E:00:53:01" in line for line in nettools.text(res)))

    def test_apipa(self):
        res = self.run_tool([raw_adapter(unicast=[("169.254.12.1", 16)], gateways=[])])
        self.assertEqual(res["level"], "warn")
        self.assertIn("не получен от роутера (DHCP)", res["verdict"])

    def test_no_gateway(self):
        res = self.run_tool([raw_adapter(gateways=[])])
        self.assertEqual(res["level"], "warn")
        self.assertIn("интернета не будет", res["verdict"])

    def test_read_failure_is_user_error(self):
        ctx, _ = make_ctx()
        with mock.patch.object(adapters, "read_adapters", side_effect=OSError("код 5")):
            with self.assertRaises(UserError):
                nettools.run("adapters", None, {}, ctx)

    @unittest.skipUnless(sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8, "размеры структур Windows x64")
    def test_struct_sizes(self):
        self.assertEqual(ctypes.sizeof(adapters._Unicast), 64)         # IP_ADAPTER_UNICAST_ADDRESS_LH
        self.assertEqual(ctypes.sizeof(adapters._AdapterInfo), 704)    # IP_ADAPTER_INFO
        self.assertEqual(adapters._Adapter.Dhcpv4Server.offset, adapters._Adapter.Luid.offset + 8)


# --- proxy -----------------------------------------------------------------------------------

class ProxyTest(unittest.TestCase):
    def run_tool(self, reg=None, winhttp=None, env=None):
        ctx, _ = make_ctx()
        info = proxy.collect(reg=reg or {}, winhttp=winhttp or {}, env=env or {})
        return proxy.run(None, {}, ctx, info=info)

    def test_empty(self):
        res = self.run_tool({"ProxyEnable": 0, "ProxyServer": "", "AutoDetect": 1},
                            {"access_type": 1, "proxy": None, "bypass": None})
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "Прокси не включён")
        self.assertEqual(res["rows"], [])

    def test_user_proxy_strips_login(self):
        res = self.run_tool({"ProxyEnable": 1, "ProxyServer": "http://admin:s3cret@proxy.example.test:3128"})
        self.assertEqual(res["level"], "warn")
        self.assertIn("proxy.example.test:3128", res["verdict"])
        dump = json.dumps(res, ensure_ascii=False)
        for secret in ("s3cret", "admin"):
            self.assertNotIn(secret, dump)

    def test_per_protocol_and_bare_creds(self):
        text = proxy.strip_creds("http=u1:p1@a.example.test:80;https=u2:p@ss@b.example.test:443")
        self.assertEqual(text, "http=a.example.test:80;https=b.example.test:443")
        self.assertEqual(proxy.strip_creds("user:pw@h.example.test:8080"), "h.example.test:8080")

    def test_disabled_proxy_not_reported(self):
        res = self.run_tool({"ProxyEnable": 0, "ProxyServer": "proxy.example.test:3128"})
        self.assertEqual(res["level"], "ok")

    def test_pac_winhttp_env(self):
        res = self.run_tool({"AutoConfigURL": "http://u:p@pac.example.test/proxy.pac"},
                            {"access_type": 3, "proxy": "w:x@sys.example.test:8080", "bypass": "<local>"},
                            {"HTTPS_PROXY": "http://e:f@env.example.test:3128", "NO_PROXY": "localhost"})
        self.assertEqual(res["level"], "warn")
        self.assertEqual({r["kind"] for r in res["rows"]}, {"скрипт PAC", "прокси WinHTTP", "HTTPS_PROXY"})
        self.assertIn("и ещё 2", res["verdict"])
        dump = json.dumps(res, ensure_ascii=False)
        for secret in ("u:p@", "w:x", "e:f", ":p@"):
            self.assertNotIn(secret, dump)

    def test_env_names_any_case(self):
        self.assertEqual(proxy.read_env({"http_proxy": "h.example.test:80", "PATH": "x", "all_proxy": " "}),
                         {"HTTP_PROXY": "h.example.test:80"})


# --- conns / listen --------------------------------------------------------------------------

def pack_tcp4(rows):
    out = struct.pack("<I", len(rows))
    for state, la, lp, ra, rp, pid in rows:
        out += struct.pack("<6I", state, int.from_bytes(socket.inet_aton(la), "little"), socket.htons(lp),
                           int.from_bytes(socket.inet_aton(ra), "little"), socket.htons(rp), pid)
    return out


def pack_udp4(rows):
    out = struct.pack("<I", len(rows))
    for la, lp, pid in rows:
        out += struct.pack("<3I", int.from_bytes(socket.inet_aton(la), "little"), socket.htons(lp), pid)
    return out


def pack_tcp6(rows):
    out = struct.pack("<I", len(rows))
    for state, la, lp, ra, rp, pid in rows:
        out += (socket.inet_pton(socket.AF_INET6, la) + struct.pack("<2I", 0, socket.htons(lp)) +
                socket.inet_pton(socket.AF_INET6, ra) + struct.pack("<4I", 0, socket.htons(rp), state, pid))
    return out


def conn(program, remote, port=443, state=5, pid=100, local="192.0.2.10", lport=50000):
    return {"state": state, "local_ip": local, "local_port": lport, "remote_ip": remote, "remote_port": port,
            "pid": pid, "program": program}


def listen_e(program, port, ip="0.0.0.0", pid=200):
    return {"local_ip": ip, "local_port": port, "pid": pid, "program": program}


class SocketsTest(unittest.TestCase):
    def test_parse_tables(self):
        tcp = sockets.parse_tcp4(pack_tcp4([(5, "192.0.2.10", 50001, PUBLIC_A, 443, 100), (2, "0.0.0.0", 445, "0.0.0.0", 0, 4)]))
        self.assertEqual(tcp[0], {"state": 5, "local_ip": "192.0.2.10", "local_port": 50001, "remote_ip": PUBLIC_A,
                                  "remote_port": 443, "pid": 100})
        self.assertEqual(tcp[1]["local_port"], 445)
        udp = sockets.parse_udp4(pack_udp4([("0.0.0.0", 5353, 300)]))
        self.assertEqual(udp, [{"local_ip": "0.0.0.0", "local_port": 5353, "pid": 300}])
        t6 = sockets.parse_tcp6(pack_tcp6([(5, "fd00::1", 50002, "2001:db8::5", 443, 100)]))
        self.assertEqual((t6[0]["remote_ip"], t6[0]["remote_port"], t6[0]["state"], t6[0]["pid"]),
                         ("2001:db8::5", 443, 5, 100))
        self.assertEqual(sockets.parse_tcp4(b""), [])

    def test_collect_names(self):
        tables = {"tcp4": pack_tcp4([(5, "192.0.2.10", 50001, PUBLIC_A, 443, 100)]), "tcp6": struct.pack("<I", 0),
                  "udp4": pack_udp4([("0.0.0.0", 5353, 4)]), "udp6": struct.pack("<I", 0)}
        with mock.patch.object(sockets, "read_tables", return_value=tables):
            data = sockets.collect(namer=lambda pid: {100: "browser.exe", 4: "System"}[pid])
        self.assertEqual(data["tcp"][0]["program"], "browser.exe")
        self.assertEqual(data["udp"][0]["program"], "System")
        self.assertEqual(sockets.process_name(0), "System Idle")

    def run_conns(self, data, opts=None):
        ctx, _ = make_ctx()
        with mock.patch.object(sockets, "collect", return_value=data):
            return nettools.run("conns", None, opts, ctx)

    DATA = {"tcp": [
        conn("browser.exe", PUBLIC_A), conn("browser.exe", "198.51.100.8", 80), conn("sync.exe", "fd00::5", 445, pid=101),
        conn("local.exe", "127.0.0.1", 9000, pid=102, local="127.0.0.1"), conn("srv.exe", "0.0.0.0", 0, state=2, pid=103),
        conn("idle", "203.0.113.77", 443, state=11, pid=0)], "udp": []}

    def test_conns(self):
        res = self.run_conns(self.DATA)
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "3 соединения у 2 программ, в интернет — 2")
        self.assertEqual({r["scope"] for r in res["rows"]}, {"интернет", "локальная сеть"})
        self.assertEqual(res["summary"]["top"][0], {"program": "browser.exe", "connections": 2})
        self.assertTrue(any("browser.exe: 2" in line for line in nettools.text(res)))

    def test_conns_internet_only(self):
        res = self.run_conns(self.DATA, {"internet": True})
        self.assertEqual({r["program"] for r in res["rows"]}, {"browser.exe"})
        self.assertEqual(res["verdict"], "2 соединения у 1 программы, в интернет — 2")
        with self.assertRaises(UserError):
            self.run_conns(self.DATA, {"internet": "yes"})

    def run_listen(self, data, profile):
        ctx, _ = make_ctx()
        with mock.patch.object(sockets, "collect", return_value=data), \
                mock.patch.object(sockets, "network_profile", return_value=profile):
            return nettools.run("listen", None, {}, ctx)

    LISTEN = {"tcp": [conn("system", "0.0.0.0", 0, state=2, pid=4, local="0.0.0.0", lport=445),
                      conn("app.exe", "0.0.0.0", 0, state=2, pid=5, local="127.0.0.1", lport=8000),
                      conn("web.exe", "0.0.0.0", 0, state=2, pid=6, local="192.0.2.10", lport=8080),
                      conn("web.exe", "0.0.0.0", 0, state=5, pid=6, local="192.0.2.10", lport=50000)],
              "udp": [listen_e("mdns.exe", 5353), listen_e("mdns.exe", 5353, "::"), listen_e("loop.exe", 9999, "127.0.0.1")]}

    def test_listen_public_profile_445(self):
        res = self.run_listen(self.LISTEN, [{"name": "Wi-Fi", "category": "общедоступная"}])
        self.assertEqual(res["level"], "warn")
        self.assertIn("общедоступная", res["verdict"])
        self.assertIn("445", res["verdict"])
        ports = {(r["proto"], r["port"]) for r in res["rows"]}
        self.assertEqual(ports, {("TCP", 445), ("TCP", 8080), ("UDP", 5353)})   # петля скрыта, v4/v6 склеены
        self.assertEqual(len([r for r in res["rows"] if r["port"] == 5353]), 1)

    def test_listen_private_profile_ok(self):
        res = self.run_listen(self.LISTEN, [{"name": "Ethernet", "category": "частная"}])
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "ПК слушает 3 порта для сети")

    def test_listen_unknown_profile(self):
        res = self.run_listen(self.LISTEN, None)
        self.assertEqual(res["level"], "ok")
        self.assertTrue(any("не удалось узнать" in line for line in nettools.text(res)))

    def test_network_profile_parsing(self):
        out = sockets.network_profile(lambda script: json.dumps([{"InterfaceAlias": "A", "NetworkCategory": 0},
                                                                 {"InterfaceAlias": "B", "NetworkCategory": "Private"}]))
        self.assertEqual([p["category"] for p in out], ["общедоступная", "частная"])
        self.assertEqual(sockets.network_profile(lambda s: json.dumps({"InterfaceAlias": "A", "NetworkCategory": 1}))[0]["category"],
                         "частная")
        self.assertIsNone(sockets.network_profile(lambda s: (_ for _ in ()).throw(OSError("нет PowerShell"))))
        self.assertIsNone(sockets.network_profile(lambda s: "не json"))


# --- time ------------------------------------------------------------------------------------

NOW = 1_800_000_000.0


def ntp_server(offset, stratum=2, silent=False, leap=0):
    def respond(ip, port, payload):
        if silent:
            return None
        server_time = clock.to_ntp(NOW + offset)
        return bytes([(leap << 6) | (4 << 3) | 4, stratum]) + bytes(22) + payload[40:48] + server_time + server_time
    return respond


class ClockTest(unittest.TestCase):
    def run_tool(self, responder, target=None):
        ctx, _ = make_ctx()
        patcher, fake = with_sockets(responder)
        with patcher, mock.patch.object(settings, "load", return_value={
                "public_dns": [PUB_DNS], "time_server": "time.example.test", "time_source": "windows"}), \
                mock.patch.object(nettools, "resolve_v4", return_value=("203.0.113.123", "time.example.test")):
            return clock.run(target, {}, ctx, now=lambda: NOW), fake

    def test_exact(self):
        res, fake = self.run_tool(ntp_server(0.3))
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "Часы точные: расхождение 0,3 с")
        self.assertAlmostEqual(res["summary"]["offset_s"], 0.3, places=2)
        self.assertEqual(res["summary"]["server"], "time.example.test")
        self.assertEqual(res["summary"]["source"], "windows")
        self.assertEqual(res["summary"]["stratum"], 2)
        self.assertEqual(len(fake.sent[0][1]), 48)
        self.assertEqual(fake.sent[0][1][0], 0x23)

    def test_behind_bad(self):
        res, _ = self.run_tool(ntp_server(300))
        self.assertEqual(res["level"], "bad")
        self.assertIn("отстают на 5 мин", res["verdict"])
        self.assertIn("Установить время автоматически", res["verdict"])
        self.assertGreater(res["summary"]["offset_s"], 299)

    def test_ahead_bad_and_small_warn(self):
        res, _ = self.run_tool(ntp_server(-7200))
        self.assertEqual(res["level"], "bad")
        self.assertIn("спешат на 2 ч", res["verdict"])
        res, _ = self.run_tool(ntp_server(-12))
        self.assertEqual(res["level"], "warn")

    def test_silent(self):
        res, fake = self.run_tool(ntp_server(0, silent=True))
        self.assertEqual(res["level"], "warn")
        self.assertIn("не ответил", res["verdict"])
        self.assertEqual(len(fake.sent), clock.ATTEMPTS)

    def test_kod_and_unsynced(self):
        res, _ = self.run_tool(ntp_server(0, stratum=0))
        self.assertEqual(res["level"], "warn")
        self.assertIn("KoD", res["verdict"])
        res, _ = self.run_tool(ntp_server(0, leap=3))
        self.assertEqual(res["level"], "warn")

    def test_target_wins(self):
        res, _ = self.run_tool(ntp_server(0), target="ntp.example.test")
        self.assertEqual(res["summary"]["server"], "ntp.example.test")
        self.assertEqual(res["summary"]["source"], "target")

    def test_foreign_reply_ignored(self):
        def server(ip, port, payload):
            reply = ntp_server(0)(ip, port, payload)
            return reply[:24] + bytes(8) + reply[32:]      # Originate не наш
        res, _ = self.run_tool(server)
        self.assertEqual(res["level"], "warn")
        self.assertIn("не ответил", res["verdict"])


class RegistryTest(unittest.TestCase):
    def test_tools_registered(self):
        for name in ("dns", "mydns", "adapters", "proxy", "conns", "listen", "time"):
            self.assertTrue(hasattr(nettools.module(name), "run"), name)


if __name__ == "__main__":
    unittest.main()
