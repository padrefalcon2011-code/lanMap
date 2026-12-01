"""Тесты VPN на этом ПК (lanmap/collectors/vpn_local.py). Только выдуманные данные: адреса RFC 5737, ключи — base64 от слов."""
import base64
import ctypes
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from lanmap.collectors import vpn_local as v

RULES = v.load_rules()
KEY1 = base64.b64encode(b"test-key-1").decode()
KEY2 = base64.b64encode(b"test-key-2").decode()
NOW = 1_000_000.0


def ad(idx, alias, desc, if_type=6, up=True, ipv4=True, ipv6=False, guid=None):
    return {"if_index": idx, "luid": 1000 + idx, "guid": guid or "{00000000-0000-0000-0000-%012d}" % idx,
            "alias": alias, "description": desc, "if_type": if_type, "up": up, "ipv4": ipv4, "ipv6": ipv6}


def svc(tunnel, running=True, kind="wireguard"):
    return {"name": f"WireGuardTunnel${tunnel}", "tunnel": tunnel, "kind": kind, "running": running}


def merge(adapters=(), services=(), entries=(), conns=(), pbk=None, wg=None, cnt=None, route_if=None):
    return v.merge(list(adapters), list(services), list(entries), list(conns), pbk or {}, wg or {},
                   cnt or (lambda i: None), route_if, RULES)


def ids(tunnels):
    return [t["id"] for t in tunnels]


class ClassifyTest(unittest.TestCase):
    def kind(self, desc, if_type=6, alias="Ethernet 9"):
        return v.classify(ad(1, alias, desc, if_type), RULES)

    def test_known(self):
        for desc, kind in (("TAP-Windows Adapter V9 for OpenVPN Connect", "openvpn"),
                           ("TAP-Windows Adapter V9 #3", "openvpn"), ("OpenVPN Data Channel Offload", "openvpn"),
                           ("WireGuard Tunnel", "wireguard"), ("Wintun Userspace Tunnel", "wintun"),
                           ("Tailscale Tunnel", "tailscale"), ("ZeroTier Virtual Port", "zerotier"),
                           ("Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter", "cisco-anyconnect"),
                           ("Cisco Secure Client Virtual Miniport Adapter", "cisco-anyconnect"),
                           ("Fortinet Virtual Ethernet Adapter (NDIS 6.30)", "fortinet"),
                           ("PANGP Virtual Ethernet Adapter Secure", "globalprotect"),
                           ("Check Point Virtual Network Adapter For Endpoint VPN Client", "checkpoint"),
                           ("AmneziaWG Tunnel", "amneziawg")):
            with self.subTest(desc=desc):
                self.assertEqual(self.kind(desc), (kind, "known"))

    def test_openvpn_by_alias_and_type(self):
        self.assertEqual(self.kind("TAP-Windows Adapter V9", 53, "Provider VPN OpenVPN Adapter"), ("openvpn", "known"))
        self.assertEqual(self.kind("TAP-Windows Adapter V9", 6), ("openvpn", "known"))

    def test_excluded(self):
        for desc, t in (("WAN Miniport (IKEv2)", 131), ("WAN Miniport (PPTP)", 131), ("WAN Miniport (PPPOE)", 23),
                        ("Hyper-V Virtual Ethernet Adapter", 6), ("VMware Virtual Ethernet Adapter for VMnet1", 6),
                        ("VirtualBox Host-Only Ethernet Adapter", 6), ("Npcap Loopback Adapter", 6),
                        ("Bluetooth Device (Personal Area Network)", 6),
                        ("Teredo Tunneling Pseudo-Interface", 131), ("Microsoft 6to4 Adapter", 131),
                        ("Microsoft IP-HTTPS Platform Interface", 131), ("Realtek PCIe GbE Family Controller", 6)):
            with self.subTest(desc=desc):
                self.assertIsNone(self.kind(desc, t))
        self.assertIsNone(self.kind("Hyper-V Virtual Ethernet Adapter", 6, "vEthernet (WSL)"))

    def test_maybe(self):
        self.assertEqual(self.kind("Some Vendor Virtual Adapter", 53), ("unknown", "maybe"))
        self.assertEqual(self.kind("Acme VPN Client Adapter", 6), ("unknown", "maybe"))
        self.assertIsNone(self.kind("Some Vendor Virtual Adapter", 6))


class WireGuardMergeTest(unittest.TestCase):
    PEERS = {"peers": [{"fp": "abc", "endpoint": "203.0.113.5:51820", "last_handshake_s": 20, "handshake": "seen",
                        "rx": 10, "tx": 20},
                       {"fp": "def", "endpoint": None, "last_handshake_s": None, "handshake": "never",
                        "rx": 0, "tx": 5}], "error": None}

    def test_running_with_adapter(self):
        a = ad(7, "work", "WireGuard Tunnel")
        t = merge([a, ad(3, "Ethernet", "Realtek PCIe")], [svc("work")], wg={"work": self.PEERS},
                  cnt=lambda i: (100, 200) if i == 7 else None, route_if=7)
        self.assertEqual(ids(t), ["pc:wg:work"])
        w = t[0]
        self.assertEqual((w["kind"], w["enabled"], w["link"], w["if_index"], w["rx"], w["tx"]),
                         ("wireguard", True, True, 7, 100, 200))
        self.assertEqual(w["source"], ["service", "adapter"])
        self.assertEqual(len(w["peers"]), 2)
        self.assertTrue(w["default_route"])
        self.assertEqual(w["confidence"], "known")

    def test_alias_case_insensitive(self):
        t = merge([ad(7, "WORK", "WireGuard Tunnel")], [svc("work")])
        self.assertEqual(ids(t), ["pc:wg:work"])
        self.assertEqual(t[0]["if_index"], 7)

    def test_stopped(self):
        t = merge([ad(7, "work", "WireGuard Tunnel", up=False)], [svc("work", running=False)],
                  wg={"work": self.PEERS})
        self.assertEqual(ids(t), ["pc:wg:work"])
        self.assertIs(t[0]["enabled"], False)
        self.assertIs(t[0]["link"], False)
        self.assertEqual(t[0]["peers"], [])

    def test_stopped_without_adapter(self):
        t = merge([], [svc("work", running=False)])
        self.assertEqual((t[0]["enabled"], t[0]["link"], t[0]["if_index"]), (False, False, None))

    def test_running_adapter_without_address(self):
        t = merge([ad(7, "work", "WireGuard Tunnel", ipv4=False)], [svc("work")])
        self.assertIs(t[0]["link"], False)

    def test_wg_error_in_notes(self):
        t = merge([ad(7, "work", "WireGuard Tunnel")], [svc("work")],
                  wg={"work": {"peers": [], "error": "wg.exe не найден — рукопожатия не видно"}})
        self.assertIn("wg.exe не найден", t[0]["notes"][0])

    def test_no_default_route(self):
        t = merge([ad(7, "work", "WireGuard Tunnel")], [svc("work")], route_if=3)
        self.assertFalse(t[0]["default_route"])


class RasMergeTest(unittest.TestCase):
    def test_connected(self):
        conn = {"name": "Office", "device_type": "RASDT_Vpn", "device_name": "WAN Miniport (IKEv2)",
                "rx": 11, "tx": 22, "uptime_s": 90}
        t = merge([ad(9, "Office", "WAN Miniport (IKEv2)", 131)], entries=[{"name": "Office", "phonebook": "user"}],
                  conns=[conn], pbk={"Office": "l2tp"}, route_if=9)
        self.assertEqual(ids(t), ["pc:ras:Office"])
        r = t[0]
        self.assertEqual((r["kind"], r["enabled"], r["link"], r["rx"], r["tx"], r["uptime_s"], r["if_index"]),
                         ("l2tp", True, True, 11, 22, 90, 9))
        self.assertTrue(r["default_route"])

    def test_not_connected(self):
        t = merge([], entries=[{"name": "Office", "phonebook": "user"}], pbk={"office": "sstp"})
        self.assertEqual((t[0]["kind"], t[0]["enabled"], t[0]["link"]), ("sstp", False, False))

    def test_kind_from_device_name(self):
        conn = {"name": "Office", "device_type": "RASDT_Vpn", "device_name": "WAN Miniport (SSTP)",
                "rx": 1, "tx": 2, "uptime_s": 3}
        t = merge(entries=[{"name": "Office", "phonebook": "all"}], conns=[conn])
        self.assertEqual(t[0]["kind"], "sstp")

    def test_unknown_kind(self):
        t = merge(entries=[{"name": "Office", "phonebook": "all"}])
        self.assertEqual(t[0]["kind"], "windows-vpn")

    def test_pppoe_is_not_vpn(self):
        t = merge(entries=[{"name": "Provider", "phonebook": "all"}], pbk={"Provider": "pppoe"})
        self.assertEqual(t, [])


class PbkTest(unittest.TestCase):
    def test_parse(self):
        text = ("[Office]\nEncoding=1\nPhoneNumber=vpn.example.test\nVpnStrategy=7\nVpnStrategy=3\n"
                "DEVICE=vpn\nDevice=WAN Miniport (IKEv2)\n\n[Auto]\nVpnStrategy=0\nDevice=WAN Miniport (L2TP)\n"
                "\n[Home]\nPhoneNumber=203.0.113.9\nDevice=WAN Miniport (PPPOE)\n\n[Odd]\nbad line\nVpnStrategy=9\n")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "rasphone.pbk"
            p.write_text(text, encoding="utf-8")
            res = v.pbk_kinds([p, Path(d) / "missing.pbk"])
        self.assertEqual(res, {"Office": "ikev2", "Auto": "l2tp", "Home": "pppoe", "Odd": None})
        blob = json.dumps(res)
        self.assertNotIn("example.test", blob)
        self.assertNotIn("203.0.113.9", blob)

    def test_empty(self):
        self.assertEqual(v.pbk_kinds([]), {})


class AdapterMergeTest(unittest.TestCase):
    def test_openvpn_tap(self):
        t = merge([ad(5, "Ethernet 3", "TAP-Windows Adapter V9 for OpenVPN Connect", 6)], cnt=lambda i: (1, 2))
        self.assertEqual(len(t), 1)
        x = t[0]
        self.assertEqual((x["kind"], x["confidence"], x["enabled"], x["link"], x["rx"], x["tx"]),
                         ("openvpn", "known", None, True, 1, 2))
        self.assertTrue(x["id"].startswith("pc:if:"))
        self.assertEqual(x["source"], ["adapter"])

    def test_excluded_and_plain_not_listed(self):
        t = merge([ad(1, "WAN", "WAN Miniport (IKEv2)", 131), ad(2, "vEthernet", "Hyper-V Virtual Ethernet Adapter"),
                   ad(3, "Eth", "Realtek PCIe GbE"), ad(4, "L", "Microsoft Teredo Tunneling Adapter", 131)])
        self.assertEqual(t, [])

    def test_maybe_after_known(self):
        t = merge([ad(2, "Zed", "Unknown Tunnel Thing", 53), ad(3, "Tailscale", "Tailscale Tunnel")])
        self.assertEqual([x["confidence"] for x in t], ["known", "maybe"])
        self.assertEqual((t[1]["kind"], t[1]["enabled"]), ("unknown", None))

    def test_link_false_up_without_address(self):
        t = merge([ad(5, "T", "TAP-Windows Adapter V9", ipv4=False, ipv6=False)])
        self.assertIs(t[0]["link"], False)
        t = merge([ad(5, "T", "TAP-Windows Adapter V9", up=False)])
        self.assertIs(t[0]["link"], False)

    def test_vanished_adapter(self):
        self.assertEqual(merge([]), [])

    def test_ipv6_only_is_link(self):
        t = merge([ad(5, "T", "TAP-Windows Adapter V9", ipv4=False, ipv6=True)])
        self.assertIs(t[0]["link"], True)

    def test_order(self):
        t = merge([ad(2, "b", "Weird Tunnel 2", 53, guid="{B}"), ad(3, "a", "Weird Tunnel 3", 53, guid="{A}"),
                   ad(4, "z", "OpenVPN Data Channel Offload", guid="{Z}")])
        self.assertEqual(ids(t), ["pc:if:{Z}", "pc:if:{A}", "pc:if:{B}"])

    def test_default_route(self):
        t = merge([ad(5, "T", "TAP-Windows Adapter V9"), ad(6, "U", "Tailscale Tunnel")], route_if=6)
        self.assertEqual([x["default_route"] for x in t], [False, True])

    def test_no_addresses_in_result(self):
        t = merge([ad(5, "T", "TAP-Windows Adapter V9")])
        self.assertNotIn("ipv4", t[0])


def fake_run(outputs=None, code=0, exc=None):
    calls = []

    def run(argv, **kw):
        calls.append((argv, kw))
        if exc:
            raise exc
        sub = argv[3]
        return SimpleNamespace(returncode=code, stdout=(outputs or {}).get(sub, ""), stderr="")
    run.calls = calls
    return run


OUT = {"latest-handshakes": f"{KEY1}\t{int(NOW) - 30}\n{KEY2}\t0\n",
       "transfer": f"{KEY1}\t1000\t2000\n{KEY2}\t0\t300\n",
       "endpoints": f"{KEY1}\t203.0.113.7:51820\n{KEY2}\t(none)\n"}
EXE = r"C:\Program Files\WireGuard\wg.exe"


class WgPeersTest(unittest.TestCase):
    def test_parse(self):
        run = fake_run(OUT)
        res = v.wg_peers(EXE, "work", run=run, now=lambda: NOW)
        self.assertIsNone(res["error"])
        a, b = res["peers"]
        self.assertEqual((a["handshake"], a["last_handshake_s"], a["rx"], a["tx"], a["endpoint"]),
                         ("seen", 30, 1000, 2000, "203.0.113.7:51820"))
        self.assertEqual((b["handshake"], b["last_handshake_s"], b["rx"], b["tx"], b["endpoint"]),
                         ("never", None, 0, 300, None))
        self.assertEqual(a["fp"], v.key_fp(KEY1))
        self.assertEqual(len(a["fp"]), 12)

    def test_key_not_in_result(self):
        res = v.wg_peers(EXE, "work", run=fake_run(OUT), now=lambda: NOW)
        blob = json.dumps(res)
        self.assertNotIn(KEY1, blob)
        self.assertNotIn(KEY2, blob)

    def test_argv_safe(self):
        run = fake_run(OUT)
        v.wg_peers(EXE, "work", run=run, now=lambda: NOW)
        self.assertEqual([c[0][3] for c in run.calls], ["latest-handshakes", "transfer", "endpoints"])
        for argv, kw in run.calls:
            self.assertIsInstance(argv, list)
            self.assertEqual(argv[0], EXE)
            self.assertEqual(argv[1:3], ["show", "work"])
            for bad in ("dump", "showconf", "private-key", "preshared-keys", "genkey", "set"):
                self.assertNotIn(bad, argv)
            self.assertEqual(kw["timeout"], 3)
            self.assertTrue(kw["capture_output"])
            self.assertFalse(kw.get("shell"))
            self.assertEqual(kw["creationflags"], v.NO_WINDOW)

    def test_timeout(self):
        res = v.wg_peers(EXE, "work", run=fake_run(exc=subprocess.TimeoutExpired(EXE, 3)))
        self.assertEqual(res["peers"], [])
        self.assertIn("не ответил", res["error"])

    def test_nonzero(self):
        res = v.wg_peers(EXE, "work", run=fake_run(code=1))
        self.assertEqual(res["peers"], [])
        self.assertIn("код 1", res["error"])

    def test_missing_program(self):
        res = v.wg_peers(EXE, "work", run=fake_run(exc=FileNotFoundError(2, "нет файла")))
        self.assertEqual(res["peers"], [])
        self.assertTrue(res["error"])

    def test_garbage_lines(self):
        res = v.wg_peers(EXE, "work", run=fake_run({"latest-handshakes": "junk\n\n", "transfer": "x\ty\n"}))
        self.assertEqual(res, {"peers": [], "error": None})


class WgExeTest(unittest.TestCase):
    def test_paths(self):
        with tempfile.TemporaryDirectory() as d:
            pf = Path(d)
            with mock.patch.dict(os.environ, {"ProgramFiles": d}):
                self.assertIsNone(v.wg_exe("wireguard"))
                (pf / "WireGuard").mkdir()
                (pf / "WireGuard" / "wg.exe").write_text("x")
                self.assertEqual(v.wg_exe("wireguard"), str(pf / "WireGuard" / "wg.exe"))
                self.assertIsNone(v.wg_exe("amneziawg"))
                (pf / "AmneziaWG").mkdir()
                (pf / "AmneziaWG" / "wg.exe").write_text("x")
                self.assertEqual(v.wg_exe("amneziawg"), str(pf / "AmneziaWG" / "wg.exe"))
                (pf / "AmneziaWG" / "awg.exe").write_text("x")
                self.assertEqual(v.wg_exe("amneziawg"), str(pf / "AmneziaWG" / "awg.exe"))
                self.assertIsNone(v.wg_exe("other"))


class CollectTest(unittest.TestCase):
    A = [ad(7, "work", "WireGuard Tunnel")]

    def setUp(self):
        self.S = [svc("work")]

    def run_collect(self, anchor=None, route=None, run=None, **over):
        base = dict(adapters=lambda api=None: self.A, services=lambda rules, api=None: self.S,
                    ras_entries=lambda api=None: [], ras_connections=lambda api=None: [],
                    pbk_kinds=lambda paths=None: {}, counters=lambda i, api=None: (5, 6),
                    wg_exe=lambda kind: EXE)
        base.update(over)
        for k, f in base.items():
            p = mock.patch.object(v, k, f)
            p.start()
            self.addCleanup(p.stop)
        return v.collect(anchor, run=run or fake_run(OUT), now=lambda: NOW, route=route)

    def test_all_ok(self):
        r = self.run_collect("203.0.113.1", route=lambda ip: {"if_index": 7})
        self.assertEqual(r["errors"], {})
        self.assertEqual(r["checked"], ["adapters", "services", "ras", "wg"])
        self.assertEqual(r["route"], {"if_index": 7, "tunnel": "pc:wg:work"})
        t = r["tunnels"][0]
        self.assertEqual((t["rx"], t["tx"], len(t["peers"]), t["default_route"]), (5, 6, 2, True))

    def test_no_anchor_no_route(self):
        r = self.run_collect()
        self.assertIsNone(r["route"])

    def test_source_fails(self):
        def boom(api=None):
            raise OSError("сломано")
        r = self.run_collect(adapters=boom)
        self.assertEqual(r["errors"], {"adapters": "сломано"})
        self.assertNotIn("adapters", r["checked"])
        self.assertEqual(ids(r["tunnels"]), ["pc:wg:work"])
        self.assertIn("services", r["checked"])

    def test_services_fail_adapters_stay(self):
        def boom(rules, api=None):
            raise OSError("нет доступа")
        r = self.run_collect(services=boom)
        self.assertIn("services", r["errors"])
        self.assertEqual(r["checked"], ["adapters", "ras"])
        self.assertEqual(ids(r["tunnels"]), ["pc:if:" + self.A[0]["guid"]])

    def test_ras_fail(self):
        def boom(api=None):
            raise OSError("ras")
        r = self.run_collect(ras_connections=boom)
        self.assertIn("ras", r["errors"])
        self.assertNotIn("ras", r["checked"])
        self.assertIn("adapters", r["checked"])

    def test_route_error(self):
        def boom(ip):
            raise RuntimeError("нет маршрута")
        r = self.run_collect("203.0.113.1", route=boom)
        self.assertEqual(r["errors"]["route"], "нет маршрута")
        self.assertIsNone(r["route"])
        self.assertTrue(r["tunnels"])

    def test_no_wg_exe(self):
        r = self.run_collect(wg_exe=lambda kind: None)
        self.assertNotIn("wg", r["checked"])
        self.assertIn("wg.exe не найден", r["tunnels"][0]["notes"][0])

    def test_wg_error_not_checked(self):
        r = self.run_collect(run=fake_run(code=1))
        self.assertNotIn("wg", r["checked"])
        self.assertTrue(r["tunnels"][0]["notes"])

    def test_stopped_service_no_wg_call(self):
        run = fake_run(OUT)
        self.S = [svc("work", running=False)]
        r = self.run_collect(run=run)
        self.assertEqual(run.calls, [])
        self.assertNotIn("wg", r["checked"])
        self.assertIs(r["tunnels"][0]["enabled"], False)


class CtypesTest(unittest.TestCase):
    @unittest.skipUnless(ctypes.sizeof(ctypes.c_void_p) == 8, "размер MIB_IF_ROW2 проверяем на 64-бит")
    def test_if_row2_size(self):
        self.assertEqual(ctypes.sizeof(v._IfRow2), 1352)

    def test_rules_have_no_rules_key(self):
        data = json.loads(v.RULES_FILE.read_text(encoding="utf-8"))
        self.assertNotIn("rules", data)


@unittest.skipUnless(os.name == "nt", "нужен Windows")
class LiveSmokeTest(unittest.TestCase):
    def test_adapters(self):
        res = v.adapters()
        self.assertIsInstance(res, list)
        for a in res:
            self.assertEqual(set(a), {"if_index", "luid", "guid", "alias", "description", "if_type", "up",
                                      "ipv4", "ipv6"})
            self.assertIsInstance(a["up"], bool)

    def test_services(self):
        res = v.services(RULES)
        self.assertIsInstance(res, list)
        for s in res:
            self.assertEqual(set(s), {"name", "tunnel", "kind", "running"})

    def test_ras(self):
        self.assertIsInstance(v.ras_entries(), list)
        self.assertIsInstance(v.ras_connections(), list)

    def test_counters(self):
        a = v.adapters()
        if a:
            c = v.counters(a[0]["if_index"])
            self.assertTrue(c is None or (len(c) == 2 and all(isinstance(x, int) for x in c)))


if __name__ == "__main__":
    unittest.main()
