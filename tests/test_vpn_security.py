"""V7: VPN в проверках безопасности и «дверях»: PPTP, L2TP без IPsec, забытый ключ, VPN-сервер роутера, перепроверка.
Данные выдуманные: адреса RFC 5737, MAC 00:00:5E:00:53:xx."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("LANMAP_DATA", TMP.name)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lanmap import forwards, recheck, report, security  # noqa: E402
from lanmap.collectors import ScanContext, vpn_local  # noqa: E402
from lanmap.routers import keenetic  # noqa: E402

GW_MAC, PC_MAC = "00:00:5E:00:53:01", "00:00:5E:00:53:02"
DAY = 86400
CTX = ScanContext(local_ip="192.0.2.30", network="192.0.2.0/24", gateway="192.0.2.1", if_index=1)


def dev(mac, ip, **kw):
    d = {"key": mac, "mac": mac, "ips": [ip], "title": ip, "alive": True, "services": [], "facts": {},
         "identity": {"type": "router" if kw.get("is_gateway") else "computer", "vendor": None},
         "is_gateway": False, "is_local": False}
    d.update(kw)
    return d


def peer(fp="aaaa", days=None, label=None, **kw):
    p = {"fp": fp, "label": label, "last_handshake_s": days * DAY if days is not None else None,
         "handshake": "seen" if days is not None else "never", "enabled": True, "online": None}
    p.update(kw)
    return p


def tun(kind="wireguard", role="server", enabled=True, peers=None, label="Дом", **kw):
    t = {"id": f"{kind}1", "kind": kind, "role": role, "label": label, "enabled": enabled, "link": True,
         "peers": peers or [], "listen_port": 51820 if kind == "wireguard" else None}
    t.update(kw)
    return t


def pc_tun(kind, label="Офис", ipsec_off=None):
    return {"id": f"pc:ras:{label}", "where": "pc", "kind": kind, "label": label, "prohibit_ipsec": ipsec_off}


def model(tunnels=None, kinds=("wireguard", "pptp"), pc=None, igd=None, forwards_=None, pc_errors=None, router=True):
    m = {"devices": [dev(GW_MAC, "192.0.2.1", is_gateway=True), dev(PC_MAC, "192.0.2.30", is_local=True)],
         "meta": {}, "igd": igd}
    m["router"] = {"kind": "keenetic", "vpn": tunnels or [], "vpn_kinds": list(kinds), "forwards": forwards_ or [],
                   "forward_kinds": ["upnp", "static"]} if router else None
    if pc is not None:
        m["vpn"] = {"tunnels": pc, "pc_errors": pc_errors or {}}
    return m


def run(check_id, m):
    return security.BY_ID[check_id].detect(security.Ctx(model=m, raw=Path(TMP.name), tested=None))


class PptpTest(unittest.TestCase):
    def test_router_and_pc(self):
        ok, hits = run("VPN_PPTP", model([tun("pptp", "client", label="Старый")], pc=[pc_tun("pptp", "Работа")]))
        self.assertTrue(ok)
        by = {h["key"]: h for h in hits}
        self.assertIn("Старый", by[GW_MAC]["detail"])
        self.assertTrue(by[GW_MAC]["router_based"])
        self.assertIn("Работа", by[PC_MAC]["detail"])
        self.assertEqual(by[PC_MAC]["platform"], "windows")
        self.assertNotIn("192.0.2", by[GW_MAC]["detail"] + by[PC_MAC]["detail"])

    def test_clean(self):
        self.assertEqual(run("VPN_PPTP", model([tun("l2tp", "client")], kinds=("pptp", "l2tp"), pc=[pc_tun("ikev2")])),
                         (True, []))

    def test_unknown(self):
        # вида pptp нет в vpn_kinds и нет данных ПК
        self.assertEqual(run("VPN_PPTP", model([tun("pptp", "client")], kinds=("wireguard",))), (False, []))
        self.assertEqual(run("VPN_PPTP", model(router=False)), (False, []))

    def test_only_one_source_known(self):
        # роутер не читает pptp, но ПК прочитан: «чисто» только про ПК, на роутер не выдумываем
        ok, hits = run("VPN_PPTP", model([tun("pptp", "client")], kinds=("wireguard",), pc=[pc_tun("pptp")]))
        self.assertTrue(ok)
        self.assertEqual([h["key"] for h in hits], [PC_MAC])
        # а ПК с ошибкой RAS не читан
        self.assertEqual(run("VPN_PPTP", model(kinds=("wireguard",), pc=[], pc_errors={"ras": "x"})), (False, []))

    def test_steps(self):
        check = security.BY_ID["VPN_PPTP"]
        _, hits = run("VPN_PPTP", model([tun("pptp", "client")], pc=[pc_tun("pptp")]))
        by = {h["key"]: security._hit(dev(h["key"], h["ips"][0]), "", extra={k: h[k] for k in ("router_based", "pc_only", "platform") if k in h}) for h in hits}
        steps, _, rname = security.device_steps(check, by[GW_MAC], "keenetic")
        self.assertEqual(rname, "keenetic")
        self.assertTrue(any("VPN-подключения" in s for s in steps))
        steps, exact, rname = security.device_steps(check, by[PC_MAC], "keenetic")
        self.assertTrue(exact)
        self.assertIsNone(rname)
        self.assertTrue(any("Параметры" in s for s in steps))
        self.assertFalse(any("Keenetic" in s for s in steps))


class L2tpTest(unittest.TestCase):
    def test_found(self):
        ok, hits = run("VPN_L2TP_NO_IPSEC", model(pc=[pc_tun("l2tp", ipsec_off=True)]))
        self.assertTrue(ok)
        self.assertEqual([h["key"] for h in hits], [PC_MAC])
        self.assertIn("Офис", hits[0]["detail"])

    def test_clean(self):
        self.assertEqual(run("VPN_L2TP_NO_IPSEC", model(pc=[pc_tun("l2tp", ipsec_off=False)])), (True, []))
        self.assertEqual(run("VPN_L2TP_NO_IPSEC", model(pc=[pc_tun("pptp", ipsec_off=True)])), (True, []))
        self.assertEqual(run("VPN_L2TP_NO_IPSEC", model(pc=[])), (True, []))

    def test_unknown(self):
        self.assertEqual(run("VPN_L2TP_NO_IPSEC", model()), (False, []))                       # старый срез
        self.assertEqual(run("VPN_L2TP_NO_IPSEC", model(pc=[pc_tun("l2tp", ipsec_off=None)])), (False, []))
        self.assertEqual(run("VPN_L2TP_NO_IPSEC", model(pc=[], pc_errors={"ras": "x"})), (False, []))

    def test_registry_reader(self):
        asked = []

        def reader(value):
            def read(path, name):
                asked.append((path, name))
                return value
            return read
        self.assertIs(vpn_local.prohibit_ipsec(reader(1)), True)
        self.assertEqual(asked[0], (r"SYSTEM\CurrentControlSet\Services\RasMan\Parameters", "ProhibitIpSec"))
        self.assertIs(vpn_local.prohibit_ipsec(reader(0)), False)
        self.assertIs(vpn_local.prohibit_ipsec(reader(None)), False)   # нет значения — IPsec по умолчанию включён

        def boom(path, name):
            raise PermissionError
        self.assertIsNone(vpn_local.prohibit_ipsec(boom))

    def test_collect_marks_ras_tunnels(self):
        patches = dict(adapters=lambda api=None: [], services=lambda rules, api=None: [],
                       ras_entries=lambda api=None: [{"name": "Офис"}], ras_connections=lambda api=None: [],
                       pbk_kinds=lambda paths=None: {"офис": "l2tp"}, wg_exe=lambda kind: None)
        for k, f in patches.items():
            p = mock.patch.object(vpn_local, k, f)
            p.start()
            self.addCleanup(p.stop)
        res = vpn_local.collect(registry=lambda path, name: 1)
        self.assertEqual([(t["kind"], t["prohibit_ipsec"]) for t in res["tunnels"]], [("l2tp", True)])
        from lanmap import vpn
        self.assertIs(vpn.from_pc(res["tunnels"][0])["prohibit_ipsec"], True)
        self.assertIn("prohibit_ipsec", vpn.RAW_FIELDS)


class StalePeerTest(unittest.TestCase):
    def peers(self, *days, **kw):
        return [peer(f"fp{i}", d, **kw) for i, d in enumerate(days)]

    def test_days_limit(self):
        ok, hits = run("VPN_STALE_PEER", model([tun(peers=self.peers(91, 89, 10))]))
        self.assertTrue(ok)
        self.assertEqual(len(hits), 1)
        self.assertEqual([p["fp"] for p in hits[0]["peers"]], ["fp0"])
        self.assertIn("1", hits[0]["detail"])
        self.assertEqual(run("VPN_STALE_PEER", model([tun(peers=self.peers(89))])), (True, []))
        self.assertEqual(security.STALE_PEER_DAYS, 90)

    def test_never_not_counted(self):
        self.assertEqual(run("VPN_STALE_PEER", model([tun(peers=[peer("n1"), peer("n2")])])), (True, []))

    def test_only_enabled_servers_and_peers(self):
        self.assertEqual(run("VPN_STALE_PEER", model([tun(role="client", peers=self.peers(200))])), (True, []))
        self.assertEqual(run("VPN_STALE_PEER", model([tun(enabled=False, peers=self.peers(200))])), (True, []))
        self.assertEqual(run("VPN_STALE_PEER", model([tun(peers=self.peers(200, enabled=False))])), (True, []))

    def test_label_or_fp_no_keys(self):
        _, hits = run("VPN_STALE_PEER", model([tun(peers=[peer("abc123", 100, "Старый телефон"), peer("def456", 120)])]))
        self.assertIn("Старый телефон", hits[0]["detail"])
        self.assertIn("def456", hits[0]["detail"])

    def test_unknown(self):
        self.assertEqual(run("VPN_STALE_PEER", model([tun(peers=self.peers(200))], kinds=("pptp",))), (False, []))
        self.assertEqual(run("VPN_STALE_PEER", model(router=False)), (False, []))


class ServerOpenTest(unittest.TestCase):
    def test_found(self):
        ok, hits = run("VPN_SERVER_OPEN", model([tun()], igd={"external_scope": "public"}))
        self.assertTrue(ok)
        self.assertEqual((hits[0]["key"], hits[0]["confidence"]), (GW_MAC, "confirmed"))
        self.assertIn("51820", hits[0]["detail"])

    def test_cgnat_is_likely(self):
        for scope in ("cgnat", "private"):
            _, hits = run("VPN_SERVER_OPEN", model([tun()], igd={"external_scope": scope}))
            self.assertEqual(hits[0]["confidence"], "likely")
            self.assertIn("не достучаться", hits[0]["detail"])

    def test_clean_and_unknown(self):
        self.assertEqual(run("VPN_SERVER_OPEN", model([tun(enabled=False)])), (True, []))
        self.assertEqual(run("VPN_SERVER_OPEN", model([tun(role="client")])), (True, []))
        self.assertEqual(run("VPN_SERVER_OPEN", model([tun()], kinds=("pptp",))), (False, []))
        self.assertEqual(run("VPN_SERVER_OPEN", model(router=False)), (False, []))

    def test_evaluate_one_finding_per_device(self):
        m = model([tun(label="А"), tun(label="Б", id="wg2")], igd={"external_scope": "public"})
        sec = security.evaluate(m, Path(TMP.name), None, {})
        found = [f for f in sec["findings"] if f["id"] == "VPN_SERVER_OPEN"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["priority"], 3)
        for cid in security.BY_ID:
            if cid.startswith("VPN_"):
                self.assertIn(cid, sec["evaluated"])


class DoorsTest(unittest.TestCase):
    def test_vpn_door(self):
        m = model([tun()])
        doors = [f for f in forwards.merged(m) if f["kind"] == "vpn"]
        self.assertEqual(len(doors), 1)
        d = doors[0]
        self.assertEqual((d["protocol"], d["port"], d["to_ip"], d["to_port"]), ("udp", 51820, "192.0.2.1", 51820))
        self.assertIn("VPN-сервер", d["description"])
        self.assertIn("vpn", forwards.known_kinds(m))

    def test_no_door(self):
        for t in (tun(enabled=False), tun(role="client"), tun(listen_port=None), tun("pptp", "client")):
            self.assertEqual([f for f in forwards.merged(model([t])) if f["kind"] == "vpn"], [], t)
        self.assertEqual(forwards.vpn_doors(model([tun()], kinds=("pptp",))), [])
        self.assertNotIn("vpn", forwards.known_kinds(model([tun()], kinds=("pptp",))))

    def test_upnp_and_static_unaffected(self):
        fw = [{"kind": "upnp", "protocol": "tcp", "port": 50000, "to_ip": "192.0.2.20", "to_port": 5000},
              {"kind": "static", "protocol": "tcp", "port": 8080, "to_ip": "192.0.2.20", "to_port": 80}]
        m = model([tun()], forwards_=fw)
        self.assertEqual([f["kind"] for f in forwards.merged(m)], ["upnp", "static", "vpn"])
        for cid, n in (("UPNP_PORT_MAPPINGS", 1), ("STATIC_PORT_FORWARD", 1)):
            ok, hits = run(cid, m)
            self.assertTrue(ok)
            self.assertEqual(len(hits), 1)
            self.assertIn("пробросов из интернета: 1", hits[0]["detail"])
            self.assertNotIn("51820", hits[0]["detail"])

    def test_row_marked(self):
        d = forwards.vpn_doors(model([tun()]))[0]
        row = report._fw_row(d, {"192.0.2.1": dev(GW_MAC, "192.0.2.1", is_gateway=True)}, set())
        self.assertIn("VPN-сервер", row)
        self.assertNotIn("VPN-сервер", report._fw_row({**d, "kind": "upnp"}, {}, set()).replace("VPN-сервер «Дом»", ""))


class KeeneticListenPortTest(unittest.TestCase):
    def norm(self, wg_extra):
        iface = {"id": "Wireguard1", "type": "Wireguard", "description": "Дом", "link": "up", "connected": "yes",
                 "state": "up", "summary": {"layer": {"conf": "running"}},
                 "wireguard": {"public-key": "TESTPUBKEY-OWN=", "status": "up", "peer": [], **wg_extra}}
        n = keenetic.normalize({"kind": "keenetic", "data": {"interfaces": {"Wireguard1": iface}, "vpn_conf": {}},
                                "errors": {}})
        return n["vpn"][0]

    def test_port(self):
        self.assertEqual(self.norm({"listen-port": 44971})["listen_port"], 44971)

    def test_missing_or_bad(self):
        self.assertIsNone(self.norm({})["listen_port"])
        self.assertIsNone(self.norm({"listen-port": "x"})["listen_port"])
        self.assertIsNone(self.norm({"listen-port": 0})["listen_port"])
        self.assertIsNone(self.norm({"listen-port": True})["listen_port"])


class FakeProbes:
    def __init__(self, router=None, pc=None, macs=None):
        self.router_raw, self.pc, self.macs = router, pc, macs or {}

    def mac(self, ip):
        return self.macs.get(ip)

    def router(self):
        return self.router_raw

    def vpn_pc(self):
        if isinstance(self.pc, Exception):
            raise self.pc
        return self.pc


class RecheckTest(unittest.TestCase):
    def run_rc(self, check_id, m, probes, key=GW_MAC, router_based=True):
        finding = {"id": check_id, "key": key, "ips": ["192.0.2.1" if router_based else "192.0.2.30"],
                   "router_based": router_based}
        # модуль роутера подменён: «сырой» ответ уже в общем формате
        with mock.patch("lanmap.routers.normalize", side_effect=lambda raw: raw):
            return recheck.run(check_id, finding, m, Path(TMP.name), CTX, probes)["result"]

    def test_supported(self):
        for cid in ("VPN_PPTP", "VPN_L2TP_NO_IPSEC", "VPN_STALE_PEER", "VPN_SERVER_OPEN"):
            self.assertIn(cid, recheck.SUPPORTED)
            self.assertIn(cid, recheck.GONE)

    def router_raw(self, tunnels, kinds=("wireguard", "pptp")):
        return {"vpn": tunnels, "vpn_kinds": list(kinds), "forwards": [], "forward_kinds": []}

    def test_server_open(self):
        m = model([tun()])
        on = FakeProbes(router=self.router_raw([tun()]))
        off = FakeProbes(router=self.router_raw([tun(enabled=False)]))
        self.assertEqual(self.run_rc("VPN_SERVER_OPEN", m, on), "present")
        self.assertEqual(self.run_rc("VPN_SERVER_OPEN", m, off), "gone")
        self.assertEqual(self.run_rc("VPN_SERVER_OPEN", m, FakeProbes(router=None)), "unknown")
        # роутер ответил, но вид wireguard не прочитан — «исчезла» нельзя
        self.assertEqual(self.run_rc("VPN_SERVER_OPEN", m, FakeProbes(router=self.router_raw([], ("pptp",)))), "unknown")
        # другой роутер
        self.assertEqual(self.run_rc("VPN_SERVER_OPEN", m, FakeProbes(router=self.router_raw([tun()]),
                                                                       macs={"192.0.2.1": "00:00:5E:00:53:99"})), "unknown")
        # чтение роутера неполное
        self.assertEqual(self.run_rc("VPN_SERVER_OPEN", m, FakeProbes(router={**self.router_raw([]), "errors": {"x": 1}})),
                         "unknown")

    def test_stale_peer(self):
        m = model([tun(peers=[peer("a", 120)])])
        self.assertEqual(self.run_rc("VPN_STALE_PEER", m, FakeProbes(router=self.router_raw([tun(peers=[peer("a", 120)])]))),
                         "present")
        self.assertEqual(self.run_rc("VPN_STALE_PEER", m, FakeProbes(router=self.router_raw([tun(peers=[peer("a", 3)])]))),
                         "gone")

    def test_pptp_router_and_pc(self):
        m = model([tun("pptp", "client")], pc=[pc_tun("pptp")])
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(router=self.router_raw([tun("pptp", "client")]))), "present")
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(router=self.router_raw([]))), "gone")
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(router=self.router_raw([], ("wireguard",)))), "unknown")
        pc_now = {"tunnels": [{"id": "pc:ras:Офис", "kind": "pptp", "label": "Офис"}], "errors": {}}
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(pc=pc_now), PC_MAC, False), "present")
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(pc={"tunnels": [], "errors": {}}), PC_MAC, False), "gone")
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(pc={"tunnels": [], "errors": {"ras": "x"}}), PC_MAC, False),
                         "unknown")
        self.assertEqual(self.run_rc("VPN_PPTP", m, FakeProbes(pc=OSError("нет")), PC_MAC, False), "unknown")

    def test_l2tp(self):
        m = model(pc=[pc_tun("l2tp", ipsec_off=True)])

        def now(off):
            return {"tunnels": [{"id": "pc:ras:Офис", "kind": "l2tp", "label": "Офис", "prohibit_ipsec": off}],
                    "errors": {}}
        for off, want in ((True, "present"), (False, "gone"), (None, "unknown")):
            self.assertEqual(self.run_rc("VPN_L2TP_NO_IPSEC", m, FakeProbes(pc=now(off)), PC_MAC, False), want)


if __name__ == "__main__":
    unittest.main()


class AskAiTest(unittest.TestCase):
    """Имена туннелей и пиров — подписи владельца: в «Спросить ИИ» уходит только ai_detail (числа, без имён)."""

    def test_no_owner_labels(self):
        from lanmap import askai
        cases = [("VPN_STALE_PEER", model([tun(label="Дача", peers=[peer("abc123", 100, "Телефон Маши")])])),
                 ("VPN_SERVER_OPEN", model([tun(label="Дача")], igd={"external_scope": "cgnat"})),
                 ("VPN_PPTP", model([tun("pptp", "client", label="Дача")], pc=[pc_tun("pptp", "Дача")])),
                 ("VPN_L2TP_NO_IPSEC", model(pc=[pc_tun("l2tp", "Дача", ipsec_off=True)]))]
        for check_id, m in cases:
            with self.subTest(check_id):
                _, hits = run(check_id, m)
                self.assertTrue(hits)
                for h in hits:
                    self.assertTrue("Дача" in h["detail"] or "Маши" in h["detail"])  # в отчёте имена есть
                    text = "\n".join(askai.Advice(m).finding(security.BY_ID[check_id], {**h, "status": "open"}).values())
                    self.assertNotIn("Дача", text)
                    self.assertNotIn("Маши", text)
                    self.assertNotIn("abc123", text)
