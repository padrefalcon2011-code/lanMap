"""VPN в модуле роутера Keenetic: разбор, приватность ключей, живой опрос, текстовый вывод. Данные выдуманные."""
import copy
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lanmap import cli, ops, routers  # noqa: E402
from lanmap.routers import keenetic  # noqa: E402

HOST = "192.0.2.1"
KEY_A, KEY_B, KEY_C, KEY_D = "TESTPUBKEY-A=", "TESTPUBKEY-B=", "TESTPUBKEY-C=", "TESTPUBKEY-D="
NEVER = 2147483647


def peer(key=KEY_A, **kw):
    p = {"public-key": key, "description": "", "local-port": 44971, "remote-port": 45187, "via": "GigabitEthernet1",
         "local-endpoint-address": "198.51.100.7", "remote-endpoint-address": "203.0.113.5",
         "rxbytes": 4177763676, "txbytes": 341464397, "last-handshake": 23, "online": True, "enabled": True,
         "fwmark": 1}
    p.update(kw)
    return p


def wg_iface(iid="Wireguard1", peers=None, **kw):
    f = {"id": iid, "type": "Wireguard", "description": "Tunnel A", "link": "up", "connected": "yes", "state": "up",
         "address": "192.0.2.2", "mask": "255.255.255.255", "uptime": 51661,
         "wireguard": {"public-key": "TESTPUBKEY-OWN=", "listen-port": 44971, "status": "up",
                       "peer": peers if peers is not None else [peer()]},
         "summary": {"layer": {"conf": "running", "link": "running", "ipv4": "running", "ipv6": "disabled",
                               "ctrl": "running"}}}
    f.update(kw)
    return f


def wg_conf(peers=None, asc=None):
    c = {"peer": peers if peers is not None else [
        {"key": KEY_A, "comment": "", "endpoint": {"address": "203.0.113.5:45187"},
         "keepalive-interval": {"interval": 26}, "allow-ips": [{"address": "0.0.0.0", "mask": "0.0.0.0"}]}]}
    if asc is not None:
        c["asc"] = asc
    return c


AMNEZIA = {"jc": "3", "jmin": "50", "jmax": "100", "s1": "100", "s2": "147", "h1": "1358321563",
           "h2": "129694334", "h3": "1108034352", "h4": "740764367"}
STANDARD = {"jc": "0", "s1": "0", "s2": "0", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}


def norm(ifaces, conf=None, errors=None, extra=None):
    data = {"interfaces": ifaces, "vpn_conf": conf if conf is not None else {}}
    data.update(extra or {})
    return keenetic.normalize({"kind": "keenetic", "data": data, "errors": errors or {}})


def tunnel(ifaces, conf=None, iid="Wireguard1"):
    return {t["id"]: t for t in norm(ifaces, conf)["vpn"]}[iid]


class FakeClient:
    """Клиент роутера: ответы по пути; Exception в ответе поднимается. Запоминает пути запросов."""

    def __init__(self, responses):
        self.responses = responses
        self.paths = []

    def get(self, path):
        self.paths.append(path)
        r = self.responses.get(path, {})
        if isinstance(r, Exception):
            raise r
        return copy.deepcopy(r)


def responses(ifaces, confs=None):
    r = {"show/interface": ifaces}
    for iid, c in (confs or {}).items():
        r[f"interface/{iid}/wireguard"] = c
    return r


class NormalizeVpnTest(unittest.TestCase):
    def test_tunnel_up(self):
        t = tunnel({"Wireguard1": wg_iface()}, {"Wireguard1": keenetic._wg_conf(wg_conf())})
        self.assertEqual(t["kind"], "wireguard")
        self.assertTrue(t["enabled"])
        self.assertTrue(t["link"])
        self.assertEqual(t["label"], "Tunnel A")
        self.assertEqual(t["uptime_s"], 51661)
        self.assertEqual(t["address"], "192.0.2.2")
        self.assertEqual(t["via"], "GigabitEthernet1")
        self.assertEqual(t["role"], "client")
        self.assertFalse(t["amnezia"])
        p = t["peers"][0]
        self.assertEqual(p["fp"], keenetic.key_fp(KEY_A))
        self.assertEqual(p["endpoint"], "203.0.113.5:45187")
        self.assertEqual((p["last_handshake_s"], p["handshake"]), (23, "seen"))
        self.assertEqual(p["keepalive_s"], 26)
        self.assertEqual(p["allowed"], ["0.0.0.0/0"])
        self.assertTrue(p["online"])
        self.assertEqual((p["rx"], p["tx"]), (4177763676, 341464397))

    def test_vpn_kinds_full_when_interfaces_read(self):
        out = norm({"Wireguard1": wg_iface()})
        self.assertEqual(out["vpn_kinds"], list(keenetic.VPN_KINDS))
        self.assertEqual(out["kind"], "keenetic")

    def test_disabled_tunnel(self):
        f = wg_iface(state="down", connected="no", link="down", uptime=None,
                     peers=[peer(**{"remote-endpoint-address": "0.0.0.0", "last-handshake": NEVER,
                                    "rxbytes": 0, "txbytes": 0})])
        del f["address"], f["uptime"]
        f["summary"]["layer"]["conf"] = "disabled"
        t = tunnel({"Wireguard1": f}, {"Wireguard1": keenetic._wg_conf(wg_conf())})
        self.assertIs(t["enabled"], False)
        self.assertIs(t["link"], False)
        self.assertIsNone(t["address"])
        self.assertIsNone(t["uptime_s"])
        p = t["peers"][0]
        self.assertEqual(p["handshake"], "never")
        self.assertIsNone(p["last_handshake_s"])
        # адрес сервера — из конфигурации, show говорит 0.0.0.0
        self.assertEqual(p["endpoint"], "203.0.113.5:45187")

    def test_enabled_but_not_coming_up(self):
        f = wg_iface(link="pending", connected="no", state="up", uptime=0,
                     peers=[peer(**{"last-handshake": NEVER, "rxbytes": 0, "txbytes": 340354})])
        f["summary"]["layer"]["link"] = "pending"
        t = tunnel({"Wireguard1": f})
        self.assertIs(t["enabled"], True)
        self.assertIs(t["link"], False)
        self.assertEqual(t["peers"][0]["handshake"], "never")

    def test_handshake_never(self):
        t = tunnel({"Wireguard1": wg_iface(peers=[peer(**{"last-handshake": NEVER})])})
        self.assertIsNone(t["peers"][0]["last_handshake_s"])
        self.assertEqual(t["peers"][0]["handshake"], "never")

    def test_server_with_three_peers(self):
        keys = [KEY_A, KEY_B, KEY_C]
        peers = [peer(k, **{"remote-endpoint-address": "203.0.113.%d" % (i + 10)}) for i, k in enumerate(keys)]
        peers[2].update({"last-handshake": 9999999, "online": False})
        conf_peers = [{"key": k, "comment": "dev%d" % i, "allow-ips": [{"address": "192.0.2.%d" % (20 + i),
                                                                        "mask": "255.255.255.255"}]}
                      for i, k in enumerate(keys)]
        t = tunnel({"Wireguard1": wg_iface(peers=peers)},
                   {"Wireguard1": keenetic._wg_conf(wg_conf(conf_peers))})
        self.assertEqual(t["role"], "server")
        self.assertEqual(len(t["peers"]), 3)
        self.assertEqual(t["peers"][0]["allowed"], ["192.0.2.20/32"])
        self.assertEqual(t["peers"][0]["label"], "dev0")
        self.assertEqual(t["peers"][2]["last_handshake_s"], 9999999)
        self.assertIs(t["peers"][2]["online"], False)
        self.assertIsNone(t["peers"][0]["keepalive_s"])

    def test_no_vpn_interfaces(self):
        out = norm({"GigabitEthernet1": {"type": "GigabitEthernet", "id": "GigabitEthernet1"},
                    "Bridge0": {"type": "Bridge"}})
        self.assertEqual(out["vpn"], [])
        self.assertEqual(out["vpn_kinds"], list(keenetic.VPN_KINDS))

    def test_wireguard_without_wireguard_block(self):
        f = wg_iface()
        del f["wireguard"]
        t = tunnel({"Wireguard1": f})
        self.assertEqual(t["peers"], [])
        self.assertIsNone(t["role"])

    def test_interfaces_read_failed(self):
        out = norm({"Wireguard1": wg_iface()}, errors={"interfaces": "show/interface: HTTP 500"})
        self.assertEqual((out["vpn"], out["vpn_kinds"]), ([], []))
        out = keenetic.normalize({"kind": "keenetic", "data": {}, "errors": {}})
        self.assertEqual((out["vpn"], out["vpn_kinds"]), ([], []))

    def test_conf_failed_for_one_tunnel(self):
        ifaces = {"Wireguard0": wg_iface("Wireguard0"), "Wireguard1": wg_iface("Wireguard1", peers=[peer(KEY_B)])}
        conf = {"Wireguard1": keenetic._wg_conf(wg_conf(asc=AMNEZIA))}  # у Wireguard0 конфигурация не прочиталась
        out = norm(ifaces, conf, errors={"vpn_conf": "Wireguard0: boom"})
        by = {t["id"]: t for t in out["vpn"]}
        self.assertIsNone(by["Wireguard0"]["role"])
        self.assertIsNone(by["Wireguard0"]["amnezia"])
        self.assertIsNone(by["Wireguard0"]["peers"][0]["allowed"])
        self.assertEqual(by["Wireguard0"]["peers"][0]["endpoint"], "203.0.113.5:45187")  # из show
        self.assertTrue(by["Wireguard1"]["amnezia"])
        self.assertEqual(out["vpn_kinds"], list(keenetic.VPN_KINDS))

    def test_old_snapshot_with_raw_public_key(self):
        """Старый срез: public-key не скрыт — отпечаток тот же, что key_fp."""
        t = tunnel({"Wireguard1": wg_iface()})
        self.assertEqual(t["peers"][0]["fp"], keenetic.key_fp(KEY_A))
        t2 = tunnel({"Wireguard1": keenetic.hide_keys(wg_iface())})
        self.assertEqual(t2["peers"][0]["fp"], t["peers"][0]["fp"])
        self.assertNotIn(KEY_A, json.dumps(t))

    def test_endpoint_from_show_wins(self):
        t = tunnel({"Wireguard1": wg_iface()}, {"Wireguard1": keenetic._wg_conf(wg_conf())})
        self.assertEqual(t["peers"][0]["endpoint"], "203.0.113.5:45187")

    def test_endpoint_none_when_unknown(self):
        t = tunnel({"Wireguard1": wg_iface(peers=[peer(**{"remote-endpoint-address": "0.0.0.0"})])})
        self.assertIsNone(t["peers"][0]["endpoint"])

    def test_amnezia_true_and_false(self):
        for asc, expected in ((AMNEZIA, True), (STANDARD, False), (None, False)):
            c = keenetic._wg_conf(wg_conf(asc=asc))
            self.assertIs(c["amnezia"], expected, asc)
            self.assertIs(tunnel({"Wireguard1": wg_iface()}, {"Wireguard1": c})["amnezia"], expected)

    def test_amnezia_by_custom_header_only(self):
        asc = dict(STANDARD, h1="777")
        self.assertTrue(keenetic._wg_conf(wg_conf(asc=asc))["amnezia"])

    def test_wg_conf_junk(self):
        self.assertIsNone(keenetic._wg_conf(None))
        self.assertIsNone(keenetic._wg_conf([1]))
        c = keenetic._wg_conf({"asc": "x", "peer": [1, "s", {"key": KEY_A, "keepalive-interval": "bad",
                                                             "endpoint": "x", "allow-ips": [5, {"address": ""}]}]})
        self.assertFalse(c["amnezia"])
        self.assertEqual(len(c["peers"]), 1)
        self.assertIsNone(c["peers"][0]["endpoint"])
        self.assertIsNone(c["peers"][0]["keepalive_s"])
        self.assertEqual(c["peers"][0]["allowed"], [])

    def test_wg_conf_single_peer_not_list_and_masks(self):
        c = keenetic._wg_conf({"peer": {"key": KEY_A, "allow-ips": [
            {"address": "198.51.100.0", "mask": "255.255.255.0"}, {"address": "192.0.2.9"},
            {"address": "192.0.2.10", "mask": "bad"}]}})
        self.assertEqual(c["peers"][0]["allowed"], ["198.51.100.0/24", "192.0.2.9/32", "192.0.2.10"])

    def test_wg_conf_drops_secrets(self):
        c = keenetic._wg_conf({"private-key": "SECRET-X", "peer": [{"key": KEY_A, "preshared-key": "SECRET-Y"}]})
        self.assertNotIn("SECRET", json.dumps(c))
        self.assertNotIn(KEY_A, json.dumps(c))

    def test_junk_values_do_not_crash(self):
        f = wg_iface(peers=["junk", None, 5, peer(**{"last-handshake": "soon", "online": "yes", "enabled": 1})],
                     uptime=True)
        f["summary"] = {"layer": {}}
        t = tunnel({"Wireguard1": f})
        self.assertIsNone(t["uptime_s"])
        self.assertEqual(len(t["peers"]), 1)
        p = t["peers"][0]
        self.assertIsNone(p["handshake"])
        self.assertIsNone(p["last_handshake_s"])
        self.assertIsNone(p["online"])
        self.assertIsNone(p["enabled"])

    def test_junk_peer_list_shapes(self):
        f = wg_iface()
        f["wireguard"]["peer"] = peer()  # одиночный dict вместо списка
        self.assertEqual(len(tunnel({"Wireguard1": f})["peers"]), 1)
        f["wireguard"] = "oops"
        self.assertEqual(tunnel({"Wireguard1": f})["peers"], [])

    def test_negative_handshake_is_unknown(self):
        t = tunnel({"Wireguard1": wg_iface(peers=[peer(**{"last-handshake": -1})])})
        self.assertIsNone(t["peers"][0]["handshake"])

    def test_enabled_fallback_to_state(self):
        for state, expected in (("up", True), ("down", False), ("weird", None)):
            f = wg_iface(state=state)
            f["summary"] = {}
            self.assertIs(tunnel({"Wireguard1": f})["enabled"], expected)

    def test_non_wireguard_kinds(self):
        ifaces = {n: {"id": n, "type": t, "description": "x", "state": "up", "connected": "yes"}
                  for n, t in (("OpenVPN0", "OpenVPN"), ("L2TP0", "L2TP"), ("PPTP0", "PPTP"), ("SSTP0", "SSTP"),
                               ("IKE0", "IKE"), ("IPsec0", "IPsec"))}
        by = {t["id"]: t for t in norm(ifaces)["vpn"]}
        self.assertEqual({k: v["kind"] for k, v in by.items()},
                         {"OpenVPN0": "openvpn", "L2TP0": "l2tp", "PPTP0": "pptp", "SSTP0": "sstp",
                          "IKE0": "ikev2", "IPsec0": "ipsec"})
        for t in by.values():
            self.assertEqual(t["role"], "client")
            self.assertIsNone(t["amnezia"])
            self.assertEqual(t["peers"], [])
            self.assertTrue(t["link"])

    def test_non_dict_interface_entries_skipped(self):
        out = norm({"Weird": "x", "Wireguard1": wg_iface()})
        self.assertEqual([t["id"] for t in out["vpn"]], ["Wireguard1"])


class KeysTest(unittest.TestCase):
    def test_key_fp(self):
        self.assertEqual(len(keenetic.key_fp(KEY_A)), 12)
        self.assertEqual(keenetic.key_fp(KEY_A), keenetic.key_fp(KEY_A))
        self.assertNotEqual(keenetic.key_fp(KEY_A), keenetic.key_fp(KEY_B))
        for bad in (None, "", 5, ["x"]):
            self.assertIsNone(keenetic.key_fp(bad))

    def test_hide_keys(self):
        src = {"public-key": KEY_A, "private-key": "S1", "psk": "S2", "preshared-key": "S3", "Password": "S4",
               "secret": "S5", "passwd": "S6", "nested": [{"public-key": KEY_B, "x": 1, "pre-shared-key": "S7"}],
               "keep": "ok"}
        out = keenetic.hide_keys(src)
        self.assertEqual(out["public-key-fp"], keenetic.key_fp(KEY_A))
        self.assertEqual(out["nested"][0]["public-key-fp"], keenetic.key_fp(KEY_B))
        self.assertEqual(out["keep"], "ok")
        text = json.dumps(out)
        for s in ("S1", "S2", "S3", "S4", "S5", "S6", "S7", KEY_A, KEY_B, '"public-key"'):
            self.assertNotIn(s, text)

    def test_hide_keys_scalars(self):
        self.assertEqual(keenetic.hide_keys(5), 5)
        self.assertIsNone(keenetic.hide_keys(None))
        self.assertEqual(keenetic.hide_keys([1, "a"]), [1, "a"])


class CollectTest(unittest.TestCase):
    def run_collect(self, resp):
        client = FakeClient(resp)
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.collect(HOST)
        return out, client

    def test_requested_paths_and_no_full_config(self):
        ifaces = {"Wireguard0": wg_iface("Wireguard0"), "Wireguard1": wg_iface("Wireguard1"),
                  "OpenVPN0": {"type": "OpenVPN", "id": "OpenVPN0"}, "Bridge0": {"type": "Bridge"}}
        out, client = self.run_collect(responses(ifaces, {"Wireguard0": wg_conf(), "Wireguard1": wg_conf()}))
        self.assertNotIn("interface", client.paths)
        allowed = set(keenetic.READS.values()) | {"interface/Wireguard0/wireguard", "interface/Wireguard1/wireguard"}
        self.assertEqual(set(client.paths) - allowed, set())
        self.assertIn("interface/Wireguard0/wireguard", client.paths)
        self.assertNotIn("interface/OpenVPN0/wireguard", client.paths)
        self.assertEqual(out["kind"], "keenetic")
        self.assertEqual(set(out["data"]["vpn_conf"]), {"Wireguard0", "Wireguard1"})

    def test_bad_interface_ids_not_requested(self):
        bad = {"../x": wg_iface("x"), "Wireguard0/peer": wg_iface("y"), "0Wireguard": wg_iface("z"),
               "A" * 40: wg_iface("w"), "Wireguard9": wg_iface("Wireguard9")}
        out, client = self.run_collect(responses(bad, {"Wireguard9": wg_conf()}))
        wg_paths = [p for p in client.paths if p.startswith("interface")]
        self.assertEqual(wg_paths, ["interface/Wireguard9/wireguard"])
        self.assertEqual(list(out["data"]["vpn_conf"]), ["Wireguard9"])

    def test_privacy_guard(self):
        iface = wg_iface()
        iface["wireguard"]["private-key"] = "SECRET-PRIV-1"
        iface["wireguard"]["peer"][0]["preshared-key"] = "SECRET-PSK-2"
        iface["wireguard"]["peer"][0]["psk"] = "SECRET-PSK-3"
        iface["password"] = "SECRET-PASS-4"
        conf = wg_conf()
        conf["private-key"] = "SECRET-PRIV-5"
        conf["peer"][0]["preshared-key"] = "SECRET-PSK-6"
        conf["peer"][0]["password"] = "SECRET-PASS-7"
        out, _ = self.run_collect(responses({"Wireguard1": iface}, {"Wireguard1": conf}))
        text = json.dumps(out)
        self.assertNotIn("SECRET", text)
        for k in ("private-key", "psk", "preshared-key", "password", '"public-key"', KEY_A):
            self.assertNotIn(k, text)
        self.assertIn(keenetic.key_fp(KEY_A), text)
        # и через нормализацию
        self.assertNotIn(KEY_A, json.dumps(keenetic.normalize(out)))

    def test_collect_end_to_end_normalize(self):
        out, _ = self.run_collect(responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf(asc=AMNEZIA)}))
        n = routers.normalize(out)
        self.assertEqual(len(n["vpn"]), 1)
        self.assertTrue(n["vpn"][0]["amnezia"])
        self.assertEqual(n["vpn"][0]["role"], "client")

    def test_conf_failure_goes_to_errors(self):
        ifaces = {"Wireguard0": wg_iface("Wireguard0"), "Wireguard1": wg_iface("Wireguard1")}
        r = responses(ifaces, {"Wireguard1": wg_conf()})
        r["interface/Wireguard0/wireguard"] = keenetic.KeeneticError("interface/Wireguard0/wireguard: HTTP 500")
        out, _ = self.run_collect(r)
        self.assertIn("Wireguard0", out["errors"]["vpn_conf"])
        self.assertNotIn("Wireguard1", out["errors"]["vpn_conf"])
        self.assertIn("Wireguard1", out["data"]["vpn_conf"])
        self.assertNotIn("Wireguard0", out["data"]["vpn_conf"])
        n = keenetic.normalize(out)
        by = {t["id"]: t for t in n["vpn"]}
        self.assertIsNone(by["Wireguard0"]["role"])
        self.assertEqual(by["Wireguard1"]["role"], "client")

    def test_interfaces_failure(self):
        r = {"show/interface": keenetic.KeeneticError("show/interface: HTTP 500")}
        out, client = self.run_collect(r)
        self.assertIn("interfaces", out["errors"])
        self.assertNotIn("vpn_conf", out["data"])
        n = keenetic.normalize(out)
        self.assertEqual((n["vpn"], n["vpn_kinds"]), ([], []))
        self.assertFalse([p for p in client.paths if p.startswith("interface")])

    def test_login_failure(self):
        with mock.patch.object(keenetic, "connect", side_effect=keenetic.KeeneticError("нет входа")):
            out = keenetic.collect(HOST)
        self.assertIn("login", out["errors"])
        self.assertIsNone(routers.normalize(out))


class PollTest(unittest.TestCase):
    def test_conf_read_once_per_interface(self):
        client = FakeClient(responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf()}))
        with mock.patch.object(keenetic, "connect", return_value=client):
            poll = keenetic.vpn_poll(HOST)
            first = poll()
            second = poll()
        self.assertEqual(client.paths.count("interface/Wireguard1/wireguard"), 1)
        self.assertEqual(client.paths.count("show/interface"), 2)
        self.assertEqual(first, second)
        self.assertEqual(first[0]["role"], "client")
        self.assertEqual(first[0]["peers"][0]["allowed"], ["0.0.0.0/0"])

    def test_new_interface_triggers_conf_read(self):
        resp = responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf(), "Wireguard2": wg_conf()})
        client = FakeClient(resp)
        with mock.patch.object(keenetic, "connect", return_value=client):
            poll = keenetic.vpn_poll(HOST)
            poll()
            resp["show/interface"] = {"Wireguard1": wg_iface(), "Wireguard2": wg_iface("Wireguard2")}
            out = poll()
        self.assertEqual(client.paths.count("interface/Wireguard1/wireguard"), 1)
        self.assertEqual(client.paths.count("interface/Wireguard2/wireguard"), 1)
        self.assertEqual({t["id"] for t in out}, {"Wireguard1", "Wireguard2"})

    def test_poll_has_no_secrets_and_no_full_config(self):
        iface = wg_iface()
        iface["wireguard"]["private-key"] = "SECRET-1"
        client = FakeClient(responses({"Wireguard1": iface}, {"Wireguard1": wg_conf()}))
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.vpn_poll(HOST)()
        self.assertNotIn("SECRET", json.dumps(out))
        self.assertNotIn(KEY_A, json.dumps(out))
        self.assertNotIn("interface", client.paths)

    def test_reconnect_on_401(self):
        bad = FakeClient({"show/interface": keenetic.KeeneticError("show/interface: HTTP 401")})
        good = FakeClient(responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf()}))
        with mock.patch.object(keenetic, "connect", side_effect=[bad, good]) as conn:
            out = keenetic.vpn_poll(HOST)()
        self.assertEqual(conn.call_count, 2)
        self.assertEqual(out[0]["id"], "Wireguard1")

    def test_reconnect_on_401_from_conf(self):
        bad = FakeClient(responses({"Wireguard1": wg_iface()}))
        bad.responses["interface/Wireguard1/wireguard"] = keenetic.KeeneticError("x: HTTP 401")
        good = FakeClient(responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf()}))
        with mock.patch.object(keenetic, "connect", side_effect=[bad, good]) as conn:
            out = keenetic.vpn_poll(HOST)()
        self.assertEqual(conn.call_count, 2)
        self.assertEqual(out[0]["role"], "client")

    def test_other_errors_not_retried(self):
        bad = FakeClient({"show/interface": keenetic.KeeneticError("show/interface: HTTP 500")})
        with mock.patch.object(keenetic, "connect", return_value=bad) as conn:
            with self.assertRaises(keenetic.KeeneticError):
                keenetic.vpn_poll(HOST)()
        self.assertEqual(conn.call_count, 1)

    def test_unexpected_answer(self):
        client = FakeClient({"show/interface": ["not", "a", "dict"]})
        with mock.patch.object(keenetic, "connect", return_value=client):
            with self.assertRaises(keenetic.KeeneticError):
                keenetic.vpn_poll(HOST)()

    ROUTES = [{"destination": "0.0.0.0/0", "gateway": "198.51.100.1", "interface": "GigabitEthernet1",
               "metric": 1000, "rejecting": False},
              {"destination": "203.0.113.0/24", "gateway": "0.0.0.0", "interface": "Wireguard1", "metric": 10},
              {"destination": "198.51.100.77/32", "interface": "Wireguard2", "rejecting": True},
              {"destination": "not-a-net", "interface": "X"}, "junk"]
    POLICY = {"Policy1": {"description": "VPN", "route4": {"route": [
        {"destination": "0.0.0.0/0", "gateway": "0.0.0.0", "interface": "Wireguard1", "metric": 1000}]}},
        "Broken": "junk"}
    HOTSPOT = {"host": [{"mac": "00:00:5e:00:53:01", "policy": "Policy1"}, {"mac": "00:00:5e:00:53:02", "policy": ""}]}

    def routes_client(self, policy=None):
        r = responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf()})
        r.update({"show/ip/route": self.ROUTES, "show/ip/policy": self.POLICY if policy is None else policy,
                  "show/ip/hotspot": self.HOTSPOT})
        return FakeClient(r)

    def test_routes_tables_and_pc_policy(self):
        client = self.routes_client()
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.vpn_poll(HOST).routes("00-00-5E-00-53-01")
        self.assertEqual(out["policy"], "Policy1")
        self.assertEqual([r["dest"] for r in out["main"]], ["0.0.0.0/0", "203.0.113.0/24"])  # rejecting и мусор — прочь
        self.assertEqual(out["tables"]["Policy1"][0]["iface"], "Wireguard1")
        self.assertNotIn("Broken", out["tables"])
        self.assertNotIn("interface", client.paths)

    def test_routes_default_policy_and_no_mac(self):
        client = self.routes_client()
        with mock.patch.object(keenetic, "connect", return_value=client):
            poll = keenetic.vpn_poll(HOST)
            self.assertIsNone(poll.routes("00:00:5E:00:53:02")["policy"])
            self.assertIsNone(poll.routes()["policy"])
        self.assertEqual(client.paths.count("show/ip/hotspot"), 2)  # клиенты нужны и без MAC: кто ходит в туннель

    def test_routes_hosts_and_names(self):
        client = self.routes_client()
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.vpn_poll(HOST).routes()
        self.assertEqual(out["names"], {"Policy1": "VPN"})
        self.assertEqual([(h["mac"], h["policy"]) for h in out["hosts"]],
                         [("00:00:5E:00:53:01", "Policy1"), ("00:00:5E:00:53:02", None)])

    def test_routes_hotspot_failure_is_not_fatal(self):
        client = self.routes_client()
        client.responses["show/ip/hotspot"] = keenetic.KeeneticError("show/ip/hotspot: HTTP 500")
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.vpn_poll(HOST).routes("00:00:5E:00:53:01")
        self.assertIsNone(out["hosts"])
        self.assertIsNone(out["policy"])

    def test_routes_policy_404_is_not_fatal(self):
        client = self.routes_client(policy=keenetic.KeeneticError("show/ip/policy: HTTP 404"))
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.vpn_poll(HOST).routes()
        self.assertEqual(out["tables"], {})
        self.assertEqual(len(out["main"]), 2)

    def test_conf_failure_is_not_fatal_in_poll(self):
        client = FakeClient(responses({"Wireguard1": wg_iface()}))
        client.responses["interface/Wireguard1/wireguard"] = keenetic.KeeneticError("x: HTTP 500")
        with mock.patch.object(keenetic, "connect", return_value=client):
            out = keenetic.vpn_poll(HOST)()
        self.assertIsNone(out[0]["role"])


class FakeModule:
    """Модуль роутера без VPN_KINDS: VPN ему неизвестны."""
    FORWARD_KINDS = ("upnp",)

    @staticmethod
    def normalize(raw):
        t = {"id": "Wireguard1", "kind": "wireguard", "peers": []}
        return {"kind": "fake", "clients": [], "forwards": [], "forward_kinds": ["upnp"],
                "vpn": [t], "vpn_kinds": ["wireguard"]}


class RoutersNormalizeTest(unittest.TestCase):
    def test_module_without_vpn_kinds(self):
        with mock.patch.dict(routers.MODULES, {"fake": FakeModule}):
            out = routers.normalize({"kind": "fake", "data": {}})
        self.assertEqual(out["vpn_kinds"], [])
        self.assertEqual(out["vpn"], [])
        self.assertEqual(out["forward_kinds"], ["upnp"])

    def test_kind_not_in_module_vpn_kinds_dropped(self):
        class M(FakeModule):
            VPN_KINDS = ("wireguard",)

            @staticmethod
            def normalize(raw):
                return {"kind": "fake", "vpn": [{"id": "A", "kind": "wireguard"}, {"id": "B", "kind": "openvpn"},
                                                {"id": "C"}],
                        "vpn_kinds": ["wireguard", "openvpn"]}
        with mock.patch.dict(routers.MODULES, {"fake": M}):
            out = routers.normalize({"kind": "fake", "data": {}})
        self.assertEqual([t["id"] for t in out["vpn"]], ["A"])
        self.assertEqual(out["vpn_kinds"], ["wireguard"])

    def test_missing_vpn_keys(self):
        class M(FakeModule):
            VPN_KINDS = ("wireguard",)

            @staticmethod
            def normalize(raw):
                return {"kind": "fake"}
        with mock.patch.dict(routers.MODULES, {"fake": M}):
            out = routers.normalize({"kind": "fake", "data": {}})
        self.assertEqual((out["vpn"], out["vpn_kinds"]), ([], []))

    def test_keenetic_through_routers(self):
        raw = {"kind": "keenetic", "data": {"interfaces": {"Wireguard1": wg_iface()}}, "errors": {}}
        out = routers.normalize(raw)
        self.assertEqual(out["vpn_kinds"], list(keenetic.VPN_KINDS))
        self.assertEqual(len(out["vpn"]), 1)

    def test_vpn_poll_no_module(self):
        with mock.patch.object(routers, "detect", return_value=None):
            fn, why = routers.vpn_poll(HOST)
        self.assertIsNone(fn)
        self.assertTrue(why)

    def test_vpn_poll_module_without_support(self):
        with mock.patch.dict(routers.MODULES, {"fake": FakeModule}), \
                mock.patch.object(routers, "detect", return_value=("fake", "X")):
            fn, why = routers.vpn_poll(HOST)
        self.assertIsNone(fn)
        self.assertIn("VPN", why)

    def test_vpn_poll_no_credentials(self):
        class M(FakeModule):
            vpn_poll = staticmethod(lambda host: lambda: [])
            credential_target = staticmethod(lambda host: "t")
        with mock.patch.dict(routers.MODULES, {"fake": M}), \
                mock.patch.object(routers, "detect", return_value=("fake", "X")), \
                mock.patch.object(routers.credentials, "load", return_value=None):
            fn, why = routers.vpn_poll(HOST)
        self.assertIsNone(fn)
        self.assertTrue(why)

    def test_vpn_poll_ok_and_error(self):
        class M(FakeModule):
            vpn_poll = staticmethod(lambda host: "POLL")
            credential_target = staticmethod(lambda host: "t")
        with mock.patch.dict(routers.MODULES, {"fake": M}), \
                mock.patch.object(routers, "detect", return_value=("fake", "X")), \
                mock.patch.object(routers.credentials, "load", return_value=("u", "p")):
            self.assertEqual(routers.vpn_poll(HOST), ("POLL", None))

        def boom(host):
            raise RuntimeError("fail")
        M.vpn_poll = staticmethod(boom)
        with mock.patch.dict(routers.MODULES, {"fake": M}), \
                mock.patch.object(routers, "detect", return_value=("fake", "X")), \
                mock.patch.object(routers.credentials, "load", return_value=("u", "p")):
            fn, why = routers.vpn_poll(HOST)
        self.assertIsNone(fn)
        self.assertIn("fail", why)


class VpnLinesTest(unittest.TestCase):
    def tunnels(self):
        ifaces = {
            "Wireguard0": wg_iface("Wireguard0"),
            "Wireguard1": wg_iface("Wireguard1", state="down", connected="no", link="down",
                                   peers=[peer(KEY_B, **{"last-handshake": NEVER})]),
            "Wireguard2": wg_iface("Wireguard2", connected="no", link="pending"),
        }
        ifaces["Wireguard1"]["summary"]["layer"]["conf"] = "disabled"
        conf = {"Wireguard0": keenetic._wg_conf(wg_conf(asc=AMNEZIA))}
        return norm(ifaces, conf)["vpn"]

    def test_no_kinds(self):
        self.assertIn("нечем проверить", cli.vpn_lines([], []))

    def test_no_tunnels(self):
        s = cli.vpn_lines([], ["wireguard", "openvpn"])
        self.assertIn("туннелей нет", s)
        self.assertIn("wireguard, openvpn", s)

    def test_states(self):
        s = cli.vpn_lines(self.tunnels(), list(keenetic.VPN_KINDS))
        self.assertIn("●", s)
        self.assertIn("○", s)
        self.assertIn("✗", s)
        self.assertIn("AmneziaWG", s)
        self.assertIn("рукопожатия не было", s)
        self.assertIn("рукопожатие 23 с назад", s)
        self.assertIn("клиент", s)

    def test_unknown_link_state(self):
        t = self.tunnels()[0]
        t["link"] = None
        t["role"] = None
        s = cli.vpn_lines([t], ["wireguard"])
        self.assertIn("? канал неизвестен", s)
        self.assertIn("роль ?", s)

    def test_no_addresses_or_keys(self):
        import re
        s = cli.vpn_lines(self.tunnels(), list(keenetic.VPN_KINDS))
        self.assertIsNone(re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", s))
        self.assertNotIn(KEY_A, s)
        self.assertNotIn("203.0.113", s)

    def test_peer_without_traffic_or_handshake(self):
        t = self.tunnels()[0]
        t["peers"][0].update({"rx": None, "tx": None, "last_handshake_s": None, "handshake": None, "fp": None})
        s = cli.vpn_lines([t], ["wireguard"])
        self.assertIn("рукопожатие ?", s)
        self.assertIn("пир ?", s)
        self.assertNotIn("принято", s)


class RouterCheckTest(unittest.TestCase):
    def check(self, resp):
        client = FakeClient(resp)
        with mock.patch.object(routers, "detect", return_value=("keenetic", "Test")), \
                mock.patch.object(keenetic, "connect", return_value=client):
            return ops.router_check(HOST), client

    def test_ok(self):
        res, client = self.check(responses({"Wireguard1": wg_iface()}, {"Wireguard1": wg_conf()}))
        self.assertEqual(len(res["vpn"]), 1)
        self.assertEqual(res["vpn_kinds"], list(keenetic.VPN_KINDS))
        names = [r["name"] for r in res["rows"]]
        self.assertIn("interfaces", names)
        self.assertNotIn("vpn_conf", names)
        self.assertNotIn("interface", client.paths)
        self.assertNotIn(KEY_A, json.dumps(res))

    def test_conf_error_row(self):
        r = responses({"Wireguard1": wg_iface()})
        r["interface/Wireguard1/wireguard"] = keenetic.KeeneticError("x: HTTP 500")
        res, _ = self.check(r)
        row = [x for x in res["rows"] if x["name"] == "vpn_conf"]
        self.assertEqual(len(row), 1)
        self.assertFalse(row[0]["ok"])
        self.assertIsNone(res["vpn"][0]["role"])

    def test_interfaces_error(self):
        res, _ = self.check({"show/interface": keenetic.KeeneticError("show/interface: HTTP 500")})
        self.assertEqual((res["vpn"], res["vpn_kinds"]), ([], []))
        row = [x for x in res["rows"] if x["name"] == "interfaces"][0]
        self.assertFalse(row["ok"])

    def test_no_module(self):
        with mock.patch.object(routers, "detect", return_value=None):
            with self.assertRaises(ops.OpError):
                ops.router_check(HOST)

    def test_login_error(self):
        with mock.patch.object(routers, "detect", return_value=("keenetic", "Test")), \
                mock.patch.object(keenetic, "connect", side_effect=keenetic.KeeneticError("нет входа")):
            with self.assertRaises(ops.OpError):
                ops.router_check(HOST)


if __name__ == "__main__":
    unittest.main()
