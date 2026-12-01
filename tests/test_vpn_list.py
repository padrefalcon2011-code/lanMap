"""«vpn list» (V2): туннели ПК и роутера одним списком; роутер недоступен — ПК всё равно виден."""
import unittest
from unittest.mock import patch

from lanmap import cli, ops


def tunnel(**kw):
    base = {"id": "pc:if:{00000000-0000-0000-0000-000000000001}", "kind": "openvpn", "label": "Работа",
            "source": ["adapter"], "confidence": "known", "enabled": None, "link": True, "if_index": 7,
            "luid": 1, "guid": "{00000000-0000-0000-0000-000000000001}", "description": "TAP", "if_type": 6,
            "rx": 2048, "tx": 4096, "uptime_s": None, "peers": [], "default_route": False, "notes": []}
    return {**base, **kw}


PC = {"tunnels": [
    tunnel(),
    tunnel(id="pc:wg:Дом", kind="wireguard", label="Дом", source=["service", "adapter"], enabled=True,
           link=True, default_route=True,
           peers=[{"fp": "abcdef012345", "endpoint": "203.0.113.5:51820", "last_handshake_s": 12,
                   "handshake": "seen", "rx": 100, "tx": 200}]),
    tunnel(id="pc:wg:Офис", kind="wireguard", label="Офис", enabled=False, link=False, rx=None, tx=None),
    tunnel(id="pc:ras:Банк", kind="ikev2", label="Банк", enabled=False, link=False, rx=None, tx=None),
    tunnel(id="pc:if:x", kind="unknown", label="Неизвестный", confidence="maybe", link=False, rx=None, tx=None,
           notes=["wg.exe не найден — рукопожатия не видно"]),
], "checked": ["adapters", "services", "ras"], "errors": {"wg": "нет прав"}, "route": None}


class PcLinesTests(unittest.TestCase):
    def test_states_and_no_addresses(self):
        text = cli.pc_vpn_lines(PC)
        self.assertIn("VPN этого ПК: 5", text)
        self.assertIn("● поднят", text)
        self.assertIn("○ выключен", text)
        self.assertIn("○ не подключён", text)                 # адаптер без службы: выключен или упал — не понять
        self.assertIn("возможно, VPN", text)
        self.assertIn("весь трафик", text)
        self.assertIn("рукопожатие 12 с назад", text)
        self.assertIn("wg.exe не найден", text)
        self.assertIn("! рукопожатия: нет прав", text)
        self.assertNotIn("203.0.113.5", text)                  # адрес сервера не печатается
        self.assertNotIn("{00000000", text)

    def test_empty(self):
        text = cli.pc_vpn_lines({"tunnels": [], "checked": [], "errors": {}, "route": None})
        self.assertIn("VPN этого ПК: 0 (проверено: ничего)", text)


class VpnListTests(unittest.TestCase):
    def test_router_unreachable_keeps_pc(self):
        def broken(_host):
            raise OSError("нет связи")
        with patch("lanmap.collectors.vpn_local.collect", return_value=PC), \
                patch("lanmap.routers.vpn_poll", side_effect=broken):
            result = ops.vpn_list("192.0.2.1")
        self.assertIs(result["pc"], PC)
        self.assertEqual(result["router"]["tunnels"], [])
        self.assertIn("OSError", result["router"]["error"])

    def test_router_without_login(self):
        with patch("lanmap.collectors.vpn_local.collect", return_value=PC), \
                patch("lanmap.routers.vpn_poll", return_value=(None, "вход в роутер не настроен")):
            result = ops.vpn_list("192.0.2.1")
        self.assertEqual(result["router"]["error"], "вход в роутер не настроен")

    def test_router_tunnels(self):
        router = [{"id": "Wireguard0", "kind": "wireguard", "role": "client", "label": "VPN", "enabled": True,
                   "link": True, "peers": []}]
        with patch("lanmap.collectors.vpn_local.collect", return_value=PC) as collect, \
                patch("lanmap.routers.vpn_poll", return_value=(lambda: router, None)), \
                patch("lanmap.routers.detect", return_value=("keenetic", {})):
            result = ops.vpn_list("192.0.2.1")
        self.assertEqual(result["router"]["tunnels"], router)
        self.assertIn("wireguard", result["router"]["kinds"])
        self.assertTrue(collect.call_args.args[0])             # маршрут проверяется к якорю из настроек


if __name__ == "__main__":
    unittest.main()
