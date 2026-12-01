"""Этап среза VPN: сравнение туннелей, старый срез без файла, приватность raw/vpn.json (Р5)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("LANMAP_DATA", TMP.name)

from lanmap import changes, snapshot, vpn  # noqa: E402
from lanmap.util import write_json  # noqa: E402


def tun(tid, state="up", label=None):
    return {"id": tid, "label": label, "state": state}


def model(vpn_raw, name="2026-01-01_000000"):
    return {"snapshot": name, "meta": {"started": "2026-01-01T00:00:00"}, "router": None, "devices": [], "vpn": vpn_raw}


class VpnChangesTest(unittest.TestCase):
    def cmp(self, old, new):
        return changes.compare(model(old), model(new), set(), set())

    def test_appeared_gone_state(self):
        old = {"tunnels": [tun("a", "up", "Работа"), tun("b", "up")]}
        new = {"tunnels": [tun("a", "down", "Работа"), tun("c", "idle", "Дача")]}
        c = self.cmp(old, new)
        self.assertEqual(c["vpn"], ["VPN «Работа»: работает → не работает", "VPN «Дача»: появился", "VPN «b»: исчез"])
        self.assertEqual(c["total"], 3)
        self.assertIn("VPN изменений 3", changes.summary(c))

    def test_no_vpn_in_one_model(self):
        some = {"tunnels": [tun("a")]}
        self.assertEqual(self.cmp(None, some)["vpn"], [])
        self.assertEqual(self.cmp(some, None)["vpn"], [])
        self.assertEqual(self.cmp(some, some)["vpn"], [])

    def test_report_group(self):
        from lanmap.report import _changes
        c = self.cmp({"tunnels": []}, {"tunnels": [tun("a", "up", "Работа")]})
        html = _changes({"changes": c, "devices": []})
        self.assertIn("VPN «Работа»: появился", html)


class VpnModelTest(unittest.TestCase):
    def test_stage_registered_not_core(self):
        self.assertEqual(snapshot.STAGES["vpn"], "VPN")
        self.assertNotIn("vpn.json", snapshot.CORE_RAW)

    def test_old_snapshot_has_no_vpn(self):
        from lanmap.build import make_model
        snap = Path(tempfile.mkdtemp(dir=TMP.name)) / "2026-01-05_000000"
        write_json(snap / "meta.json", {"interface": {"local_ip": "192.0.2.5", "network": "192.0.2.0/24"},
                                        "started": "2026-01-05T00:00:00", "finished": "2026-01-05T00:01:00"})
        for name in snapshot.CORE_RAW:
            write_json(snap / "raw" / name, {} if name in ("ping.json", "ports.json") else [])
        self.assertIsNone(make_model(snap)["vpn"])
        write_json(snap / "raw" / "vpn.json", {"tunnels": [tun("a")]})
        self.assertEqual(make_model(snap)["vpn"]["tunnels"][0]["id"], "a")


class VpnRawPrivacyTest(unittest.TestCase):
    def test_no_secrets_or_addresses(self):
        report = {
            "tunnels": [{"id": "pc:wg0", "where": "pc", "kind": "wireguard", "label": "Работа", "state": "up",
                         "peers": 1, "fp": "AbCdEfFpKey",
                         "server": "203.0.113.77", "target": "198.51.100.99", "psk": "PSKVALUE",
                         "password": "hunter2", "secret": "S", "private_key": "P"}],
            "router": {"state": "up", "cause": None, "address": "203.0.113.5"},
            "router_error": None, "internet": {"internet": "up", "cause": None, "ip": "203.0.113.9"},
            "pc_errors": {},
        }
        text = json.dumps(vpn.raw(report), ensure_ascii=False)
        for bad in ("private", "psk", "secret", "password"):
            self.assertNotIn(bad, text.lower())
        for addr in ("203.0.113.77", "198.51.100.99", "203.0.113.5", "203.0.113.9", "AbCdEfFpKey", "hunter2"):
            self.assertNotIn(addr, text)


if __name__ == "__main__":
    unittest.main()
