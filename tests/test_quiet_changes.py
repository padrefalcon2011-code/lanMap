"""B3: изменения без шума — важное и мелочи, «плавающие» порты, резервации, показ в отчёте."""
import unittest

from lanmap import changes

try:  # как в test_aiparse: модуль test_core один (он задаёт LANMAP_DATA), а не две копии под разными именами
    from test_core import finish_snapshot, mdev, model
except ImportError:
    from tests.test_core import finish_snapshot, mdev, model

A, B, C = "00:00:5E:00:53:01", "00:00:5E:00:53:02", "00:00:5E:00:53:03"
TESTED = {22, 23, 80, 443, 445, 554, 8080}


def cmp(old, new):
    return changes.compare(old, new, TESTED, TESTED)


def items(c, key):
    return {x["what"]: x for x in c["by_key"].get(key, [])}


class ClassifyTest(unittest.TestCase):
    def test_nothing_important(self):
        old = model([mdev(A, ["192.0.2.10"], ports=[80]), mdev(B, ["192.0.2.11"], alive=False)])
        new = model([mdev(A, ["192.0.2.12"], ports=[80, 8080]), mdev(B, ["192.0.2.11"])])
        c = cmp(old, new)
        self.assertEqual((c["important"], c["minor"]), (0, c["total"]))
        self.assertTrue(c["total"] >= 2)
        self.assertTrue(all(x["minor"] for x in c["by_key"][A]))

    def test_important_kinds(self):
        old = model([mdev(A, ["192.0.2.10"], ports=[80], firmware="1.0"), mdev(B, ["192.0.2.11"], ports=[80])])
        new = model([mdev(A, ["192.0.2.10"], ports=[80], firmware="1.1"), mdev(B, ["192.0.2.11"], ports=[23, 80]),
                     mdev(C, ["192.0.2.12"])])
        c = cmp(old, new)
        self.assertFalse(items(c, A)["firmware"]["minor"])
        self.assertFalse(items(c, B)["port_open"]["minor"])        # Telnet — опасный порт
        self.assertFalse(items(c, C)["new"]["minor"])
        self.assertEqual(c["important"], 3)
        self.assertEqual(c["important"] + c["minor"], c["total"])

    def test_safe_new_port_is_minor(self):
        old = model([mdev(A, ["192.0.2.10"], ports=[80])])
        new = model([mdev(A, ["192.0.2.10"], ports=[80, 443])])
        c = cmp(old, new)
        self.assertTrue(items(c, A)["port_open"]["minor"])
        self.assertEqual(c["important"], 0)

    def test_floating_dangerous_port_is_minor(self):
        old = model([mdev(A, ["192.0.2.10"], ports=[80])])
        dev = mdev(A, ["192.0.2.10"], ports=[80, 445])
        dev["history"] = {"alive_old": 9, "ports": {80: 9, 445: 2}}   # 445 был в 2 из 9 — плавает
        c = cmp(old, model([dev]))
        self.assertTrue(items(c, A)["port_open"]["minor"])
        dev["history"] = {"alive_old": 9, "ports": {"80": 9}}          # впервые — не плавает (ключи из JSON)
        c = cmp(old, model([dev]))
        self.assertFalse(items(c, A)["port_open"]["minor"])

    def test_floating_rule(self):
        dev = {"history": {"alive_old": 3, "ports": {445: 1}}}
        self.assertFalse(changes.floating(dev, 445))   # 2 из 4 — не меньше половины
        dev = {"history": {"alive_old": 4, "ports": {445: 1}}}
        self.assertTrue(changes.floating(dev, 445))    # 2 из 5
        self.assertFalse(changes.floating({}, 445))

    def test_reserved_address_change_is_important(self):
        old = model([mdev(A, ["192.0.2.10"])])
        new = model([mdev(A, ["192.0.2.20"])], router={"reservations": [{"mac": A.lower(), "ip": "192.0.2.10"}]})
        c = cmp(old, new)
        self.assertFalse(items(c, A)["ip"]["minor"])
        new["router"]["reservations"] = []
        self.assertTrue(items(cmp(old, new), A)["ip"]["minor"])

    def test_device_with_mixed_items_counts_once_as_important(self):
        old = model([mdev(A, ["192.0.2.10"], ports=[80], firmware="1")])
        new = model([mdev(A, ["192.0.2.11"], ports=[80], firmware="2")])
        c = cmp(old, new)
        self.assertEqual((c["important"], c["minor"]), (1, 0))

    def test_summary_line(self):
        old = model([mdev(A, ["192.0.2.10"])])
        new = model([mdev(A, ["192.0.2.11"])])
        self.assertIn("): важных 0 · мелочей 1,", changes.summary(cmp(old, new)))


class HistoryPortsTest(unittest.TestCase):
    def test_ports_counted_only_when_alive(self):
        import tempfile
        from pathlib import Path
        from lanmap import history
        from lanmap.util import write_json
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            net = {"interface": {"network": "192.0.2.0/24"}}
            for i, (alive, ports) in enumerate(((True, [80, 445]), (False, [445]), (True, [80]))):
                snap = finish_snapshot(base / f"2026-01-0{i + 1}_100000", started=f"2026-01-0{i + 1}T10:00", **net)
                write_json(snap / "devices.json", {"devices": [mdev(A, ["192.0.2.10"], alive=alive, ports=ports)]})
            now = finish_snapshot(base / "2026-01-05_100000", started="2026-01-05T10:00", **net)
            h = history.observe(now, [mdev(A, ["192.0.2.10"], ports=[80])])["by_key"][A]
            self.assertEqual(h["alive_old"], 2)
            self.assertEqual(h["ports"], {80: 2, 445: 1})


class RenderTest(unittest.TestCase):
    def test_minor_folded(self):
        from lanmap.report import _changes
        old = model([mdev(A, ["192.0.2.10"], ports=[80]), mdev(B, ["192.0.2.11"], alive=False)])
        new = model([mdev(A, ["192.0.2.12"], ports=[80]), mdev(B, ["192.0.2.11"])])
        new["changes"] = cmp(old, new)
        html = _changes(new)
        self.assertIn('<b class="good">0 важных</b>', html)
        self.assertIn("Важного не случилось", html)
        self.assertIn('<details class="cminor">', html)
        self.assertIn("ещё 2 мелочи", html)
        self.assertLess(html.index("cminor"), html.index("Изменились по мелочи"))


if __name__ == "__main__":
    unittest.main()
