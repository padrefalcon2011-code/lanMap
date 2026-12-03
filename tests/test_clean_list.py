"""B4: чистый список устройств — забыть, склеить MAC, «давно не видели», кандидаты на склейку."""
import datetime as dt
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from test_core import mdev, model, finish_snapshot
except ImportError:
    from tests.test_core import mdev, model, finish_snapshot

from lanmap import history, ops, registry, report
from lanmap.util import UserError, write_json

M1 = "00:00:5E:00:53:01"
M2 = "00:00:5E:00:53:02"
M3 = "00:00:5E:00:53:03"
M4 = "00:00:5E:00:53:04"
P1 = "02:00:5E:00:53:11"   # частный (случайный)
P2 = "02:00:5E:00:53:12"


class TmpData(unittest.TestCase):
    """Своя папка данных на каждый тест."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        p = mock.patch.dict(os.environ, {"LANMAP_DATA": self._tmp.name})
        p.start()
        self.addCleanup(p.stop)


class ForgetTest(TmpData):
    def test_forget_creates_entry(self):
        res = ops.forget(M1)
        self.assertEqual(res, {"key": M1, "hidden": True})
        e = registry.load()["devices"][M1]
        self.assertIs(e["hidden"], True)
        self.assertTrue(e["hidden_at"])

    def test_unforget_clears_both(self):
        ops.forget(M1)
        ops.forget(M1, False)
        e = registry.load()["devices"][M1]
        self.assertNotIn("hidden", e)
        self.assertNotIn("hidden_at", e)

    def test_unforget_unknown_is_harmless(self):
        self.assertEqual(ops.forget(M2, False), {"key": M2, "hidden": False})
        self.assertNotIn(M2, registry.load()["devices"])

    def test_bad_key(self):
        for bad in ("", None, 5, "x" * 81):
            with self.assertRaises(UserError):
                ops.forget(bad)


class MergeTest(TmpData):
    def also(self):
        return {k: v.get("also_macs") for k, v in registry.load()["devices"].items()}

    def test_normalizes_and_dedups(self):
        res = ops.merge(M1.lower(), [M2.lower().replace(":", "-"), M2, M1, M3])
        self.assertEqual(res["key"], M1)
        self.assertEqual(res["also_macs"], [M2, M3])
        self.assertEqual(registry.load()["devices"][M1]["also_macs"], [M2, M3])

    def test_adds_to_existing(self):
        ops.merge(M1, [M2])
        ops.merge(M1, [M3])
        self.assertEqual(self.also()[M1], [M2, M3])

    def test_refusals(self):
        for key, others in ((M1 + "#SN1", [M2]), ("не mac", [M2]), (M1, []), (M1, ["zz"]), (M1, "x"),
                            (M1, [M1]), (M1, [5])):
            with self.assertRaises(UserError, msg=(key, others)):
                ops.merge(key, others)
        self.assertEqual(registry.load()["devices"], {})

    def test_main_is_secondary_elsewhere(self):
        ops.merge(M1, [M2])
        res = ops.merge(M2, [M3])           # M2 уже вторичный у M1 → склейка уходит к M1
        self.assertEqual(res["key"], M1)
        self.assertEqual(self.also()[M1], [M2, M3])
        self.assertNotIn(M2, registry.load()["devices"])

    def test_secondary_was_main_hands_over(self):
        ops.merge(M2, [M3])
        ops.merge(M1, [M2])
        d = self.also()
        self.assertEqual(d[M1], [M2, M3])
        self.assertIsNone(d[M2])             # цепочек нет

    def test_secondary_taken_from_third(self):
        ops.merge(M3, [M2, M4])
        ops.merge(M1, [M2])
        d = self.also()
        self.assertEqual(d[M1], [M2])
        self.assertEqual(d[M3], [M4])


class UnmergeTest(TmpData):
    def test_remove_one_then_last(self):
        ops.merge(M1, [M2, M3])
        self.assertEqual(ops.unmerge(M1, M2)["also_macs"], [M3])
        res = ops.unmerge(M1, M3.lower())
        self.assertEqual(res["also_macs"], [])
        self.assertNotIn("also_macs", registry.load()["devices"][M1])

    def test_not_merged(self):
        ops.merge(M1, [M2])
        for key, mac in ((M1, M3), (M3, M2), (M1, "zz"), (M1, None)):
            with self.assertRaises(UserError):
                ops.unmerge(key, mac)


class HistoryAliasTest(TmpData):
    def test_aliased_renames_and_prefers_alive(self):
        old = [mdev(M2, ["192.0.2.10"], alive=False), mdev(M3, ["192.0.2.11"], alive=True),
               mdev(M4, ["192.0.2.12"])]
        out = history._aliased(old, {M2: M1, M3: M1})
        by = {d["key"]: d for d in out}
        self.assertEqual(set(by), {M1, M4})
        self.assertTrue(by[M1]["alive"])
        self.assertEqual(by[M1]["mac"], M1)
        self.assertEqual(history._aliased(old, {}), old)

    def test_aliased_keeps_existing_main(self):
        old = [mdev(M1, ["192.0.2.10"], alive=False), mdev(M2, ["192.0.2.11"], alive=True)]
        out = history._aliased(old, {M2: M1})
        self.assertEqual(len(out), 1)
        self.assertFalse(out[0]["alive"])      # осталось настоящее основное, склеенное не дублирует

    def test_observe_uses_aliases(self):
        net = {"interface": {"network": "192.0.2.0/24"}}
        base = self.tmp / "snaps"
        snap = finish_snapshot(base / "2026-01-01_100000", started="2026-01-01T10:00", **net)
        write_json(snap / "devices.json", {"devices": [mdev(M2, ["192.0.2.10"], alive=True)]})
        now = finish_snapshot(base / "2026-01-05_100000", started="2026-01-05T10:00", **net)
        cur = [mdev(M1, ["192.0.2.20"])]
        plain = history.observe(now, cur)["by_key"][M1]
        self.assertEqual(plain["marks"], "·1")
        cur = [mdev(M1, ["192.0.2.20"])]
        got = history.observe(now, cur, aliases={M2: M1})["by_key"][M1]
        self.assertEqual(got["marks"], "11")
        self.assertEqual(got["first"], "2026-01-01T10:00")


class SeenTest(TmpData):
    def test_monitor_seen(self):
        p = self.tmp / "monitor.json"
        self.assertEqual(history.monitor_seen(p), {})
        write_json(p, {"networks": {"a": {M1: {"seen": 100}, M2: {"seen": 5}},
                                    "b": {M1: {"seen": 300}, M3: {"seen": "x"}, M4: None}}})
        self.assertEqual(history.monitor_seen(p), {M1: 300.0, M2: 5.0})

    def test_last_seen(self):
        started = "2026-01-05T10:00:00+03:00"
        self.assertIsNone(history.last_seen({"key": M1}, {}, started))
        dev = {"key": M1, "history": {"last_alive": "2026-01-02T10:00"}}
        self.assertEqual(history.last_seen(dev, {}), "2026-01-02")
        dev["router"] = {"last_seen_s_ago": 86400 * 2}
        self.assertEqual(history.last_seen(dev, {}, None), "2026-01-02")       # без started роутер не считается
        self.assertEqual(history.last_seen(dev, {}, started), "2026-01-03")    # роутер позже
        t = dt.datetime(2026, 1, 4, 12).timestamp()
        self.assertEqual(history.last_seen(dev, {M1: t}, started), "2026-01-04")
        self.assertEqual(history.last_seen({"key": "k", "mac": M1}, {M1: t}), "2026-01-04")
        self.assertIsNone(history.last_seen({"key": M1, "router": {"last_seen_s_ago": -1}}, {}, started))

    def test_remember(self):
        p = self.tmp / "seen.json"
        devs = [{"key": M1, "alive": True}, {"key": M2, "alive": False}]
        out = history.remember(devs, "2026-01-10", p)
        self.assertEqual(out[M1], {"first": "2026-01-10", "alive": "2026-01-10"})
        self.assertEqual(out[M2], {"first": "2026-01-10"})
        out = history.remember(devs, "2026-01-05", p)             # старый день расширяет first, alive не двигает
        self.assertEqual(out[M1], {"first": "2026-01-05", "alive": "2026-01-10"})
        out = history.remember(devs, "2026-01-20", p)
        self.assertEqual(out[M1]["alive"], "2026-01-20")
        self.assertEqual(out[M1]["first"], "2026-01-05")
        self.assertEqual(out[M2]["alive"] if "alive" in out[M2] else None, None)
        self.assertEqual(json.loads(p.read_text("utf-8"))["devices"][M1]["first"], "2026-01-05")

    def test_remember_no_write(self):
        p = self.tmp / "seen2.json"
        out = history.remember([{"key": M1, "alive": True}], "2026-01-10", p, write=False)
        self.assertEqual(out[M1]["first"], "2026-01-10")
        self.assertFalse(p.exists())

    def test_remember_uses_history_and_last_seen(self):
        p = self.tmp / "seen3.json"
        d = {"key": M1, "alive": False, "last_seen": "2026-01-03", "history": {"first": "2025-12-01T10:00"}}
        out = history.remember([d], "2026-01-10", p)
        self.assertEqual(out[M1], {"first": "2025-12-01", "alive": "2026-01-03"})


class ReportHelpersTest(unittest.TestCase):
    def test_hidden(self):
        self.assertTrue(report._hidden({"registry": {"hidden": True}, "alive": False}))
        self.assertFalse(report._hidden({"registry": {"hidden": True}, "alive": True}))
        self.assertFalse(report._hidden({"registry": {}, "alive": False}))
        self.assertFalse(report._hidden({"registry": None, "alive": False}))

    def test_long_ago(self):
        day = "2026-03-10"
        old = (dt.date(2026, 3, 10) - dt.timedelta(days=report.LONG_AGO_DAYS)).isoformat()
        older = (dt.date(2026, 3, 10) - dt.timedelta(days=report.LONG_AGO_DAYS + 1)).isoformat()
        self.assertEqual(report.LONG_AGO_DAYS, 60)
        self.assertFalse(report._long_ago({"alive": False, "last_seen": old}, day))      # ровно 60 — не давно
        self.assertTrue(report._long_ago({"alive": False, "last_seen": older}, day))
        self.assertFalse(report._long_ago({"alive": True, "last_seen": older}, day))
        self.assertTrue(report._long_ago({"alive": False, "known_since": older}, day))
        self.assertTrue(report._long_ago({"alive": False, "history": {"first": older + "T10:00"}}, day))
        # приоритет: last_seen раньше known_since
        self.assertFalse(report._long_ago({"alive": False, "last_seen": day, "known_since": older}, day))
        self.assertFalse(report._long_ago({"alive": False}, day))
        self.assertFalse(report._long_ago({"alive": False, "last_seen": "не дата"}, day))
        self.assertFalse(report._long_ago({"alive": False, "last_seen": older}, "не дата"))
        self.assertFalse(report._long_ago({"alive": False, "last_seen": older}, ""))


def full(key, ips=(), alive=False, group="Прочее", typ="phone", vendor="Test", **kw):
    d = mdev(key, list(ips), alive=alive, mac=key.partition("#")[0], **{k: kw.pop(k) for k in ("private",) if k in kw})
    d["identity"] = {"type": typ, "type_label": "Телефон", "group": group, "vendor": vendor, "model": None,
                     "firmware": None, "os": None, "name": None, "confidence": 3, "chosen": {}, "rules": [],
                     "conflicts": [], "notes": []}
    d.update(is_local=False, is_gateway=False, duplicate_mac=False, evidence=[], registry=None, actions=[],
             subtitle="", last_seen=None)
    d.update(kw)
    return d


class CandidatesTest(unittest.TestCase):
    def test_same_name(self):
        a = full(M1, ["192.0.2.1"], alive=True, router={"hostname": "Phone"})
        b = full(M2, ["192.0.2.2"], facts={"mdns_hosts": ["phone.local"]})
        c = full(M3, ["192.0.2.3"], router={"label": "other"})
        got = report.merge_candidates(a, [a, b, c])
        self.assertEqual([x["mac"] for x in got], [M2])
        self.assertEqual(got[0]["why"], "то же имя «phone»")
        n = full(M4, facts={"netbios": {"computer": "PHONE"}})
        self.assertEqual([x["mac"] for x in report.merge_candidates(a, [a, n])], [M4])

    def test_private_mac_same_type_vendor(self):
        a = full(M1, alive=True)
        old = full(P1, private_mac=True, alive=False)
        self.assertEqual([x["mac"] for x in report.merge_candidates(a, [a, old])], [P1])
        self.assertIn("случайный", report.merge_candidates(a, [a, old])[0]["why"])
        for bad in (full(P1, private_mac=True, alive=True), full(P1, private_mac=False),
                    full(P1, private_mac=True, vendor="Other"), full(P1, private_mac=True, typ="tv"),
                    full(P1, private_mac=True, vendor=None)):
            a2 = full(M1, vendor="Test")
            self.assertEqual(report.merge_candidates(a2, [a2, bad]), [], bad["identity"])
        u = full(M1, typ="unknown")
        o = full(P1, private_mac=True, typ="unknown")
        self.assertEqual(report.merge_candidates(u, [u, o]), [])

    def test_excluded(self):
        nm = {"router": {"hostname": "x"}}
        a = full(M1, **nm)
        self.assertEqual(report.merge_candidates(a, [a, full(M1, **nm)]), [])             # тот же MAC
        self.assertEqual(report.merge_candidates(a, [a, full(M2 + "#S1", **nm)]), [])     # двойник
        nomac = full(M3, **nm)
        nomac["mac"] = None
        self.assertEqual(report.merge_candidates(a, [a, nomac]), [])
        dbl = full(M1 + "#S1", **nm)
        self.assertEqual(report.merge_candidates(dbl, [dbl, full(M2, **nm)]), [])
        nm_dev = full(M4, **nm)
        nm_dev["mac"] = None
        self.assertEqual(report.merge_candidates(nm_dev, [nm_dev, full(M2, **nm)]), [])

    def test_limit_and_order(self):
        nm = {"router": {"hostname": "x"}}
        a = full(M1, alive=True, **nm)
        others = [full(f"00:00:5E:00:53:{i:02X}", alive=(i == 0x40), last_seen=f"2026-01-{i - 0x30:02d}", **nm)
                  for i in range(0x30, 0x42)]
        got = report.merge_candidates(a, [a] + others)
        self.assertEqual(len(got), report.MAX_CANDIDATES)
        self.assertTrue(got[0]["alive"])
        lasts = [x["last"] for x in got[1:]]
        self.assertEqual(lasts, sorted(lasts, reverse=True))


class RenderTest(unittest.TestCase):
    def build(self):
        off = report.OFFLINE_GROUP
        a = full(M1, ["192.0.2.11"], alive=True, group="Телефоны", router={"hostname": "ph"})
        h = full(M2, ["192.0.2.12"], group=off, registry={"hidden": True}, last_seen="2026-01-04")
        r = full(M3, ["192.0.2.13"], group=off, last_seen="2026-01-04", router={"hostname": "ph"})
        o = full(M4, ["192.0.2.14"], group=off, last_seen="2025-06-01")
        m = model([a, h, r, o])
        m["meta"]["interface"] = {"network": "192.0.2.0/24"}
        m["meta"]["started"] = "2026-01-05T10:00:00"
        return m

    def test_render(self):
        html = report.render(self.build())
        self.assertEqual(html.count('<article class="tile off" id="d-') , 3)
        self.assertEqual(html.count(" data-hidden=1>") + html.count(" data-hidden=1 "), 1)
        self.assertIn('<button class="sbtn showhid" type="button" data-showhid>', html)
        self.assertIn("показать скрытые: 1", html)
        # группа «не в сети»: 3 устройства, 1 скрыто → счётчик 2 (+ 1 в «давно» не считается отдельно)
        i = html.index(f'data-g="{report.OFFLINE_GROUP}"')
        self.assertIn('<span class="n">2</span></summary>', html[i:i + 1200])
        self.assertIn('<details class="longago">', html)
        self.assertIn('<div class="grid old">', html)
        self.assertEqual(html.count("data-sub=old"), 1)
        self.assertIn('давно не видели (больше 60 дней) <span class="n">1</span>', html)
        self.assertIn('data-forget="', html)
        self.assertIn('data-merge="', html)
        for attr in ('data-forget="', 'data-merge="'):
            j = html.index(attr)
            self.assertIn("live-only", html[html.rfind("<button", 0, j):j])

    def test_group_attr_matches_tiles(self):
        html = report.render(self.build())
        self.assertNotIn("data-gname", html)
        for g in ("Телефоны", report.OFFLINE_GROUP):
            self.assertIn(f'data-g="{g}"', html)
            self.assertIn(f'data-group="{g}"', html)

    def test_no_forget_for_alive_and_no_merge_without_candidates(self):
        a = full(M1, ["192.0.2.11"], alive=True, group="Телефоны")
        m = model([a])
        m["meta"]["interface"] = {"network": "192.0.2.0/24"}
        html = report.render(m)
        self.assertNotIn('data-forget="', html)
        self.assertNotIn('data-merge="', html)
        self.assertNotIn('<button class="sbtn showhid"', html)
        self.assertNotIn('<details class="longago">', html)

    def test_return_button_for_hidden(self):
        html = report.render(self.build())
        self.assertIn(f'data-forget="{{&quot;key&quot;: &quot;{M2}&quot;, &quot;hidden&quot;: false}}"', html)
        self.assertIn(f'data-forget="{{&quot;key&quot;: &quot;{M3}&quot;, &quot;hidden&quot;: true}}"', html)


class ServerTest(TmpData):
    def setUp(self):
        super().setUp()
        from lanmap import server
        rb = mock.patch.object(ops, "rebuild", return_value={})
        self.rebuild = rb.start()
        self.addCleanup(rb.stop)
        self.httpd = server.make_server(0, token="tok")
        self.httpd.RequestHandlerClass.log_message = lambda *a: None
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def api(self, path, body, token="tok"):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", path, body=json.dumps(body).encode(),
                     headers={"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json",
                              "X-LanMap-Token": token})
        r = conn.getresponse()
        out = r.status, json.loads(r.read().decode("utf-8"))
        conn.close()
        return out

    def test_forget_route(self):
        code, out = self.api("/api/forget", {"key": M1})
        self.assertEqual((code, out["hidden"]), (200, True))
        self.assertTrue(registry.load()["devices"][M1]["hidden"])
        self.assertEqual(self.rebuild.call_count, 1)
        self.assertEqual(self.api("/api/forget", {"key": M1, "hidden": False})[0], 200)
        self.assertNotIn("hidden", registry.load()["devices"][M1])
        self.assertEqual(self.api("/api/forget", {"key": M1, "hidden": "no"})[0], 400)
        self.assertEqual(self.api("/api/forget", {"hidden": True})[0], 400)
        self.assertEqual(self.api("/api/forget", {"key": M1}, token="bad")[0], 403)

    def test_merge_and_unmerge_routes(self):
        code, out = self.api("/api/merge", {"key": M1, "macs": [M2, M3]})
        self.assertEqual((code, out["also_macs"]), (200, [M2, M3]))
        self.assertEqual(self.rebuild.call_count, 1)
        self.assertEqual(self.api("/api/unmerge", {"key": M1, "mac": M2})[1]["also_macs"], [M3])
        self.assertEqual(self.rebuild.call_count, 2)
        self.assertEqual(self.api("/api/unmerge", {"key": M1, "mac": M2})[0], 400)
        self.assertEqual(self.api("/api/unmerge", {"key": M1})[0], 400)

    def test_merge_bad_input(self):
        n = self.rebuild.call_count
        for body in ({"key": M1, "macs": "x"}, {"key": M1, "macs": [5]}, {"key": M1}, {"key": M1, "macs": []},
                     {"key": M1 + "#S", "macs": [M2]}, {"key": M1, "macs": ["zz"]}):
            self.assertEqual(self.api("/api/merge", body)[0], 400, body)
        self.assertEqual(self.rebuild.call_count, n)
        self.assertEqual(registry.load()["devices"], {})


class CliTest(TmpData):
    def run_cli(self, *argv):
        from lanmap import cli
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["device", *argv])
        return code

    def test_forget_unforget(self):
        self.assertEqual(self.run_cli("forget", M1), 0)
        self.assertTrue(registry.load()["devices"][M1]["hidden"])
        self.assertEqual(self.run_cli("unforget", M1), 0)
        self.assertNotIn("hidden", registry.load()["devices"][M1])

    def test_merge_unmerge(self):
        self.assertEqual(self.run_cli("merge", M1, M2), 0)
        self.assertEqual(registry.load()["devices"][M1]["also_macs"], [M2])
        self.assertEqual(self.run_cli("unmerge", M1, M2), 0)
        self.assertNotIn("also_macs", registry.load()["devices"][M1])

    def test_errors(self):
        with self.assertRaises(SystemExit):
            self.run_cli("merge", M1)
        with self.assertRaises(SystemExit):
            self.run_cli("unmerge", M1)
        with self.assertRaises(SystemExit):
            self.run_cli("unmerge", M1, M2)
        with self.assertRaises(SystemExit):
            self.run_cli("merge", M1, "zz")


if __name__ == "__main__":
    unittest.main()
