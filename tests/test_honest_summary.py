"""B2 «Честная сводка»: оставленные срочные и важные находки не прячутся за зелёной плашкой."""
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lanmap.util import write_json

MAC_GW = "00:00:5E:00:53:01"
MAC_CAM = "00:00:5E:00:53:02"
STARTED = "2026-06-01T10:00:00"
TESTED = {23, 80, 34567}


def _dev(key, ip, dev_type, ports, gateway=False):
    return {"key": key, "mac": key, "ips": [ip], "alive": True, "router_only": False, "private_mac": False,
            "services": [{"port": p, "name": None} for p in ports],
            "facts": {"onvif": {}, "upnp": {}},
            "identity": {"type": dev_type, "vendor": None, "firmware": None, "name": None, "confidence": 3},
            "router": None, "title": key, "subtitle": "", "is_gateway": gateway, "is_local": False}


def _model(started=STARTED):
    """Роутер с Telnet (П1) и камера с портом 34567 (П2)."""
    return {"snapshot": "2026-06-01_100000", "meta": {"started": started}, "router": None,
            "devices": [_dev(MAC_GW, "192.0.2.1", "router", [23, 80], gateway=True),
                        _dev(MAC_CAM, "192.0.2.10", "camera", [80, 34567])]}


def _snap(root):
    base = Path(tempfile.mkdtemp(dir=root)) / "2026-06-01_100000"
    (base / "raw").mkdir(parents=True)
    write_json(base / "raw" / "onvif.json", [])
    write_json(base / "raw" / "smb.json", [])
    return base


def _uid(check, key):
    from lanmap import security
    return security.uid(check, key)


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"LANMAP_DATA": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def evaluate(self, statuses, started=STARTED):
        from lanmap import security
        m = _model(started)
        m["security"] = security.evaluate(m, _snap(self.tmp.name), TESTED, statuses)
        return m


class ReviewTest(unittest.TestCase):
    def test_boundary_days(self):
        from lanmap import security
        started = "2026-06-01T10:00:00"
        self.assertFalse(security._review("2026-03-04T10:00:00", started))  # 89 дней
        self.assertTrue(security._review("2026-03-03T10:00:00", started))   # 90
        self.assertTrue(security._review("2026-03-02T10:00:00", started))   # 91
        self.assertEqual(security.REVIEW_DAYS, 90)

    def test_partial_day_not_enough(self):
        from lanmap import security
        # 89 дней 23 часа — ещё не 90
        self.assertFalse(security._review("2026-03-03T11:00:00", "2026-06-01T10:00:00"))

    def test_timezones(self):
        from lanmap import security
        # оба с поясом
        self.assertTrue(security._review("2026-03-03T10:00:00+03:00", "2026-06-01T10:00:00+03:00"))
        self.assertFalse(security._review("2026-03-04T10:00:00+03:00", "2026-06-01T10:00:00+03:00"))
        # пояса смешаны: пояс отбрасывается, ошибки нет
        self.assertTrue(security._review("2026-03-02T10:00:00+03:00", "2026-06-01T10:00:00"))
        self.assertFalse(security._review("2026-03-10T10:00:00", "2026-06-01T10:00:00+03:00"))

    def test_empty_and_garbage(self):
        from lanmap import security
        self.assertFalse(security._review(None, STARTED))
        self.assertFalse(security._review("", STARTED))
        self.assertFalse(security._review("2026-01-01T00:00:00", ""))
        self.assertFalse(security._review("мусор", STARTED))
        self.assertFalse(security._review("2026-01-01T00:00:00", "мусор"))

    def test_future_mark(self):
        from lanmap import security
        self.assertFalse(security._review("2026-12-01T00:00:00", STARTED))


class EffectiveTest(unittest.TestCase):
    OLD = "2026-01-01T10:00:00"

    def test_review_only_for_accepted(self):
        from lanmap import security
        got = security._effective({"status": "accepted", "updated": self.OLD}, STARTED)
        self.assertTrue(got["review"])
        fresh = security._effective({"status": "accepted", "updated": "2026-05-30T10:00:00"}, STARTED)
        self.assertNotIn("review", fresh)
        for status in ("in_progress", "na", "open"):
            got = security._effective({"status": status, "updated": self.OLD}, STARTED)
            self.assertNotIn("review", got, status)
        fixed = security._effective({"status": "fixed", "updated": self.OLD}, STARTED)
        self.assertNotIn("review", fixed)
        self.assertEqual(security._effective(None, STARTED), {"status": "open"})

    def test_garbage_date_no_review(self):
        from lanmap import security
        self.assertNotIn("review", security._effective({"status": "accepted", "updated": "вчера"}, STARTED))
        self.assertNotIn("review", security._effective({"status": "accepted"}, STARTED))


class AcceptedTest(_Tmp):
    def test_filters_status_and_priority(self):
        from lanmap import security
        m = self.evaluate({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": "2026-05-30T10:00:00"},
                           _uid("CAMERA_XM_PORT", MAC_CAM): {"status": "in_progress", "updated": "2026-05-30T10:00:00"}})
        ids = [f["id"] for f in security.accepted(m["security"])]
        self.assertEqual(ids, ["TELNET_OPEN"])
        self.assertEqual(security.accepted(m["security"], max_priority=0), [])

    def test_p3_excluded_by_default(self):
        from lanmap import security
        sec = {"findings": [{"id": "A", "priority": 3, "status": "accepted"},
                            {"id": "B", "priority": 2, "status": "accepted"},
                            {"id": "C", "priority": 1, "status": "na"},
                            {"id": "D", "priority": 1, "status": "accepted"}]}
        self.assertEqual([f["id"] for f in security.accepted(sec)], ["B", "D"])
        self.assertEqual([f["id"] for f in security.accepted(sec, 3)], ["A", "B", "D"])

    def test_none_and_empty(self):
        from lanmap import security
        self.assertEqual(security.accepted(None), [])
        self.assertEqual(security.accepted({}), [])
        self.assertEqual(security.accepted({"findings": []}), [])


class SetFindingTest(_Tmp):
    def setUp(self):
        super().setUp()
        self.model = self.evaluate({})
        p = mock.patch("lanmap.ops.latest", return_value=(Path(self.tmp.name), self.model))
        p.start()
        self.addCleanup(p.stop)

    def saved(self):
        from lanmap import security
        return security.load_statuses()

    def test_urgent_without_reason_refused(self):
        from lanmap import ops
        for reason in (None, "", "   ", "\t\n"):
            with self.assertRaises(ops.OpError) as cm:
                ops.set_finding("TELNET_OPEN", "192.0.2.1", "accepted", reason)
            self.assertIn("Срочную находку", str(cm.exception))
        self.assertEqual(self.saved(), {})  # ничего не записано

    def test_urgent_with_reason_ok(self):
        from lanmap import ops
        got = ops.set_finding("TELNET_OPEN", "192.0.2.1", "accepted", "старый роутер, заменю в марте")
        self.assertEqual(got[0]["id"], "TELNET_OPEN")
        entry = self.saved()[_uid("TELNET_OPEN", MAC_GW)]
        self.assertEqual((entry["status"], entry["reason"]), ("accepted", "старый роутер, заменю в марте"))

    def test_important_without_reason_ok(self):
        from lanmap import ops
        ops.set_finding("CAMERA_XM_PORT", "192.0.2.10", "accepted")
        entry = self.saved()[_uid("CAMERA_XM_PORT", MAC_CAM)]
        self.assertEqual(entry["status"], "accepted")
        self.assertNotIn("reason", entry)

    def test_other_statuses_for_urgent_need_no_reason(self):
        from lanmap import ops
        ops.set_finding("TELNET_OPEN", "192.0.2.1", "in_progress")
        self.assertEqual(self.saved()[_uid("TELNET_OPEN", MAC_GW)]["status"], "in_progress")

    def test_all_target_refuses_whole_batch_if_any_urgent(self):
        from lanmap import ops
        with self.assertRaises(ops.OpError):
            ops.set_finding("TELNET_OPEN", "all", "accepted", " ")
        self.assertEqual(self.saved(), {})


class ChecklistAcceptedTest(_Tmp):
    def items(self, m):
        from lanmap import checklist
        cl = checklist.evaluate(m, {})
        return cl, {c["id"]: c for c in cl["criteria"]}

    def test_accepted_counted(self):
        m = self.evaluate({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": "2026-05-30T10:00:00"}})
        cl, c = self.items(m)
        self.assertEqual(c["E4"]["status"], "ok")
        self.assertEqual(c["E4"]["accepted"], 1)
        self.assertEqual(cl["accepted"], 1)

    def test_open_findings_no_accepted(self):
        m = self.evaluate({})
        cl, c = self.items(m)
        self.assertEqual(c["E4"]["status"], "fail")
        self.assertEqual(c["E4"]["accepted"], 0)
        self.assertEqual(cl["accepted"], 0)

    def test_accepted_one_open_other_no_accepted_counted(self):
        # у критерия E4 есть и оставленная, и открытая находка → критерий не выполнен, «оставленных» нет
        m = self.evaluate({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": "2026-05-30T10:00:00"}})
        m["security"]["findings"].append({"id": "TELNET_OPEN", "uid": "x", "priority": 1, "status": "open",
                                          "key": "k", "ips": ["192.0.2.99"]})
        cl, c = self.items(m)
        self.assertEqual(c["E4"]["status"], "fail")
        self.assertEqual(cl["accepted"], 0)

    def test_nothing_found(self):
        m = self.evaluate({})
        m["security"]["findings"] = []
        cl, c = self.items(m)
        self.assertEqual(c["E4"]["accepted"], 0)
        self.assertEqual(cl["accepted"], 0)

    def test_no_security_block(self):
        from lanmap import checklist
        m = _model()
        cl = checklist.evaluate(m, {})
        self.assertEqual(cl["accepted"], 0)


class SummaryTest(_Tmp):
    def summary(self, statuses, with_checklist=False):
        from lanmap import checklist, report
        m = self.evaluate(statuses)
        if with_checklist:
            m["checklist"] = checklist.evaluate(m, {})
        return m, report._summary(m)

    OLD = "2026-01-01T10:00:00"
    NEW = "2026-05-30T10:00:00"

    def test_open_findings_alert_p1(self):
        _m, html = self.summary({})
        self.assertIn('class="alert p1"', html)
        self.assertNotIn("kept", html)
        self.assertNotIn("alert ok", html)

    def test_open_p2_only(self):
        _m, html = self.summary({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": self.NEW}})
        # Telnet оставлен, камера (П2) открыта → красная плашка П2, а не «оставлено»
        self.assertIn('class="alert p2"', html)
        self.assertNotIn(" kept", html)

    def test_only_kept_urgent(self):
        _m, html = self.summary({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": self.NEW},
                                 _uid("CAMERA_XM_PORT", MAC_CAM): {"status": "na", "updated": self.NEW}})
        self.assertIn('class="alert p3 kept"', html)
        self.assertNotIn("alert ok", html)
        self.assertIn("Открытых находок нет", html)
        self.assertIn("1 срочная оставлена тобой", html)
        self.assertNotIn("пора пересмотреть", html)

    def test_kept_urgent_and_important_with_review(self):
        _m, html = self.summary({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": self.OLD},
                                 _uid("CAMERA_XM_PORT", MAC_CAM): {"status": "accepted", "updated": self.NEW}})
        self.assertIn('class="alert p3 kept"', html)
        self.assertIn("1 срочная и 1 важная оставлены тобой · пора пересмотреть: 1", html)

    def test_kept_plural_forms(self):
        from lanmap import report
        sec = {"findings": [{"id": "X", "priority": 1, "status": "accepted", "key": f"k{i}"} for i in range(5)]
               + [{"id": "Y", "priority": 2, "status": "accepted", "key": f"j{i}"} for i in range(2)]}
        html = report._summary({"devices": [], "security": sec})
        self.assertIn("5 срочных и 2 важные оставлены тобой", html)

    def test_nothing_green(self):
        from lanmap import report
        html = report._summary({"devices": [], "security": {"findings": [], "evaluated": {}, "skipped": {}}})
        self.assertIn('class="alert ok"', html)
        self.assertIn("Открытых находок нет", html)
        self.assertNotIn("kept", html)

    def test_only_p3_kept_stays_green(self):
        from lanmap import report
        sec = {"findings": [{"id": "NAS_EXTRA_SERVICES", "priority": 3, "status": "accepted", "key": "k"}]}
        self.assertIn('class="alert ok"', report._summary({"devices": [], "security": sec}))

    def test_order_tile_not_good_when_kept(self):
        statuses = {_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": self.NEW},
                    _uid("CAMERA_XM_PORT", MAC_CAM): {"status": "accepted", "updated": self.NEW}}
        _m, html = self.summary(statuses, with_checklist=True)
        tile = re.search(r'<button class="kpi ([^"]*)" data-kpi="order">(.*?)</button>', html, re.S)
        self.assertIsNotNone(tile)
        self.assertNotIn("good", tile.group(1))
        self.assertRegex(tile.group(2), r"\d+ оставлен\w* тобой")

    def test_order_tile_good_when_all_ok_and_nothing_kept(self):
        from lanmap import report
        cl = {"score": 9, "total": 9, "accepted": 0, "criteria": []}
        html = report._summary({"devices": [], "checklist": cl})
        self.assertRegex(html, r'class="kpi good" data-kpi="order"')
        self.assertNotIn("тобой", html)

    def test_order_tile_not_good_when_all_ok_but_kept(self):
        from lanmap import report
        cl = {"score": 9, "total": 9, "accepted": 2, "criteria": []}
        html = report._summary({"devices": [], "checklist": cl})
        self.assertRegex(html, r'class="kpi " data-kpi="order"')
        self.assertIn("2 оставлены тобой", html)

    def test_order_tile_one_kept_wording(self):
        from lanmap import report
        cl = {"score": 9, "total": 9, "accepted": 1, "criteria": []}
        self.assertIn("1 оставлен тобой", report._summary({"devices": [], "checklist": cl}))


class ChipTest(unittest.TestCase):
    def test_review_chip(self):
        from lanmap import report
        f = {"status": "accepted", "reason": "жду замену", "review": True}
        html = report._status_chip(f)
        self.assertIn("принята осознанно", html)
        self.assertIn("пора пересмотреть", html)
        self.assertIn("90", html)
        self.assertEqual(html.count('class="st'), 2)

    def test_no_review_chip_when_fresh(self):
        from lanmap import report
        html = report._status_chip({"status": "accepted", "reason": "x"})
        self.assertIn("принята осознанно", html)
        self.assertNotIn("пора пересмотреть", html)

    def test_no_chip_for_open(self):
        from lanmap import report
        self.assertEqual(report._status_chip({"status": "open", "review": True}), "")


class ChecklistViewTest(_Tmp):
    def test_kept_note_in_score(self):
        from lanmap import checklist, report
        m = self.evaluate({_uid("TELNET_OPEN", MAC_GW): {"status": "accepted", "updated": "2026-05-30T10:00:00"}})
        m["checklist"] = cl = checklist.evaluate(m, {})
        self.assertEqual(cl["accepted"], 1)
        html = report._checklist(m)
        self.assertIn('<small class="kept"', html)
        self.assertIn("(1 оставлен)", html)

    def test_no_note_without_kept(self):
        from lanmap import checklist, report
        m = self.evaluate({})
        m["checklist"] = checklist.evaluate(m, {})
        self.assertNotIn('class="kept"', report._checklist(m))


if __name__ == "__main__":
    unittest.main()
