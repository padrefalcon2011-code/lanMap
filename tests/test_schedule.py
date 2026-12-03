"""A2: срез по расписанию — моменты, догон пропущенного, экономия заряда, настройки."""
import datetime as dt
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from lanmap import ops, schedule
from lanmap.util import UserError

D = dt.datetime
DAILY = {"mode": "daily", "time": "03:00", "weekday": 6}
WEEKLY = {"mode": "weekly", "time": "04:30", "weekday": 6}   # воскресенье


class SlotTest(unittest.TestCase):
    def test_daily(self):
        self.assertEqual(schedule.last_slot(DAILY, D(2026, 12, 3, 2, 59)), D(2026, 12, 2, 3, 0))
        self.assertEqual(schedule.last_slot(DAILY, D(2026, 12, 3, 3, 0)), D(2026, 12, 3, 3, 0))
        self.assertEqual(schedule.next_slot(DAILY, D(2026, 12, 3, 3, 0)), D(2026, 12, 4, 3, 0))

    def test_weekly(self):  # 03.12.2026 — четверг, 06.12 — воскресенье
        self.assertEqual(schedule.last_slot(WEEKLY, D(2026, 12, 3, 12, 0)), D(2026, 11, 29, 4, 30))
        self.assertEqual(schedule.last_slot(WEEKLY, D(2026, 12, 6, 4, 29)), D(2026, 11, 29, 4, 30))
        self.assertEqual(schedule.last_slot(WEEKLY, D(2026, 12, 6, 4, 30)), D(2026, 12, 6, 4, 30))
        self.assertEqual(schedule.next_slot(WEEKLY, D(2026, 12, 3, 12, 0)), D(2026, 12, 6, 4, 30))

    def test_off(self):
        off = {**DAILY, "mode": "off"}
        self.assertIsNone(schedule.last_slot(off, D(2026, 12, 3)))
        self.assertIsNone(schedule.due(off, None, D(2026, 12, 3)))
        self.assertEqual(schedule.describe(off), "выключено")

    def test_due_and_catch_up(self):
        now = D(2026, 12, 3, 9, 0)
        self.assertEqual(schedule.due(DAILY, None, now), D(2026, 12, 3, 3, 0))
        self.assertIsNone(schedule.due(DAILY, D(2026, 12, 3, 3, 1), now))      # уже был после момента
        # ПК был выключен три дня: догоняется один (последний) момент, а не три
        self.assertEqual(schedule.due(DAILY, D(2026, 11, 30, 3, 1), now), D(2026, 12, 3, 3, 0))

    def test_snapshot_time(self):
        self.assertEqual(schedule.snapshot_time("2026-12-01_131503"), D(2026, 12, 1, 13, 15, 3))
        self.assertEqual(schedule.snapshot_time("2026-12-01_131503-2"), D(2026, 12, 1, 13, 15, 3))
        self.assertIsNone(schedule.snapshot_time("мусор"))
        self.assertIsNone(schedule.snapshot_time(None))


class FakeMonitor:
    def __init__(self, warm=False):
        self.warm = warm
        self.written = []
        self.journal = self

    def warming(self):
        return self.warm

    def write(self, job, subject, kind, **kw):
        self.written.append((job, kind, kw))
        return {}


class TaskTest(unittest.TestCase):
    def task(self, started=True, saver=False, last=None, now=D(2026, 12, 3, 9, 0), settings=DAILY):
        self.calls = []

        def start():
            self.calls.append(1)
            return started
        return schedule.ScheduledScan(start, latest=lambda: last, settings=lambda: settings, now=lambda: now,
                                      saver=lambda: saver)

    def test_runs_once_per_slot(self):
        t, mon = self.task(), FakeMonitor()
        t(mon)
        t(mon)                       # срез упал или ещё идёт — тот же момент второй раз не пробуем
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(t.last["state"], "started")
        self.assertEqual(mon.written[0][:2], ("schedule", "started"))
        self.assertIs(mon.written[0][2]["fields"]["alarm"], False)

    def test_not_due(self):
        t = self.task(last=D(2026, 12, 3, 4, 0))
        t(FakeMonitor())
        self.assertEqual(self.calls, [])

    def test_battery_saver_postpones(self):
        t = self.task(saver=True)
        t(FakeMonitor())
        self.assertEqual(self.calls, [])
        self.assertEqual(t.last["state"], "skipped")
        t.saver = lambda: False
        t(FakeMonitor())
        self.assertEqual(len(self.calls), 1)

    def test_busy_retries_next_minute(self):
        t = self.task(started=False)
        t(FakeMonitor())
        self.assertEqual(t.last["state"], "busy")
        self.assertIsNone(t.tried)
        t.start = lambda: True
        t(FakeMonitor())
        self.assertEqual(t.tried, D(2026, 12, 3, 3, 0))

    def test_waits_for_warmup(self):
        t = self.task()
        t(FakeMonitor(warm=True))
        self.assertEqual(self.calls, [])

    def test_bad_settings_raise_for_monitor(self):
        t = schedule.ScheduledScan(lambda: True, latest=lambda: None, settings=lambda: schedule._check({"mode": "x"}))
        with self.assertRaises(UserError):
            t(FakeMonitor())


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"LANMAP_DATA": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_defaults_and_merge(self):
        self.assertEqual(schedule.load(), schedule.DEFAULT)
        self.assertEqual(schedule.save({"mode": "weekly"})["weekday"], 6)
        self.assertEqual(schedule.save({"time": "23:59"}), {"mode": "weekly", "time": "23:59", "weekday": 6})
        self.assertTrue((Path(self.tmp.name) / "schedule.json").exists())

    def test_rejects(self):
        for bad in ({"mode": "hourly"}, {"time": "24:00"}, {"time": "3:00"}, {"weekday": 7}, {"weekday": True},
                    {"weekday": "1"}, {"extra": 1}, []):
            with self.assertRaises(UserError, msg=bad):
                schedule.save(bad)

    def test_view(self):
        v = ops.schedule_view()
        self.assertEqual(v["mode"], "off")
        self.assertFalse(v["watching"])
        (Path(self.tmp.name) / "schedule.json").write_text('{"mode": "x"}', encoding="utf-8")
        self.assertIn("mode", ops.schedule_view()["error"])
        self.assertEqual(ops.schedule_set({"mode": "daily"})["mode"], "daily")   # сохранение чинит файл

    def test_cli(self):
        from lanmap import cli
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["schedule", "weekly", "--day", "1", "--time", "05:00"])
        self.assertIn("раз в неделю: понедельник, 05:00", out.getvalue())
        self.assertEqual(schedule.load()["weekday"], 0)


if __name__ == "__main__":
    unittest.main()
