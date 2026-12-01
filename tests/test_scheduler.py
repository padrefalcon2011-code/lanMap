"""Планировщик присмотра: задания, прогрев, feed (lanmap/monitor.py, пункт 0.2)."""
import tempfile
import unittest
from pathlib import Path

from lanmap import health, monitor
from lanmap.health import Health
from lanmap.journal import Journal
from lanmap.monitor import Job, Monitor
from lanmap.util import UserError


class Clocks:
    """Подставные часы: монотонные и настенные; advance двигает оба, jump_wall — только настенные."""

    def __init__(self):
        self.mono, self.wall = 1000.0, 1_700_000_000.0

    def advance(self, seconds):
        self.mono += seconds
        self.wall += seconds

    def jump_wall(self, seconds):
        self.wall += seconds


class SchedulerBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.clocks = Clocks()
        self.notified = []
        self.journal = Journal(self.tmp)
        self.m = Monitor(self.notified.append, poll=lambda: None, path=self.tmp / "monitor.json",
                         journal=self.journal, clock=lambda: self.clocks.mono, wall=lambda: self.clocks.wall)
        self.m.jobs["presence"].run = lambda _monitor: None   # опрос присутствия здесь не нужен
        self.calls = []

    def job(self, name, interval=10, **kw):
        return self.m.register(Job(name, interval, lambda _m, n=name: self.calls.append(n), **kw))

    def warmups(self):
        return [e for e in self.journal.read(job="monitor") if e["kind"] == "warmup"]


class RegisterTests(SchedulerBase):
    def test_register_adds_job(self):
        job = self.job("net")
        self.assertIs(self.m.jobs["net"], job)
        self.assertIn("presence", self.m.jobs)

    def test_duplicate_name_rejected(self):
        self.job("net")
        with self.assertRaises(ValueError):
            self.job("net")
        with self.assertRaises(ValueError):
            self.m.register(Job("presence", 5, lambda _m: None))

    def test_interval_must_be_positive(self):
        for bad in (0, -1, -0.5):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    self.m.register(Job("bad", bad, lambda _m: None))
        self.assertNotIn("bad", self.m.jobs)


class RunDueTests(SchedulerBase):
    def test_first_run_is_immediate_then_only_due(self):
        self.job("a", 10)
        self.job("b", 30)
        wait = self.m.run_due()
        self.assertEqual(sorted(self.calls), ["a", "b"])
        self.assertEqual(wait, 10)
        self.calls.clear()
        self.clocks.advance(10)
        self.assertEqual(self.m.run_due(), 10)
        self.assertEqual(self.calls, ["a"])
        self.calls.clear()
        self.clocks.advance(10)
        self.m.run_due()
        self.assertEqual(self.calls, ["a"])
        self.calls.clear()
        self.clocks.advance(10)    # 30 с от старта: a и b
        self.m.run_due()
        self.assertEqual(sorted(self.calls), ["a", "b"])
        self.assertEqual(self.m.jobs["a"].runs, 4)
        self.assertEqual(self.m.jobs["b"].runs, 2)

    def test_not_due_returns_remaining_wait_and_does_not_run(self):
        self.job("a", 10)
        self.m.run_due()
        self.calls.clear()
        self.clocks.advance(4)
        self.assertEqual(self.m.run_due(), 6)
        self.assertEqual(self.calls, [])

    def test_failing_job_sets_problem_and_others_run(self):
        def boom(_m):
            raise RuntimeError("секрет внутри")

        def user(_m):
            raise UserError("Роутер недоступен")

        self.m.register(Job("boom", 10, boom))
        self.m.register(Job("user", 10, user))
        self.m.register(Job("os", 10, lambda _m: (_ for _ in ()).throw(OSError("диск"))))
        self.job("ok")
        self.m.run_due()
        self.assertEqual(self.calls, ["ok"])
        self.assertEqual(self.m.jobs["boom"].problem, "Сбой задания (RuntimeError)")   # чужой текст не утекает
        self.assertEqual(self.m.jobs["user"].problem, "Роутер недоступен")
        self.assertEqual(self.m.jobs["os"].problem, "диск")
        self.assertIsNone(self.m.jobs["ok"].problem)
        self.assertEqual(self.m.jobs["boom"].runs, 1)

    def test_problem_cleared_after_success(self):
        state = {"fail": True}

        def flaky(_m):
            if state["fail"]:
                raise UserError("нет связи")

        job = self.m.register(Job("flaky", 10, flaky))
        self.m.run_due()
        self.assertEqual(job.problem, "нет связи")
        state["fail"] = False
        self.clocks.advance(10)
        self.m.run_due()
        self.assertIsNone(job.problem)

    def test_kick_makes_job_due_now(self):
        self.job("a", 100)
        self.m.run_due()
        self.calls.clear()
        self.clocks.advance(1)
        self.m.run_due()
        self.assertEqual(self.calls, [])
        self.m.kick("a")
        self.assertTrue(self.m.wake.is_set())
        self.m.run_due()
        self.assertEqual(self.calls, ["a"])

    def test_kick_unknown_job_is_harmless(self):
        self.m.wake.clear()
        self.m.kick("нет такого")
        self.assertTrue(self.m.wake.is_set())

    def test_stop_prevents_running(self):
        self.job("a")
        self.m.stop.set()
        self.m.run_due()
        self.assertEqual(self.calls, [])


class WarmupTests(SchedulerBase):
    def test_normal_cadence_no_warmup(self):
        self.job("a", 10)
        self.m.run_due()
        for _ in range(20):
            self.clocks.advance(10)
            self.m.run_due()
        self.assertEqual(self.warmups(), [])
        self.assertFalse(self.m.warming())

    def test_gap_exactly_double_interval_is_not_a_gap(self):
        self.job("a", 10)
        self.m.run_due()
        self.clocks.advance(20)
        self.m.run_due()
        self.assertEqual(self.warmups(), [])
        self.assertFalse(self.m.warming())

    def test_gap_over_double_interval_warms_once(self):
        self.job("a", 10)
        self.job("b", 10)
        self.m.run_due()
        self.clocks.advance(25)
        self.m.run_due()
        events = self.warmups()
        self.assertEqual(len(events), 1)      # два задания пропустили — одно событие
        self.assertEqual(events[0]["job"], "monitor")
        self.assertIn("Перерыв", events[0]["text"])
        self.assertTrue(self.m.warming())
        self.assertTrue(self.m.warming(self.clocks.mono + health.WARMUP - 1))
        self.assertFalse(self.m.warming(self.clocks.mono + health.WARMUP))
        self.clocks.advance(10)
        self.m.run_due()
        self.assertEqual(len(self.warmups()), 1)   # дальше обычный ритм — новых событий нет

    def test_only_wall_clock_jump_triggers_warmup(self):
        """Во сне монотонные часы Windows могут стоять — смотрим и на настенные."""
        self.job("a", 10)
        self.m.run_due()
        self.clocks.mono += 10          # монотонные не заметили сна
        self.clocks.jump_wall(3600)
        self.m.run_due()
        self.assertEqual(len(self.warmups()), 1)
        self.assertTrue(self.m.warming())

    def test_wall_clock_going_back_is_ignored(self):
        self.job("a", 10)
        self.m.run_due()
        self.clocks.advance(10)
        self.clocks.jump_wall(-5000)    # перевод часов назад
        self.m.run_due()
        self.assertEqual(self.warmups(), [])
        self.assertFalse(self.m.warming())

    def test_warm_takes_max_and_logs_only_with_reason(self):
        self.m.warm(60)
        self.assertEqual(self.warmups(), [])
        until = self.m.warm_until
        self.assertEqual(until, self.clocks.mono + 60)
        self.m.warm(10)
        self.assertEqual(self.m.warm_until, until)
        self.m.warm(120, why="Сменилась сеть")
        self.assertEqual(self.m.warm_until, self.clocks.mono + 120)
        self.assertEqual([e["text"] for e in self.warmups()], ["Сменилась сеть"])

    def test_run_warms_at_start_silently_and_flushes(self):
        self.m.stop.set()
        self.journal.sample("net", "a", "ok")
        self.m.run()
        self.assertTrue(self.m.warming())
        self.assertEqual(self.warmups(), [])
        self.assertEqual(self.journal.buckets, {})   # итоги сброшены на диск при остановке
        self.assertTrue(any((self.tmp / "stats").glob("net-*.jsonl")))


class FeedTests(SchedulerBase):
    def feed(self, h, result, **kw):
        self.clocks.advance(10)
        return self.m.feed("net", "inet", h, result, **kw)

    def test_sample_and_event_written_notify_only_on_alarm(self):
        h = Health()
        up = self.feed(h, "ok", rtt_ms=12.0)
        self.assertEqual((up.kind, up.alarm), ("up", False))
        events = self.journal.read(job="net")
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["kind"], events[0]["subject"], events[0]["state"], events[0]["prev"]),
                         ("up", "inet", "up", "unknown"))
        self.assertEqual(events[0]["fields"], {"alarm": False, "lasted": None})
        self.assertEqual(self.notified, [])                 # тихое событие — только в журнал
        rows = self.journal.stats("net", 0)
        self.assertEqual((rows[0]["ok"], rows[0]["rtt_med"]), (1, 12.0))

        self.feed(h, "fail", cause="нет ответа")
        self.feed(h, "fail")
        self.assertEqual(self.notified, [])
        down = self.feed(h, "fail", text=lambda step: f"Упало: {step.cause}")
        self.assertEqual((down.kind, down.alarm), ("down", True))
        self.assertEqual(len(self.notified), 1)
        batch = self.notified[0]
        self.assertEqual(len(batch), 1)
        stored = self.journal.read(job="net")[-1]
        self.assertEqual(batch[0], stored)                  # уведомление несёт то же событие, что в журнале
        self.assertEqual((stored["kind"], stored["text"], stored["cause"]), ("down", "Упало: нет ответа", "нет ответа"))
        self.assertTrue(stored["fields"]["alarm"])
        self.assertEqual(len(self.journal.read(job="net")), 2)   # шаги без kind событий не пишут
        self.assertEqual(self.journal.stats("net", 0)[0]["fail"], 3)

    def test_quiet_kinds_do_not_notify(self):
        h = Health()
        self.feed(h, "ok")
        self.feed(h, "degraded")
        self.feed(h, "idle")
        self.assertEqual([e["kind"] for e in self.journal.read(job="net")], ["up", "degraded", "idle"])
        self.assertEqual(self.notified, [])

    def test_recovery_notifies_with_lasted(self):
        h = Health("fast")
        self.feed(h, "ok")
        self.feed(h, "fail")
        self.feed(h, "fail")
        self.feed(h, "ok")
        up = self.feed(h, "ok")
        self.assertEqual((up.kind, up.alarm), ("up", True))
        self.assertEqual([b[0]["kind"] for b in self.notified], ["down", "up"])
        self.assertEqual(self.notified[1][0]["fields"]["lasted"], 20.0)

    def test_monitor_warmup_reaches_health(self):
        h = Health()
        self.m.warm(60)
        self.feed(h, "ok")
        for _ in range(3):
            step = self.feed(h, "fail")
        self.assertEqual(step.state, "up")                  # прогрев: три потери down не объявляют
        self.assertEqual(self.notified, [])
        self.clocks.advance(60)
        step = self.feed(h, "fail")
        self.assertEqual((step.state, step.kind, step.alarm), ("down", "down", True))
        self.assertEqual(len(self.notified), 1)

    def test_no_warmup_means_no_delay(self):
        h = Health()
        self.feed(h, "ok")
        steps = [self.feed(h, "fail") for _ in range(3)]
        self.assertEqual(steps[-1].kind, "down")

    def test_idle_and_off_not_counted_in_stats(self):
        h = Health()
        self.feed(h, "idle")
        self.feed(h, "off")
        self.assertEqual(self.journal.stats("net", 0), [])


if __name__ == "__main__":
    unittest.main()
