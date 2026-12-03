"""Присмотр за интернетом (lanmap/internet.py, пункт 0.3). Адреса — RFC 5737, якоря настроек — публичные."""
import json
import tempfile
import unittest
from pathlib import Path

from lanmap import internet, probe
from lanmap.journal import Journal
from lanmap.monitor import Monitor
from lanmap.monitor_page import render
from lanmap.util import UserError

GW = "192.0.2.1"
A1, A2, A3 = "198.51.100.1", "198.51.100.2", "203.0.113.3"


def pinger(answers: dict, calls: list | None = None):
    """ping_anchor: ответы по адресу (мс, None, или исключение)."""
    def ping(ip, retry):
        if calls is not None:
            calls.append((ip, retry))
        value = answers.get(ip)
        if isinstance(value, Exception):
            raise value
        return value
    return ping


def run(gw_rtt=None, arp=False, answers=None, anchors=(A1, A2, A3), gateway=GW, calls=None, retry=False):
    return internet.observe(gateway, list(anchors), ping_gateway=lambda ip: gw_rtt, arp_gateway=lambda ip: arp,
                            ping_anchor=pinger(answers or {}, calls), retry=retry)


class ObserveTests(unittest.TestCase):
    def test_anchor_answers(self):
        calls = []
        obs = run(gw_rtt=1, answers={A1: None, A2: 25}, calls=calls)
        self.assertEqual((obs.gateway, obs.internet, obs.rtt_ms, obs.cause), ("ok", "ok", 25.0, None))
        self.assertEqual([c[0] for c in calls], [A1, A2])         # до первого ответа, третий не трогали

    def test_router_answers_anchors_silent(self):
        obs = run(gw_rtt=1)
        self.assertEqual((obs.gateway, obs.internet, obs.cause), ("ok", "fail", internet.CAUSE_NO_ANCHORS))
        self.assertEqual(len(obs.anchors), 3)

    def test_router_silent_everything_behind_unknown(self):
        obs = run(gw_rtt=None, arp=False)
        self.assertEqual((obs.gateway, obs.internet, obs.cause), ("fail", "unknown", internet.CAUSE_NO_GATEWAY))

    def test_router_ignores_ping_but_answers_arp(self):
        obs = run(gw_rtt=None, arp=True)
        self.assertEqual((obs.gateway, obs.internet, obs.gateway_rtt), ("ok", "fail", None))

    def test_anchor_proves_router(self):
        obs = run(gw_rtt=None, arp=False, answers={A3: 40})
        self.assertEqual((obs.gateway, obs.internet), ("ok", "ok"))

    def test_no_network(self):
        obs = run(gateway=None, answers={})
        self.assertEqual((obs.gateway, obs.internet, obs.cause), ("unknown", "unknown", internet.CAUSE_NO_NET))

    def test_all_anchors_denied_is_unknown_not_fail(self):
        denied = probe.Denied("часто")
        obs = run(gw_rtt=1, answers={A1: denied, A2: denied, A3: denied})
        self.assertEqual((obs.gateway, obs.internet, obs.cause), ("ok", "unknown", internet.CAUSE_DENIED))
        self.assertTrue(all(a["skipped"] for a in obs.anchors))

    def test_denied_anchor_skipped_next_tried(self):
        obs = run(gw_rtt=1, answers={A1: probe.Denied("часто"), A2: 30})
        self.assertEqual(obs.internet, "ok")
        self.assertEqual(obs.anchors[0]["skipped"], "часто")

    def test_retry_flag_reaches_anchor(self):
        calls = []
        run(gw_rtt=1, calls=calls, retry=True)
        self.assertTrue(all(r for _ip, r in calls))


class SettingsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "watch.json"

    def load(self, data):
        self.path.write_text(json.dumps(data), "utf-8")
        return internet.load_settings(self.path)

    def test_defaults_without_file(self):
        s = internet.load_settings(self.path)
        self.assertEqual(s, {"enabled": True, "anchors": list(internet.DEFAULT_ANCHORS), "dns_name": internet.DNS_NAME})
        self.assertEqual(len(internet.DEFAULT_ANCHORS), 3)

    def test_defaults_are_valid_anchors(self):
        self.assertEqual(self.load({"internet": {"anchors": list(internet.DEFAULT_ANCHORS)}})["anchors"],
                         list(internet.DEFAULT_ANCHORS))

    def test_own_anchors_and_dedup(self):
        s = self.load({"internet": {"anchors": ["9.9.9.9", " 9.9.9.9", "1.0.0.1"], "enabled": False}})
        self.assertEqual(s, {"enabled": False, "anchors": ["9.9.9.9", "1.0.0.1"], "dns_name": internet.DNS_NAME})

    def test_rejects(self):
        bad = [
            [],                                    # не корень-объект
            {"internet": []},
            {"internet": {"enabled": "yes"}},
            {"internet": {"anchors": []}},
            {"internet": {"anchors": "9.9.9.9"}},
            {"internet": {"anchors": ["9.9.9.9"] * 6}},
            {"internet": {"anchors": ["dns.example"]}},           # имя, не адрес
            {"internet": {"anchors": ["9.9.9.0/24"]}},            # диапазон
            {"internet": {"anchors": ["255.255.255.255"]}},       # широковещательный
            {"internet": {"anchors": ["224.0.0.1"]}},             # групповой
            {"internet": {"anchors": [GW]}},                      # документационный — не интернет
            {"internet": {"anchors": ["2001:4860:4860::8888"]}},  # IPv6 — ICMP пока только IPv4
            {"internet": {"anchors": [8]}},
        ]
        for data in bad:
            with self.subTest(data=data):
                with self.assertRaises(UserError):
                    self.load(data)

    def test_broken_json_is_user_error_with_backup(self):
        self.path.write_text("{oops", "utf-8")
        with self.assertRaises(UserError):
            internet.load_settings(self.path)
        self.assertTrue(list(self.path.parent.glob("watch.json.broken-*")))


class NetworkCacheTests(unittest.TestCase):
    def test_refresh_rules(self):
        now = [0.0]
        found = []
        cache = internet.NetworkCache(find=lambda: found.append(now[0]) or "ctx", clock=lambda: now[0])
        cache.get()
        now[0] = 30
        cache.get()
        cache.get(fresh=True)                        # роутер молчит, но минута не прошла — PowerShell не зовём
        now[0] = internet.FRESH_GAP
        cache.get(fresh=True)
        now[0] += 200
        cache.get()
        now[0] += internet.NETWORK_TTL
        cache.get()
        self.assertEqual(found, [0.0, internet.FRESH_GAP, internet.FRESH_GAP + 200 + internet.NETWORK_TTL])


class Clocks:
    def __init__(self):
        self.mono, self.wall = 1000.0, 1_700_000_000.0

    def advance(self, seconds):
        self.mono += seconds
        self.wall += seconds


class JobTests(unittest.TestCase):
    """Задание в планировщике: автоматы, события, быстрые перепроверки, пауза."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.clocks = Clocks()
        self.notified = []
        self.journal = Journal(self.tmp)
        self.m = Monitor(self.notified.append, poll=lambda: None, path=self.tmp / "monitor.json",
                         journal=self.journal, clock=lambda: self.clocks.mono, wall=lambda: self.clocks.wall)
        self.m.jobs["presence"].run = lambda _monitor: None
        self.obs = run(gw_rtt=1, answers={A1: 20})
        self.retries = []
        self.settings = {"enabled": True, "anchors": [A1]}

        def check(anchors, retry):
            self.retries.append(retry)
            return self.obs
        self.check = internet.attach(self.m, internet.InternetCheck(settings=lambda: self.settings, check=check,
                                                                     wall=lambda: self.clocks.wall))

    def tick(self, seconds=None):
        """Сдвинуть часы до ближайшего срока internet и прогнать планировщик."""
        job = self.m.jobs["internet"]
        self.clocks.advance(seconds if seconds is not None else max(0.0, job.next_at - self.clocks.mono))
        self.m.run_due()

    def events(self):
        return self.journal.read(job="internet")

    def test_registered_with_interval(self):
        job = self.m.jobs["internet"]
        self.assertEqual(job.interval, internet.INTERVAL)
        self.assertIs(job.run, self.check)
        with self.assertRaises(ValueError):
            internet.attach(self.m)

    def test_first_run_up_quiet(self):
        self.tick(0)
        self.assertEqual(self.check.status()["internet"], "up")
        self.assertEqual(self.check.status()["gateway"], "up")
        self.assertEqual(self.notified, [])
        self.assertEqual({e["subject"] for e in self.events()}, {"internet", "gateway"})
        self.assertEqual(internet.current(self.m)["internet"], "up")

    def test_outage_confirmed_by_fast_retries_then_recovery(self):
        self.tick(0)
        self.obs = run(gw_rtt=1)                        # роутер отвечает, якоря нет
        self.tick(internet.INTERVAL)
        self.assertEqual(self.m.jobs["internet"].next_at - self.clocks.mono, 5.0)   # перепроверка через 5 с
        self.tick()
        self.assertEqual(self.m.jobs["internet"].next_at - self.clocks.mono, 15.0)
        self.tick()
        self.assertEqual(self.retries, [False, False, True, True])
        self.assertEqual(self.check.status()["internet"], "down")
        self.assertEqual(self.check.status()["gateway"], "up")
        self.assertEqual(len(self.notified), 1)
        alarm = self.notified[0][0]
        self.assertEqual((alarm["subject"], alarm["kind"], alarm["text"], alarm["cause"]),
                         ("internet", "down", "Нет интернета", internet.CAUSE_NO_ANCHORS))
        self.assertEqual(self.m.jobs["internet"].next_at - self.clocks.mono, internet.INTERVAL)  # дальше — обычный шаг

        self.obs = run(gw_rtt=1, answers={A1: 20})
        self.tick()
        self.tick()
        self.assertEqual(self.check.status()["internet"], "up")
        up = self.notified[-1][0]
        self.assertEqual(up["kind"], "up")
        self.assertTrue(up["text"].startswith("Интернет снова есть — не было"))

    def test_single_loss_no_alarm(self):
        self.tick(0)
        self.obs = run(gw_rtt=1)
        self.tick(internet.INTERVAL)
        self.obs = run(gw_rtt=1, answers={A1: 20})
        self.tick()
        self.assertEqual(self.check.status()["internet"], "up")
        self.assertEqual(self.notified, [])
        self.assertEqual(self.m.jobs["internet"].next_at - self.clocks.mono, internet.INTERVAL)

    def test_router_lost_alarms_once_internet_unknown(self):
        self.tick(0)
        self.obs = run(gw_rtt=None, arp=False)
        for _ in range(3):
            self.tick(internet.INTERVAL if not self.check.retry else None)
        self.assertEqual(self.check.status()["gateway"], "down")
        self.assertEqual(self.check.status()["internet"], "unknown")
        self.assertEqual([b[0]["subject"] for b in self.notified], ["gateway"])
        self.assertEqual(self.notified[0][0]["text"], "Нет связи с роутером")
        for e in self.events():
            self.assertNotIn(GW, json.dumps(e, ensure_ascii=False))
            self.assertNotIn(A1, json.dumps(e, ensure_ascii=False))

    def test_warmup_holds_down(self):
        self.m.warm(60)
        self.tick(0)
        self.obs = run(gw_rtt=1)
        self.tick(internet.INTERVAL)
        self.tick()
        self.tick()
        self.assertNotEqual(self.check.status()["internet"], "down")
        self.assertEqual(self.notified, [])

    def test_disabled_and_paused_do_nothing(self):
        self.settings = {"enabled": False, "anchors": [A1]}
        self.tick(0)
        self.assertEqual(self.retries, [])
        self.assertFalse(self.check.status()["enabled"])
        self.settings = {"enabled": True, "anchors": [A1]}
        self.m.settings({"paused": True})
        self.tick(internet.INTERVAL)
        self.assertEqual(self.retries, [])

    def test_bad_settings_become_job_problem(self):
        def broken():
            raise UserError("watch.json: плохо")
        self.check.settings = broken
        self.tick(0)
        self.assertEqual(self.m.jobs["internet"].problem, "watch.json: плохо")
        self.assertEqual(self.m.status()["checks"]["internet"]["problem"], "watch.json: плохо")

    def test_monitor_page_shows_internet(self):
        self.tick(0)
        guard = probe.Guard()
        old, probe.GUARD = probe.GUARD, guard
        try:
            guard.admit(A1, "anchor")
            html = render(self.m.status(), "token")
        finally:
            probe.GUARD = old
        self.assertIn("Интернет: есть · 20 мс", html)
        self.assertIn("Роутер: на связи", html)
        self.assertIn(A1, html)                             # Р1: внешние адреса видны владельцу

    def test_event_text_has_no_addresses(self):
        from lanmap.health import Step
        for subject, texts in internet.TEXTS.items():
            for kind in texts:
                text = internet.event_text(subject, Step(state="down", prev="up", kind=kind))
                self.assertTrue(text)
                self.assertLessEqual(len(text), 63)


if __name__ == "__main__":
    unittest.main()
