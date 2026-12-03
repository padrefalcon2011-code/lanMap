"""Журнал обрывов интернета (C1): участки wan/dns, WanSource, dns_check, outages, текст для провайдера, /monitor, CLI.
Сеть не трогаем. Адреса — RFC 5737, якоря — публичные из кода, MAC — 00:00:5E:00:53:xx."""
import contextlib
import datetime
import io
import re
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from lanmap import cli, internet, probe, routers
from lanmap.collectors import dnswire
from lanmap.health import Step
from lanmap.internet import (CAUSE_DNS, CAUSE_NO_ANCHORS, CAUSE_NO_GATEWAY, CAUSE_PING_BLOCKED, CAUSE_UPSTREAM,
                             CAUSE_WAN, JOB)
from lanmap.journal import Journal
from lanmap.monitor import Monitor
from lanmap.monitor_page import render
from lanmap.routers import keenetic

GW = "192.0.2.1"
A1, A2 = "1.1.1.1", "8.8.8.8"
DNS_SRV = "192.0.2.53"


def observe(*, gw=1, arp=False, answers=None, wan=None, check_dns=None, anchors=(A1, A2), gateway=GW):
    answers = answers or {}
    return internet.observe(gateway, list(anchors), ping_gateway=lambda ip: gw, arp_gateway=lambda ip: arp,
                            ping_anchor=lambda ip, retry: answers.get(ip), wan=wan, check_dns=check_dns)


class Spy:
    def __init__(self, value):
        self.value, self.calls = value, 0

    def __call__(self, *a):
        self.calls += 1
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class ObserveWanTests(unittest.TestCase):
    def test_router_says_gateway_false(self):
        obs = observe(wan=lambda: {"enabled": True, "gateway": False, "internet": False})
        self.assertEqual((obs.gateway, obs.internet, obs.wan, obs.cause), ("ok", "fail", "fail", CAUSE_WAN))
        self.assertEqual(obs.segment, "wan")

    def test_router_sees_provider_anchors_silent(self):
        obs = observe(wan=lambda: {"enabled": True, "gateway": True, "internet": False})
        self.assertEqual((obs.internet, obs.wan, obs.cause, obs.segment), ("fail", "ok", CAUSE_UPSTREAM, "upstream"))

    def test_ping_blocked(self):
        obs = observe(wan=lambda: {"enabled": True, "gateway": True, "internet": True})
        self.assertEqual((obs.internet, obs.cause), ("unknown", CAUSE_PING_BLOCKED))
        self.assertIsNone(obs.segment)

    def test_wan_raises(self):
        obs = observe(wan=Spy(RuntimeError("boom")))
        self.assertEqual((obs.wan, obs.internet, obs.cause), ("unknown", "fail", CAUSE_NO_ANCHORS))
        self.assertEqual(obs.segment, "unknown")

    def test_wan_none_and_disabled(self):
        self.assertEqual(observe(wan=lambda: None).wan, "unknown")
        obs = observe(wan=lambda: {"enabled": False, "gateway": False, "internet": False})
        self.assertEqual((obs.wan, obs.cause), ("unknown", CAUSE_NO_ANCHORS))

    def test_wan_flags_not_bool_unknown(self):
        self.assertEqual(observe(wan=lambda: {"gateway": None, "internet": None}).wan, "unknown")

    def test_gateway_silent_wan_not_asked(self):
        wan = Spy({"gateway": False})
        obs = observe(gw=None, arp=False, wan=wan)
        self.assertEqual((obs.gateway, obs.cause, obs.wan), ("fail", CAUSE_NO_GATEWAY, "unknown"))
        self.assertEqual(wan.calls, 0)
        self.assertEqual(obs.segment, "pc")

    def test_anchor_answers_wan_ok_when_router_sees(self):
        obs = observe(answers={A1: 20}, wan=lambda: {"gateway": True, "internet": True})
        self.assertEqual((obs.internet, obs.wan, obs.cause), ("ok", "ok", None))

    def test_dns_only_when_internet_ok(self):
        dns = Spy("ok")
        obs = observe(answers={A1: 20}, check_dns=dns)
        self.assertEqual((obs.dns, dns.calls, obs.dns_cause), ("ok", 1, None))
        for kw in ({}, {"gw": None}):
            dns = Spy("ok")
            obs = observe(check_dns=dns, **kw)
            self.assertEqual((obs.dns, dns.calls), ("unknown", 0))

    def test_dns_fail_cause(self):
        obs = observe(answers={A1: 20}, check_dns=lambda: "fail")
        self.assertEqual((obs.internet, obs.dns, obs.dns_cause), ("ok", "fail", CAUSE_DNS))
        self.assertIsNone(obs.cause)
        self.assertIsNone(obs.segment)           # участок — по cause интернета; DNS идёт отдельным объектом

    def test_dns_unknown_no_cause(self):
        obs = observe(answers={A1: 20}, check_dns=lambda: "unknown")
        self.assertEqual((obs.dns, obs.dns_cause), ("unknown", None))

    def test_segments_by_cause(self):
        for cause, seg in internet.CAUSE_SEGMENT.items():
            self.assertIn(seg, internet.SEGMENTS, cause)
        self.assertIsNone(internet.Observation("ok", "ok").segment)
        self.assertIsNone(internet.Observation("ok", "unknown", internet.CAUSE_NO_NET).segment)

    def test_quiet_and_subjects(self):
        self.assertEqual(internet.QUIET, {"wan"})
        self.assertEqual(set(internet.SUBJECTS), {"gateway", "wan", "internet", "dns"})


class WanSourceTests(unittest.TestCase):
    def make(self, connect):
        self.now = [100.0]
        return internet.WanSource(connect=connect, clock=lambda: self.now[0])

    def test_lazy_no_gateway(self):
        connect = Spy((lambda: {}, None))
        src = self.make(connect)
        self.assertIsNone(src(None))
        self.assertEqual(connect.calls, 0)

    def test_connect_once_and_poll_reused(self):
        polls = []
        connect = Spy((lambda: polls.append(1) or {"gateway": True}, None))
        src = self.make(connect)
        self.assertEqual(src(GW), {"gateway": True})
        src(GW)
        self.assertEqual((connect.calls, len(polls)), (1, 2))

    def test_connect_refused_retry_after_wan_retry(self):
        connect = Spy((None, "вход в роутер не настроен"))
        src = self.make(connect)
        self.assertIsNone(src(GW))
        self.assertEqual(src.why, "вход в роутер не настроен")
        self.now[0] += internet.WAN_RETRY - 1
        self.assertIsNone(src(GW))
        self.assertEqual(connect.calls, 1)
        self.now[0] += 1
        self.assertIsNone(src(GW))
        self.assertEqual(connect.calls, 2)

    def test_gateway_change_reconnects(self):
        connect = Spy((lambda: {"gateway": True}, None))
        src = self.make(connect)
        src(GW)
        src("192.0.2.2")
        self.assertEqual(connect.calls, 2)

    def test_gateway_change_ignores_retry_pause(self):
        connect = Spy((None, "нет"))
        src = self.make(connect)
        src(GW)
        src("192.0.2.2")
        self.assertEqual(connect.calls, 2)

    def test_poll_exception(self):
        def poll():
            raise OSError("x")
        connect = Spy((poll, None))
        src = self.make(connect)
        self.assertIsNone(src(GW))
        self.assertEqual(src.why, "роутер: OSError")
        self.assertIsNone(src.poll)
        self.now[0] += 59
        self.assertIsNone(src(GW))
        self.assertEqual(connect.calls, 1)
        self.now[0] += 1
        src(GW)
        self.assertEqual(connect.calls, 2)


def reply(data: bytes, rcode: int, qid=None) -> bytes:
    qid = int.from_bytes(data[:2], "big") if qid is None else qid
    return qid.to_bytes(2, "big") + (0x8180 | rcode).to_bytes(2, "big") + b"\x00" * 8


class DnsCheckTests(unittest.TestCase):
    def run_check(self, make, server=DNS_SRV):
        seen = {}

        def exchange(host, port, packet, reason, timeout, accept=None):
            seen.update(host=host, port=port, reason=reason, accept=accept, packet=packet)
            return make(packet, accept)
        return internet.dns_check(server, "example.com", exchange), seen

    def test_no_server_unknown(self):
        self.assertEqual(internet.dns_check(None, "example.com", Spy(None)), "unknown")

    def test_denied_unknown(self):
        def exchange(*a, **k):
            raise probe.Denied("нельзя")
        self.assertEqual(internet.dns_check(DNS_SRV, "example.com", exchange), "unknown")

    def test_silence_fail(self):
        result, seen = self.run_check(lambda p, a: None)
        self.assertEqual(result, "fail")
        self.assertEqual((seen["host"], seen["port"], seen["reason"]), (DNS_SRV, 53, "config"))

    def test_rcodes(self):
        for rcode, want in ((0, "ok"), (3, "ok"), (2, "fail"), (5, "ok")):
            with self.subTest(rcode=rcode):
                result, seen = self.run_check(lambda p, a, rc=rcode: reply(p, rc))
                self.assertEqual(result, want)
                self.assertEqual(seen["port"], 53)

    def test_garbage_fail(self):
        self.assertEqual(self.run_check(lambda p, a: b"xx")[0], "fail")

    def test_accept_filters_by_qid_and_qr(self):
        captured = {}

        def make(packet, accept):
            captured["good"] = accept(reply(packet, 0))
            captured["other_id"] = accept(reply(packet, 0, qid=(int.from_bytes(packet[:2], "big") + 1) % 65536))
            captured["query_not_reply"] = accept(packet)
            captured["short"] = accept(b"\x00")
            return reply(packet, 0)
        self.run_check(make)
        self.assertEqual(captured, {"good": True, "other_id": False, "query_not_reply": False, "short": False})

    def test_query_is_type_a_for_name(self):
        _, seen = self.run_check(lambda p, a: reply(p, 0))
        self.assertEqual(seen["packet"], dnswire.build_query("example.com", dnswire.TYPE_A,
                                                              qid=int.from_bytes(seen["packet"][:2], "big"), rd=True))


class KeeneticWanTests(unittest.TestCase):
    def test_flags_only_bool(self):
        got = keenetic.wan_status({"internet": True, "gateway-accessible": False, "dns-accessible": True,
                                   "enabled": True, "address": "203.0.113.9", "interface": "ISP0",
                                   "gateway": "203.0.113.1", "mac": "00:00:5E:00:53:01"})
        self.assertEqual(got, {"internet": True, "gateway": False, "dns": True, "enabled": True})
        text = repr(got)
        for secret in ("203.0.113", "ISP0", "00:00:5E"):
            self.assertNotIn(secret, text)

    def test_garbage_values_none(self):
        got = keenetic.wan_status({"internet": "yes", "gateway-accessible": 1, "dns-accessible": [], "enabled": None})
        self.assertEqual(got, {"internet": None, "gateway": None, "dns": None, "enabled": None})
        self.assertEqual(set(keenetic.wan_status({})), {"internet", "gateway", "dns", "enabled"})

    def test_not_dict_error(self):
        for bad in (None, [], "x", 5):
            with self.subTest(bad=bad), self.assertRaises(keenetic.KeeneticError):
                keenetic.wan_status(bad)


class RoutersWanPollTests(unittest.TestCase):
    def setUp(self):
        self.mod = types.SimpleNamespace(credential_target=lambda host: f"t:{host}", wan_poll=lambda host: lambda: {"ok": 1})
        p = mock.patch.dict(routers.MODULES, {"fake": self.mod})
        p.start()
        self.addCleanup(p.stop)

    def test_no_module(self):
        with mock.patch.object(routers, "detect", return_value=None):
            self.assertEqual(routers.wan_poll(GW), (None, "для роутера нет модуля"))

    def test_module_without_wan_poll(self):
        del self.mod.wan_poll
        with mock.patch.object(routers, "detect", return_value=("fake", "X")):
            poll, why = routers.wan_poll(GW)
        self.assertIsNone(poll)
        self.assertIn("не читает", why)

    def test_no_login(self):
        with mock.patch.object(routers, "detect", return_value=("fake", "X")), \
                mock.patch.object(routers.credentials, "load", return_value=None) as load:
            self.assertEqual(routers.wan_poll(GW), (None, "вход в роутер не настроен"))
        load.assert_called_once_with(f"t:{GW}")

    def test_ok(self):
        with mock.patch.object(routers, "detect", return_value=("fake", "X")), \
                mock.patch.object(routers.credentials, "load", return_value=("u", "p")):
            poll, why = routers.wan_poll(GW)
        self.assertIsNone(why)
        self.assertEqual(poll(), {"ok": 1})

    def test_connect_error_text(self):
        def boom(host):
            raise RuntimeError("плохо")
        self.mod.wan_poll = boom
        with mock.patch.object(routers, "detect", return_value=("fake", "X")), \
                mock.patch.object(routers.credentials, "load", return_value=("u", "p")):
            self.assertEqual(routers.wan_poll(GW), (None, "роутер: плохо"))


class FakeMonitor:
    def __init__(self):
        self.calls, self.clock = [], lambda: 0.0

    def paused(self):
        return False

    def feed(self, job, subject, state, result, cause=None, rtt_ms=None, text=None, quiet=False):
        self.calls.append({"job": job, "subject": subject, "result": result, "cause": cause, "rtt": rtt_ms,
                           "quiet": quiet})
        return Step(state=state.state, prev="unknown")


class InternetCheckTests(unittest.TestCase):
    def make(self, obs):
        check = internet.InternetCheck(settings=lambda: {"enabled": True, "anchors": [A1, A2], "dns_name": "example.org"},
                                       check=lambda anchors, retry: obs, wall=lambda: 5.0)
        mon = FakeMonitor()
        check(mon)
        return check, mon

    def test_feed_all_subjects_quiet_only_wan(self):
        obs = internet.Observation("ok", "fail", CAUSE_WAN, None, 1.0, [], "fail", "unknown")
        _, mon = self.make(obs)
        self.assertEqual([c["subject"] for c in mon.calls], ["gateway", "wan", "internet", "dns"])
        self.assertTrue(all(c["job"] == JOB for c in mon.calls))
        self.assertEqual({c["subject"] for c in mon.calls if c["quiet"]}, {"wan"})
        by = {c["subject"]: c for c in mon.calls}
        self.assertEqual(by["wan"]["result"], "fail")
        self.assertIsNone(by["wan"]["cause"])
        self.assertEqual(by["internet"]["cause"], CAUSE_WAN)
        self.assertEqual(by["gateway"]["cause"], CAUSE_WAN)
        self.assertEqual(by["gateway"]["rtt"], 1.0)

    def test_dns_cause_goes_to_dns(self):
        obs = internet.Observation("ok", "ok", None, 20.0, 1.0, [], "ok", "fail", dns_cause=CAUSE_DNS)
        _, mon = self.make(obs)
        by = {c["subject"]: c for c in mon.calls}
        self.assertEqual((by["dns"]["result"], by["dns"]["cause"]), ("fail", CAUSE_DNS))
        self.assertIsNone(by["internet"]["cause"])
        self.assertEqual(by["internet"]["rtt"], 20.0)

    def test_status(self):
        obs = internet.Observation("ok", "fail", CAUSE_UPSTREAM, None, 1.0, [], "ok")
        check, _ = self.make(obs)
        st = check.status()
        for key in ("wan", "dns", "segment", "anchor", "internet", "gateway", "cause", "wan_why"):
            self.assertIn(key, st)
        self.assertEqual((st["segment"], st["anchor"], st["anchors"], st["cause"]), ("upstream", A1, 2, CAUSE_UPSTREAM))
        self.assertEqual(check.dns_name, "example.org")

    def test_status_before_first_run(self):
        st = internet.InternetCheck().status()
        self.assertIsNone(st["segment"])
        self.assertIsNone(st["anchor"])

    def test_wan_why_only_when_not_connected(self):
        check = internet.InternetCheck()
        check.wan.why = "вход в роутер не настроен"
        self.assertEqual(check.status()["wan_why"], "вход в роутер не настроен")
        check.wan.poll = lambda: {}
        self.assertIsNone(check.status()["wan_why"])


# --- журнал -----------------------------------------------------------------------------------------

NOW = datetime.datetime(2026, 6, 15, 18, 0).timestamp()
HOUR = 3600


class JournalCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.journal = Journal(self.tmp, clock=lambda: NOW)

    def ev(self, subject, kind, at, prev=None, cause=None, lasted=None, job=JOB):
        fields = {"lasted": lasted} if lasted is not None else {}
        self.journal.write(job, subject, kind, state=kind, prev=prev, cause=cause, fields=fields, at=at)

    def down_up(self, subject, start, end, cause=None, lasted="auto"):
        self.ev(subject, "down", start, prev="up", cause=cause)
        self.ev(subject, "up", end, prev="down", lasted=(end - start) if lasted == "auto" else lasted)


class OutagesTests(JournalCase):
    def test_closed_outage_start_from_lasted(self):
        self.ev("internet", "down", NOW - 3 * HOUR + 90, prev="up", cause=CAUSE_WAN)   # подтверждение позже начала
        self.ev("internet", "up", NOW - 2 * HOUR, prev="down", lasted=3600)
        [o] = internet.outages(self.journal, 7, NOW)
        self.assertEqual(o["start"], NOW - 3 * HOUR)
        self.assertEqual((o["end"], o["lasted"], o["segment"], o["cause"]), (NOW - 2 * HOUR, 3600, "wan", CAUSE_WAN))

    def test_no_lasted_start_is_down_moment(self):
        self.down_up("internet", NOW - 3 * HOUR, NOW - 2 * HOUR, cause=CAUSE_UPSTREAM, lasted=None)
        [o] = internet.outages(self.journal, 7, NOW)
        self.assertEqual((o["start"], o["end"], o["lasted"], o["segment"]), (NOW - 3 * HOUR, NOW - 2 * HOUR, HOUR,
                                                                              "upstream"))

    def test_open_outage(self):
        self.ev("internet", "down", NOW - 600, prev="up", cause=CAUSE_NO_ANCHORS)
        [o] = internet.outages(self.journal, 7, NOW)
        self.assertIsNone(o["end"])
        self.assertEqual((o["lasted"], o["segment"]), (600, "unknown"))
        self.assertIn("продолжается", internet.outage_line(o))

    def test_segments(self):
        self.down_up("gateway", NOW - 10 * HOUR, NOW - 9 * HOUR, cause=CAUSE_NO_GATEWAY)
        self.down_up("dns", NOW - 8 * HOUR, NOW - 7 * HOUR, cause=CAUSE_DNS)
        self.down_up("internet", NOW - 6 * HOUR, NOW - 5 * HOUR, cause=CAUSE_WAN)
        self.down_up("internet", NOW - 4 * HOUR, NOW - 3 * HOUR, cause=CAUSE_UPSTREAM)
        self.down_up("internet", NOW - 2 * HOUR, NOW - 1 * HOUR, cause=None)
        got = [(o["subject"], o["segment"]) for o in internet.outages(self.journal, 7, NOW)]
        self.assertEqual(got, [("internet", "unknown"), ("internet", "upstream"), ("internet", "wan"),
                               ("dns", "dns"), ("gateway", "pc")])      # новые первыми

    def test_sorted_new_first_across_subjects(self):
        self.down_up("internet", NOW - 5 * HOUR, NOW - 4 * HOUR)
        self.down_up("dns", NOW - 2 * HOUR, NOW - HOUR)
        self.assertEqual([o["subject"] for o in internet.outages(self.journal, 7, NOW)], ["dns", "internet"])

    def test_outside_days_excluded(self):
        self.down_up("internet", NOW - 5 * 86400 - HOUR, NOW - 5 * 86400)
        self.down_up("internet", NOW - 2 * HOUR, NOW - HOUR)
        self.assertEqual(len(internet.outages(self.journal, 7, NOW)), 2)
        self.assertEqual(len(internet.outages(self.journal, 3, NOW)), 1)

    def test_other_jobs_and_subjects_ignored(self):
        self.down_up("internet", NOW - 3 * HOUR, NOW - 2 * HOUR)
        self.ev("internet", "down", NOW - 600, prev="up", job="vpn")
        self.ev("wan", "down", NOW - 500, prev="up")
        self.ev("wan", "up", NOW - 400, prev="down", lasted=100)
        rows = internet.outages(self.journal, 7, NOW)
        self.assertEqual([(o["subject"]) for o in rows], ["internet"])

    def test_up_without_down_and_lasted_skipped(self):
        self.ev("internet", "up", NOW - HOUR, prev="down")
        self.assertEqual(internet.outages(self.journal, 7, NOW), [])

    def test_up_not_after_down_is_not_outage(self):
        self.ev("internet", "up", NOW - HOUR, prev="unknown", lasted=100)
        self.assertEqual(internet.outages(self.journal, 7, NOW), [])

    def test_empty(self):
        self.assertEqual(internet.outages(self.journal, 7, NOW), [])


class AvailabilityTests(JournalCase):
    def test_ratio(self):
        at = NOW - 2 * HOUR
        for res in ("ok", "ok", "ok", "fail", "unknown"):
            self.journal.sample(JOB, "internet", res, 10.0, at=at)
        self.journal.sample(JOB, "dns", "fail", at=at)
        self.journal.flush()
        av = internet.availability(self.journal, 7, now=NOW)
        self.assertEqual((av["ratio"], av["ok"], av["fail"], av["unknown"]), (0.75, 3, 1, 1))
        self.assertEqual(internet.availability(self.journal, 7, "dns", now=NOW)["ratio"], 0.0)

    def test_unflushed_counts_too(self):
        self.journal.sample(JOB, "internet", "ok", at=NOW - HOUR)
        self.assertEqual(internet.availability(self.journal, 1, now=NOW)["ratio"], 1.0)

    def test_none_without_data(self):
        self.assertIsNone(internet.availability(self.journal, 7, now=NOW)["ratio"])

    def test_pct(self):
        self.assertEqual(internet.pct(1.0), "100 %")
        self.assertEqual(internet.pct(0.995), "99,5 %")
        self.assertEqual(internet.pct(0.5), "50 %")
        self.assertEqual(internet.pct(0.0), "0 %")
        self.assertEqual(internet.pct(0.9987), "99,87 %")
        self.assertEqual(internet.pct(None), "—")


class OutageLineTests(unittest.TestCase):
    def test_same_day_end_time_only(self):
        s = datetime.datetime(2026, 6, 15, 10, 5).timestamp()
        e = datetime.datetime(2026, 6, 15, 10, 35).timestamp()
        o = {"subject": "internet", "start": s, "end": e, "lasted": e - s, "segment": "wan", "cause": None}
        self.assertEqual(internet.outage_line(o), "15.06 10:05 — 10:35 (30 мин): нет интернета, участок роутер ↔ провайдер")

    def test_other_day_full_end(self):
        s = datetime.datetime(2026, 6, 14, 23, 50).timestamp()
        e = datetime.datetime(2026, 6, 15, 0, 20).timestamp()
        o = {"subject": "gateway", "start": s, "end": e, "lasted": e - s, "segment": "pc", "cause": None}
        self.assertEqual(internet.outage_line(o), "14.06 23:50 — 15.06 00:20 (30 мин): нет связи с роутером, "
                                                   "участок ПК ↔ роутер")

    def test_open(self):
        s = datetime.datetime(2026, 6, 15, 10, 5).timestamp()
        o = {"subject": "dns", "start": s, "end": None, "lasted": 30, "segment": "dns", "cause": None}
        line = internet.outage_line(o)
        self.assertTrue(line.startswith("с 15.06 10:05 — продолжается (меньше минуты)"), line)

    def test_unknown_segment_no_where(self):
        o = {"subject": "internet", "start": NOW - 60, "end": NOW, "lasted": 60, "segment": "zzz", "cause": None}
        self.assertNotIn("участок", internet.outage_line(o))


IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


class ProviderTextTests(JournalCase):
    def test_none(self):
        text = internet.provider_text(self.journal, 7, NOW)
        self.assertIn("Обрывов за роутером за этот период не было", text)
        self.assertNotIn("Всего обрывов", text)

    def test_only_provider_segments(self):
        self.down_up("internet", NOW - 9 * HOUR, NOW - 8 * HOUR, cause=CAUSE_WAN)
        self.down_up("internet", NOW - 6 * HOUR, NOW - 5 * HOUR - 1800, cause=CAUSE_UPSTREAM)
        self.down_up("internet", NOW - 4 * HOUR, NOW - 3 * HOUR - 1800, cause=CAUSE_NO_ANCHORS)
        self.down_up("gateway", NOW - 2 * HOUR, NOW - HOUR, cause=CAUSE_NO_GATEWAY)
        self.down_up("dns", NOW - 50 * 60, NOW - 40 * 60, cause=CAUSE_DNS)
        for res in ("ok", "ok", "ok", "fail"):
            self.journal.sample(JOB, "internet", res, at=NOW - 2 * HOUR)
        text = internet.provider_text(self.journal, 7, NOW)
        self.assertIn("роутер не видел шлюз провайдера", text)
        self.assertIn("шлюз провайдера отвечал, а интернета за ним не было", text)
        self.assertIn("внешние адреса не отвечали", text)
        self.assertEqual(text.count("\n- "), 3)
        self.assertIn("Всего обрывов: 3, суммарно 2 ч.", text)
        self.assertIn("доступен 75 % времени", text)
        self.assertIn("2026", text)                                      # год в датах
        self.assertIn("за последние 7 дн.", text)
        self.assertNotIn("DNS", text)
        self.assertNotIn("связи с роутером не было", text)

    def test_oldest_first(self):
        self.down_up("internet", NOW - 2 * HOUR, NOW - HOUR, cause=CAUSE_WAN)
        self.down_up("internet", NOW - 6 * HOUR, NOW - 5 * HOUR, cause=CAUSE_WAN)
        lines = [ln for ln in internet.provider_text(self.journal, 7, NOW).splitlines() if ln.startswith("- ")]
        self.assertIn("12:00", lines[0])
        self.assertIn("16:00", lines[1])

    def test_no_addresses_or_macs(self):
        self.ev("internet", "down", NOW - 3 * HOUR, prev="up", cause=f"{CAUSE_WAN} {GW}")
        self.ev("internet", "up", NOW - 2 * HOUR, prev="down", lasted=3600)
        self.down_up("internet", NOW - HOUR, NOW - 1800, cause=CAUSE_UPSTREAM)
        text = internet.provider_text(self.journal, 7, NOW)
        self.assertIsNone(IP_RE.search(text), text)
        self.assertIsNone(MAC_RE.search(text), text)

    def test_open_outage_in_text(self):
        self.ev("internet", "down", NOW - 600, prev="up", cause=CAUSE_UPSTREAM)
        text = internet.provider_text(self.journal, 7, NOW)
        self.assertIn("продолжается", text)


class OutageLogTests(JournalCase):
    def test_log_shape(self):
        self.down_up("internet", NOW - 3 * HOUR, NOW - 2 * HOUR, cause=CAUSE_WAN)
        with mock.patch("time.time", return_value=NOW):
            log = internet.outage_log(self.journal, None, 7)
        self.assertEqual(set(log), {"outages", "day", "week", "provider", "anchor"})
        self.assertEqual(len(log["outages"]), 1)
        self.assertIsNone(log["anchor"])


# --- страница и CLI ---------------------------------------------------------------------------------

class PageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tmp_path = Path(tmp.name)
        self.m = Monitor(lambda events: None, poll=lambda: None, path=tmp_path / "monitor.json",
                         journal=Journal(tmp_path))
        self.state = self.m.status()

    def log(self, **kw):
        base = {"outages": [{"subject": "internet", "start": NOW - 3600, "end": NOW - 1800, "lasted": 1800,
                             "segment": "wan", "cause": CAUSE_WAN},
                            {"subject": "dns", "start": NOW - 600, "end": None, "lasted": 600, "segment": "dns",
                             "cause": None}],
                "day": {"ratio": 1.0}, "week": {"ratio": 0.995}, "provider": 'Текст <b>"для"</b> & провайдера',
                "anchor": A1}
        return {**base, **kw}

    def test_block_present(self):
        html = render(self.state, "tok", outage_log=self.log())
        self.assertIn("Обрывы интернета", html)
        self.assertIn('id="provider"', html)
        self.assertIn("100 %", html)
        self.assertIn("99,5 %", html)
        self.assertIn('class="open"', html)                              # продолжающийся обрыв
        self.assertIn(f'href="/tools?tool=trace&amp;target={A1}"', html)
        m = re.search(r'<textarea id="provider-text"[^>]*>(.*?)</textarea>', html, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "Текст &lt;b&gt;&quot;для&quot;&lt;/b&gt; &amp; провайдера")
        self.assertNotIn("<b>", m.group(1))

    def test_no_anchor_links_to_site_tool(self):
        html = render(self.state, "tok", outage_log=self.log(anchor=None))
        self.assertIn('href="/tools?tool=site"', html)
        self.assertNotIn("tool=trace", html)

    def test_no_outages_message(self):
        html = render(self.state, "tok", outage_log=self.log(outages=[], week={"ratio": None}))
        self.assertIn("Обрывов за неделю не было", html)
        self.assertIn("неделя: —", html)

    def test_without_log_no_block(self):
        for log in (None, {}):
            html = render(self.state, "tok", outage_log=log)
            self.assertNotIn("Обрывы интернета", html)
            self.assertNotIn('id="provider-text"', html)

    def test_pills_provider_and_dns(self):
        state = {**self.state, "checks": {"internet": {"enabled": True, "internet": "down", "gateway": "up",
                                                       "wan": "down", "dns": "up", "at": 1.0, "cause": CAUSE_WAN}}}
        html = render(state, "tok")
        self.assertIn("Провайдер: не видит провайдера", html)
        self.assertIn("DNS: отвечает", html)

    def test_wan_unknown_tooltip(self):
        state = {**self.state, "checks": {"internet": {"enabled": True, "internet": "up", "gateway": "up",
                                                       "wan": "unknown", "wan_why": 'вход "не" настроен', "at": 1.0}}}
        html = render(state, "tok")
        self.assertIn('title="вход &quot;не&quot; настроен"', html)
        self.assertIn("Провайдер: нечем проверить", html)


class CliTests(JournalCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        settings = {"enabled": True, "anchors": [A1], "dns_name": "example.com"}
        with mock.patch("lanmap.journal.Journal", lambda *a, **k: self.journal), \
                mock.patch.object(internet, "load_settings", return_value=settings), \
                mock.patch("time.time", return_value=NOW), contextlib.redirect_stdout(out):
            code = cli.main(["internet", *argv])
        return code, out.getvalue()

    def test_outages(self):
        self.down_up("internet", NOW - 3 * HOUR, NOW - 2 * HOUR, cause=CAUSE_WAN)
        self.ev("dns", "down", NOW - 600, prev="up", cause=CAUSE_DNS)
        self.journal.sample(JOB, "internet", "ok", at=NOW - 2 * HOUR)
        code, text = self.run_cli("--outages", "--days", "3")
        self.assertEqual(code, 0)
        self.assertIn("нет интернета, участок роутер ↔ провайдер", text)
        self.assertIn("DNS не отвечал", text)
        self.assertIn("продолжается", text)
        self.assertIn("Интернет был 100 % времени наблюдения за 3 дн.", text)

    def test_outages_none(self):
        code, text = self.run_cli("--outages")
        self.assertEqual(code, 0)
        self.assertIn("Обрывов за 7 дн. не было", text)

    def test_provider(self):
        self.down_up("internet", NOW - 3 * HOUR, NOW - 2 * HOUR, cause=CAUSE_UPSTREAM)
        code, text = self.run_cli("--outages", "--provider", "--days", "5")
        self.assertEqual(code, 0)
        self.assertIn("Здравствуйте!", text)
        self.assertIn("за последние 5 дн.", text)
        self.assertIn("шлюз провайдера отвечал", text)

    def test_days_out_of_range(self):
        for days in ("-1", "401"):
            with self.subTest(days=days), self.assertRaises(SystemExit):
                self.run_cli("--outages", "--days", days)

    def test_days_zero_rejected(self):
        # --days 0 — ошибка, а не «по умолчанию 7»
        with self.assertRaises(SystemExit):
            self.run_cli("--outages", "--days", "0")


if __name__ == "__main__":
    unittest.main()
