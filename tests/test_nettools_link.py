"""Инструменты связи: ping, trace, port, mtu — без сети, на подменных часах и пакетах."""
import threading
import unittest
from unittest import mock

from lanmap import nettools, probe
from lanmap.util import UserError

TARGET = "192.0.2.10"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, sec):
        self.t += sec


def make_ctx(**kw):
    clock = Clock()
    ctx = nettools.Context(clock=clock, sleep=clock.sleep, guard=probe.Guard(clock=clock), **kw)
    return ctx, clock


def ok(rtt=20, frm=TARGET):
    return {"status": "ok", "code": 0, "rtt_ms": rtt, "from": frm}


def silent():
    return {"status": "timeout", "code": 11010, "rtt_ms": None, "from": None}


def hop(ip, rtt=5):
    return {"status": "ttl_expired", "code": 11013, "rtt_ms": rtt, "from": ip}


def echo_script(replies):
    """Подменный _echo2: ответы по очереди (последний повторяется)."""
    items = list(replies)
    calls = []

    def fake(ip, timeout_ms, ttl, df, size):
        calls.append({"ip": ip, "ttl": ttl, "df": df, "size": size})
        return items.pop(0) if len(items) > 1 else items[0]
    fake.calls = calls
    return fake


def run_tool(name, target=TARGET, opts=None, ctx=None, echo=None):
    ctx = ctx or make_ctx()[0]
    if echo is None:
        return nettools.run(name, target, opts, ctx)
    with mock.patch("lanmap.probe._echo2", echo):
        return nettools.run(name, target, opts, ctx)


class PingTest(unittest.TestCase):
    def test_no_loss(self):
        res = run_tool("ping", opts={"count": 5}, echo=echo_script([ok(20), ok(22), ok(20), ok(24), ok(20)]))
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "узел отвечает, 20 мс, потерь нет")
        s = res["summary"]
        self.assertEqual((s["sent"], s["received"], s["lost"]), (5, 5, 0))
        self.assertEqual((s["min"], s["max"]), (20, 24))
        self.assertEqual(s["jitter"], 3.0)    # разности 2, 2, 4, 4
        self.assertEqual(len(res["rows"]), 5)
        self.assertTrue(nettools.text(res))

    def test_loss(self):
        replies = [ok(20), silent(), ok(20), ok(20), ok(20), ok(20), ok(20), ok(20), ok(20), ok(20)]
        res = run_tool("ping", opts={"count": 10}, echo=echo_script(replies))
        self.assertEqual(res["level"], "warn")
        self.assertEqual(res["summary"]["lost"], 1)
        self.assertEqual(res["summary"]["loss_pct"], 10.0)
        self.assertIn("теряется", res["verdict"])

    def test_no_answer(self):
        res = run_tool("ping", opts={"count": 3}, echo=echo_script([silent()]))
        self.assertEqual(res["level"], "bad")
        self.assertIn("не отвечает", res["verdict"])
        self.assertEqual(res["summary"]["received"], 0)

    def test_unreachable(self):
        res = run_tool("ping", opts={"count": 2}, echo=echo_script(
            [{"status": "unreachable", "code": 11003, "rtt_ms": 1, "from": "192.0.2.1"}]))
        self.assertEqual(res["level"], "bad")
        self.assertEqual(res["verdict"], "192.0.2.1 сообщает: пути до узла нет")

    def test_too_big(self):
        res = run_tool("ping", opts={"count": 2, "size": 1472, "df": True}, echo=echo_script(
            [{"status": "too_big", "code": 11009, "rtt_ms": None, "from": None}]))
        self.assertEqual(res["level"], "warn")
        self.assertIn("tool mtu", res["verdict"])
        self.assertIn("1500", res["verdict"])

    def test_name_not_found(self):
        with mock.patch("lanmap.probe.resolve", side_effect=UserError("Имя не найдено")):
            res = nettools.run("ping", "nothere.example", {}, make_ctx()[0])
        self.assertEqual(res["level"], "bad")
        self.assertEqual(res["verdict"], "имя не найдено: проверь написание или DNS")

    def test_name_resolved(self):
        with mock.patch("lanmap.probe.resolve", return_value=["198.51.100.7"]):
            res = run_tool("ping", "host.example", {"count": 1}, echo=echo_script([ok(10, "198.51.100.7")]))
        self.assertEqual(res["summary"]["ip"], "198.51.100.7")
        self.assertEqual(res["summary"]["name"], "host.example")

    def test_stop_midway(self):
        stop = threading.Event()
        seen = []

        def tick(p):
            seen.append(p)
            if p.get("done") == 3:
                stop.set()
        ctx, _ = make_ctx(on_progress=tick, stop=stop)
        res = run_tool("ping", opts={"count": 20}, ctx=ctx, echo=echo_script([ok()]))
        self.assertEqual(res["stopped"], "owner")
        self.assertEqual(res["summary"]["sent"], 3)
        self.assertEqual(res["level"], "ok")
        self.assertTrue(any(p.get("line") for p in seen))

    def test_seconds_mode(self):
        res = run_tool("ping", opts={"seconds": 5, "count": 600}, echo=echo_script([ok()]))
        self.assertTrue(4 <= res["summary"]["sent"] <= 6)
        self.assertIsNone(res["stopped"])

    def test_pacing_one_per_second(self):
        ctx, clock = make_ctx()
        times = []

        def fake(ip, timeout_ms, ttl, df, size):
            times.append(clock())
            return ok()
        run_tool("ping", opts={"count": 4}, ctx=ctx, echo=fake)
        self.assertEqual(len(times), 4)
        for a, b in zip(times, times[1:]):
            self.assertGreaterEqual(b - a, 1.0)

    def test_bad_options(self):
        with self.assertRaises(UserError):
            run_tool("ping", opts={"count": 0})
        with self.assertRaises(UserError):
            run_tool("ping", opts={"size": 2000})


class TraceTest(unittest.TestCase):
    def test_reaches_target(self):
        res = run_tool("trace", echo=echo_script([hop("192.0.2.1", 1), hop("198.51.100.1", 8), ok(15)]))
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["summary"]["hops"], 3)
        self.assertTrue(res["summary"]["reached"])
        self.assertEqual(res["verdict"], "до узла 3 шага, 15 мс")
        self.assertEqual(res["rows"][1]["from"], "198.51.100.1")
        self.assertTrue(nettools.text(res))

    def test_silent_hop_in_middle_still_ok(self):
        res = run_tool("trace", echo=echo_script([hop("192.0.2.1"), silent(), ok(15)]))
        self.assertEqual(res["level"], "ok")
        self.assertTrue(any("нормально" in line for line in nettools.text(res)))

    def test_unreachable(self):
        res = run_tool("trace", echo=echo_script(
            [hop("192.0.2.1"), {"status": "unreachable", "code": 11003, "rtt_ms": 3, "from": "198.51.100.1"}]))
        self.assertEqual(res["level"], "bad")
        self.assertIn("198.51.100.1 сообщает", res["verdict"])
        self.assertFalse(res["summary"]["reached"])
        self.assertEqual(res["summary"]["hops"], 2)

    def test_silence_to_the_end(self):
        res = run_tool("trace", opts={"hops": 6}, echo=echo_script(
            [hop("192.0.2.1"), hop("198.51.100.1"), silent()]))
        self.assertEqual(res["level"], "warn")
        self.assertIn("путь обрывается после шага 2 (198.51.100.1)", res["verdict"])

    def test_names_flag(self):
        with mock.patch("lanmap.probe.reverse", return_value="gw.example"):
            res = run_tool("trace", opts={"names": True}, echo=echo_script([ok(4)]))
        self.assertEqual(res["rows"][0]["name"], "gw.example")

    def test_continuous_loss_only_on_middle_hop(self):
        # шаги: 1 — роутер, 2 — узел, который молчит на 2/3 проб, 3 — цель
        counter = {"n": 0}

        def fake(ip, timeout_ms, ttl, df, size):
            counter["n"] += 1
            if ttl == 1:
                return hop("192.0.2.1", 1)
            if ttl == 2:
                return hop("198.51.100.1", 5) if counter["n"] % 3 == 0 else silent()
            return ok(15)
        res = run_tool("trace", opts={"continuous": True, "seconds": 30}, echo=fake)
        self.assertEqual(res["level"], "ok")
        self.assertTrue(res["summary"]["continuous"])
        self.assertGreater(res["summary"]["rounds"], 3)
        mid = res["rows"][1]
        self.assertGreater(mid["loss_pct"], 20)
        self.assertEqual(res["rows"][2]["loss_pct"], 0.0)
        self.assertIn("до цели потерь нет", res["verdict"])
        self.assertTrue(any("экономит" in line for line in nettools.text(res)))

    def test_continuous_loss_to_the_target(self):
        counter = {"n": 0}

        def fake(ip, timeout_ms, ttl, df, size):
            counter["n"] += 1
            if ttl == 1:
                return hop("192.0.2.1", 1)
            if counter["n"] % 2 == 0:
                return silent()
            return hop("198.51.100.1", 5) if ttl == 2 else ok(15)
        res = run_tool("trace", opts={"continuous": True, "seconds": 30}, echo=fake)
        self.assertEqual(res["level"], "warn")
        self.assertIn("потери начинаются на шаге", res["verdict"])

    def test_continuous_stop(self):
        stop = threading.Event()
        n = {"v": 0}

        def tick(p):
            n["v"] += 1
            if n["v"] >= 6:
                stop.set()
        ctx, _ = make_ctx(on_progress=tick, stop=stop)
        res = run_tool("trace", opts={"continuous": True}, ctx=ctx, echo=echo_script(
            [hop("192.0.2.1"), ok(10)]))
        self.assertEqual(res["stopped"], "owner")
        self.assertTrue(res["rows"])


class PortTest(unittest.TestCase):
    def run_port(self, reply, port=443):
        with mock.patch("lanmap.probe.tcp_connect", return_value=reply) as m:
            res = nettools.run("port", TARGET, {"port": port}, make_ctx()[0])
        self.assertEqual(m.call_args[0][:3], (TARGET, port, "tool"))
        return res

    def test_open(self):
        res = self.run_port({"ok": True, "rtt_ms": 23.0, "why": None})
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["verdict"], "порт 443 (HTTPS) открыт, ответ за 23 мс")

    def test_refused(self):
        res = self.run_port({"ok": False, "rtt_ms": 2.0, "why": "refused"})
        self.assertEqual((res["level"], res["verdict"]), ("bad", "порт закрыт: узел отвечает отказом"))

    def test_silence(self):
        res = self.run_port({"ok": False, "rtt_ms": None, "why": "timeout"}, port=9999)
        self.assertEqual(res["level"], "bad")
        self.assertIn("тишина", res["verdict"])

    def test_unreachable(self):
        res = self.run_port({"ok": False, "rtt_ms": None, "why": "unreachable"})
        self.assertEqual(res["verdict"], "до узла нет пути")

    def test_port_required(self):
        with self.assertRaises(UserError) as cm:
            nettools.run("port", TARGET, {}, make_ctx()[0])
        self.assertIn("--port 443", str(cm.exception))

    def test_port_range(self):
        with self.assertRaises(UserError):
            nettools.run("port", TARGET, {"port": 70000}, make_ctx()[0])


class MtuTest(unittest.TestCase):
    @staticmethod
    def path_mtu(limit):
        def fake(ip, timeout_ms, ttl, df, size):
            if df and size + 28 > limit:
                return {"status": "too_big", "code": 11009, "rtt_ms": None, "from": None}
            return ok(12)
        return fake

    def test_tunnel_1420(self):
        res = run_tool("mtu", echo=self.path_mtu(1420))
        self.assertEqual(res["summary"]["mtu"], 1420)
        self.assertEqual(res["level"], "warn")
        self.assertIn("MTU 1420", res["verdict"])
        self.assertIn("VPN", res["verdict"])
        self.assertTrue(res["summary"]["exact"])

    def test_full_1500(self):
        fake = self.path_mtu(1500)
        res = run_tool("mtu", echo=fake)
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["summary"]["mtu"], 1500)
        self.assertEqual(res["verdict"], "MTU 1500: пакеты полного размера проходят без дробления")

    def test_no_ping(self):
        res = run_tool("mtu", echo=echo_script([silent()]))
        self.assertEqual(res["level"], "bad")
        self.assertIn("не отвечает на ping", res["verdict"])

    def test_even_576_fails(self):
        def fake(ip, timeout_ms, ttl, df, size):
            if df:
                return {"status": "too_big", "code": 11009, "rtt_ms": None, "from": None}
            return ok()
        res = run_tool("mtu", echo=fake)
        self.assertEqual(res["level"], "bad")

    def test_single_loss_does_not_lower_mtu(self):
        base = self.path_mtu(1500)
        state = {"dropped": False}

        def fake(ip, timeout_ms, ttl, df, size):
            if df and size == 1472 and not state["dropped"]:
                state["dropped"] = True
                return silent()
            return base(ip, timeout_ms, ttl, df, size)
        res = run_tool("mtu", echo=fake)
        self.assertEqual(res["summary"]["mtu"], 1500)

    def test_stop_gives_partial(self):
        stop = threading.Event()
        ctx, _ = make_ctx(stop=stop, on_progress=lambda p: stop.set())
        res = run_tool("mtu", ctx=ctx, echo=self.path_mtu(1420))
        self.assertEqual(res["stopped"], "owner")
        self.assertEqual(res["level"], "warn")


if __name__ == "__main__":
    unittest.main()
