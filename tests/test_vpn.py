"""Табличные тесты движка здоровья VPN (lanmap/vpn.py). Без сети и без Windows API.
Только выдуманные данные: адреса RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)."""
import json
import tempfile
import unittest
from pathlib import Path

from lanmap import health, vpn
from lanmap.util import UserError

TARGET = "192.0.2.77"
SERVER = "198.51.100.88"
PEER_SRV = "203.0.113.99"
ANCHOR = "198.51.100.1"
LAN_IF = 7
PC_IF = 9


# --- фикстуры ---------------------------------------------------------------------------------------------------

def tun(**kw) -> dict:
    """Общий вид туннеля (результат from_pc / from_router)."""
    base = {"id": "pc:wg:wg0", "where": "pc", "iface": None, "kind": "wireguard", "role": "client", "label": None,
            "enabled": True, "link": True, "address": True, "uptime_s": None, "if_index": PC_IF,
            "confidence": "known", "default_route": False, "server": None, "handshake_s": None, "handshake": None,
            "rx": None, "tx": None, "keepalive_s": None, "peers": 1, "peers_online": 0}
    base.update(kw)
    return base


def cfg(**kw) -> dict:
    base = {"watch": True, "must_be_up": False, "notify": True, "sensitivity": "normal", "label": None,
            "target": None, "server": None}
    base.update(kw)
    return base


def tgt(ok=True, route="tunnel", rtt=12.0, why=None) -> dict:
    return {"ok": ok, "rtt_ms": rtt, "route": route, "why": why}


def judge(t, c=None, **ev):
    return vpn.judge(t, c or cfg(), vpn.Evidence(**ev))


def rt(iface="wg0", **kw) -> dict:
    """Туннель роутера в общем формате routers."""
    t = {"id": iface, "kind": "wireguard", "role": "client", "label": None, "enabled": True, "link": True,
         "address": "198.51.100.2", "uptime_s": None,
         "peers": [{"endpoint": f"{PEER_SRV}:51820", "last_handshake_s": 30, "handshake": "seen", "rx": 1000,
                    "tx": 2000, "keepalive_s": 25, "online": True}]}
    t.update(kw)
    return t


def pt(name="wg0", **kw) -> dict:
    """Туннель ПК в формате vpn_local."""
    t = {"id": f"pc:wg:{name}", "kind": "wireguard", "label": None, "enabled": True, "link": True,
         "uptime_s": None, "if_index": PC_IF, "confidence": "known", "default_route": False,
         "peers": [{"endpoint": None, "last_handshake_s": 30, "handshake": "seen", "rx": None, "tx": None}]}
    t.update(kw)
    return t


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def tick(self, s):
        self.t += s


class FakeProber:
    def __init__(self):
        self.alive: dict = {}      # ip → bool (нет записи — отвечает)
        self.routes: dict = {}     # ip → if_index
        self.calls: list = []

    def address(self, host):
        return host if host[0].isdigit() else None

    def check(self, ip, port, reason, retry=False):
        self.calls.append((ip, port, reason, retry))
        ok = self.alive.get(ip, True)
        return {"ok": ok, "rtt_ms": 10.0 if ok else None, "why": None if ok else "нет ответа"}

    def pc_route(self, ip):
        return self.routes.get(ip)

    def calls_to(self, ip):
        return [c for c in self.calls if c[0] == ip]


def make(settings=None, **kw):
    clk = Clock()
    pr = FakeProber()
    st = settings if settings is not None else {"tunnels": {}, "manual": []}
    eng = vpn.Engine(settings=lambda: st, prober=pr, book=vpn.ServerBook(None, wall=clk), clock=clk, wall=clk, **kw)
    return eng, clk, pr


def src(router=None, pc=None, internet="ok", cause=None, lan_if=LAN_IF, anchor=ANCHOR, pc_route=None):
    return {"router": router, "pc": pc, "internet": {"internet": internet, "cause": cause}, "lan_if": lan_if,
            "anchor": anchor, "pc_route": pc_route or (lambda ip: None)}


def pc_src(*tunnels, checked=("services", "ras", "adapters"), **kw):
    return src(pc={"tunnels": list(tunnels), "checked": list(checked), "errors": {}}, **kw)


def router_src(*tunnels, error=None, routes=None, policy=None):
    return {"tunnels": list(tunnels), "error": error, "routes": routes, "policy": policy}


def by_id(report, tid):
    return next(t for t in report["tunnels"] if t["id"] == tid)


def run(eng, clk, source, n=1, dt=60):
    rep = None
    for _ in range(n):
        rep = eng.observe(source)
        clk.tick(dt)
    return rep


# --- U1–U8: правило решения (judge) -----------------------------------------------------------------------------

class JudgeRulesTest(unittest.TestCase):
    def test_router_unreachable_is_unknown(self):
        r, cause, _ = judge(tun(where="router"), reachable=False, source_cause=vpn.CAUSE_ROUTER)
        self.assertEqual((r, cause), ("unknown", vpn.CAUSE_ROUTER))
        self.assertIn("Роутер", cause)

    def test_unreachable_default_cause(self):
        self.assertEqual(judge(tun(where="router"), reachable=False)[:2], ("unknown", vpn.CAUSE_ROUTER))

    def test_no_internet_is_unknown(self):
        r, cause, _ = judge(tun(handshake_s=10), blocked=vpn.CAUSE_NO_INTERNET)
        self.assertEqual((r, cause), ("unknown", "Нет интернета — VPN ни при чём"))

    def test_no_internet_but_carries_is_judged(self):
        r, cause, _ = judge(tun(link=False), blocked=vpn.CAUSE_NO_INTERNET, carries=True)
        self.assertEqual((r, cause), ("fail", vpn.CAUSE_LINK_DOWN))

    def test_off_checked_before_no_internet(self):
        self.assertEqual(judge(tun(enabled=False), blocked=vpn.CAUSE_NO_INTERNET)[:2], ("off", vpn.CAUSE_OFF))

    def test_off(self):
        self.assertEqual(judge(tun(enabled=False))[:2], ("off", vpn.CAUSE_OFF))

    def test_off_must_be_up_is_fail(self):
        r, cause, _ = judge(tun(enabled=False), cfg(must_be_up=True))
        self.assertEqual((r, cause), ("fail", "Выключен, а должен работать всегда"))

    def test_adapter_without_service_is_not_connected(self):
        t = tun(enabled=None, link=False, kind="openvpn")
        self.assertEqual(judge(t)[:2], ("off", vpn.CAUSE_NOT_CONNECTED))
        self.assertEqual(judge(t, cfg(must_be_up=True))[:2], ("fail", vpn.CAUSE_NOT_CONNECTED_MUST))

    def test_target_answers_route_tunnel_ok(self):
        r, cause, notes = judge(tun(), target=tgt(True, "tunnel"))
        self.assertEqual((r, cause, notes), ("ok", None, []))

    def test_target_silent_is_fail_even_with_fresh_handshake(self):
        r, cause, _ = judge(tun(handshake_s=5), target=tgt(False, "tunnel"))
        self.assertEqual((r, cause), ("fail", vpn.CAUSE_TARGET))

    def test_target_answers_route_unconfirmed(self):
        for where in ("pc", "router"):
            with self.subTest(where=where):
                r, _, notes = judge(tun(where=where), target=tgt(True, None))
                self.assertEqual(r, "ok")
                self.assertIn(vpn.NOTE_ROUTE_UNCONFIRMED, notes)

    def test_manual_route_unconfirmed_has_no_note(self):
        r, _, notes = judge(tun(where="manual", kind=None), target=tgt(True, None))
        self.assertEqual((r, notes), ("ok", []))

    def test_route_other_target_does_not_decide(self):
        # цель молчит, но идёт мимо туннеля → судим по рукопожатию (свежее → ok) + пометка
        r, cause, notes = judge(tun(handshake_s=10), target=tgt(False, "other"))
        self.assertEqual((r, cause), ("ok", None))
        self.assertIn(vpn.NOTE_ROUTE_OTHER, notes)
        # и наоборот: цель отвечает мимо туннеля, а рукопожатие старое и tx растёт → fail
        r, cause, notes = judge(tun(handshake_s=999, handshake="seen"), target=tgt(True, "other"),
                                traffic={"tx_grew": True})
        self.assertEqual((r, cause), ("fail", vpn.CAUSE_HS_OLD))
        self.assertIn(vpn.NOTE_ROUTE_OTHER, notes)

    def test_target_not_checkable_is_noted(self):
        r, _, notes = judge(tun(handshake_s=10), target=tgt(None, None, why="имя цели не разрешилось"))
        self.assertEqual(r, "ok")
        self.assertTrue(any("имя цели не разрешилось" in n for n in notes))

    def test_manual_without_answer_is_unknown(self):
        r, cause, _ = judge(tun(where="manual", kind=None), target=tgt(None, None))
        self.assertEqual((r, cause), ("unknown", vpn.CAUSE_TARGET_UNKNOWN))

    def test_maybe_vpn_note(self):
        self.assertIn(vpn.NOTE_MAYBE, judge(tun(confidence="maybe", handshake_s=1))[2])

    def test_missing_tunnel(self):
        self.assertEqual(judge(vpn.gone("router:wg9"))[:2], ("unknown", vpn.CAUSE_GONE_ROUTER))
        self.assertEqual(judge(vpn.gone("pc:wg:zz"))[:2], ("unknown", vpn.CAUSE_GONE_PC))

    def test_server_role(self):
        self.assertEqual(judge(tun(role="server", link=False))[:2], ("fail", vpn.CAUSE_SERVER_DOWN))
        self.assertEqual(judge(tun(role="server", link=True))[0], "ok")
        self.assertEqual(judge(tun(role="server", link=None))[:2], ("unknown", vpn.CAUSE_LINK_UNKNOWN))


class JudgeWireGuardTest(unittest.TestCase):
    def test_fresh_handshake_ok(self):
        self.assertEqual(judge(tun(handshake_s=vpn.FRESH_HS, handshake="seen"))[:2], ("ok", None))

    def test_old_handshake_and_tx_growing_fails(self):
        r, cause, _ = judge(tun(handshake_s=900, handshake="seen"), traffic={"tx_grew": True})
        self.assertEqual((r, cause), ("fail", vpn.CAUSE_HS_OLD))

    def test_link_down_fails(self):
        self.assertEqual(judge(tun(link=False, handshake_s=5))[:2], ("fail", vpn.CAUSE_LINK_DOWN))

    def test_old_and_quiet_is_idle(self):
        r, cause, _ = judge(tun(handshake_s=900, handshake="seen"), traffic={"tx_grew": False, "rx_grew": False})
        self.assertEqual((r, cause), ("idle", vpn.CAUSE_IDLE))

    def test_never_with_keepalive_first_poll_fails(self):
        t = tun(handshake="never", keepalive_s=25)
        self.assertEqual(judge(t, traffic={"tx_grew": None})[:2], ("fail", vpn.CAUSE_HS_NEVER))

    def test_never_without_keepalive_first_poll_is_idle(self):
        self.assertEqual(judge(tun(handshake="never"), traffic={"tx_grew": None})[0], "idle")

    def test_never_and_tx_growing_fails(self):
        self.assertEqual(judge(tun(handshake="never"), traffic={"tx_grew": True})[:2], ("fail", vpn.CAUSE_HS_NEVER))

    def test_handshake_invisible(self):
        self.assertEqual(judge(tun(), traffic={"rx_grew": True})[:2], ("ok", None))
        self.assertEqual(judge(tun(), traffic={"rx_grew": False})[:2], ("unknown", vpn.CAUSE_HS_UNKNOWN))

    def test_stalled_fails_even_with_fresh_handshake(self):
        self.assertEqual(judge(tun(handshake_s=5), traffic={"stalled": True})[:2], ("fail", vpn.CAUSE_STALLED))

    def test_amnezia_is_wireguard_like(self):
        self.assertEqual(judge(tun(kind="amneziawg", handshake_s=5))[0], "ok")

    def test_reconnect_note(self):
        _, _, notes = judge(tun(handshake_s=5), traffic={"reset_every_min": 7})
        self.assertIn("Туннель переподключается каждые 7 мин", notes)


class JudgeOtherKindsTest(unittest.TestCase):
    def test_table(self):
        rows = [("openvpn", True, True, "ok", None), ("l2tp", True, True, "ok", None),
                ("sstp", True, False, "fail", vpn.CAUSE_NO_ADDRESS),
                ("pptp", True, False, "fail", vpn.CAUSE_NO_ADDRESS),
                ("ikev2", False, False, "fail", vpn.CAUSE_LINK_DOWN),
                ("ipsec", False, True, "fail", vpn.CAUSE_LINK_DOWN),
                ("openvpn", None, False, "unknown", vpn.CAUSE_LINK_UNKNOWN)]
        for kind, link, addr, res, cause in rows:
            with self.subTest(kind=kind, link=link, addr=addr):
                self.assertEqual(judge(tun(kind=kind, link=link, address=addr))[:2], (res, cause))


class DegradedTest(unittest.TestCase):
    def test_target_ok_but_degraded(self):
        r, cause, _ = judge(tun(), target=tgt(True), degraded="Потери до цели 30% за 10 минут")
        self.assertEqual((r, cause), ("degraded", "Потери до цели 30% за 10 минут"))

    def test_loss_over_20_percent(self):
        s = vpn.TargetStats()
        for i in range(10):
            s.add(100 + i, None if i < 3 else 10.0)
        self.assertIn("30%", s.degraded(110))

    def test_loss_exactly_20_percent_is_ok(self):
        s = vpn.TargetStats()
        for i in range(5):
            s.add(100 + i, None if i == 0 else 10.0)
        self.assertIsNone(s.degraded(110))

    def test_loss_needs_enough_probes(self):
        s = vpn.TargetStats()
        for i in range(vpn.LOSS_MIN - 1):
            s.add(100 + i, None)
        self.assertIsNone(s.degraded(110))

    def test_old_loss_is_forgotten(self):
        s = vpn.TargetStats()
        for i in range(10):
            s.add(100 + i, None)
        self.assertIsNone(s.degraded(100 + vpn.LOSS_WINDOW + 100))

    def _slow(self, usual, slow, span=4000):
        s = vpn.TargetStats()
        for i in range(25):
            s.add(i * (span - 600) / 25, usual)
        for i in range(5):
            s.add(span - 50 + i, slow)
        return s.degraded(span)

    def test_slow_rtt_is_degraded(self):
        self.assertIn("медленно", self._slow(10.0, 100.0))

    def test_slow_but_small_gap_is_ok(self):
        self.assertIsNone(self._slow(1.0, 4.0))

    def test_slow_not_enough_history(self):
        self.assertIsNone(self._slow(10.0, 100.0, span=1000))

    def test_not_three_times_slower_is_ok(self):
        self.assertIsNone(self._slow(40.0, 100.0))


# --- диагноз -----------------------------------------------------------------------------------------------------

class DiagnoseTest(unittest.TestCase):
    def ev(self, **kw):
        return vpn.Evidence(**kw)

    def test_server_up_old_handshake(self):
        t = tun(handshake_s=900)
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_HS_OLD, self.ev(server={"now": True, "ever": True, "before": True})),
                         vpn.DIAG_SERVER_UP)

    def test_server_gone(self):
        t = tun(handshake_s=900)
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_HS_OLD, self.ev(server={"now": False, "ever": True, "before": True})),
                         vpn.DIAG_SERVER_GONE)

    def test_server_never_answered(self):
        t = tun(handshake_s=900)
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_HS_OLD, self.ev(server={"now": False, "ever": False, "before": False})),
                         vpn.DIAG_SERVER_NEVER)

    def test_server_never_but_target_fails_falls_through(self):
        t = tun(handshake_s=900)
        ev = self.ev(server={"now": False, "ever": False, "before": False}, target=tgt(False))
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_TARGET, ev), vpn.CAUSE_TARGET)

    def test_fresh_handshake_target_silent(self):
        t = tun(handshake_s=10)
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_TARGET, self.ev(target=tgt(False))), vpn.DIAG_TARGET)

    def test_fresh_handshake_server_never_target_silent(self):
        t = tun(handshake_s=10)
        ev = self.ev(target=tgt(False), server={"now": False, "ever": False, "before": False})
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_TARGET, ev), vpn.DIAG_TARGET)

    def test_stalled(self):
        t = tun(handshake_s=10)
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_STALLED, self.ev(traffic={"stalled": True})), vpn.CAUSE_STALLED)

    def test_reconnects(self):
        t = tun(handshake_s=10)
        text = vpn.diagnose(t, vpn.CAUSE_HS_OLD, self.ev(traffic={"reset_every_min": 12}))
        self.assertEqual(text, "Туннель переподключается каждые 12 мин")

    def test_carries_internet(self):
        t = tun(link=False)
        ev = self.ev(carries=True, internet_down=True, server={"now": True, "ever": True, "before": True})
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_LINK_DOWN, ev), vpn.DIAG_CARRIES)

    def test_must_be_up_and_missing_keep_cause(self):
        for cause in (vpn.CAUSE_OFF_MUST, vpn.CAUSE_NOT_CONNECTED_MUST, vpn.CAUSE_SERVER_DOWN):
            with self.subTest(cause=cause):
                self.assertEqual(vpn.diagnose(tun(), cause, self.ev(carries=True, internet_down=True)), cause)

    def test_non_wireguard_alive_means_link_up(self):
        t = tun(kind="openvpn", link=True)
        ev = self.ev(server={"now": True, "ever": True, "before": True}, target=tgt(False))
        self.assertEqual(vpn.diagnose(t, vpn.CAUSE_TARGET, ev), vpn.DIAG_TARGET)

    def test_nothing_matches_returns_cause(self):
        self.assertEqual(vpn.diagnose(tun(handshake_s=900), vpn.CAUSE_HS_OLD, self.ev()), vpn.CAUSE_HS_OLD)


# --- U4: счётчики ------------------------------------------------------------------------------------------------

class TrafficTest(unittest.TestCase):
    def test_first_feed_is_unknown_growth(self):
        out = vpn.Traffic().feed(100, 100, None, 0.0)
        self.assertEqual((out["rx_grew"], out["tx_grew"], out["stalled"]), (None, None, False))

    def test_tx_grows_rx_stands_is_stalled_after_window(self):
        tr = vpn.Traffic()
        tr.feed(100, 100, None, 0.0)
        self.assertFalse(tr.feed(100, 100000, None, 60.0)["stalled"])   # окно ещё не прошло
        out = tr.feed(100, 100100, None, 60.0 + vpn.STALL_S)
        self.assertTrue(out["stalled"])
        self.assertFalse(out["rx_grew"])

    def test_rx_growth_clears_stall(self):
        tr = vpn.Traffic()
        tr.feed(100, 100, None, 0.0)
        tr.feed(100, 100000, None, 100.0)
        out = tr.feed(500, 100200, None, 200.0)
        self.assertFalse(out["stalled"])
        self.assertTrue(out["rx_grew"])

    def test_keepalive_is_not_stalled(self):
        tr = vpn.Traffic()
        tr.feed(1000, 1000, None, 0.0)
        out = None
        for i in range(1, 12):    # tx +148 раз в 25 с, rx стоит; за окно далеко меньше STALL_TX
            out = tr.feed(1000, 1000 + 148 * i, None, 25.0 * i)
            self.assertFalse(out["stalled"], i)
            self.assertFalse(out["rx_grew"] and False)
        self.assertTrue(out["tx_grew"])

    def test_counter_reset_is_reconnect_not_stall(self):
        tr = vpn.Traffic()
        tr.feed(5000, 900000, None, 0.0)
        tr.feed(5000, 1000000, None, 100.0)
        out = tr.feed(10, 20, None, 400.0)
        self.assertTrue(out["reset"])
        self.assertFalse(out["stalled"])
        self.assertEqual(out["resets"], 1)

    def test_uptime_going_back_is_reset(self):
        tr = vpn.Traffic()
        tr.feed(100, 100, 5000, 0.0)
        out = tr.feed(200, 200, 30, 60.0)
        self.assertTrue(out["reset"])

    def test_uptime_growth_is_not_reset(self):
        tr = vpn.Traffic()
        tr.feed(100, 100, 5000, 0.0)
        self.assertFalse(tr.feed(200, 200, 5060, 60.0)["reset"])

    def test_frequent_resets_report_interval(self):
        tr = vpn.Traffic()
        out = None
        for i in range(6):       # три сброса, раз в 10 минут
            tr.feed(1000, 1000, None, i * 600.0 + 0.0)
            out = tr.feed(5, 5, None, i * 600.0 + 300.0) if i % 2 == 0 else out
        self.assertEqual(out["resets"], 3)
        self.assertEqual(out["reset_every_min"], 20)

    def test_two_resets_do_not_report(self):
        tr = vpn.Traffic()
        tr.feed(1000, 1000, 100, 0.0)
        tr.feed(5, 5, 5, 100.0)
        tr.feed(1000, 1000, 100, 200.0)
        out = tr.feed(5, 5, 5, 300.0)
        self.assertEqual(out["resets"], 2)
        self.assertIsNone(out["reset_every_min"])

    def test_resets_older_than_hour_expire(self):
        tr = vpn.Traffic()
        tr.feed(1000, 1000, None, 0.0)
        tr.feed(5, 5, None, 10.0)
        out = tr.feed(6, 6, None, 10.0 + vpn.RESET_WINDOW + 1)
        self.assertEqual(out["resets"], 0)

    def test_no_counters(self):
        out = vpn.Traffic().feed(None, None, None, 0.0)
        self.assertEqual((out["rx_grew"], out["tx_grew"], out["stalled"]), (None, None, False))


# --- маршрут -----------------------------------------------------------------------------------------------------

ROUTES = {"main": [{"dest": "0.0.0.0/0", "iface": "ISP", "metric": 0},
                   {"dest": "192.0.2.0/24", "iface": "wg0", "metric": 10},
                   {"dest": "192.0.2.64/26", "iface": "wg1", "metric": 50}],
          "tables": {"pol1": [{"dest": "0.0.0.0/0", "iface": "wg2", "metric": 0}]}}


class RouteTest(unittest.TestCase):
    def test_longest_prefix(self):
        self.assertEqual(vpn.router_route(ROUTES, "192.0.2.77"), "wg1")
        self.assertEqual(vpn.router_route(ROUTES, "192.0.2.5"), "wg0")
        self.assertEqual(vpn.router_route(ROUTES, "203.0.113.5"), "ISP")

    def test_equal_prefix_lower_metric(self):
        routes = {"main": [{"dest": "192.0.2.0/24", "iface": "a", "metric": 20},
                           {"dest": "192.0.2.0/24", "iface": "b", "metric": 5}]}
        self.assertEqual(vpn.router_route(routes, "192.0.2.9"), "b")
        routes["main"].reverse()
        self.assertEqual(vpn.router_route(routes, "192.0.2.9"), "b")

    def test_policy_table_beats_main(self):
        self.assertEqual(vpn.router_route(ROUTES, "192.0.2.77", "pol1"), "wg2")

    def test_unknown_policy_uses_main(self):
        self.assertEqual(vpn.router_route(ROUTES, "192.0.2.77", "nope"), "wg1")
        self.assertEqual(vpn.router_route(ROUTES, "192.0.2.77", None), "wg1")

    def test_no_data(self):
        self.assertIsNone(vpn.router_route(None, "192.0.2.1"))
        self.assertIsNone(vpn.router_route({}, "192.0.2.1"))
        self.assertIsNone(vpn.router_route({"main": [{"dest": "192.0.2.0/24", "iface": "a"}]}, "203.0.113.1"))
        self.assertIsNone(vpn.router_route(ROUTES, "not-an-ip"))

    def test_garbage_rows_skipped(self):
        routes = {"main": [{"dest": "zzz", "iface": "x"}, {"iface": "y"}, {"dest": "192.0.2.0/24", "iface": "ok"}]}
        self.assertEqual(vpn.router_route(routes, "192.0.2.1"), "ok")

    def test_ipv6_rows_do_not_match_v4(self):
        routes = {"main": [{"dest": "::/0", "iface": "v6"}]}
        self.assertIsNone(vpn.router_route(routes, "192.0.2.1"))

    def test_route_kind_pc(self):
        t = tun(if_index=PC_IF)
        rows = [(PC_IF, "tunnel"), (3, "other"), (None, None)]
        for pc_if, want in rows:
            with self.subTest(pc_if=pc_if):
                self.assertEqual(vpn.route_kind(t, TARGET, {"pc_route": lambda ip, v=pc_if: v}), want)
        self.assertIsNone(vpn.route_kind(tun(if_index=None), TARGET, {"pc_route": lambda ip: 3}))

    def test_route_kind_router(self):
        t = tun(where="router", iface="wg1", if_index=None)
        ctx = {"pc_route": lambda ip: LAN_IF, "lan_if": LAN_IF, "routes": ROUTES, "policy": None}
        self.assertEqual(vpn.route_kind(t, TARGET, ctx), "tunnel")
        self.assertEqual(vpn.route_kind(tun(where="router", iface="wg0", if_index=None), TARGET, ctx), "other")
        self.assertIsNone(vpn.route_kind(t, TARGET, {**ctx, "routes": None}))
        self.assertEqual(vpn.route_kind(t, TARGET, {**ctx, "pc_route": lambda ip: None}), "tunnel")

    def test_route_kind_router_target_leaves_lan(self):
        t = tun(where="router", iface="wg1", if_index=None)
        ctx = {"pc_route": lambda ip: PC_IF, "lan_if": LAN_IF, "routes": ROUTES}
        self.assertEqual(vpn.route_kind(t, TARGET, ctx), "other")

    def test_route_kind_no_ip_or_manual(self):
        self.assertIsNone(vpn.route_kind(tun(), None, {}))
        self.assertIsNone(vpn.route_kind(tun(where="manual"), TARGET, {"pc_route": lambda ip: 1}))

    def test_carries_internet(self):
        ctx = {"pc_route": lambda ip: LAN_IF, "lan_if": LAN_IF, "anchor": ANCHOR,
               "routes": {"main": [{"dest": "0.0.0.0/0", "iface": "wg0"}]}}
        self.assertTrue(vpn.carries_internet(tun(default_route=True), {}))
        self.assertFalse(vpn.carries_internet(tun(), {}))
        self.assertTrue(vpn.carries_internet(tun(where="router", iface="wg0"), ctx))
        self.assertFalse(vpn.carries_internet(tun(where="router", iface="wg5"), ctx))
        self.assertFalse(vpn.carries_internet(tun(where="router", iface="wg0"), {**ctx, "anchor": None}))
        self.assertFalse(vpn.carries_internet({**tun(default_route=True), "missing": True}, ctx))
        self.assertFalse(vpn.carries_internet(tun(where="manual"), ctx))


# --- общий вид ---------------------------------------------------------------------------------------------------

class TunnelUsersTest(unittest.TestCase):
    """Кто ходит через туннель роутера: политики поимённо, остальные клиенты — числом."""
    A, B, C = "00:00:5E:00:53:01", "00:00:5E:00:53:02", "00:00:5E:00:53:03"

    def routes(self, **kw):
        r = {"main": [{"dest": "0.0.0.0/0", "iface": "ISP", "metric": 1000}],
             "tables": {"Policy1": [{"dest": "0.0.0.0/0", "iface": "Wireguard1", "metric": 1000},
                                    {"dest": "0.0.0.0/0", "iface": "ISP", "metric": 2000}],
                        "Policy2": [{"dest": "0.0.0.0/0", "iface": "ISP", "metric": 0},
                                    {"dest": "203.0.113.0/24", "iface": "Wireguard1", "metric": 0}]},
             "names": {"Policy1": "VPN"},
             "hosts": [{"mac": self.A, "policy": "Policy1", "active": True, "name": "Ноутбук"},
                       {"mac": self.B, "policy": "Policy2", "active": False, "name": None},
                       {"mac": self.C, "policy": None, "active": True, "name": "ТВ"}]}
        r.update(kw)
        return r

    def test_policies_full_and_part(self):
        u = vpn.tunnel_users("Wireguard1", self.routes())
        self.assertEqual([(x["mac"], x["mode"], x["policy"]) for x in u["users"]],
                         [(self.A, "full", "VPN"), (self.B, "part", "Policy2")])
        self.assertEqual([(p["name"], p["mode"], p["routes"]) for p in u["policies"]],
                         [("VPN", "full", 0), ("Policy2", "part", 1)])
        self.assertIsNone(u["rest"])  # основная таблица в туннель не ведёт

    def test_nobody(self):
        u = vpn.tunnel_users("Wireguard3", self.routes())
        self.assertEqual((u["users"], u["policies"], u["rest"]), ([], [], None))

    def test_main_table_counts_rest(self):
        main = [{"dest": "0.0.0.0/0", "iface": "ISP", "metric": 0},
                {"dest": "198.51.100.5/32", "iface": "Wireguard3", "metric": 0},
                {"dest": "192.0.2.0/24", "iface": "Wireguard3", "metric": 0}]  # подсеть самого туннеля
        u = vpn.tunnel_users("Wireguard3", self.routes(main=main), own="192.0.2.10")
        self.assertEqual(u["rest"], {"mode": "part", "routes": 1, "count": 1, "online": 1})
        self.assertEqual(u["users"], [])
        main = [{"dest": "0.0.0.0/0", "iface": "Wireguard3", "metric": 0}]
        self.assertEqual(vpn.tunnel_users("Wireguard3", self.routes(main=main))["rest"]["mode"], "full")

    def test_unknown_policy_uses_main(self):
        hosts = [{"mac": self.A, "policy": "Gone", "active": True, "name": None}]
        main = [{"dest": "0.0.0.0/0", "iface": "Wireguard1", "metric": 0}]
        u = vpn.tunnel_users("Wireguard1", self.routes(main=main, hosts=hosts))
        self.assertEqual(u["rest"]["count"], 1)

    def test_no_data(self):
        self.assertIsNone(vpn.tunnel_users("Wireguard1", None))
        self.assertIsNone(vpn.tunnel_users("Wireguard1", self.routes(hosts=None)))

    def test_from_router_and_server_role(self):
        t = {"id": "Wireguard1", "kind": "wireguard", "role": "client", "peers": []}
        self.assertEqual(len(vpn.from_router(t, self.routes())["users"]["users"]), 2)
        self.assertIsNone(vpn.from_router({**t, "role": "server"}, self.routes())["users"])
        self.assertIsNone(vpn.from_router(t)["users"])


class SplitEndpointTest(unittest.TestCase):
    def test_table(self):
        rows = [("192.0.2.5:51820", {"host": "192.0.2.5", "port": 51820}),
                ("[2001:db8::1]:443", {"host": "2001:db8::1", "port": 443}),
                ("192.0.2.5", {"host": "192.0.2.5", "port": None}),
                ("vpn.example.com:1194", {"host": "vpn.example.com", "port": 1194}),
                ("0.0.0.0:51820", None), ("0.0.0.0", None), ("", None), ("   ", None), (None, None), (123, None),
                ("192.0.2.5:99999", None), ("192.0.2.5:0", None),
                ("192.0.2.5:abc", {"host": "192.0.2.5", "port": None})]
        for text, want in rows:
            with self.subTest(text=text):
                self.assertEqual(vpn.split_endpoint(text), want)


class NormalizeTest(unittest.TestCase):
    def test_from_router(self):
        t = vpn.from_router(rt())
        self.assertEqual((t["id"], t["where"], t["iface"], t["kind"]), ("router:wg0", "router", "wg0", "wireguard"))
        self.assertEqual(t["server"], {"host": PEER_SRV, "port": 51820})
        self.assertEqual((t["handshake_s"], t["handshake"], t["rx"], t["tx"], t["keepalive_s"]),
                         (30, "seen", 1000, 2000, 25))
        self.assertTrue(t["address"])

    def test_from_router_amnezia_and_server_role(self):
        self.assertEqual(vpn.from_router(rt(amnezia=True))["kind"], "amneziawg")
        self.assertIsNone(vpn.from_router(rt(role="server"))["server"])

    def test_from_router_never(self):
        t = vpn.from_router(rt(peers=[{"endpoint": None, "handshake": "never", "last_handshake_s": None,
                                       "rx": 0, "tx": 0}]))
        self.assertEqual((t["handshake"], t["handshake_s"]), ("never", None))

    def test_from_router_freshest_peer_and_summed_counters(self):
        peers = [{"last_handshake_s": 500, "handshake": "seen", "rx": 1, "tx": 2},
                 {"last_handshake_s": 20, "handshake": "seen", "rx": 10, "tx": 20}]
        t = vpn.from_router(rt(peers=peers))
        self.assertEqual((t["handshake_s"], t["rx"], t["tx"]), (20, 11, 22))

    def test_from_router_partial_counters_are_none(self):
        peers = [{"last_handshake_s": 5, "rx": 1, "tx": 2}, {"last_handshake_s": 6}]
        t = vpn.from_router(rt(peers=peers))
        self.assertEqual((t["rx"], t["tx"]), (None, None))

    def test_from_pc(self):
        t = vpn.from_pc(pt(default_route=True, rx=None))
        self.assertEqual((t["id"], t["where"], t["if_index"], t["default_route"]), ("pc:wg:wg0", "pc", PC_IF, True))
        self.assertTrue(t["address"])
        self.assertEqual(t["handshake_s"], 30)

    def test_from_pc_adapter_counters(self):
        t = vpn.from_pc({"id": "pc:if:{x}", "kind": "openvpn", "link": True, "rx": 5, "tx": 6, "peers": []})
        self.assertEqual((t["rx"], t["tx"], t["peers"]), (5, 6, 0))

    def test_gone(self):
        g = vpn.gone("router:wg9")
        self.assertEqual((g["where"], g["missing"], g["enabled"]), ("router", True, None))


# --- настройки (data/vpn.json) -----------------------------------------------------------------------------------

class SettingsTest(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "vpn.json"
            p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
            return vpn.load_settings(p)

    def test_missing_file_is_empty(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(vpn.load_settings(Path(d) / "nope.json"), {"tunnels": {}, "manual": []})

    def test_valid(self):
        s = self.load({"tunnels": {"router:wg0": {"target": {"host": TARGET, "port": 443}, "must_be_up": True,
                                                    "sensitivity": "fast", "label": " Офис "}},
                       "manual": [{"label": "Дача", "target": TARGET, "server": {"host": SERVER}}]})
        c = s["tunnels"]["router:wg0"]
        self.assertEqual((c["target"], c["must_be_up"], c["sensitivity"], c["label"], c["notify"]),
                         ({"host": TARGET, "port": 443}, True, "fast", "Офис", True))
        m = s["manual"][0]
        self.assertEqual((m["id"], m["target"], m["server"]), ("manual:1", {"host": TARGET, "port": None},
                                                               {"host": SERVER, "port": None}))

    def test_hostname_target_is_lowercased(self):
        s = self.load({"manual": [{"target": "Host.Example.COM."}]})
        self.assertEqual(s["manual"][0]["target"]["host"], "host.example.com")

    def test_bad_inputs_raise_usererror(self):
        rows = {
            "range": {"tunnels": {"pc:wg:a": {"target": "192.0.2.0/24"}}},
            "list": {"tunnels": {"pc:wg:a": {"target": "192.0.2.1,192.0.2.2"}}},
            "multicast": {"tunnels": {"pc:wg:a": {"target": "224.0.0.1"}}},
            "broadcast": {"tunnels": {"pc:wg:a": {"target": "255.255.255.255"}}},
            "port zero": {"tunnels": {"pc:wg:a": {"target": {"host": TARGET, "port": 0}}}},
            "port big": {"tunnels": {"pc:wg:a": {"target": {"host": TARGET, "port": 70000}}}},
            "port str": {"tunnels": {"pc:wg:a": {"target": {"host": TARGET, "port": "80"}}}},
            "port bool": {"tunnels": {"pc:wg:a": {"target": {"host": TARGET, "port": True}}}},
            "empty host": {"tunnels": {"pc:wg:a": {"target": {"host": " "}}}},
            "target type": {"tunnels": {"pc:wg:a": {"target": 5}}},
            "bad sensitivity": {"tunnels": {"pc:wg:a": {"sensitivity": "paranoid"}}},
            "bad flag": {"tunnels": {"pc:wg:a": {"must_be_up": "yes"}}},
            "bad label": {"tunnels": {"pc:wg:a": {"label": 5}}},
            "bad id": {"tunnels": {"foo:1": {}}},
            "tunnel not object": {"tunnels": {"pc:wg:a": 5}},
            "tunnels not object": {"tunnels": []},
            "manual without target": {"manual": [{"label": "x"}]},
            "manual bad id": {"manual": [{"id": "pc:1", "target": TARGET}]},
            "manual dup id": {"manual": [{"id": "manual:1", "target": TARGET}, {"id": "manual:1", "target": TARGET}]},
            "manual too many": {"manual": [{"target": TARGET}] * (vpn.MAX_MANUAL + 1)},
            "manual not list": {"manual": {}},
            "root not object": [],
            "server group": {"manual": [{"target": TARGET, "server": "224.0.0.9"}]},
        }
        for name, data in rows.items():
            with self.subTest(name):
                with self.assertRaises(UserError):
                    self.load(data)

    def test_broken_json_is_usererror(self):
        with self.assertRaises(UserError):
            self.load("{not json")

    def test_config_for_defaults(self):
        s = {"tunnels": {}, "manual": []}
        c = vpn.config_for(tun(), s)
        self.assertEqual((c["watch"], c["must_be_up"], c["sensitivity"], c["target"]), (True, False, "normal", None))
        self.assertFalse(vpn.config_for(tun(confidence="maybe"), s)["watch"])
        s["tunnels"]["pc:wg:wg0"] = {"watch": False}
        self.assertFalse(vpn.config_for(tun(), s)["watch"])
        s["tunnels"]["pc:wg:wg0"] = {"watch": True, "must_be_up": True}
        self.assertTrue(vpn.config_for(tun(confidence="maybe"), s)["watch"])


# --- ServerBook --------------------------------------------------------------------------------------------------

class ServerBookTest(unittest.TestCase):
    def test_never_answered(self):
        b = vpn.ServerBook(None, wall=Clock(5.0))
        self.assertEqual(b.record("t", False), {"now": False, "ever": False, "before": False})
        self.assertEqual(b.last("t"), {"now": False, "ever": False, "before": False, "stale": True})

    def test_remembers_answered(self):
        b = vpn.ServerBook(None, wall=Clock(5.0))
        b.record("t", True)
        self.assertEqual(b.record("t", False), {"now": False, "ever": True, "before": True})
        self.assertEqual(b.record("t", True), {"now": True, "ever": True, "before": True})

    def test_last_unknown(self):
        self.assertIsNone(vpn.ServerBook(None).last("zz"))

    def test_writes_only_on_change(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state.json"
            clk = Clock(100.0)
            b = vpn.ServerBook(p, wall=clk)
            b.record("t", False)
            first = p.read_text(encoding="utf-8")
            clk.tick(10)
            b.record("t", False)                    # то же — файл не трогаем
            self.assertEqual(p.read_text(encoding="utf-8"), first)
            clk.tick(10)
            b.record("t", True)                     # смена — запись
            second = p.read_text(encoding="utf-8")
            self.assertNotEqual(second, first)
            clk.tick(10)
            b.record("t", True)
            self.assertEqual(p.read_text(encoding="utf-8"), second)
            clk.tick(10)
            b.record("t", False)
            self.assertNotEqual(p.read_text(encoding="utf-8"), second)

    def test_persists_between_instances(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state.json"
            vpn.ServerBook(p, wall=Clock(1.0)).record("t", True)
            b2 = vpn.ServerBook(p)
            self.assertTrue(b2.get("t")["answered"])
            self.assertEqual(b2.record("t", False), {"now": False, "ever": True, "before": True})

    def test_broken_state_file_does_not_crash(self):
        # «servers» не объектом (порча файла) → пустая книга, а не AttributeError
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state.json"
            p.write_text('{"servers": 5}', encoding="utf-8")
            self.assertEqual(vpn.ServerBook(p).get("t"), {})


# --- Engine ------------------------------------------------------------------------------------------------------

class EngineScenariosTest(unittest.TestCase):
    def test_router_reboot_no_alarms_for_tunnels_one_down_for_router(self):
        st = {"tunnels": {"router:wg0": cfg(target=None)}, "manual": []}
        eng, clk, _ = make(st)
        rep = run(eng, clk, src(router=router_src(rt())), 1, 120)
        self.assertEqual(by_id(rep, "router:wg0")["state"], "up")
        broken = src(router={"tunnels": [], "error": "роутер не ответил (OSError)", "routes": None, "policy": None})
        downs, alarms = 0, 0
        for _ in range(6):
            rep = eng.observe(broken)
            clk.tick(120)
            t = by_id(rep, "router:wg0")
            self.assertEqual(t["result"], "unknown")
            self.assertEqual(t["cause"], vpn.CAUSE_ROUTER)
            alarms += t["step"].alarm
            step = rep["router"]["step"]
            downs += step.kind == "down"
        self.assertEqual(alarms, 0)
        self.assertEqual(downs, 1)
        self.assertEqual(rep["router"]["state"], "down")

    def test_two_tunnels_one_down(self):
        eng, clk, _ = make()
        s = pc_src(pt("a"), pt("b", link=False))
        steps = []
        for _ in range(4):
            rep = run(eng, clk, s)
            steps.append(by_id(rep, "pc:wg:b")["step"])
        a, b = by_id(rep, "pc:wg:a"), by_id(rep, "pc:wg:b")
        self.assertEqual((a["state"], b["state"]), ("up", "down"))
        self.assertEqual([s.alarm for s in steps], [False, False, True, False])
        self.assertEqual(b["cause"], vpn.CAUSE_LINK_DOWN)

    def test_pc_without_network_tunnels_unknown(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(pt("a"), internet="unknown", cause=vpn.CAUSE_NO_NET))
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["result"], t["cause"]), ("unknown", vpn.CAUSE_NO_NET))

    def test_no_gateway_tunnels_unknown(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(pt("a"), internet="unknown", cause=vpn.CAUSE_NO_GATEWAY))
        self.assertEqual(by_id(rep, "pc:wg:a")["cause"], vpn.CAUSE_NO_GATEWAY)

    def test_unknown_internet_other_cause_does_not_block(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(pt("a"), internet="unknown", cause="что-то ещё"))
        self.assertEqual(by_id(rep, "pc:wg:a")["result"], "ok")

    def test_no_internet_tunnels_unknown(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(pt("a"), internet="fail"))
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["result"], t["cause"]), ("unknown", vpn.CAUSE_NO_INTERNET))

    def test_off_by_owner_no_alarm(self):
        eng, clk, _ = make()
        s = pc_src(pt("a", enabled=False))
        for _ in range(5):
            rep = run(eng, clk, s)
            t = by_id(rep, "pc:wg:a")
            self.assertEqual((t["state"], t["result"]), ("off", "off"))
            self.assertFalse(t["step"].alarm)

    def test_off_must_be_up_goes_down_after_threshold(self):
        st = {"tunnels": {"pc:wg:a": cfg(must_be_up=True)}, "manual": []}
        eng, clk, _ = make(st)
        s = pc_src(pt("a", enabled=False))
        states = [by_id(run(eng, clk, s), "pc:wg:a") for _ in range(4)]
        self.assertEqual([t["state"] for t in states], ["unknown", "unknown", "down", "down"])
        self.assertTrue(states[2]["step"].alarm)
        self.assertEqual(states[2]["diagnosis"], vpn.CAUSE_OFF_MUST)

    def test_tunnel_carrying_internet_pc_is_not_unknown(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(pt("a", link=False, default_route=True), pt("b", link=False), internet="fail"))
        a, b = by_id(rep, "pc:wg:a"), by_id(rep, "pc:wg:b")
        self.assertEqual((a["result"], a["diagnosis"], a["carries_internet"]), ("fail", vpn.DIAG_CARRIES, True))
        self.assertEqual((b["result"], b["cause"]), ("unknown", vpn.CAUSE_NO_INTERNET))

    def test_tunnel_carrying_internet_router(self):
        routes = {"main": [{"dest": "0.0.0.0/0", "iface": "wg0", "metric": 0}]}
        eng, clk, _ = make()
        s = src(router=router_src(rt("wg0", link=False), rt("wg1", link=False), routes=routes),
                internet="fail", pc_route=lambda ip: LAN_IF)
        rep = run(eng, clk, s)
        a, b = by_id(rep, "router:wg0"), by_id(rep, "router:wg1")
        self.assertEqual((a["result"], a["diagnosis"]), ("fail", vpn.DIAG_CARRIES))
        self.assertEqual(b["result"], "unknown")

    def test_gone_router_tunnel_router_answered(self):
        st = {"tunnels": {"router:wg9": cfg()}, "manual": []}
        eng, clk, _ = make(st)
        rep = run(eng, clk, src(router=router_src(rt("wg0"))))
        self.assertEqual(by_id(rep, "router:wg9")["cause"], vpn.CAUSE_GONE_ROUTER)

    def test_gone_router_tunnel_router_unread(self):
        st = {"tunnels": {"router:wg9": cfg()}, "manual": []}
        eng, clk, _ = make(st)
        rep = run(eng, clk, src(router=None))
        t = by_id(rep, "router:wg9")
        self.assertEqual((t["result"], t["cause"]), ("unknown", vpn.CAUSE_ROUTER_UNREAD))
        self.assertIsNone(rep["router"])

    def test_gone_pc_tunnel(self):
        st = {"tunnels": {"pc:wg:zz": cfg()}, "manual": []}
        eng, clk, _ = make(st)
        rep = run(eng, clk, pc_src(checked=("services",)))
        self.assertEqual(by_id(rep, "pc:wg:zz")["cause"], vpn.CAUSE_GONE_PC)
        rep = run(eng, clk, pc_src(checked=()))
        self.assertEqual(by_id(rep, "pc:wg:zz")["cause"], vpn.CAUSE_PC_UNREAD)

    def test_unwatched_gone_tunnel_not_listed(self):
        st = {"tunnels": {"pc:wg:zz": cfg(watch=False)}, "manual": []}
        eng, clk, _ = make(st)
        self.assertEqual(run(eng, clk, pc_src())["tunnels"], [])

    def test_maybe_vpn_not_watched_by_default(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(pt("a", confidence="maybe", link=False)))
        t = by_id(rep, "pc:wg:a")
        self.assertFalse(t["watch"])
        self.assertIsNone(t["step"])
        self.assertIn(vpn.NOTE_MAYBE, t["notes"])

    def test_oneshot_state_equals_result(self):
        eng, clk, _ = make(oneshot=True)
        rep = run(eng, clk, pc_src(pt("a", link=False)))
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["state"], t["step"]), ("down", None))

    def test_sensitivity_fast_goes_down_in_two(self):
        st = {"tunnels": {"pc:wg:a": cfg(sensitivity="fast")}, "manual": []}
        eng, clk, _ = make(st)
        s = pc_src(pt("a", link=False))
        run(eng, clk, s)
        self.assertEqual(by_id(run(eng, clk, s), "pc:wg:a")["state"], "down")

    def test_recovery_needs_two_oks(self):
        eng, clk, _ = make()
        bad, good = pc_src(pt("a", link=False)), pc_src(pt("a"))
        run(eng, clk, bad, 3)
        self.assertEqual(by_id(run(eng, clk, good), "pc:wg:a")["state"], "down")
        rep = run(eng, clk, good)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["state"], t["step"].kind, t["step"].alarm), ("up", "up", True))

    def test_stalled_through_engine_is_fail_with_diagnosis(self):
        eng, clk, _ = make()

        def peers(rx, tx):
            return [{"endpoint": None, "last_handshake_s": 10, "handshake": "seen", "rx": rx, "tx": tx}]
        rep = None
        for i in range(6):   # tx растёт на 20 КБ за опрос, rx стоит; через 180 с — stalled
            rep = run(eng, clk, pc_src(pt("a", peers=peers(500, 1000 + 20000 * i))), 1, 60)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["result"], t["cause"], t["diagnosis"]), ("fail", vpn.CAUSE_STALLED, vpn.CAUSE_STALLED))

    def test_keepalive_through_engine_stays_up(self):
        eng, clk, _ = make()
        rep = None
        for i in range(10):
            peers = [{"endpoint": None, "last_handshake_s": 10, "handshake": "seen", "rx": 500, "tx": 1000 + 148 * i}]
            rep = run(eng, clk, pc_src(pt("a", peers=peers)), 1, 25)
            self.assertEqual(by_id(rep, "pc:wg:a")["result"], "ok", i)

    def test_counter_reset_through_engine(self):
        eng, clk, _ = make()
        def peers(rx, tx):
            return [{"endpoint": None, "last_handshake_s": 10, "handshake": "seen", "rx": rx, "tx": tx}]
        run(eng, clk, pc_src(pt("a", peers=peers(5000, 900000))), 1, 60)
        run(eng, clk, pc_src(pt("a", peers=peers(5000, 1000000))), 1, 60)
        rep = run(eng, clk, pc_src(pt("a", peers=peers(10, 20))), 1, 60)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual(t["result"], "ok")
        self.assertTrue(t["traffic"]["reset"])

    def test_frequent_reconnects_through_engine(self):
        eng, clk, _ = make()
        rep = None
        for i in range(13):   # uptime обнуляется каждые 10 минут (4 опроса по 150 с): сбросы на 4-м, 8-м, 12-м
            up = (i % 4) * 150 + 1
            peers = [{"endpoint": None, "last_handshake_s": 900, "handshake": "seen", "rx": 10, "tx": 10}]
            rep = run(eng, clk, pc_src(pt("a", link=False, uptime_s=up, peers=peers)), 1, 150)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual(t["traffic"]["reset_every_min"], 10)
        self.assertEqual(t["diagnosis"], "Туннель переподключается каждые 10 мин")

    def test_uptime_reset_without_counters(self):
        # без счётчиков rx/tx переподключение видно по сбросу uptime
        tr = vpn.Traffic()
        tr.feed(None, None, 5000, 0.0)
        self.assertTrue(tr.feed(None, None, 30, 60.0)["reset"])

    def test_manual_tunnel_target(self):
        st = {"tunnels": {}, "manual": [{**cfg(target={"host": TARGET, "port": None}), "id": "manual:1"}]}
        eng, clk, pr = make(st)
        rep = run(eng, clk, src())
        t = by_id(rep, "manual:1")
        self.assertEqual((t["result"], t["state"], t["where"]), ("ok", "up", "manual"))
        self.assertEqual(pr.calls_to(TARGET)[0][2], "owner")
        pr.alive[TARGET] = False
        rep = run(eng, clk, src(), 3)
        self.assertEqual(by_id(rep, "manual:1")["state"], "down")
        self.assertEqual(by_id(rep, "manual:1")["cause"], vpn.CAUSE_TARGET)

    def test_target_route_other_goes_through_engine(self):
        st = {"tunnels": {"pc:wg:a": cfg(target={"host": TARGET, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        pr.alive[TARGET] = False
        pr.routes[TARGET] = 3   # цель уходит не в туннель (if_index 9)
        rep = run(eng, clk, pc_src(pt("a"), pc_route=pr.pc_route))
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["result"], t["route"]), ("ok", "other"))
        self.assertIn(vpn.NOTE_ROUTE_OTHER, t["notes"])

    def test_target_route_tunnel_and_unconfirmed_through_engine(self):
        st = {"tunnels": {"pc:wg:a": cfg(target={"host": TARGET, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        rep = run(eng, clk, pc_src(pt("a"), pc_route=pr.pc_route))
        self.assertIn(vpn.NOTE_ROUTE_UNCONFIRMED, by_id(rep, "pc:wg:a")["notes"])
        pr.routes[TARGET] = PC_IF
        rep = run(eng, clk, pc_src(pt("a"), pc_route=pr.pc_route))
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["route"], t["notes"]), ("tunnel", []))

    def test_target_leaves_lan_router_tunnel_other(self):
        st = {"tunnels": {"router:wg0": cfg(target={"host": TARGET, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        pr.routes[TARGET] = PC_IF   # не LAN_IF
        routes = {"main": [{"dest": "192.0.2.0/24", "iface": "wg0"}]}
        rep = run(eng, clk, src(router=router_src(rt("wg0"), routes=routes), pc_route=pr.pc_route))
        self.assertEqual(by_id(rep, "router:wg0")["route"], "other")

    def test_degraded_through_engine(self):
        st = {"tunnels": {"pc:wg:a": cfg(target={"host": TARGET, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        s = pc_src(pt("a"))
        rep = None
        for i in range(12):
            pr.alive[TARGET] = i % 2 == 1   # 50 % потерь, последняя проба удачная
            rep = run(eng, clk, s, 1, 30)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual(t["result"], "degraded")
        self.assertIn("Потери", t["cause"])

    def test_invalid_target_name_does_not_crash(self):
        st = {"tunnels": {"pc:wg:a": cfg(target={"host": "name.example.com", "port": None})}, "manual": []}
        eng, clk, _ = make(st)
        rep = run(eng, clk, pc_src(pt("a")))
        t = by_id(rep, "pc:wg:a")
        self.assertEqual(t["result"], "ok")
        self.assertTrue(any("не разрешилось" in n for n in t["notes"]))

    def test_unwatched_tunnel_not_probed(self):
        st = {"tunnels": {"pc:wg:a": cfg(watch=False, target={"host": TARGET, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        run(eng, clk, pc_src(pt("a")))
        self.assertEqual(pr.calls, [])

    def test_router_error_marks_router_unknown_when_no_net(self):
        eng, clk, _ = make()
        s = src(router={"tunnels": [], "error": "x", "routes": None, "policy": None}, internet="unknown",
                cause=vpn.CAUSE_NO_NET)
        rep = run(eng, clk, s, 5)
        self.assertEqual(rep["router"]["state"], "unknown")
        self.assertNotEqual(rep["router"]["step"].kind, "down")


class EngineServerProbeTest(unittest.TestCase):
    def peer_tunnel(self, **kw):
        # свежих рукопожатий нет → идёт проба сервера; кроме link=False всё «idle»
        return pt("a", peers=[{"endpoint": f"{SERVER}:51820", "last_handshake_s": 900, "handshake": "seen",
                               "rx": None, "tx": None}], **kw)

    def test_probe_every_server_every_and_reason_config(self):
        eng, clk, pr = make()
        s = pc_src(self.peer_tunnel())
        run(eng, clk, s, 1, 60)
        self.assertEqual(pr.calls_to(SERVER), [(SERVER, None, "config", False)])
        run(eng, clk, s, 5, 60)                           # ещё < SERVER_EVERY, сбоя нет
        self.assertEqual(len(pr.calls_to(SERVER)), 1)
        clk.tick(vpn.SERVER_EVERY)
        run(eng, clk, s, 1, 60)
        self.assertEqual(len(pr.calls_to(SERVER)), 2)

    def test_probe_on_fail_after_minute(self):
        eng, clk, pr = make()
        s = pc_src(self.peer_tunnel(link=False))
        run(eng, clk, s, 1, 30)
        run(eng, clk, s, 1, 30)                           # прошло 30 с < SERVER_ON_FAIL
        self.assertEqual(len(pr.calls_to(SERVER)), 1)
        run(eng, clk, s, 1, 30)                           # прошло 60 с
        self.assertEqual(len(pr.calls_to(SERVER)), 2)

    def test_server_gone_diagnosis(self):
        eng, clk, pr = make()
        run(eng, clk, pc_src(self.peer_tunnel(link=True)), 1, 61)
        pr.alive[SERVER] = False
        rep = run(eng, clk, pc_src(self.peer_tunnel(link=False)), 1, 61)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["result"], t["diagnosis"], t["server_answers"]), ("fail", vpn.DIAG_SERVER_GONE, False))

    def test_server_up_diagnosis(self):
        eng, clk, _ = make()
        rep = run(eng, clk, pc_src(self.peer_tunnel(link=False)))
        self.assertEqual(by_id(rep, "pc:wg:a")["diagnosis"], vpn.DIAG_SERVER_UP)

    def test_server_never_diagnosis(self):
        eng, clk, pr = make()
        pr.alive[SERVER] = False
        # идёт tx, рукопожатия старые → fail; сервер ни разу не отвечал
        def peers(tx):
            return [{"endpoint": f"{SERVER}:51820", "last_handshake_s": 900, "handshake": "seen", "rx": 10, "tx": tx}]
        run(eng, clk, pc_src(pt("a", peers=peers(100))), 1, 30)
        rep = run(eng, clk, pc_src(pt("a", peers=peers(200))), 1, 30)
        t = by_id(rep, "pc:wg:a")
        self.assertEqual((t["result"], t["diagnosis"]), ("fail", vpn.DIAG_SERVER_NEVER))

    def test_sstp_probes_tcp_port(self):
        eng, clk, pr = make()
        t = pt("x", kind="sstp", peers=[{"endpoint": f"{SERVER}:443"}])
        t["id"] = "pc:if:{x}"
        run(eng, clk, pc_src(t))
        self.assertEqual(pr.calls_to(SERVER), [(SERVER, 443, "config", False)])

    def test_openvpn_probes_icmp(self):
        eng, clk, pr = make()
        t = pt("x", kind="openvpn", peers=[{"endpoint": f"{SERVER}:1194"}])
        t["id"] = "pc:if:{x}"
        run(eng, clk, pc_src(t))
        self.assertEqual(pr.calls_to(SERVER), [(SERVER, None, "config", False)])

    def test_owner_server_from_settings(self):
        st = {"tunnels": {"pc:wg:a": cfg(server={"host": SERVER, "port": 8443})}, "manual": []}
        eng, clk, pr = make(st)
        run(eng, clk, pc_src(pt("a")))
        self.assertEqual(pr.calls_to(SERVER), [(SERVER, 8443, "owner", False)])

    def test_no_server_no_probe(self):
        eng, clk, pr = make()
        run(eng, clk, pc_src(pt("a")))
        self.assertEqual(pr.calls, [])

    def test_unreachable_router_tunnel_not_probed(self):
        st = {"tunnels": {"router:wg0": cfg(server={"host": SERVER, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        run(eng, clk, src(router={"tunnels": [], "error": "x", "routes": None, "policy": None}))
        self.assertEqual(pr.calls, [])

    def test_retry_flag_passed(self):
        st = {"tunnels": {"pc:wg:a": cfg(target={"host": TARGET, "port": None})}, "manual": []}
        eng, clk, pr = make(st)
        eng.observe(pc_src(pt("a")), retry=True)
        self.assertTrue(all(c[3] for c in pr.calls))


# --- Р5: сырой файл среза ---------------------------------------------------------------------------------------

class RawTest(unittest.TestCase):
    def report(self):
        st = {"tunnels": {"pc:wg:a": cfg(target={"host": TARGET, "port": 443}, server={"host": SERVER, "port": None},
                                         label="Дача")},
              "manual": []}
        eng, clk, _ = make(st)
        peers = [{"endpoint": f"{PEER_SRV}:51820", "last_handshake_s": 10, "handshake": "seen", "rx": 5, "tx": 6,
                  "fp": "ZmFrZS1maW5nZXJwcmludA", "private_key": "x", "psk": "y"}]
        s = pc_src(pt("a", peers=peers, private_key="PRIV", psk="PSK"))
        s["internet"] = {"internet": "ok", "cause": None, "anchor_addr": ANCHOR}
        rep = run(eng, clk, s)
        rep["tunnels"][0]["secret"] = "zzz"
        return rep

    def walk(self, obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield k
                yield from self.walk(v)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                yield from self.walk(v)

    def test_no_secret_keys_or_addresses(self):
        out = vpn.raw(self.report())
        text = json.dumps(out, ensure_ascii=False)
        for addr in (TARGET, SERVER, PEER_SRV, ANCHOR, "ZmFrZS1maW5nZXJwcmludA", "PRIV", "PSK", "zzz"):
            self.assertNotIn(addr, text)
        for key in self.walk(out):
            for bad in ("private", "psk", "secret", "password", "server", "target", "endpoint", "fp"):
                self.assertNotEqual(key, bad)
                self.assertNotIn(bad, str(key).replace("target_set", "").replace("peers", ""))

    def test_only_whitelisted_fields(self):
        out = vpn.raw(self.report())
        for t in out["tunnels"]:
            self.assertEqual(set(t), set(vpn.RAW_FIELDS) | set(vpn.RAW_RENAMED.values()))
        self.assertEqual(set(out), {"at", "tunnels", "router", "router_error", "internet", "pc_errors"})
        self.assertEqual(out["internet"], {"internet": "ok", "cause": None})

    def test_raw_is_json_serializable_and_keeps_state(self):
        out = vpn.raw(self.report())
        json.dumps(out)
        t = out["tunnels"][0]
        self.assertEqual((t["id"], t["state"], t["label"], t["target_set"]), ("pc:wg:a", "up", "Дача", True))

    def test_empty_report(self):
        self.assertEqual(vpn.raw({}), {"at": None, "tunnels": [], "router": None, "router_error": None, "internet": None,
                                       "pc_errors": {}})

    def test_router_state_keeps_only_state_and_cause(self):
        out = vpn.raw({"router": {"state": "down", "cause": "c", "step": object()}})
        self.assertEqual(out["router"], {"state": "down", "cause": "c"})


if __name__ == "__main__":
    unittest.main()
