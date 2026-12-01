"""Присмотр за VPN (пункт V4 docs/PLAN.md): задание планировщика, события в журнал, уведомления, значок трея.

Одно задание `vpn` раз в INTERVAL (30 с) — один проход движка vpn.Engine по всем туннелям: роутер (один лёгкий
опрос vpn_poll), этот ПК (vpn_local, без PowerShell), цели (U5) и серверы (U6, ServerBook — не чаще раза в 10 мин
и при сбое). Отступление от плана (четыре задания с разной частотой): движок судит туннель по всем уликам сразу,
поэтому опрос один; при сбое автомат просит перепроверку через 5 и 15 с — задание запускается раньше, так что
падение видно за 20–60 с, а нагрузка на роутер — 2 запроса в минуту, как в плане.

Состояние каждого отслеживаемого туннеля — автомат health через monitor.feed (прогрев, «нестабилен», почасовые
итоги для доступности за 24 ч / 7 дней). Тексты событий — без адресов: «VPN «Работа» не работает: …». Владелец
выключил «уведомлять» у туннеля — событие в журнале, уведомления нет. Переподключения и клиенты VPN-сервера —
только в журнал (тревоги нет).

Сеть ПК — internet.NetworkCache (pick_network запускает PowerShell: не чаще раза в 5 минут); интернет (U7) —
ответ задания internet «прямо сейчас», своих проб интернета задание не шлёт.
"""
from __future__ import annotations

import threading
import time

from lanmap import health, internet, probe, vpn
from lanmap.util import UserError

JOB = vpn.JOB
INTERVAL = 30.0
INET = {"up": "ok", "degraded": "ok", "down": "fail"}


def _dur(seconds) -> str:
    from lanmap.monitor_page import _lasted
    return _lasted(seconds) or ""


def event_text(name: str | None, step: health.Step, router: bool = False) -> str:
    """Заголовок события без адресов: «VPN «Работа» не работает: …», «VPN «Работа» снова работает, лежал 3 мин»."""
    if router:
        if step.kind == "up" and step.prev != "down":
            return "Роутер на связи"
        return {"down": "Роутер недоступен — туннели роутера не проверить",
                "up": "Роутер снова на связи", "unknown": "Роутер: нечем проверить"}.get(step.kind or "", "Роутер")
    who = f"VPN «{name}»" if name else "VPN"
    kind = step.kind or ""
    if kind == "down":
        return f"{who} не работает" + (f": {step.cause}" if step.cause else "")
    if kind == "up":
        if step.prev != "down":
            return f"{who} работает"
        lasted = _dur(step.lasted)
        return f"{who} снова работает" + (f", лежал {lasted}" if lasted else "")
    return who + " " + {"degraded": "работает с перебоями", "unstable": "работает нестабильно",
                        "stable": "снова работает стабильно", "off": "выключен", "idle": "без трафика",
                        "unknown": "— нечем проверить"}.get(kind, kind)


class VpnWatch:
    """run(monitor) задания vpn. Держит движок между опросами; status() и raw() — для страницы и трея."""

    def __init__(self, settings=vpn.load_settings, gather=None, wall=time.time, clock=time.monotonic):
        self.prober = vpn.Prober(clock)
        self.engine = vpn.Engine(settings=settings, prober=self.prober, book=vpn.ServerBook(vpn.state_path(), wall),
                                 clock=clock, wall=wall, feed=self._feed)
        self.gather = gather or self._gather
        self.cache = internet.NetworkCache(clock=clock)
        self.router: vpn.RouterSource | None = None
        self.wall, self.clock = wall, clock
        self.monitor = None
        self.job = None
        self.lock = threading.Lock()
        self.report: dict | None = None
        self.peers: dict[str, int] = {}
        self.problem: str | None = None
        self.done = 0               # сколько опросов закончено («Проверить сейчас» ждёт следующего)

    # --- источники -----------------------------------------------------------------------------------------

    def _gather(self, monitor) -> dict:
        from lanmap.collectors import vpn_local
        ctx = self.cache.get(fresh=self.report is None or bool((self.report or {}).get("router_error")))
        if ctx is not None:
            probe.GUARD.set_local_networks([ctx.network])
        try:
            anchors = internet.load_settings()["anchors"]
        except UserError:
            anchors = list(internet.DEFAULT_ANCHORS)
        now = internet.current(monitor) or {}
        net = {"internet": INET.get(now.get("internet"), "unknown") if now.get("at") else None,
               "cause": now.get("cause")}
        if now.get("gateway") == "down":
            net = {"internet": "unknown", "cause": vpn.CAUSE_NO_GATEWAY}
        if ctx is None:
            net = {"internet": "unknown", "cause": vpn.CAUSE_NO_NET}
        src = {"pc": vpn_local.collect(anchors[0]), "internet": net if net["internet"] else None,
               "anchor": anchors[0], "lan_if": ctx.if_index if ctx else None, "pc_route": self.prober.pc_route,
               "router": None}
        if ctx is not None:
            if self.router is None or self.router.host != ctx.gateway:
                self.router = vpn.RouterSource(ctx.gateway, ctx.local_mac)
            src["router"] = self.router()
        return src

    # --- автомат → журнал ----------------------------------------------------------------------------------

    def _feed(self, subject, h, result, cause, rtt, info) -> health.Step:
        router = subject == "router"
        name = info.get("name")
        if not router and not name:
            from lanmap.report_vpn import default_name
            name = default_name({"id": subject})
        return self.monitor.feed(JOB, subject, h, result, cause, rtt,
                                 text=lambda step: event_text(name, step, router), quiet=not info.get("notify", True))

    def _quiet_events(self, report: dict) -> None:
        """Только в журнал: переподключения и клиенты VPN-сервера (тревоги нет)."""
        from lanmap.report_vpn import default_name
        journal = self.monitor.journal
        for t in report["tunnels"]:
            if not t.get("watch"):
                continue
            name = t.get("label") or default_name({**t, "src_label": t.get("src_label")})
            try:
                if (t.get("traffic") or {}).get("reset") and t.get("state") in ("up", "degraded"):
                    journal.write(JOB, t["id"], "reconnect", state=t["state"], text=f"VPN «{name}» переподключился",
                                  fields={"alarm": False})
                if t.get("role") == "server" and isinstance(t.get("peers_online"), int):
                    before = self.peers.get(t["id"])
                    self.peers[t["id"]] = t["peers_online"]
                    if before is not None and before != t["peers_online"]:
                        verb = "подключился клиент" if t["peers_online"] > before else "отключился клиент"
                        journal.write(JOB, t["id"], "clients", state=t["state"],
                                      text=f"VPN-сервер «{name}»: {verb}, в сети {t['peers_online']} из {t['peers']}",
                                      fields={"alarm": False})
            except OSError:
                pass

    def __call__(self, monitor) -> None:
        try:
            self._run(monitor)
        finally:
            self.done += 1

    def _run(self, monitor) -> None:
        self.monitor = monitor
        if monitor.paused():
            return
        try:
            src = self.gather(monitor)
        except Exception as exc:
            self.problem = str(exc) if isinstance(exc, UserError) else f"Опрос VPN прерван ({type(exc).__name__})"
            raise
        report = self.engine.observe(src, retry=bool(self.job and self.job.extra.get("retry")))
        self._quiet_events(report)
        with self.lock:
            self.report, self.problem = report, None
        if self.job is not None:
            self.job.extra["retry"] = bool(report.get("retry_in"))
            if report.get("retry_in"):
                self.job.next_at = monitor.clock() + report["retry_in"]

    # --- для страницы и трея -------------------------------------------------------------------------------

    def raw(self) -> dict | None:
        """Последний проход в форме raw/vpn.json + state_since (настенное время входа в состояние)."""
        with self.lock:
            report = self.report
        if report is None:
            return None
        out = vpn.raw(report)
        now_m, now_w = self.clock(), self.wall()
        for t in out["tunnels"]:
            h = self.engine.health.get(t["id"])
            if h is not None and h.since is not None and h.started:
                t["state_since"] = now_w - (now_m - h.since)
                t["unstable"] = h.unstable
        return out

    def status(self) -> dict:
        """Сводка для /monitor и значка трея: сколько работает, что упало. Без адресов."""
        raw = self.raw()
        if raw is None:
            return {"at": None, "problem": self.problem, "watched": 0, "live": 0, "ok": 0, "down": [],
                    "degraded": [], "level": "ok"}
        watched = [t for t in raw["tunnels"] if t.get("watch")]
        live = [t for t in watched if t.get("state") != "off"]
        from lanmap.report_vpn import default_name
        name = (lambda t: t.get("label") or default_name(t))
        down = [t for t in live if t.get("state") == "down"]
        degraded = [t for t in live if t.get("state") == "degraded" or t.get("unstable")]
        loud = [t for t in down if t.get("notify", True)]
        return {"at": raw.get("at"), "problem": self.problem, "watched": len(watched), "live": len(live),
                "ok": sum(t.get("state") in ("up", "degraded") for t in live),
                "down": [name(t) for t in down], "degraded": [name(t) for t in degraded],
                "level": "down" if loud else "warn" if degraded or down else "ok"}


def tip(status: dict | None) -> str:
    """Подсказка значка трея: «LanMap · VPN: 2 из 3 работают» (не длиннее 127 символов)."""
    base = "LanMap · Присмотр за сетью"
    if not status or not status.get("at") or not status.get("live"):
        return base
    text = f"LanMap · VPN: {status['ok']} из {status['live']} работают"
    if status.get("down"):
        text += " · не работает: " + ", ".join(status["down"])
    return text if len(text) <= 127 else text[:126] + "…"


def attach(monitor, watch: VpnWatch | None = None) -> VpnWatch:
    """Зарегистрировать задание vpn в планировщике присмотра."""
    from lanmap.monitor import Job
    watch = watch or VpnWatch()
    watch.monitor = monitor
    watch.job = monitor.register(Job(JOB, INTERVAL, watch))
    return watch


def current(monitor) -> VpnWatch | None:
    job = monitor.jobs.get(JOB) if monitor is not None else None
    return job.run if job is not None and isinstance(job.run, VpnWatch) else None
