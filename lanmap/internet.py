"""Задание присмотра «internet» (пункт 0.3 docs/PLAN.md): есть ли интернет прямо сейчас.

Раз в INTERVAL (30 с) два наблюдения — два объекта автомата health:
  gateway  — связь ПК ↔ роутер: ICMP до шлюза своей подсети; молчит — ARP-запрос (роутер может не отвечать
             на ping, а на ARP отвечает всегда). Ответил любой якорь — связь с роутером доказана;
  internet — якоря из data/watch.json (по умолчанию — публичные DNS-резолверы трёх операторов, один российский)
             только через probe.icmp(ip, "anchor") — сторож Р1. Якоря опрашиваются по порядку до первого ответа.
Итог: ответил якорь — интернет ok; роутер отвечает, а якоря нет — интернет fail («роутер отвечает, внешние адреса
нет»); роутер молчит — интернет unknown («нет связи с роутером»): за роутером проверить нечем. У ПК нет сети —
unknown у обоих. Падение подтверждается быстрыми перепроверками (health: через 5 и 15 с, retry=True у сторожа).
Настройки: {"internet": {"enabled": true, "anchors": ["…", …]}}; читаются на каждом опросе через read_state.
Текст событий — без IP и MAC (диспетчер уведомлений выводит его как есть).
Ответ «прямо сейчас» для других заданий (VPN-диагноз V3) — current(monitor).
"""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field
from pathlib import Path

from lanmap import health, probe
from lanmap.util import UserError, data_dir, read_state

JOB = "internet"
INTERVAL = 30
GATEWAY_TIMEOUT_MS = 1000
ANCHOR_TIMEOUT_MS = 1500
NETWORK_TTL = 300        # как часто заново узнавать сеть ПК (PowerShell), с
FRESH_GAP = 60           # …а при молчании роутера или без сети — не чаще раза в минуту
MAX_ANCHORS = 5
# Публичные DNS-резолверы разных операторов: Cloudflare, Google, Яндекс. Меняются в data/watch.json.
DEFAULT_ANCHORS = ("1.1.1.1", "8.8.8.8", "77.88.8.8")
SUBJECTS = {"gateway": "Связь с роутером", "internet": "Интернет"}

CAUSE_NO_NET = "У компьютера нет подключения к сети"
CAUSE_NO_GATEWAY = "Нет связи с роутером"
CAUSE_NO_ANCHORS = "Роутер отвечает, а внешние адреса — нет"
CAUSE_DENIED = "Якоря сейчас нельзя проверить (ограничение частоты)"

TEXTS = {
    "gateway": {"down": "Нет связи с роутером", "up": "Связь с роутером есть",
                "unstable": "Связь с роутером нестабильна", "stable": "Связь с роутером снова стабильна",
                "unknown": "Связь с роутером: нечем проверить"},
    "internet": {"down": "Нет интернета", "up": "Интернет есть", "degraded": "Интернет с перебоями",
                 "unstable": "Интернет работает нестабильно", "stable": "Интернет снова стабилен",
                 "unknown": "Интернет: нечем проверить"},
}
RECOVERED = {"gateway": "Связь с роутером восстановилась", "internet": "Интернет снова есть"}


def settings_path() -> Path:
    return data_dir() / "watch.json"


def load_settings(path: Path | None = None) -> dict:
    """Настройки задания из data/watch.json: {"enabled", "anchors"}. Нет файла — по умолчанию.
    Ошибка в файле — UserError с понятным текстом (задание не идёт, пока владелец не исправит)."""
    data = read_state(path or settings_path(), {})
    if not isinstance(data, dict):
        raise UserError("watch.json: ожидается объект JSON")
    section = data.get("internet", {})
    if not isinstance(section, dict):
        raise UserError("watch.json: раздел internet — объект JSON")
    enabled = section.get("enabled", True)
    if type(enabled) is not bool:
        raise UserError("watch.json: internet.enabled — true или false")
    anchors = section.get("anchors", list(DEFAULT_ANCHORS))
    if not isinstance(anchors, list) or not 1 <= len(anchors) <= MAX_ANCHORS:
        raise UserError(f"watch.json: internet.anchors — список из 1–{MAX_ANCHORS} IPv4-адресов")
    out: list[str] = []
    for item in anchors:
        try:
            ip = probe.parse_target(item)
        except probe.Denied as exc:
            raise UserError(f"watch.json: якорь {str(item)[:40]!r} не годится — {exc}") from None
        if ip.version != 4:
            raise UserError(f"watch.json: якорь {ip} — нужен IPv4")
        if not ip.is_global:
            raise UserError(f"watch.json: якорь {ip} — не адрес интернета (частный или служебный)")
        if str(ip) not in out:
            out.append(str(ip))
    return {"enabled": enabled, "anchors": out}


@dataclass
class Observation:
    """Итог одного опроса: сырые результаты для автоматов и подробности для показа."""
    gateway: str                         # ok / fail / unknown
    internet: str                        # ok / fail / unknown
    cause: str | None = None
    rtt_ms: float | None = None          # время ответа якоря
    gateway_rtt: float | None = None     # None и gateway ok — ответил на ARP или доказан якорем
    anchors: list = field(default_factory=list)   # [{"ip", "rtt_ms", "skipped"}]


def observe(gateway: str | None, anchors: list[str], *, ping_gateway, arp_gateway, ping_anchor,
            retry: bool = False) -> Observation:
    """Один опрос. ping_gateway(ip) → мс | None; arp_gateway(ip) → bool; ping_anchor(ip, retry) → мс | None
    или probe.Denied. Чистая логика без сети: функции подставляются."""
    gw_rtt = ping_gateway(gateway) if gateway else None
    gw_alive = gw_rtt is not None or (bool(gateway) and arp_gateway(gateway))
    checked, answer = [], None
    for ip in anchors:
        try:
            rtt = ping_anchor(ip, retry)
        except probe.Denied as exc:
            checked.append({"ip": ip, "rtt_ms": None, "skipped": str(exc)})
            continue
        checked.append({"ip": ip, "rtt_ms": rtt, "skipped": None})
        if rtt is not None:
            answer = rtt
            break
    tried = any(a["skipped"] is None for a in checked)
    if answer is not None:
        return Observation("ok", "ok", None, float(answer), gw_rtt, checked)
    if not gateway:
        return Observation("unknown", "unknown", CAUSE_NO_NET, None, None, checked)
    if not gw_alive:
        return Observation("fail", "unknown", CAUSE_NO_GATEWAY, None, None, checked)
    if not tried:
        return Observation("ok", "unknown", CAUSE_DENIED, None, gw_rtt, checked)
    return Observation("ok", "fail", CAUSE_NO_ANCHORS, None, gw_rtt, checked)


def event_text(subject: str, step: health.Step) -> str:
    """Заголовок события без адресов: «Нет интернета», «Интернет снова есть — не было 3 мин»."""
    if step.kind == "up" and step.prev == "down":
        from lanmap.monitor_page import _lasted
        lasted = _lasted(step.lasted)
        return RECOVERED[subject] + (f" — не было {lasted}" if lasted else "")
    return TEXTS[subject].get(step.kind or "", SUBJECTS[subject])


def _local_network():
    """ScanContext сети этого ПК со шлюзом внутри подсети; нет такой сети — None."""
    from lanmap import ops
    from lanmap.collectors import ScanContext
    try:
        net = ops.pick_network()
    except UserError:
        return None
    ctx = ScanContext(net.local_ip, net.network, net.gateway, net.if_index, net.mac)
    return ctx if ctx.in_scope(ctx.gateway) else None


def _ping_gateway(ctx):
    from lanmap.collectors import live

    def ping(ip):
        return live.icmp_rtt(ip, GATEWAY_TIMEOUT_MS) if ctx.in_scope(ip) else None
    return ping


def _arp_gateway(ctx):
    from lanmap.collectors import discovery

    def arp(ip):
        return any(row.get("mac") for row in discovery.arp_query(ctx, [ip]))
    return arp


def _ping_anchor(ctx):
    def ping(ip, retry):
        if ctx is not None and ipaddress.ip_address(ip) in ctx.net:
            raise probe.Denied("Якорь внутри своей подсети — это не интернет")
        return probe.icmp(ip, "anchor", ANCHOR_TIMEOUT_MS, retry=retry)
    return ping


class NetworkCache:
    """Сеть этого ПК для опросов: pick_network запускает PowerShell, поэтому не чаще раза в NETWORK_TTL,
    а при молчании роутера или без сети (сменилась сеть, отвалился адаптер) — раз в FRESH_GAP."""

    def __init__(self, find=None, clock=time.monotonic):
        self.find = find or _local_network
        self.clock = clock
        self.ctx = None
        self.at: float | None = None

    def get(self, fresh: bool = False):
        now = self.clock()
        age = None if self.at is None else now - self.at
        if age is None or age >= NETWORK_TTL or (fresh and age >= FRESH_GAP):
            self.ctx, self.at = self.find(), now
        return self.ctx


def check_once(anchors: list[str] | None = None, retry: bool = False, network: NetworkCache | None = None,
               fresh: bool = False) -> Observation:
    """Один опрос по-настоящему: сеть этого ПК, шлюз, якоря из настроек (или переданные)."""
    anchors = anchors if anchors is not None else load_settings()["anchors"]
    ctx = network.get(fresh) if network is not None else _local_network()
    if ctx is not None:
        probe.GUARD.set_local_networks([ctx.network])
    return observe(ctx.gateway if ctx else None, anchors, ping_gateway=_ping_gateway(ctx) if ctx else None,
                   arp_gateway=_arp_gateway(ctx) if ctx else None, ping_anchor=_ping_anchor(ctx), retry=retry)


class InternetCheck:
    """run(monitor) задания internet. Держит автоматы обоих объектов и последний итог для status()."""

    def __init__(self, settings=load_settings, check=None, wall=time.time):
        self.settings = settings
        self.cache = NetworkCache()
        self.check = check or self._check
        self.wall = wall
        self.health = {name: health.Health() for name in SUBJECTS}
        self.job = None
        self.retry = False
        self.last: Observation | None = None
        self.at: float | None = None
        self.enabled = True
        self.anchors: list[str] = []

    def _check(self, anchors, retry) -> Observation:
        # Роутер в прошлый раз не ответил — сеть могла смениться: спросить заново, а не ждать NETWORK_TTL
        fresh = self.cache.ctx is None or (self.last is not None and self.last.gateway != "ok")
        return check_once(anchors, retry, self.cache, fresh)

    def __call__(self, monitor) -> None:
        if monitor.paused():
            return
        settings = self.settings()
        self.enabled, self.anchors = settings["enabled"], settings["anchors"]
        if not self.enabled:
            self.last, self.retry = None, False
            return
        retry, self.retry = self.retry, False
        obs = self.check(self.anchors, retry)
        self.last, self.at = obs, self.wall()
        steps = [monitor.feed(JOB, name, self.health[name], getattr(obs, name), obs.cause,
                              obs.rtt_ms if name == "internet" else obs.gateway_rtt,
                              text=lambda step, name=name: event_text(name, step))
                 for name in SUBJECTS]
        hints = [s.retry_in for s in steps if s.retry_in]
        if hints and self.job is not None:
            self.job.next_at = monitor.clock() + min(hints)
            self.retry = True

    def status(self) -> dict:
        """«Есть ли интернет прямо сейчас»: устойчивые состояния, причина, последний опрос. Без адресов."""
        obs = self.last
        return {"enabled": self.enabled, "internet": self.health["internet"].state,
                "gateway": self.health["gateway"].state,
                "cause": obs.cause if obs else None, "rtt_ms": obs.rtt_ms if obs else None,
                "at": self.at, "anchors": len(self.anchors)}


def attach(monitor, check: InternetCheck | None = None) -> InternetCheck:
    """Зарегистрировать задание internet в планировщике присмотра."""
    from lanmap.monitor import Job
    check = check or InternetCheck()
    check.job = monitor.register(Job(JOB, INTERVAL, check))
    return check


def current(monitor) -> dict | None:
    """Ответ «есть ли интернет прямо сейчас» для других заданий; None — задание не подключено."""
    job = monitor.jobs.get(JOB) if monitor is not None else None
    return job.run.status() if job is not None and isinstance(job.run, InternetCheck) else None
