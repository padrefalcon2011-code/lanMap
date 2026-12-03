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

Журнал обрывов (C1): ещё два объекта, на каком участке обрыв —
  wan — роутер ↔ провайдер: флаги роутера (Keenetic show/internet/status через routers.wan_poll: виден ли шлюз
        провайдера; только True/False, без адресов). Нет модуля или входа — unknown, а не «чисто»;
  dns — DNS этого ПК отвечает (один запрос A к первому DNS адаптера с маршрутом по умолчанию через
        probe.udp_exchange с причиной config); проверяется, только когда интернет есть — иначе unknown.
Причина обрыва интернета называет участок (SEGMENTS): ПК ↔ роутер, роутер ↔ провайдер, провайдер ↔ интернет.
Якоря молчат, а роутер видит интернет, — unknown (ping режут, тревоги нет). Уведомления — по gateway, internet
и dns; wan — только в журнал. Обрывы и «текст для провайдера» — outages(journal) / provider_text(…).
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
SUBJECTS = {"gateway": "Связь с роутером", "wan": "Роутер ↔ провайдер", "internet": "Интернет", "dns": "DNS"}
QUIET = {"wan"}            # без уведомлений: участок уже назван в причине события «Нет интернета»
DNS_NAME = "example.com"   # имя для проверки DNS по умолчанию (data/watch.json: internet.dns_name)
DNS_TIMEOUT = 2.0
WAN_RETRY = 300            # нет модуля или входа в роутер — спросить заново не раньше чем через 5 мин

CAUSE_NO_NET = "У компьютера нет подключения к сети"
CAUSE_NO_GATEWAY = "Нет связи с роутером"
CAUSE_NO_ANCHORS = "Роутер отвечает, а внешние адреса — нет"
CAUSE_DENIED = "Якоря сейчас нельзя проверить (ограничение частоты)"
CAUSE_WAN = "Роутер не видит шлюз провайдера — обрыв между роутером и провайдером"
CAUSE_UPSTREAM = "Провайдер отвечает роутеру, а интернет за ним — нет"
CAUSE_PING_BLOCKED = "Якоря не отвечают на ping, а роутер видит интернет"
CAUSE_DNS = "DNS этого ПК не отвечает — сайты по именам не открываются"
# участок обрыва по причине (для журнала обрывов и текста для провайдера)
SEGMENTS = {"pc": "ПК ↔ роутер", "wan": "роутер ↔ провайдер", "upstream": "провайдер ↔ интернет",
            "dns": "DNS", "unknown": "за роутером"}
CAUSE_SEGMENT = {CAUSE_NO_GATEWAY: "pc", CAUSE_WAN: "wan", CAUSE_UPSTREAM: "upstream", CAUSE_NO_ANCHORS: "unknown",
                 CAUSE_DNS: "dns"}

TEXTS = {
    "gateway": {"down": "Нет связи с роутером", "up": "Связь с роутером есть",
                "unstable": "Связь с роутером нестабильна", "stable": "Связь с роутером снова стабильна",
                "unknown": "Связь с роутером: нечем проверить"},
    "internet": {"down": "Нет интернета", "up": "Интернет есть", "degraded": "Интернет с перебоями",
                 "unstable": "Интернет работает нестабильно", "stable": "Интернет снова стабилен",
                 "unknown": "Интернет: нечем проверить"},
    "wan": {"down": "Роутер не видит провайдера", "up": "Роутер видит провайдера",
            "unstable": "Связь роутера с провайдером нестабильна", "stable": "Связь роутера с провайдером стабильна",
            "unknown": "Роутер ↔ провайдер: нечем проверить"},
    "dns": {"down": "DNS не отвечает", "up": "DNS отвечает", "unstable": "DNS работает нестабильно",
            "stable": "DNS снова стабилен", "unknown": "DNS: нечем проверить"},
}
RECOVERED = {"gateway": "Связь с роутером восстановилась", "internet": "Интернет снова есть",
             "wan": "Роутер снова видит провайдера", "dns": "DNS снова отвечает"}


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
    dns_name = section.get("dns_name", DNS_NAME)
    if not probe.valid_hostname(dns_name) or "." not in str(dns_name).strip("."):
        raise UserError("watch.json: internet.dns_name — имя сайта, например example.com")
    return {"enabled": enabled, "anchors": out, "dns_name": dns_name.rstrip(".").lower()}


@dataclass
class Observation:
    """Итог одного опроса: сырые результаты для автоматов и подробности для показа."""
    gateway: str                         # ok / fail / unknown
    internet: str                        # ok / fail / unknown
    cause: str | None = None
    rtt_ms: float | None = None          # время ответа якоря
    gateway_rtt: float | None = None     # None и gateway ok — ответил на ARP или доказан якорем
    anchors: list = field(default_factory=list)   # [{"ip", "rtt_ms", "skipped"}]
    wan: str = "unknown"                 # роутер ↔ провайдер: ok / fail / unknown
    dns: str = "unknown"                 # DNS этого ПК: ok / fail / unknown
    router: dict | None = None           # флаги роутера (wan_status) или None
    dns_cause: str | None = None

    @property
    def segment(self) -> str | None:
        """Участок обрыва (ключ SEGMENTS) или None — интернет есть или проверить нечем."""
        return CAUSE_SEGMENT.get(self.cause) if self.cause else None


def observe(gateway: str | None, anchors: list[str], *, ping_gateway, arp_gateway, ping_anchor,
            retry: bool = False, wan=None, check_dns=None) -> Observation:
    """Один опрос. ping_gateway(ip) → мс | None; arp_gateway(ip) → bool; ping_anchor(ip, retry) → мс | None
    или probe.Denied; wan() → флаги роутера (wan_status) или None; check_dns() → ok / fail / unknown
    (зовётся, только когда интернет есть). Чистая логика без сети: функции подставляются."""
    obs = _observe(gateway, anchors, ping_gateway, arp_gateway, ping_anchor, retry, wan)
    if obs.internet == "ok" and check_dns is not None:
        obs.dns = check_dns()
        obs.dns_cause = CAUSE_DNS if obs.dns == "fail" else None
    return obs


def _wan(flags: dict | None) -> str:
    if not flags or flags.get("enabled") is False:
        return "unknown"
    seen = flags.get("gateway")
    return "ok" if seen is True else "fail" if seen is False else "unknown"


def _observe(gateway, anchors, ping_gateway, arp_gateway, ping_anchor, retry, wan) -> Observation:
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
    if not gateway:
        if answer is not None:
            return Observation("ok", "ok", None, float(answer), gw_rtt, checked)
        return Observation("unknown", "unknown", CAUSE_NO_NET, None, None, checked)
    if answer is None and not gw_alive:
        return Observation("fail", "unknown", CAUSE_NO_GATEWAY, None, None, checked)
    try:
        flags = wan() if wan is not None else None    # роутер отвечает — можно спросить его о провайдере
    except Exception:  # noqa: BLE001 — роутер не ответил на запрос состояния: участок неизвестен
        flags = None
    wan_state = _wan(flags)
    if answer is not None:
        return Observation("ok", "ok", None, float(answer), gw_rtt, checked, wan_state, router=flags)
    if not tried:
        return Observation("ok", "unknown", CAUSE_DENIED, None, gw_rtt, checked, wan_state, router=flags)
    if wan_state == "fail":
        return Observation("ok", "fail", CAUSE_WAN, None, gw_rtt, checked, wan_state, router=flags)
    if flags and flags.get("internet") is True:
        return Observation("ok", "unknown", CAUSE_PING_BLOCKED, None, gw_rtt, checked, wan_state, router=flags)
    if wan_state == "ok":
        return Observation("ok", "fail", CAUSE_UPSTREAM, None, gw_rtt, checked, wan_state, router=flags)
    return Observation("ok", "fail", CAUSE_NO_ANCHORS, None, gw_rtt, checked, wan_state, router=flags)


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


class WanSource:
    """Флаги роутера о провайдере (routers.wan_poll) для задания: подключение — лениво, при отказе (нет модуля,
    входа) — повтор не раньше WAN_RETRY; смена шлюза — подключиться заново. why — почему нечем проверить."""

    def __init__(self, connect=None, clock=time.monotonic):
        self.connect = connect
        self.clock = clock
        self.poll = None
        self.host: str | None = None
        self.next_try = 0.0
        self.why: str | None = None

    def __call__(self, gateway: str | None):
        if not gateway:
            return None
        if gateway != self.host:
            self.poll, self.host, self.next_try = None, gateway, 0.0
        if self.poll is None:
            if self.clock() < self.next_try:
                return None
            if self.connect is None:
                from lanmap import routers
                self.connect = routers.wan_poll
            self.poll, self.why = self.connect(gateway)
            if self.poll is None:
                self.next_try = self.clock() + WAN_RETRY
                return None
        try:
            return self.poll()
        except Exception as exc:  # noqa: BLE001 — роутер не ответил: участок неизвестен, позже подключимся заново
            self.poll, self.why, self.next_try = None, f"роутер: {exc.__class__.__name__}", self.clock() + 60
            return None


def pc_dns_server(anchor: str | None = None) -> str | None:
    """Первый DNS адаптера с маршрутом по умолчанию (IPv4, который пропустит сторож) или None."""
    from lanmap.nettools import adapters
    route = adapters.default_route(anchor or DEFAULT_ANCHORS[0])
    if not route:
        return None
    try:
        rows = adapters.collect()
    except (OSError, AttributeError):
        return None
    mine = next((r for r in rows if r.get("if_index") == route.get("if_index")), None)
    for ip in (mine or {}).get("dns", []):
        try:
            if probe.parse_target(ip).version == 4:
                return str(ip)
        except probe.Denied:
            continue
    return None


def dns_check(server: str | None, name: str, exchange=None) -> str:
    """Один запрос A к DNS этого ПК: ответил (любой код, кроме «сбой сервера») — ok, тишина — fail,
    сервера нет или сторож не пустил — unknown."""
    if not server:
        return "unknown"
    import random
    from lanmap.collectors import dnswire
    qid = random.randrange(1, 65536)
    packet = dnswire.build_query(name, dnswire.TYPE_A, qid=qid, rd=True)

    def mine(data: bytes) -> bool:
        return len(data) >= 12 and int.from_bytes(data[:2], "big") == qid and bool(data[2] & 0x80)
    try:
        data = (exchange or probe.udp_exchange)(server, 53, packet, "config", DNS_TIMEOUT, accept=mine)
    except probe.Denied:
        return "unknown"
    if data is None:
        return "fail"
    try:
        rcode = dnswire.parse_answer(data)["rcode"]
    except ValueError:
        return "fail"
    return "fail" if rcode == 2 else "ok"     # 2 — SERVFAIL: сервер жив, но имена не разрешает


def check_once(anchors: list[str] | None = None, retry: bool = False, network: NetworkCache | None = None,
               fresh: bool = False, wan=None, dns_name: str | None = None, dns_server=None) -> Observation:
    """Один опрос по-настоящему: сеть этого ПК, шлюз, якоря из настроек (или переданные), флаги роутера
    (wan(gateway) → dict | None) и DNS этого ПК (dns_server() → IP | None; на быстрых перепроверках — нет)."""
    if anchors is None or dns_name is None:
        settings = load_settings()
        anchors = settings["anchors"] if anchors is None else anchors
        dns_name = settings["dns_name"] if dns_name is None else dns_name
    ctx = network.get(fresh) if network is not None else _local_network()
    if ctx is not None:
        probe.GUARD.set_local_networks([ctx.network])
    gateway = ctx.gateway if ctx else None
    wan = wan if wan is not None else WanSource()
    find_dns = dns_server or (lambda: pc_dns_server(anchors[0] if anchors else None))
    check_dns = None if retry else (lambda: dns_check(find_dns(), dns_name))
    return observe(gateway, anchors, ping_gateway=_ping_gateway(ctx) if ctx else None,
                   arp_gateway=_arp_gateway(ctx) if ctx else None, ping_anchor=_ping_anchor(ctx), retry=retry,
                   wan=lambda: wan(gateway), check_dns=check_dns)


class InternetCheck:
    """run(monitor) задания internet. Держит автоматы обоих объектов и последний итог для status()."""

    def __init__(self, settings=load_settings, check=None, wall=time.time):
        self.settings = settings
        self.cache = NetworkCache()
        self.check = check or self._check
        self.wall = wall
        self.health = {name: health.Health() for name in SUBJECTS}
        self.wan = WanSource()
        self.dns_server: str | None = None
        self.dns_at: float | None = None
        self.dns_name = DNS_NAME
        self.job = None
        self.retry = False
        self.last: Observation | None = None
        self.at: float | None = None
        self.enabled = True
        self.anchors: list[str] = []

    def _check(self, anchors, retry) -> Observation:
        # Роутер в прошлый раз не ответил — сеть могла смениться: спросить заново, а не ждать NETWORK_TTL
        fresh = self.cache.ctx is None or (self.last is not None and self.last.gateway != "ok")
        return check_once(anchors, retry, self.cache, fresh, wan=self.wan, dns_name=self.dns_name,
                          dns_server=self._dns_server)

    def _dns_server(self) -> str | None:
        """DNS этого ПК: адаптеры читаются не чаще раза в NETWORK_TTL (как и сеть)."""
        now = time.monotonic()
        if self.dns_at is None or now - self.dns_at >= NETWORK_TTL:
            self.dns_server, self.dns_at = pc_dns_server(self.anchors[0] if self.anchors else None), now
        return self.dns_server

    def __call__(self, monitor) -> None:
        if monitor.paused():
            return
        settings = self.settings()
        self.enabled, self.anchors = settings["enabled"], settings["anchors"]
        self.dns_name = settings.get("dns_name", DNS_NAME)
        if not self.enabled:
            self.last, self.retry = None, False
            return
        retry, self.retry = self.retry, False
        obs = self.check(self.anchors, retry)
        self.last, self.at = obs, self.wall()
        causes = {"gateway": obs.cause, "internet": obs.cause, "wan": None, "dns": obs.dns_cause}
        rtts = {"internet": obs.rtt_ms, "gateway": obs.gateway_rtt}
        steps = [monitor.feed(JOB, name, self.health[name], getattr(obs, name), causes[name], rtts.get(name),
                              text=lambda step, name=name: event_text(name, step), quiet=name in QUIET)
                 for name in SUBJECTS]
        hints = [s.retry_in for s in steps if s.retry_in]
        if hints and self.job is not None:
            self.job.next_at = monitor.clock() + min(hints)
            self.retry = True

    def status(self) -> dict:
        """«Есть ли интернет прямо сейчас»: устойчивые состояния, причина, последний опрос. Без адресов."""
        obs = self.last
        return {"enabled": self.enabled, "internet": self.health["internet"].state,
                "gateway": self.health["gateway"].state, "wan": self.health["wan"].state,
                "dns": self.health["dns"].state, "wan_why": self.wan.why if self.wan.poll is None else None,
                "cause": obs.cause if obs else None, "segment": obs.segment if obs else None,
                "rtt_ms": obs.rtt_ms if obs else None, "at": self.at, "anchors": len(self.anchors),
                "anchor": self.anchors[0] if self.anchors else None}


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


# --- журнал обрывов (C1) --------------------------------------------------------------------------

DAY = 86400
OUTAGE_SUBJECTS = ("gateway", "internet", "dns")
OUTAGE_TITLES = {"gateway": "нет связи с роутером", "internet": "нет интернета", "dns": "DNS не отвечал"}
PROVIDER_WHY = {"wan": "роутер не видел шлюз провайдера", "upstream": "шлюз провайдера отвечал, а интернета за ним не было",
                "unknown": "внешние адреса не отвечали"}


def outages(journal, days: int = 7, now: float | None = None) -> list[dict]:
    """Обрывы из журнала присмотра за days дней, новые первыми:
    [{"subject", "start", "end" (None — продолжается), "lasted" (с), "segment", "cause"}].
    Обрыв — от события «down» до «up» после него; начало — конец минус длительность из автомата."""
    now = time.time() if now is None else now
    events = journal.read(now - days * DAY, now, job=JOB)
    out = []
    for subject in OUTAGE_SUBJECTS:
        opened = None
        for e in (x for x in events if x.get("subject") == subject):
            kind = e.get("kind")
            if kind == "down":
                opened = e
            elif kind == "up" and e.get("prev") == "down":
                lasted = (e.get("fields") or {}).get("lasted")
                if isinstance(lasted, (int, float)) and lasted > 0:
                    start = e["at"] - lasted
                else:
                    start = opened["at"] if opened else None
                if start is not None:
                    out.append(_outage(subject, start, e["at"], opened))
                opened = None
        if opened is not None:
            out.append(_outage(subject, opened["at"], None, opened, now))
    out.sort(key=lambda o: -o["start"])
    return out


def _outage(subject, start, end, opened, now=None) -> dict:
    cause = (opened or {}).get("cause")
    segment = {"gateway": "pc", "dns": "dns"}.get(subject) or CAUSE_SEGMENT.get(cause) or "unknown"
    lasted = (end if end is not None else now) - start
    return {"subject": subject, "start": start, "end": end, "lasted": max(0.0, lasted), "segment": segment,
            "cause": cause}


def availability(journal, days: int = 7, subject: str = "internet", now: float | None = None) -> dict:
    """Доступность по почасовым итогам присмотра: {"ratio", "ok", "fail", "unknown"} (journal.availability)."""
    from lanmap import journal as journal_mod
    now = time.time() if now is None else now
    return journal_mod.availability(journal.stats(JOB, now - days * DAY, now, subject=subject))


def pct(ratio: float | None) -> str:
    if ratio is None:
        return "—"
    text = "100" if ratio >= 1 else f"{ratio * 100:.2f}".rstrip("0").rstrip(".")
    return text.replace(".", ",") + " %"


def _when(at: float, with_year: bool = False) -> str:
    import datetime as _dt
    return _dt.datetime.fromtimestamp(at).strftime("%d.%m.%Y %H:%M" if with_year else "%d.%m %H:%M")


def _span(o: dict, with_year: bool = False) -> str:
    from lanmap.monitor_page import _lasted
    lasted = _lasted(o["lasted"]) or "меньше минуты"
    if o["end"] is None:
        return f"с {_when(o['start'], with_year)} — продолжается ({lasted})"
    end = _when(o["end"], with_year)
    if end[:len(end) - 5] == _when(o["start"], with_year)[:len(end) - 5]:
        end = end[-5:]                                   # тот же день — только время
    return f"{_when(o['start'], with_year)} — {end} ({lasted})"


def outage_line(o: dict) -> str:
    """Одна строка журнала обрывов: когда, сколько, что и на каком участке. Без адресов."""
    where = SEGMENTS.get(o["segment"], "")
    return f"{_span(o)}: {OUTAGE_TITLES[o['subject']]}" + (f", участок {where}" if where else "")


def outage_log(journal, monitor=None, days: int = 7) -> dict:
    """Всё для блока «Обрывы интернета» на /monitor: обрывы, доступность, текст для провайдера, якорь."""
    status = current(monitor) if monitor is not None else None
    return {"outages": outages(journal, days), "day": availability(journal, 1), "week": availability(journal, days),
            "provider": provider_text(journal, days), "anchor": (status or {}).get("anchor")}


def provider_text(journal, days: int = 7, now: float | None = None) -> str:
    """Текст для обращения к провайдеру: обрывы интернета за роутером (без связи ПК ↔ роутер и DNS ПК),
    время и длительность, доступность. Без адресов внутренней сети, имён и MAC."""
    now = time.time() if now is None else now
    rows = [o for o in outages(journal, days, now) if o["subject"] == "internet" and o["segment"] in PROVIDER_WHY]
    rows.sort(key=lambda o: o["start"])
    av = availability(journal, days, now=now)
    head = (f"Здравствуйте! Пропадает интернет. Журнал за последние {days} дн. вела программа на моём компьютере: "
            "проверка раз в 30 секунд, связь компьютера с роутером во время обрывов была в порядке.")
    if not rows:
        return head + "\n\nОбрывов за роутером за этот период не было."
    lines = [f"- {_span(o, True)}: {PROVIDER_WHY[o['segment']]}" for o in rows]
    total = sum(o["lasted"] for o in rows)
    from lanmap.monitor_page import _lasted
    tail = f"\nВсего обрывов: {len(rows)}, суммарно {_lasted(total) or 'меньше минуты'}."
    if av["ratio"] is not None:
        tail += f" Интернет был доступен {pct(av['ratio'])} времени наблюдения."
    return head + "\n\nОбрывы:\n" + "\n".join(lines) + "\n" + tail + "\n\nПрошу проверить линию и оборудование."
