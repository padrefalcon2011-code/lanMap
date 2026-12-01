"""Точечные проверки доступности, в том числе за пределами своей подсети (правило Р1 из docs/PLAN.md).

Перебирать адреса и порты LanMap может только в локальных подсетях (сборщики среза). Всё, что выходит за них, —
только через этот модуль и только поштучно:
  icmp(ip, reason)                — ICMP-эхо, время ответа; ответ засчитывается, только если ответил сам этот адрес;
  tcp_connect(ip, port, reason)   — TCP-соединение и сразу закрытие, без единого байта данных;
  resolve(name)                   — имя → адреса через системный резолвер, с тайм-аутом;
  route(ip)                       — куда Windows отправит пакет: интерфейс, «через шлюз» или «напрямую» (пакетов нет).

Сторож GUARD.admit (а для показа — allowed) пропускает пакет, только если:
  - цель — ровно один IP (не имя, не диапазон, не список), не групповой, не широковещательный, не служебный;
  - порт — одно число 1–65535;
  - причина из REASONS: owner — адрес указал владелец; config — из настроек его VPN или роутера; anchor — якорь
    интернета из настроек; tool — сетевой инструмент по явной команде владельца;
  - частота: не чаще раза в GAP (10 с) на адрес, у tool — раз в TOOL_GAP (1 с); быстрые перепроверки при сбое
    (retry=True) — не больше FAST_RETRIES подряд и не чаще RETRY_GAP.
Длительность инструмента (не дольше 10 минут, кнопка «Стоп») держит сам инструмент (этап 9).
Список адресов, которые проверялись, — GUARD.targets(): его показывает интерфейс.
Только IPv4 для icmp и route; tcp_connect умеет и IPv6.
"""
from __future__ import annotations

import ctypes
import ipaddress
import re
import socket
import threading
import time

from lanmap.util import UserError

REASONS = {
    "owner": "адрес указал владелец",
    "config": "адрес из настроек VPN или роутера",
    "anchor": "якорь интернета из настроек",
    "tool": "сетевой инструмент по команде владельца",
}
GAP = 10.0          # секунд между проверками одного адреса
TOOL_GAP = 1.0      # у сетевых инструментов — раз в секунду
RETRY_GAP = 1.0     # быстрые перепроверки при сбое — не чаще раза в секунду…
FAST_RETRIES = 3    # …и не больше трёх подряд
FORGET_AFTER = 3600.0  # адрес, который час не проверяли, забывается
_HOSTNAME = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?")
_BLOCKED_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",          # «этот хост»
    "127.0.0.0/8",        # сам компьютер
    "169.254.0.0/16",     # локальные автоадреса
    "224.0.0.0/4",        # групповые
    "240.0.0.0/4",        # зарезервированные и 255.255.255.255
)]


class Denied(UserError):
    """Сторож Р1 не пропустил проверку. Текст — понятный человеку."""


def parse_target(target) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Ровно один IP-адрес из строки. Имя, диапазон, сеть, список — отказ (имя сначала разрешают resolve)."""
    if not isinstance(target, str):
        raise Denied("Нужен один IP-адрес")
    text = target.strip()
    if not text or any(c in text for c in "/,; *") or text.count("-"):
        raise Denied("Нужен один IP-адрес, без диапазонов и списков")
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        raise Denied("Нужен IP-адрес; имя сначала разреши в адрес") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in n for n in _BLOCKED_V4):
            raise Denied("Этот адрес нельзя проверять: групповой, широковещательный или служебный")
    elif ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise Denied("Этот адрес нельзя проверять: групповой или служебный")
    return ip


def parse_port(port) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise Denied("Порт — одно число от 1 до 65535")
    return port


class Guard:
    """Сторож Р1: какие адреса, по какой причине и как часто можно проверять. Потокобезопасен."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.Lock()
        self.last: dict[str, dict] = {}     # адрес → {at, reason, retries, wall}
        self.local_nets: list = []

    def set_local_networks(self, networks) -> None:
        """Подсети этого компьютера: их адрес сети и широковещательный адрес — тоже отказ."""
        nets = []
        for n in networks or []:
            try:
                nets.append(ipaddress.ip_network(str(n), strict=False))
            except ValueError:
                continue
        with self.lock:
            self.local_nets = nets

    def _check(self, target, reason, port, retry) -> tuple[str, str | None]:
        """(адрес, None) — можно; (адрес, почему нельзя). Ничего не записывает."""
        if reason not in REASONS:
            raise Denied("Неизвестная причина проверки")
        ip = parse_target(target)
        if port is not None:
            parse_port(port)
        for net in self.local_nets:
            if ip.version == net.version and net.prefixlen < net.max_prefixlen - 1 and \
                    ip in (net.network_address, net.broadcast_address):
                raise Denied("Это адрес сети или широковещательный адрес локальной подсети")
        key = str(ip)
        seen = self.last.get(key)
        if not seen:
            return key, None
        since = self.clock() - seen["at"]
        if retry:
            if seen["retries"] >= FAST_RETRIES:
                return key, f"Быстрых перепроверок уже {FAST_RETRIES} подряд — жди обычной проверки"
            if since < RETRY_GAP:
                return key, "Перепроверка — не чаще раза в секунду"
            return key, None
        gap = TOOL_GAP if reason == "tool" else GAP
        if since < gap:
            return key, f"Адрес проверялся {since:.0f} с назад; не чаще раза в {gap:.0f} с"
        return key, None

    def allowed(self, target, reason: str, port: int | None = None, retry: bool = False) -> bool:
        """Можно ли сейчас проверить адрес. Только спрашивает: время не записывается."""
        try:
            with self.lock:
                return self._check(target, reason, port, retry)[1] is None
        except Denied:
            return False

    def admit(self, target, reason: str, port: int | None = None, retry: bool = False) -> str:
        """Пропустить одну проверку: адрес строкой или Denied. Время и серия перепроверок записываются."""
        with self.lock:
            key, why = self._check(target, reason, port, retry)
            if why:
                raise Denied(why)
            now = self.clock()
            prev = self.last.get(key)
            retries = (prev["retries"] + 1) if (retry and prev) else 0
            self.last[key] = {"at": now, "reason": reason, "retries": retries, "wall": time.time()}
            for k in [k for k, v in self.last.items() if now - v["at"] > FORGET_AFTER]:
                del self.last[k]
            return key

    def targets(self) -> list[dict]:
        """Какие адреса проверялись за последний час: для списка «что LanMap проверяет снаружи»."""
        with self.lock:
            return sorted(({"ip": k, "reason": v["reason"], "at": v["wall"]} for k, v in self.last.items()),
                          key=lambda r: -r["at"])

    def reset(self) -> None:
        with self.lock:
            self.last.clear()


GUARD = Guard()


def allowed(target, reason: str, port: int | None = None, retry: bool = False) -> bool:
    """Сторож Р1 (см. Guard.allowed)."""
    return GUARD.allowed(target, reason, port, retry)


# --- ICMP ------------------------------------------------------------------------------------

def icmp(ip: str, reason: str, timeout_ms: int = 1000, *, retry: bool = False, guard: Guard | None = None,
         echo=None) -> int | None:
    """ICMP-эхо: время ответа в мс или None (нет ответа, или ответил не этот адрес). Только IPv4."""
    from lanmap.collectors import live
    guard = guard or GUARD
    if parse_target(ip).version != 4:
        raise Denied("ICMP пока только для IPv4")
    if not 100 <= timeout_ms <= 5000:
        raise Denied("Тайм-аут ICMP — от 100 до 5000 мс")
    key = guard.admit(ip, reason, retry=retry)
    return (echo or live.icmp_rtt)(key, timeout_ms)


# --- TCP -------------------------------------------------------------------------------------

def tcp_connect(ip: str, port: int, reason: str, timeout: float = 3.0, *, retry: bool = False,
                guard: Guard | None = None, sock_factory=socket.socket) -> dict:
    """Принимает ли адрес соединения на порту: {"ok", "rtt_ms", "why"}. Соединение сразу закрывается,
    данные не отправляются. why: refused — порт закрыт (ответ RST), timeout — тишина, unreachable — нет пути."""
    guard = guard or GUARD
    if not 0.1 <= timeout <= 10:
        raise Denied("Тайм-аут TCP — от 0,1 до 10 с")
    key = guard.admit(ip, reason, port=port, retry=retry)
    family = socket.AF_INET6 if ":" in key else socket.AF_INET
    sock = sock_factory(family, socket.SOCK_STREAM)
    started = time.perf_counter()
    try:
        sock.settimeout(timeout)
        sock.connect((key, port))
        return {"ok": True, "rtt_ms": round((time.perf_counter() - started) * 1000, 1), "why": None}
    except ConnectionRefusedError:
        return {"ok": False, "rtt_ms": round((time.perf_counter() - started) * 1000, 1), "why": "refused"}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "rtt_ms": None, "why": "timeout"}
    except OSError as exc:
        unreachable = getattr(exc, "winerror", None) in (10051, 10065) or exc.errno in (101, 113)
        return {"ok": False, "rtt_ms": None, "why": "unreachable" if unreachable else "error"}
    finally:
        sock.close()


# --- Имена -----------------------------------------------------------------------------------

def valid_hostname(name) -> bool:
    return isinstance(name, str) and bool(_HOSTNAME.fullmatch(name)) and not name.replace(".", "").isdigit()


def resolve(name: str, timeout: float = 3.0, resolver=socket.getaddrinfo) -> list[str]:
    """Имя → адреса (сначала IPv4) через системный резолвер. IP-адрес возвращается как есть.
    Тайм-аут — UserError «имя не разрешилось за N с»; имени нет — UserError «имя не найдено»."""
    if isinstance(name, str):
        try:
            return [str(parse_target(name))]
        except Denied:
            pass
    if not valid_hostname(name):
        raise UserError("Нужно имя узла (буквы, цифры, точки, дефисы) или IP-адрес")
    box: dict = {}

    def work():
        try:
            box["result"] = resolver(name, None, 0, socket.SOCK_STREAM)
        except OSError as exc:
            box["error"] = exc

    worker = threading.Thread(target=work, name="lanmap-resolve", daemon=True)  # getaddrinfo не прервать
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise UserError(f"Имя не разрешилось за {timeout:g} с")
    if "error" in box:
        raise UserError("Имя не найдено")
    out: list[str] = []
    for family, *_rest, sockaddr in box.get("result") or []:
        addr = sockaddr[0].split("%")[0]
        if family in (socket.AF_INET, socket.AF_INET6) and addr not in out:
            out.append(addr)
    out.sort(key=lambda a: ":" in a)
    if not out:
        raise UserError("Имя не найдено")
    return out


# --- Маршрут ---------------------------------------------------------------------------------

class _SockaddrIn(ctypes.Structure):
    _fields_ = [("sin_family", ctypes.c_ushort), ("sin_port", ctypes.c_ushort),
                ("sin_addr", ctypes.c_ubyte * 4), ("sin_zero", ctypes.c_char * 8)]


class _SockaddrIn6(ctypes.Structure):
    _fields_ = [("sin6_family", ctypes.c_ushort), ("sin6_port", ctypes.c_ushort), ("sin6_flowinfo", ctypes.c_ulong),
                ("sin6_addr", ctypes.c_ubyte * 16), ("sin6_scope_id", ctypes.c_ulong)]


class _SockaddrInet(ctypes.Union):
    _fields_ = [("Ipv4", _SockaddrIn), ("Ipv6", _SockaddrIn6), ("si_family", ctypes.c_ushort)]


class _IpAddressPrefix(ctypes.Structure):
    _fields_ = [("Prefix", _SockaddrInet), ("PrefixLength", ctypes.c_ubyte)]


class _IpForwardRow2(ctypes.Structure):  # MIB_IPFORWARD_ROW2, 104 байта
    _fields_ = [("InterfaceLuid", ctypes.c_uint64), ("InterfaceIndex", ctypes.c_ulong),
                ("DestinationPrefix", _IpAddressPrefix), ("NextHop", _SockaddrInet),
                ("SitePrefixLength", ctypes.c_ubyte), ("ValidLifetime", ctypes.c_ulong),
                ("PreferredLifetime", ctypes.c_ulong), ("Metric", ctypes.c_ulong), ("Protocol", ctypes.c_int),
                ("Loopback", ctypes.c_ubyte), ("AutoconfigureAddress", ctypes.c_ubyte), ("Publish", ctypes.c_ubyte),
                ("Immortal", ctypes.c_ubyte), ("Age", ctypes.c_ulong), ("Origin", ctypes.c_int)]


def _v4(addr: _SockaddrInet) -> str | None:
    if addr.si_family != socket.AF_INET:
        return None
    return str(ipaddress.IPv4Address(bytes(addr.Ipv4.sin_addr)))


def route(ip: str, api=None) -> dict:
    """Куда Windows отправит пакет до адреса (GetBestRoute2); пакеты не отправляются. Только IPv4.
    {"if_index", "luid", "alias" (имя адаптера), "next_hop" (шлюз или None), "via_gateway", "source", "prefix"}."""
    try:
        target = ipaddress.ip_address(ip) if isinstance(ip, str) else None
    except ValueError:
        target = None
    if not isinstance(target, ipaddress.IPv4Address):
        raise UserError("Маршрут — только для IPv4-адреса")
    api = api or ctypes.windll.iphlpapi
    dest = _SockaddrInet()
    dest.Ipv4.sin_family = socket.AF_INET
    dest.Ipv4.sin_addr[:] = list(target.packed)
    row, source = _IpForwardRow2(), _SockaddrInet()
    err = api.GetBestRoute2(None, 0, None, ctypes.byref(dest), 0, ctypes.byref(row), ctypes.byref(source))
    if err:
        raise UserError(f"Маршрута до адреса нет (код {err})")
    hop = _v4(row.NextHop)
    hop = None if hop in (None, "0.0.0.0") else hop
    alias = None
    try:
        buf = ctypes.create_unicode_buffer(257)
        luid = ctypes.c_uint64(row.InterfaceLuid)
        if api.ConvertInterfaceLuidToAlias(ctypes.byref(luid), buf, len(buf)) == 0:
            alias = buf.value or None
    except (AttributeError, OSError):
        pass
    prefix = _v4(row.DestinationPrefix.Prefix)
    return {"if_index": int(row.InterfaceIndex), "luid": int(row.InterfaceLuid), "alias": alias,
            "next_hop": hop, "via_gateway": hop is not None, "source": _v4(source),
            "prefix": f"{prefix}/{row.DestinationPrefix.PrefixLength}" if prefix else None}
