"""Точечные проверки доступности, в том числе за пределами своей подсети (правило Р1 из docs/PLAN.md).

Перебирать адреса и порты LanMap может только в локальных подсетях (сборщики среза). Всё, что выходит за них, —
только через этот модуль и только поштучно:
  icmp(ip, reason)                — ICMP-эхо, время ответа; ответ засчитывается, только если ответил сам этот адрес;
  echo(ip, reason, ttl=, df=, size=) — ICMP-эхо с опциями для инструментов (трассировка, MTU), подробный исход;
  tcp_connect(ip, port, reason)   — TCP-соединение и сразу закрытие, без единого байта данных;
  udp_exchange(ip, port, payload, reason) — одна датаграмма DNS (53) или SNTP (123) и один ответ от того же адреса;
  web_get(ip, port, host, "tool")  — только инструменты: TCP → TLS с SNI → один GET, читаются только заголовки (80, 443);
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
import ssl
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


# --- ICMP с опциями (сетевые инструменты) -----------------------------------------------------

ICMP_STATUS = {             # IP_STATUS из ipexport.h → коротко
    0: "ok",                # IP_SUCCESS
    11002: "unreachable",   # IP_DEST_NET_UNREACHABLE
    11003: "unreachable",   # IP_DEST_HOST_UNREACHABLE
    11004: "unreachable",   # IP_DEST_PROT_UNREACHABLE
    11005: "unreachable",   # IP_DEST_PORT_UNREACHABLE
    11009: "too_big",       # IP_PACKET_TOO_BIG — нужен меньший пакет (флаг DF)
    11010: "timeout",       # IP_REQ_TIMED_OUT
    11013: "ttl_expired",   # IP_TTL_EXPIRED_TRANSIT — ответил промежуточный узел (трассировка)
    11014: "ttl_expired",   # IP_TTL_EXPIRED_REASSEM
    11018: "unreachable",   # IP_BAD_DESTINATION
}
DF_FLAG = 0x02              # IP_FLAG_DF в IP_OPTION_INFORMATION.Flags
MAX_PAYLOAD = 1472          # 1500 − 20 (IP) − 8 (ICMP)


class _IpOptions(ctypes.Structure):  # IP_OPTION_INFORMATION
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class _EchoReply(ctypes.Structure):  # ICMP_ECHO_REPLY
    _fields_ = [("Address", ctypes.c_ulong), ("Status", ctypes.c_ulong), ("RoundTripTime", ctypes.c_ulong),
                ("DataSize", ctypes.c_ushort), ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p),
                ("Options", _IpOptions)]


_ICMP_LIB = None


def _icmp_lib():
    global _ICMP_LIB
    if _ICMP_LIB is None:
        lib = ctypes.WinDLL("iphlpapi", use_last_error=True)  # своя копия: общий windll не трогаем
        v = ctypes.c_void_p
        lib.IcmpCreateFile.restype = v
        lib.IcmpCloseHandle.argtypes = [v]
        lib.IcmpSendEcho2.restype = ctypes.c_ulong
        lib.IcmpSendEcho2.argtypes = [v, v, v, v, ctypes.c_ulong, v, ctypes.c_ushort, v, v, ctypes.c_ulong,
                                      ctypes.c_ulong]
        _ICMP_LIB = lib
    return _ICMP_LIB


def _echo2(ip: str, timeout_ms: int, ttl: int | None, df: bool, size: int) -> dict:
    """Одно эхо через IcmpSendEcho2 с опциями: {"status", "code", "rtt_ms", "from"}. Без сторожа — только из echo()."""
    lib = _icmp_lib()
    handle = lib.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return {"status": "error", "code": None, "rtt_ms": None, "from": None}
    try:
        payload = (b"lanmap" * (size // 6 + 1))[:size]
        opts = _IpOptions(Ttl=ttl or 128, Tos=0, Flags=DF_FLAG if df else 0, OptionsSize=0, OptionsData=None)
        reply_size = ctypes.sizeof(_EchoReply) + max(size, 8) + 8 + 64
        buf = ctypes.create_string_buffer(reply_size)
        dest = int.from_bytes(socket.inet_aton(ip), "little")
        data = ctypes.create_string_buffer(payload, max(size, 1))
        got = lib.IcmpSendEcho2(handle, None, None, None, dest, data, size, ctypes.byref(opts), buf, reply_size,
                                timeout_ms)
        if not got:
            code = ctypes.get_last_error()
            return {"status": ICMP_STATUS.get(code, "timeout" if code == 11010 else "error"), "code": code,
                    "rtt_ms": None, "from": None}
        reply = _EchoReply.from_buffer(buf)
        code = int(reply.Status)
        frm = socket.inet_ntoa(int(reply.Address).to_bytes(4, "little"))
        status = ICMP_STATUS.get(code, "error")
        if status == "ok" and frm != ip:
            status = "other"  # ответил не тот адрес — это не ответ цели
        return {"status": status, "code": code, "rtt_ms": int(reply.RoundTripTime), "from": frm}
    finally:
        lib.IcmpCloseHandle(handle)


def echo(ip: str, reason: str, timeout_ms: int = 1000, *, ttl: int | None = None, df: bool = False, size: int = 32,
         guard: Guard | None = None, send=None) -> dict:
    """ICMP-эхо с опциями для сетевых инструментов: TTL (трассировка), флаг DF и размер (MTU). Только IPv4.

    → {"status", "code", "rtt_ms", "from"}. status: ok — ответила сама цель; ttl_expired — ответил промежуточный
    узел (адрес в "from"); too_big — пакет больше пропускной способности пути с DF; unreachable — «узел или сеть
    недоступны» (от кого — в "from"); timeout — тишина; other — эхо от другого адреса; error — не смогли отправить.
    Ответы промежуточных узлов — не наши проверки: пакет адресован только цели, сторож пропускает её одну."""
    guard = guard or GUARD
    if parse_target(ip).version != 4:
        raise Denied("ICMP пока только для IPv4")
    if not 100 <= timeout_ms <= 5000:
        raise Denied("Тайм-аут ICMP — от 100 до 5000 мс")
    if ttl is not None and (isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 64):
        raise Denied("TTL — от 1 до 64")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_PAYLOAD:
        raise Denied(f"Размер пакета — от 0 до {MAX_PAYLOAD} байт")
    key = guard.admit(ip, reason)
    return (send or _echo2)(key, timeout_ms, ttl, bool(df), size)


# --- UDP: один запрос — один ответ (DNS, SNTP) ------------------------------------------------

UDP_PORTS = {53: "DNS", 123: "SNTP"}   # другие порты — отказ: это не сканер
UDP_MAX_PAYLOAD = 512


def udp_exchange(ip: str, port: int, payload: bytes, reason: str, timeout: float = 2.0, *,
                 guard: Guard | None = None, sock_factory=socket.socket, accept=None) -> bytes | None:
    """Одна датаграмма на адрес и один ответ от того же адреса и порта: DNS-запрос или SNTP.

    accept(data) → bool — свой ли это ответ (номер запроса DNS); чужие датаграммы пропускаются до тайм-аута.
    Ответа нет — None. Только порты из UDP_PORTS и запрос не длиннее UDP_MAX_PAYLOAD."""
    guard = guard or GUARD
    parse_port(port)
    if port not in UDP_PORTS:
        raise Denied("UDP — только DNS (53) и время (123)")
    if not isinstance(payload, (bytes, bytearray)) or not 1 <= len(payload) <= UDP_MAX_PAYLOAD:
        raise Denied(f"UDP-запрос — от 1 до {UDP_MAX_PAYLOAD} байт")
    if not 0.1 <= timeout <= 10:
        raise Denied("Тайм-аут UDP — от 0,1 до 10 с")
    key = guard.admit(ip, reason, port=port)
    family = socket.AF_INET6 if ":" in key else socket.AF_INET
    sock = sock_factory(family, socket.SOCK_DGRAM)
    deadline = time.monotonic() + timeout
    try:
        sock.settimeout(timeout)
        sock.sendto(bytes(payload), (key, port))
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            sock.settimeout(left)
            try:
                data, addr = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                return None
            except ConnectionResetError:  # Windows: ICMP «порт недоступен» приходит сбросом
                return None
            if str(ipaddress.ip_address(addr[0].split("%")[0])) == key and addr[1] == port and \
                    (accept is None or accept(data)):
                return data
    finally:
        sock.close()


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


# --- Веб: один запрос к сайту (T4, «почему не открывается сайт») -----------------------------

WEB_PORTS = {80: False, 443: True}   # порт → TLS; других портов нет: это не сканер
WEB_MAX_HEAD = 16384                 # читаем только строку статуса и заголовки, тело не нужно
WEB_MAX_PATH = 512
USER_AGENT = "LanMap (site check)"   # браузер не подделываем
_WEB_PATH = re.compile(r"/[!-~]*")   # печатный ASCII без пробелов и переводов строк


def _tls_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _tls_wrap(sock, server_hostname: str, verify: bool):
    return _tls_context(verify).wrap_socket(sock, server_hostname=server_hostname)


def _chain(conn) -> list[bytes] | None:
    """Цепочка, которую прислал сервер (DER), — для проверки средствами Windows (nettools/wincert.py)."""
    try:
        return [bytes(c) for c in conn.get_unverified_chain() or []] or None
    except (AttributeError, ssl.SSLError, ValueError, TypeError):
        der = conn.getpeercert(binary_form=True)
        return [der] if der else None


def _web_why(exc: BaseException) -> str:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "reset"
    if isinstance(exc, ssl.SSLEOFError):
        return "reset"                       # сервер (или кто-то по пути) молча закрыл соединение
    return "error"


def parse_head(data: bytes) -> dict | None:
    """Строка статуса и заголовки HTTP → {"status", "reason", "headers": {имя: значение}}; не HTTP — None."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
    lines = head.split("\r\n")
    m = re.fullmatch(r"HTTP/\d(?:\.\d)? (\d{3})(?: (.*))?", lines[0].strip())
    if not m:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip():
            headers.setdefault(name.strip().lower(), value.strip()[:512])
    return {"status": int(m.group(1)), "reason": (m.group(2) or "").strip()[:100], "headers": headers}


def web_get(ip: str, port: int, host: str, reason: str, path: str = "/", timeout: float = 5.0, *,
            verify: bool = True, guard: Guard | None = None, sock_factory=socket.socket, tls_wrap=None) -> dict:
    """Один запрос к сайту так, как это делает браузер, но без тела: TCP → TLS с именем сайта (SNI, только порт 443)
    → «GET путь», читаются только строка статуса и заголовки, соединение закрывается.

    Только для сетевых инструментов (reason "tool", сторож Р1 на адрес) и только порты 80 и 443. Запрос фиксированный:
    Host, User-Agent LanMap, Accept, Connection: close — ни кук, ни данных о сети.
    verify=False — без проверки сертификата (узнать, что за сертификат, когда проверка не прошла).

    → {"stage": на каком шаге закончилось (tcp / tls / http / done), "ok", "why" (refused / timeout / unreachable /
       reset / cert / handshake / garbage / error), "tcp_ms",
       "tls": {"version", "verified", "error", "code", "cert" (getpeercert), "der" и "chain" (без проверки)} или None,
       "http": {"status", "reason", "location", "server", "ms"} или None}"""
    guard = guard or GUARD
    if reason != "tool":
        raise Denied("Запрос к сайту — только сетевой инструмент по команде владельца")
    if port not in WEB_PORTS:
        raise Denied("Запрос к сайту — только порты 80 и 443")
    if not (valid_hostname(host) or host == ip):
        raise Denied("Имя сайта записано неверно")
    if not isinstance(path, str) or len(path) > WEB_MAX_PATH or not _WEB_PATH.fullmatch(path):
        raise Denied("Путь на сайте — с «/», без пробелов, не длиннее 512 знаков")
    if not 0.5 <= timeout <= 15:
        raise Denied("Тайм-аут — от 0,5 до 15 с")
    key = guard.admit(ip, reason, port=port)
    family = socket.AF_INET6 if ":" in key else socket.AF_INET
    use_tls = WEB_PORTS[port]
    out: dict = {"stage": "tcp", "ok": False, "why": None, "tcp_ms": None, "tls": None, "http": None}
    sock = sock_factory(family, socket.SOCK_STREAM)
    conn = sock
    started = time.perf_counter()
    try:
        sock.settimeout(timeout)
        try:
            sock.connect((key, port))
        except ConnectionRefusedError:
            out["why"] = "refused"
            return out
        except (socket.timeout, TimeoutError):
            out["why"] = "timeout"
            return out
        except OSError as exc:
            unreachable = getattr(exc, "winerror", None) in (10051, 10065) or exc.errno in (101, 113)
            out["why"] = "unreachable" if unreachable else "error"
            return out
        out["tcp_ms"] = round((time.perf_counter() - started) * 1000, 1)
        if use_tls:
            out["stage"] = "tls"
            tls_started = time.perf_counter()
            try:
                conn = (tls_wrap or _tls_wrap)(sock, host, verify)
            except ssl.SSLCertVerificationError as exc:
                out["why"] = "cert"
                out["tls"] = {"verified": False, "code": getattr(exc, "verify_code", None),
                              "error": str(getattr(exc, "verify_message", "") or exc)[:200]}
                return out
            except ssl.SSLError as exc:
                why = _web_why(exc)
                out["why"] = "handshake" if why == "error" else why
                out["tls"] = {"verified": None, "error": (getattr(exc, "reason", None) or str(exc))[:200]}
                return out
            except OSError as exc:
                out["why"] = _web_why(exc)
                return out
            out["tls"] = {"version": conn.version(), "verified": verify, "error": None,
                          "ms": round((time.perf_counter() - tls_started) * 1000, 1),
                          "cert": conn.getpeercert() if verify else None,
                          "der": None if verify else conn.getpeercert(binary_form=True),
                          "chain": None if verify else _chain(conn)}
        out["stage"] = "http"
        http_started = time.perf_counter()
        request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
                   "Connection: close\r\n\r\n").encode("ascii")
        data = b""
        try:
            conn.sendall(request)
            while b"\r\n\r\n" not in data and len(data) < WEB_MAX_HEAD:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        except (OSError, ssl.SSLError) as exc:
            if not data:
                out["why"] = _web_why(exc)
                return out
        head = parse_head(data) if data else None
        if head is None:
            out["why"] = "garbage" if data else "reset"
            return out
        h = head["headers"]
        out["http"] = {"status": head["status"], "reason": head["reason"], "location": h.get("location"),
                       "server": h.get("server"), "ms": round((time.perf_counter() - http_started) * 1000, 1)}
        out.update(stage="done", ok=True)
        return out
    finally:
        try:
            conn.close()
        finally:
            if conn is not sock:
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


def reverse(ip: str, timeout: float = 2.0, lookup=socket.gethostbyaddr) -> str | None:
    """Имя по адресу (обратный DNS) через системный резолвер, с тайм-аутом; нет имени — None.
    Пакет уходит DNS-серверу этого ПК, а не самому адресу — сторож здесь не нужен (как у resolve)."""
    key = str(parse_target(ip))
    box: dict = {}

    def work():
        try:
            box["name"] = lookup(key)[0]
        except (OSError, UnicodeError):
            box["name"] = None

    worker = threading.Thread(target=work, name="lanmap-reverse", daemon=True)
    worker.start()
    worker.join(timeout)
    name = box.get("name")
    return name if isinstance(name, str) and valid_hostname(name.rstrip(".")) else None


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
