"""«Кто ходит в сеть» (conns) и «Какие порты слушает ПК» (listen). Только чтение таблиц Windows, пакеты не шлёт.

Таблицы — GetExtendedTcpTable / GetExtendedUdpTable (IPv4 и IPv6, с номером процесса). Чтение системы — read_tables
(ctypes, api подменяется), разбор — parse_* (чистые функции над байтами), имя программы — process_name.
Один модуль на два инструмента; какой запущен, видно по opts["tool"]."""
from __future__ import annotations

import ctypes
import ipaddress
import socket
import struct
from collections import Counter

from lanmap import nettools
from lanmap.collectors import vpn_local as _vl
from lanmap.nettools import pcfmt
from lanmap.util import UserError

AF_INET, AF_INET6 = 2, 23
TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID = 5, 1
STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2",
          8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
LISTEN, TIME_WAIT, DELETE_TCB = 2, 11, 12
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
RISKY = {445: "общие папки", 139: "общие папки (старый NetBIOS)", 3389: "удалённый рабочий стол",
         5985: "удалённое управление PowerShell"}
PORT_NAMES = {20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "почта (SMTP)", 53: "DNS", 67: "DHCP-сервер",
              68: "DHCP", 80: "HTTP", 110: "почта (POP3)", 123: "время (NTP)", 135: "RPC Windows", 137: "NetBIOS",
              138: "NetBIOS", 139: "NetBIOS (старые общие папки)", 143: "почта (IMAP)", 161: "SNMP",
              389: "LDAP", 443: "HTTPS", 445: "общие папки (SMB)", 500: "VPN (IKE)", 548: "AFP", 631: "печать (IPP)",
              1900: "UPnP/SSDP", 3389: "удалённый стол (RDP)", 3702: "WS-Discovery", 5040: "Windows (CDP)",
              5353: "mDNS", 5355: "LLMNR", 5357: "WSD", 5985: "WinRM", 5986: "WinRM (HTTPS)", 8080: "HTTP-альт.",
              8443: "HTTPS-альт.", 9100: "печать (RAW)"}


# --- чтение системы ---------------------------------------------------------------------------

def _table(call, family: int, cls: int) -> bytes:
    size, buf, err = ctypes.c_uint32(0), None, 0
    for _ in range(6):                      # таблица может вырасти между вызовами
        err = call(buf, ctypes.byref(size), 0, family, cls, 0)
        if err != _vl.ERROR_BUFFER_OVERFLOW and err != 122:     # 122 — ERROR_INSUFFICIENT_BUFFER
            break
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_uint32(len(buf))
    if err or buf is None:
        raise OSError(f"код {err}")
    return buf.raw[:size.value]


def read_tables(api=None) -> dict:
    """Сырые таблицы: {"tcp4", "tcp6", "udp4", "udp6"} — байты как отдала Windows."""
    lib = _vl._lib(api, "iphlpapi")
    try:
        return {"tcp4": _table(lib.GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL),
                "tcp6": _table(lib.GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL),
                "udp4": _table(lib.GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID),
                "udp6": _table(lib.GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID)}
    except OSError as exc:
        raise OSError(f"таблицы соединений: {exc}") from None


def _port(raw: int) -> int:
    return socket.ntohs(raw & 0xFFFF)


def _rows(buf: bytes, size: int):
    if len(buf) < 4:
        return
    (count,) = struct.unpack_from("<I", buf, 0)
    for i in range(min(count, (len(buf) - 4) // size)):
        yield 4 + i * size


def parse_tcp4(buf: bytes) -> list[dict]:
    out = []
    for off in _rows(buf, 24):
        state, la, lp, ra, rp, pid = struct.unpack_from("<6I", buf, off)
        out.append({"state": state, "local_ip": str(ipaddress.IPv4Address(la.to_bytes(4, "little"))),
                    "local_port": _port(lp), "remote_ip": str(ipaddress.IPv4Address(ra.to_bytes(4, "little"))),
                    "remote_port": _port(rp), "pid": pid})
    return out


def parse_tcp6(buf: bytes) -> list[dict]:
    out = []
    for off in _rows(buf, 56):
        la = buf[off:off + 16]
        _, lp = struct.unpack_from("<2I", buf, off + 16)
        ra = buf[off + 24:off + 40]
        _, rp, state, pid = struct.unpack_from("<4I", buf, off + 40)
        out.append({"state": state, "local_ip": str(ipaddress.IPv6Address(la)), "local_port": _port(lp),
                    "remote_ip": str(ipaddress.IPv6Address(ra)), "remote_port": _port(rp), "pid": pid})
    return out


def parse_udp4(buf: bytes) -> list[dict]:
    out = []
    for off in _rows(buf, 12):
        la, lp, pid = struct.unpack_from("<3I", buf, off)
        out.append({"local_ip": str(ipaddress.IPv4Address(la.to_bytes(4, "little"))), "local_port": _port(lp),
                    "pid": pid})
    return out


def parse_udp6(buf: bytes) -> list[dict]:
    out = []
    for off in _rows(buf, 28):
        la = buf[off:off + 16]
        _, lp, pid = struct.unpack_from("<3I", buf, off + 16)
        out.append({"local_ip": str(ipaddress.IPv6Address(la)), "local_port": _port(lp), "pid": pid})
    return out


_K32 = None


def _kernel32(api=None):
    global _K32
    if api is not None:
        return api.kernel32
    if _K32 is None:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        v = ctypes.c_void_p
        k.OpenProcess.restype = v
        k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k.QueryFullProcessImageNameW.argtypes = [v, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        k.CloseHandle.argtypes = [v]
        _K32 = k
    return _K32


def process_name(pid: int, api=None) -> str:
    """Имя файла программы по номеру процесса; нет доступа — «pid N»."""
    if pid == 0:
        return "System Idle"
    if pid == 4:
        return "System"
    try:
        k = _kernel32(api)
        handle = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        if not handle:
            return f"pid {pid}"
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.c_uint32(len(buf))
            if k.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)) and buf.value:
                return buf.value.replace("/", "\\").rsplit("\\", 1)[-1]
        finally:
            k.CloseHandle(handle)
    except (OSError, AttributeError):
        pass
    return f"pid {pid}"


def collect(api=None, namer=None) -> dict:
    """{"tcp": [...], "udp": [...]}: записи таблиц, у каждой "program". namer(pid) → имя (для тестов)."""
    tables = read_tables(api)
    tcp = parse_tcp4(tables["tcp4"]) + parse_tcp6(tables["tcp6"])
    udp = parse_udp4(tables["udp4"]) + parse_udp6(tables["udp6"])
    names: dict[int, str] = {}
    namer = namer or (lambda pid: process_name(pid, api))
    for e in tcp + udp:
        if e["pid"] not in names:
            names[e["pid"]] = namer(e["pid"])
        e["program"] = names[e["pid"]]
    return {"tcp": tcp, "udp": udp}


# --- conns -------------------------------------------------------------------------------------

def connections(data: dict, internet_only: bool = False) -> list[dict]:
    """TCP-соединения не в LISTEN, не на петлю и не «висящие» (TIME_WAIT)."""
    out = []
    for e in data["tcp"]:
        if e["state"] in (LISTEN, TIME_WAIT, DELETE_TCB):
            continue
        if pcfmt.is_loopback(e["local_ip"]) or pcfmt.is_loopback(e["remote_ip"]) or pcfmt.is_unspecified(e["remote_ip"]):
            continue
        internet = not pcfmt.is_service(e["remote_ip"])
        if internet_only and not internet:
            continue
        out.append({"program": e["program"], "pid": e["pid"], "local_port": e["local_port"], "remote": e["remote_ip"],
                    "remote_port": e["remote_port"], "state": STATES.get(e["state"], str(e["state"])),
                    "scope": "интернет" if internet else "локальная сеть"})
    out.sort(key=lambda r: (r["program"].lower(), r["remote"], r["remote_port"]))
    return out


def run_conns(target, opts, ctx, data: dict | None = None) -> dict:
    internet_only = nettools.flag(opts, "internet")
    rows = connections(data if data is not None else _collect(), internet_only)
    per_program = Counter(r["program"] for r in rows)
    net = sum(1 for r in rows if r["scope"] == "интернет")
    summary = {"connections": len(rows), "programs": len(per_program), "internet": net,
               "top": [{"program": p, "connections": n} for p, n in per_program.most_common(10)]}
    if not rows:
        verdict = "В интернет никто не ходит" if internet_only else "Активных соединений нет"
    else:
        verdict = (f"{pcfmt.count(len(rows), 'соединение', 'соединения', 'соединений')} у "
                   f"{pcfmt.count(len(per_program), 'программы', 'программ', 'программ')}, в интернет — {net}")
    return nettools.result("conns", target, "ok", verdict, summary=summary, rows=rows, ctx=ctx)


# --- listen ------------------------------------------------------------------------------------

def network_profile(runner=None) -> list[dict] | None:
    """Профили подключённых сетей [{"name", "category": "общедоступная"/"частная"/"доменная"}]; не вышло — None."""
    import json
    try:
        if runner is None:
            from lanmap import netinfo
            runner = netinfo.run_powershell
        raw = runner("Get-NetConnectionProfile | Select-Object InterfaceAlias,NetworkCategory | ConvertTo-Json")
        data = json.loads(raw) if raw else []
    except Exception:  # noqa: BLE001 — PowerShell может упасть по-разному, это не повод ронять инструмент
        return None
    data = data if isinstance(data, list) else [data]
    names = {0: "общедоступная", 1: "частная", 2: "доменная", "public": "общедоступная", "private": "частная",
             "domainauthenticated": "доменная"}
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        cat = item.get("NetworkCategory")
        cat = cat.lower() if isinstance(cat, str) else cat
        out.append({"name": item.get("InterfaceAlias"), "category": names.get(cat, "неизвестная")})
    return out


def listeners(data: dict) -> list[dict]:
    """TCP LISTEN и UDP, кроме привязанных только к петле. Один порт на v4 и v6 — одной строкой."""
    seen: dict[tuple, dict] = {}
    entries = [("TCP", e) for e in data["tcp"] if e["state"] == LISTEN] + [("UDP", e) for e in data["udp"]]
    for proto, e in entries:
        ip = e["local_ip"]
        if pcfmt.is_loopback(ip):
            continue
        any_addr = pcfmt.is_unspecified(ip)
        bind = "все адреса" if any_addr else ip
        key = (proto, e["local_port"], e["pid"], bind)
        if key not in seen:
            seen[key] = {"program": e["program"], "pid": e["pid"], "proto": proto, "port": e["local_port"],
                         "bind": bind, "name": PORT_NAMES.get(e["local_port"])}
    return sorted(seen.values(), key=lambda r: (r["proto"], r["port"], r["program"].lower()))


def run_listen(target, opts, ctx, data: dict | None = None, profile=None) -> dict:
    rows = listeners(data if data is not None else _collect())
    profile = network_profile() if profile is None else profile
    public = [p for p in (profile or []) if p["category"] == "общедоступная"]
    open_risky = sorted({r["port"] for r in rows if r["proto"] == "TCP" and r["port"] in RISKY})
    ports = {(r["proto"], r["port"]) for r in rows}
    summary = {"ports": len(ports), "profile": None if profile is None else
               sorted({p["category"] for p in profile}), "risky": open_risky,
               "tcp": sum(1 for p in ports if p[0] == "TCP"), "udp": sum(1 for p in ports if p[0] == "UDP")}
    if public and open_risky:
        what = ", ".join(f"{p} ({RISKY[p]})" for p in open_risky)
        verdict = f"Сеть отмечена как общедоступная, а ПК открывает {what}"
        return nettools.result("listen", target, "warn", verdict, summary=summary, rows=rows, ctx=ctx)
    verdict = f"ПК слушает {pcfmt.count(len(ports), 'порт', 'порта', 'портов')} для сети"
    return nettools.result("listen", target, "ok", verdict, summary=summary, rows=rows, ctx=ctx)


# --- общее -------------------------------------------------------------------------------------

def _collect() -> dict:
    try:
        return collect()
    except (OSError, AttributeError) as exc:
        raise UserError(f"Не удалось прочитать таблицы соединений: {exc}") from None


def run(target, opts, ctx) -> dict:
    tool = (opts or {}).get("tool")
    if tool == "conns":
        return run_conns(target, opts, ctx)
    if tool == "listen":
        return run_listen(target, opts, ctx)
    raise UserError("sockets: нужен инструмент conns или listen")


def text(res: dict) -> list[str]:
    rows = res.get("rows") or []
    s = res.get("summary") or {}
    lines = []
    if res["tool"] == "conns":
        for t in s.get("top") or []:
            lines.append(f"  {t['program']}: {t['connections']}")
        lines.append("")
        for r in rows[:60]:
            lines.append(f"  {r['program']:<28} {r['remote']}:{r['remote_port']}  {r['state']}  {r['scope']}")
        if len(rows) > 60:
            lines.append(f"  …и ещё {len(rows) - 60} (все — в --json)")
        return lines
    if s.get("profile") is None:
        lines.append("  Профиль сети: не удалось узнать")
    else:
        lines.append("  Профиль сети: " + (", ".join(s["profile"]) or "нет подключённых сетей"))
    for r in rows[:80]:
        what = f" — {r['name']}" if r.get("name") else ""
        lines.append(f"  {r['proto']} {r['port']:<5} {r['bind']:<14} {r['program']}{what}")
    if len(rows) > 80:
        lines.append(f"  …и ещё {len(rows) - 80} (все — в --json)")
    return lines
