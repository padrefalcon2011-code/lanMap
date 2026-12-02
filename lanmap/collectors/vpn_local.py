"""VPN на этом ПК (V2): только чтение, пакеты не шлёт.

Низкоуровневые чтения (ctypes; `api` подменяется в тестах — объект с атрибутами iphlpapi, advapi32, rasapi32):
  adapters      — GetAdaptersAddresses: адаптеры (адреса наружу не отдаются, только «есть ли»);
  counters      — GetIfEntry2: байты приёма и передачи;
  services      — EnumServicesStatusExW: службы туннелей WireGuard и AmneziaWG (видны и у выключенных);
  ras_entries / ras_connections / pbk_kinds — встроенный VPN Windows (RAS) и вид из телефонной книги;
  wg_peers      — `wg show <туннель> latest-handshakes|transfer|endpoints` (никогда dump/showconf: там приватные
                  ключи, правило Р5); ключи пиров наружу только отпечатком.
Чистая логика — classify и merge (тестируются без Windows); collect вызывает всё по очереди, сбой одного источника
не роняет остальные. Справочник описаний адаптеров — lanmap/fingerprints/vpn_adapters.json.
Не проверено на живом ПК: AmneziaWG (служба AmneziaWGTunnel$<имя>, программа awg.exe — по документации)."""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import os
import re
import subprocess
import time
from functools import lru_cache
from pathlib import Path

from lanmap.util import PACKAGE_DIR, read_json

RULES_FILE = PACKAGE_DIR / "fingerprints" / "vpn_adapters.json"
WG_TIMEOUT = 3
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# ---------- справочник ----------


@lru_cache(maxsize=1)
def load_rules() -> dict:
    data = read_json(RULES_FILE) or {}
    return {
        "adapters": [{"kind": r["kind"], "re": re.compile(r["re"], re.I)} for r in data.get("adapters", [])],
        "exclude": [re.compile(p, re.I) for p in data.get("exclude", [])],
        "maybe": re.compile(data["maybe"], re.I) if data.get("maybe") else None,
        "maybe_if_types": set(data.get("maybe_if_types", [])),
        "services": list(data.get("services", [])),
    }


# ---------- ctypes ----------

_LIBS: dict = {}


def _lib(api, name: str):
    """Нужная DLL: у подменного api — его атрибут, иначе своя копия WinDLL с типами (общий windll не трогаем)."""
    if api is not None:
        return getattr(api, name)
    if name not in _LIBS:
        lib = ctypes.WinDLL(name, use_last_error=True)
        v = ctypes.c_void_p
        if name == "advapi32":
            lib.OpenSCManagerW.restype = v
            lib.OpenSCManagerW.argtypes = [v, v, ctypes.c_uint32]
            lib.CloseServiceHandle.argtypes = [v]
            lib.EnumServicesStatusExW.argtypes = [v, ctypes.c_int, ctypes.c_uint32, ctypes.c_uint32, v,
                                                  ctypes.c_uint32, v, v, v, v]
        elif name == "iphlpapi":
            lib.GetAdaptersAddresses.argtypes = [ctypes.c_uint32, ctypes.c_uint32, v, v, v]
            lib.GetIfEntry2.argtypes = [v]
        elif name == "rasapi32":
            lib.RasEnumEntriesW.argtypes = [v, v, v, v, v]
            lib.RasEnumConnectionsW.argtypes = [v, v, v]
            lib.RasGetConnectionStatistics.argtypes = [v, v]
        _LIBS[name] = lib
    return _LIBS[name]


class _Guid(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8)]


def _guid_str(g: _Guid) -> str:
    return "{%08X-%04X-%04X-%02X%02X-%s}" % (g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1],
                                             "".join("%02X" % b for b in g.Data4[2:]))


class _SocketAddress(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _UnicastAddress(ctypes.Structure):  # IP_ADAPTER_UNICAST_ADDRESS_LH (до Address)
    _fields_ = [("Length", ctypes.c_uint32), ("Flags", ctypes.c_uint32), ("Next", ctypes.c_void_p),
                ("Address", _SocketAddress)]


class _AdapterAddresses(ctypes.Structure):  # IP_ADAPTER_ADDRESSES_LH (до Luid; дальше не читаем)
    _fields_ = [("Length", ctypes.c_uint32), ("IfIndex", ctypes.c_uint32), ("Next", ctypes.c_void_p),
                ("AdapterName", ctypes.c_char_p), ("FirstUnicast", ctypes.c_void_p),
                ("FirstAnycast", ctypes.c_void_p), ("FirstMulticast", ctypes.c_void_p),
                ("FirstDns", ctypes.c_void_p), ("DnsSuffix", ctypes.c_wchar_p),
                ("Description", ctypes.c_wchar_p), ("FriendlyName", ctypes.c_wchar_p),
                ("PhysicalAddress", ctypes.c_ubyte * 8), ("PhysicalAddressLength", ctypes.c_uint32),
                ("Flags", ctypes.c_uint32), ("Mtu", ctypes.c_uint32), ("IfType", ctypes.c_uint32),
                ("OperStatus", ctypes.c_int), ("Ipv6IfIndex", ctypes.c_uint32),
                ("ZoneIndices", ctypes.c_uint32 * 16), ("FirstPrefix", ctypes.c_void_p),
                ("TransmitLinkSpeed", ctypes.c_uint64), ("ReceiveLinkSpeed", ctypes.c_uint64),
                ("FirstWins", ctypes.c_void_p), ("FirstGateway", ctypes.c_void_p),
                ("Ipv4Metric", ctypes.c_uint32), ("Ipv6Metric", ctypes.c_uint32), ("Luid", ctypes.c_uint64)]


class _IfRow2(ctypes.Structure):  # MIB_IF_ROW2, 1352 байта (64-бит)
    _fields_ = [("InterfaceLuid", ctypes.c_uint64), ("InterfaceIndex", ctypes.c_uint32),
                ("InterfaceGuid", _Guid), ("Alias", ctypes.c_wchar * 257), ("Description", ctypes.c_wchar * 257),
                ("PhysicalAddressLength", ctypes.c_uint32), ("PhysicalAddress", ctypes.c_ubyte * 32),
                ("PermanentPhysicalAddress", ctypes.c_ubyte * 32), ("Mtu", ctypes.c_uint32),
                ("Type", ctypes.c_uint32), ("TunnelType", ctypes.c_int), ("MediaType", ctypes.c_int),
                ("PhysicalMediumType", ctypes.c_int), ("AccessType", ctypes.c_int),
                ("DirectionType", ctypes.c_int), ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
                ("OperStatus", ctypes.c_int), ("AdminStatus", ctypes.c_int), ("MediaConnectState", ctypes.c_int),
                ("NetworkGuid", _Guid), ("ConnectionType", ctypes.c_int),
                ("TransmitLinkSpeed", ctypes.c_uint64), ("ReceiveLinkSpeed", ctypes.c_uint64),
                ("InOctets", ctypes.c_uint64), ("InUcastPkts", ctypes.c_uint64),
                ("InNUcastPkts", ctypes.c_uint64), ("InDiscards", ctypes.c_uint64),
                ("InErrors", ctypes.c_uint64), ("InUnknownProtos", ctypes.c_uint64),
                ("InUcastOctets", ctypes.c_uint64), ("InMulticastOctets", ctypes.c_uint64),
                ("InBroadcastOctets", ctypes.c_uint64), ("OutOctets", ctypes.c_uint64),
                ("OutUcastPkts", ctypes.c_uint64), ("OutNUcastPkts", ctypes.c_uint64),
                ("OutDiscards", ctypes.c_uint64), ("OutErrors", ctypes.c_uint64),
                ("OutUcastOctets", ctypes.c_uint64), ("OutMulticastOctets", ctypes.c_uint64),
                ("OutBroadcastOctets", ctypes.c_uint64), ("OutQLen", ctypes.c_uint64)]


class _EnumService(ctypes.Structure):  # ENUM_SERVICE_STATUS_PROCESSW
    _fields_ = [("ServiceName", ctypes.c_wchar_p), ("DisplayName", ctypes.c_wchar_p),
                ("ServiceType", ctypes.c_uint32), ("CurrentState", ctypes.c_uint32),
                ("ControlsAccepted", ctypes.c_uint32), ("Win32ExitCode", ctypes.c_uint32),
                ("ServiceSpecificExitCode", ctypes.c_uint32), ("CheckPoint", ctypes.c_uint32),
                ("WaitHint", ctypes.c_uint32), ("ProcessId", ctypes.c_uint32), ("ServiceFlags", ctypes.c_uint32)]


class _RasEntryName(ctypes.Structure):  # RASENTRYNAMEW (ras.h — упаковка по 4 байта)
    _pack_ = 4
    _fields_ = [("dwSize", ctypes.c_uint32), ("szEntryName", ctypes.c_wchar * 257),
                ("dwFlags", ctypes.c_uint32), ("szPhonebookPath", ctypes.c_wchar * 261)]


class _RasConn(ctypes.Structure):  # RASCONNW (с guidCorrelationId, Vista и новее; упаковка по 4 байта)
    _pack_ = 4
    _fields_ = [("dwSize", ctypes.c_uint32), ("hrasconn", ctypes.c_void_p), ("szEntryName", ctypes.c_wchar * 257),
                ("szDeviceType", ctypes.c_wchar * 17), ("szDeviceName", ctypes.c_wchar * 129),
                ("szPhonebook", ctypes.c_wchar * 260), ("dwSubEntry", ctypes.c_uint32), ("guidEntry", _Guid),
                ("dwFlags", ctypes.c_uint32), ("luid", ctypes.c_uint64), ("guidCorrelationId", _Guid)]


class _RasStats(ctypes.Structure):  # RAS_STATS
    _pack_ = 4
    _fields_ = [("dwSize", ctypes.c_uint32), ("dwBytesXmited", ctypes.c_uint32),
                ("dwBytesRcved", ctypes.c_uint32), ("dwFramesXmited", ctypes.c_uint32),
                ("dwFramesRcved", ctypes.c_uint32), ("dwCrcErr", ctypes.c_uint32),
                ("dwTimeoutErr", ctypes.c_uint32), ("dwAlignmentErr", ctypes.c_uint32),
                ("dwHardwareOverrunErr", ctypes.c_uint32), ("dwFramingErr", ctypes.c_uint32),
                ("dwBufferOverrunErr", ctypes.c_uint32), ("dwCompressionRatioIn", ctypes.c_uint32),
                ("dwCompressionRatioOut", ctypes.c_uint32), ("dwBps", ctypes.c_uint32),
                ("dwConnectDuration", ctypes.c_uint32)]


ERROR_BUFFER_OVERFLOW = 111
ERROR_MORE_DATA = 234
ERROR_BUFFER_TOO_SMALL = 603
GAA_FLAGS = 2 | 4 | 8     # без anycast, multicast и DNS-серверов
AF_UNSPEC, AF_INET, AF_INET6 = 0, 2, 23


def _walk(ptr, struct):
    """Односвязный список из структур по указателю Next."""
    while ptr:
        node = ctypes.cast(ptr, ctypes.POINTER(struct)).contents
        yield node
        ptr = node.Next


def _has_addrs(first) -> tuple[bool, bool]:
    """(есть ли IPv4, не 169.254; есть ли IPv6, не fe80::) — сами адреса не возвращаются."""
    v4 = v6 = False
    for ua in _walk(first, _UnicastAddress):
        sa, length = ua.Address.lpSockaddr, ua.Address.iSockaddrLength
        if not sa or length < 8:
            continue
        raw = ctypes.string_at(sa, min(length, 28))
        family = int.from_bytes(raw[:2], "little")
        try:
            if family == AF_INET:
                v4 = v4 or not ipaddress.IPv4Address(raw[4:8]).is_link_local
            elif family == AF_INET6 and len(raw) >= 24:
                v6 = v6 or not ipaddress.IPv6Address(raw[8:24]).is_link_local
        except ValueError:
            continue
    return v4, v6


def adapters(api=None) -> list[dict]:
    """Сетевые адаптеры: {if_index, luid, guid, alias, description, if_type, up, ipv4, ipv6}."""
    lib = _lib(api, "iphlpapi")
    size, buf = ctypes.c_uint32(0), None
    for _ in range(4):  # первый вызов — узнать размер, дальше до трёх попыток
        err = lib.GetAdaptersAddresses(AF_UNSPEC, GAA_FLAGS, None, buf, ctypes.byref(size))
        if err != ERROR_BUFFER_OVERFLOW:
            break
        buf = ctypes.create_string_buffer(size.value + size.value // 4 + 1024)
        size = ctypes.c_uint32(len(buf))
    if err or buf is None:
        raise OSError(f"GetAdaptersAddresses: код {err}")
    out = []
    for a in _walk(ctypes.addressof(buf), _AdapterAddresses):
        v4, v6 = _has_addrs(a.FirstUnicast)
        out.append({"if_index": int(a.IfIndex), "luid": int(a.Luid),
                    "guid": a.AdapterName.decode("ascii", "replace") if a.AdapterName else None,
                    "alias": a.FriendlyName, "description": a.Description, "if_type": int(a.IfType),
                    "up": a.OperStatus == 1, "ipv4": v4, "ipv6": v6})
    return out


def counters(if_index: int, api=None) -> tuple[int, int] | None:
    """(принято, отправлено) байт по интерфейсу; нет интерфейса или сбой — None."""
    lib = _lib(api, "iphlpapi")
    row = _IfRow2()
    row.InterfaceIndex = if_index
    if lib.GetIfEntry2(ctypes.byref(row)) != 0:
        return None
    return int(row.InOctets), int(row.OutOctets)


def services(rules: dict, api=None) -> list[dict]:
    """Службы туннелей по префиксам из справочника: {name, tunnel, kind, running}."""
    adv = _lib(api, "advapi32")
    prefixes = [(s["prefix"].casefold(), s["prefix"], s["kind"]) for s in rules.get("services", [])]
    handle = adv.OpenSCManagerW(None, None, 0x0004)  # SC_MANAGER_ENUMERATE_SERVICE
    if not handle:
        raise OSError(f"OpenSCManager: код {ctypes.get_last_error()}")
    out = []
    try:
        buf = ctypes.create_string_buffer(131072)
        resume = ctypes.c_uint32(0)
        for _ in range(50):
            needed, count = ctypes.c_uint32(0), ctypes.c_uint32(0)
            # SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL
            ok = adv.EnumServicesStatusExW(handle, 0, 0x30, 3, buf, len(buf), ctypes.byref(needed),
                                           ctypes.byref(count), ctypes.byref(resume), None)
            err = 0 if ok else ctypes.get_last_error()
            if not ok and err != ERROR_MORE_DATA:
                raise OSError(f"EnumServicesStatusEx: код {err}")
            for s in (_EnumService * count.value).from_buffer(buf):
                name = s.ServiceName or ""
                for low, prefix, kind in prefixes:
                    if name.casefold().startswith(low):
                        out.append({"name": name, "tunnel": name[len(prefix):], "kind": kind,
                                    "running": s.CurrentState == 4})
                        break
            if ok:
                break
            if count.value == 0:  # не влезла даже одна запись
                buf = ctypes.create_string_buffer(needed.value + 4096)
                resume = ctypes.c_uint32(0)
    finally:
        adv.CloseServiceHandle(handle)
    return out


def ras_entries(api=None) -> list[dict]:
    """Настроенные подключения Windows (RAS): {name, phonebook ('user'/'all')}."""
    lib = _lib(api, "rasapi32")
    size = ctypes.sizeof(_RasEntryName)
    n = 1
    for _ in range(3):
        arr = (_RasEntryName * n)()
        arr[0].dwSize = size
        cb, cnt = ctypes.c_uint32(size * n), ctypes.c_uint32(0)
        err = lib.RasEnumEntriesW(None, None, arr, ctypes.byref(cb), ctypes.byref(cnt))
        if err == ERROR_BUFFER_TOO_SMALL:
            n = max(cb.value // size, n + 1)
            continue
        break
    else:
        err = ERROR_BUFFER_TOO_SMALL
    if err:
        raise OSError(f"RasEnumEntries: код {err}")
    return [{"name": e.szEntryName, "phonebook": "all" if e.dwFlags & 1 else "user"} for e in arr[:cnt.value]]


def ras_connections(api=None) -> list[dict]:
    """Подключённые сейчас: {name, device_type, device_name, rx, tx, uptime_s}."""
    lib = _lib(api, "rasapi32")
    size = ctypes.sizeof(_RasConn)
    n = 1
    for _ in range(3):
        arr = (_RasConn * n)()
        arr[0].dwSize = size
        cb, cnt = ctypes.c_uint32(size * n), ctypes.c_uint32(0)
        err = lib.RasEnumConnectionsW(arr, ctypes.byref(cb), ctypes.byref(cnt))
        if err == ERROR_BUFFER_TOO_SMALL:
            n = max(cb.value // size, n + 1)
            continue
        break
    else:
        err = ERROR_BUFFER_TOO_SMALL
    if err:
        raise OSError(f"RasEnumConnections: код {err}")
    out = []
    for c in arr[:cnt.value]:
        st = _RasStats()
        st.dwSize = ctypes.sizeof(st)
        have = lib.RasGetConnectionStatistics(c.hrasconn, ctypes.byref(st)) == 0
        out.append({"name": c.szEntryName, "device_type": c.szDeviceType, "device_name": c.szDeviceName,
                    "rx": st.dwBytesRcved if have else None, "tx": st.dwBytesXmited if have else None,
                    "uptime_s": st.dwConnectDuration // 1000 if have else None})
    return out


# ---------- телефонные книги RAS ----------

_STRATEGY = {"1": "pptp", "2": "pptp", "3": "l2tp", "4": "l2tp", "5": "sstp", "6": "sstp", "7": "ikev2", "8": "ikev2"}
_DEVICE_KIND = (("pppoe", re.compile(r"pppoe", re.I)), ("pptp", re.compile(r"pptp", re.I)),
                ("l2tp", re.compile(r"l2tp", re.I)), ("sstp", re.compile(r"sstp", re.I)),
                ("ikev2", re.compile(r"ikev2", re.I)))


def kind_from_device(name: str | None) -> str | None:
    for kind, rx in _DEVICE_KIND:
        if name and rx.search(name):
            return kind
    return None


def pbk_paths() -> list[Path]:
    out = []
    for env, sub in (("APPDATA", "Microsoft/Network/Connections/Pbk/rasphone.pbk"),
                     ("PROGRAMDATA", "Microsoft/Network/Connections/Pbk/rasphone.pbk")):
        base = os.environ.get(env)
        if base:
            out.append(Path(base) / sub)
    return out


def pbk_kinds(paths=None) -> dict[str, str | None]:
    """Имя записи → вид (pptp/l2tp/sstp/ikev2; pppoe — не VPN; None — не понять). Читаются только VpnStrategy и
    Device: адрес сервера (PhoneNumber) и остальное не берётся."""
    out: dict[str, str | None] = {}
    for path in paths if paths is not None else pbk_paths():
        try:
            text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        section, strategy, device = None, None, None

        def close():
            if section is not None and section not in out:
                out[section] = _STRATEGY.get((strategy or "").strip()) or kind_from_device(device)

        for line in text.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                close()
                section, strategy, device = line[1:-1], None, None
            elif "=" in line and section is not None:
                key, _, value = line.partition("=")
                key = key.strip().lower()
                if key == "vpnstrategy" and strategy is None:
                    strategy = value
                elif key == "device" and device is None:
                    device = value
        close()
    return out


# ---------- WireGuard / AmneziaWG ----------

def wg_exe(kind: str) -> str | None:
    """Полный путь к wg.exe (WireGuard) или awg.exe/wg.exe (AmneziaWG) в Program Files; нет файла — None."""
    base = os.environ.get("ProgramFiles")
    if not base or not Path(base).is_absolute():
        return None
    root = Path(base)
    if kind == "wireguard":
        cands = [root / "WireGuard" / "wg.exe"]
    elif kind == "amneziawg":
        cands = [root / "AmneziaWG" / "awg.exe", root / "AmneziaWG" / "wg.exe"]  # не проверено на живом ПК
    else:
        return None
    return next((str(c) for c in cands if c.is_file()), None)


def key_fp(key: str) -> str:
    """Отпечаток ключа пира, как у роутера (keenetic.key_fp): сам ключ не храним."""
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def wg_peers(exe: str, tunnel: str, run=subprocess.run, now=time.time) -> dict:
    """Пиры туннеля: {"peers": [{fp, endpoint, last_handshake_s, handshake ('seen'/'never'), rx, tx}], "error"}.
    Только latest-handshakes, transfer, endpoints: dump/showconf/private-key/preshared-keys не вызываем (Р5)."""
    texts = {}
    for sub in ("latest-handshakes", "transfer", "endpoints"):
        try:
            r = run([exe, "show", tunnel, sub], capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=WG_TIMEOUT, creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            return {"peers": [], "error": f"wg не ответил за {WG_TIMEOUT} с"}
        except OSError as e:
            return {"peers": [], "error": f"wg не запустился: {e.strerror or type(e).__name__}"}
        if r.returncode != 0:
            return {"peers": [], "error": f"wg вернул код {r.returncode} (нет прав или туннель не запущен)"}
        texts[sub] = r.stdout or ""

    def rows(text):
        for line in text.splitlines():
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0]:
                yield parts

    def num(s):
        try:
            return int(s)
        except (TypeError, ValueError):
            return None

    peers: dict[str, dict] = {}
    t = now()
    for parts in rows(texts["latest-handshakes"]):
        ts = num(parts[1])
        seen = bool(ts and ts > 0)
        peers[parts[0]] = {"fp": key_fp(parts[0]), "endpoint": None,
                           "last_handshake_s": max(0, int(t - ts)) if seen else None,
                           "handshake": "seen" if seen else "never", "rx": None, "tx": None}
    for parts in rows(texts["transfer"]):
        p = peers.get(parts[0])
        if p and len(parts) >= 3:
            p["rx"], p["tx"] = num(parts[1]), num(parts[2])
    for parts in rows(texts["endpoints"]):
        p = peers.get(parts[0])
        if p:
            p["endpoint"] = None if parts[1].strip() in ("", "(none)") else parts[1].strip()
    return {"peers": list(peers.values()), "error": None}


# ---------- сведение ----------

def _text(adapter: dict) -> list[str]:
    return [s for s in (adapter.get("description"), adapter.get("alias")) if s]


def classify(adapter: dict, rules: dict):
    """(вид, 'known') — известный клиент; ('unknown', 'maybe') — возможно VPN; None — не VPN."""
    texts = _text(adapter)
    if any(rx.search(t) for rx in rules["exclude"] for t in texts):
        return None
    for item in rules["adapters"]:
        if any(item["re"].search(t) for t in texts):
            return item["kind"], "known"
    maybe = rules.get("maybe")
    if adapter.get("if_type") in rules["maybe_if_types"] or (maybe and any(maybe.search(t) for t in texts)):
        return "unknown", "maybe"
    return None


def _up(adapter: dict) -> bool:
    return bool(adapter.get("up") and (adapter.get("ipv4") or adapter.get("ipv6")))


def _tunnel(id_, kind, label, source, confidence, **kw) -> dict:
    t = {"id": id_, "kind": kind, "label": label, "source": source, "confidence": confidence, "enabled": None,
         "link": None, "if_index": None, "luid": None, "guid": None, "description": None, "if_type": None,
         "rx": None, "tx": None, "uptime_s": None, "peers": [], "default_route": False, "notes": []}
    t.update(kw)
    return t


def _attach(t: dict, a: dict) -> None:
    t.update(if_index=a["if_index"], luid=a["luid"], guid=a["guid"], description=a["description"],
             if_type=a["if_type"])


def merge(adapters, services, ras_entries, ras_conns, pbk, wg, counters, route_if, rules) -> list[dict]:
    """Всё прочитанное → туннели. Чистая функция; адресов в результате нет (кроме endpoint пира)."""
    adapters = list(adapters or [])
    used: set[int] = set()
    out: list[dict] = []

    def find(alias):
        for i, a in enumerate(adapters):
            if i not in used and alias and (a.get("alias") or "").casefold() == alias.casefold():
                used.add(i)
                return a
        return None

    def count(t):
        c = counters(t["if_index"]) if t["if_index"] is not None else None
        if c:
            t["rx"], t["tx"] = c

    for s in services or []:
        t = _tunnel(f"pc:wg:{s['tunnel']}", s["kind"], s["tunnel"], ["service"], "known", enabled=bool(s["running"]))
        a = find(s["tunnel"])
        if a:
            t["source"].append("adapter")
            _attach(t, a)
        if s["running"]:
            t["link"] = _up(a) if a else None
            if a:
                count(t)
            res = (wg or {}).get(s["tunnel"])
            if res:
                t["peers"] = res.get("peers") or []
                if res.get("error"):
                    t["notes"].append(res["error"])
        else:
            t["link"] = False
        out.append(t)

    pbk_l = {k.casefold(): v for k, v in (pbk or {}).items()}
    conns = {c["name"].casefold(): c for c in ras_conns or []}
    names = {}
    for n in [e["name"] for e in ras_entries or []] + [c["name"] for c in ras_conns or []]:
        names.setdefault(n.casefold(), n)
    for low, name in names.items():
        conn = conns.get(low)
        kind = pbk_l.get(low) or kind_from_device(conn and conn.get("device_name")) or "windows-vpn"
        if kind == "pppoe":  # широкополосное подключение, не VPN
            find(name)
            continue
        t = _tunnel(f"pc:ras:{name}", kind, name, ["ras"], "known", enabled=conn is not None,
                    link=conn is not None)
        a = find(name)
        if a and conn:
            t["source"].append("adapter")
            _attach(t, a)
        if conn:
            t.update(rx=conn.get("rx"), tx=conn.get("tx"), uptime_s=conn.get("uptime_s"))
            if (t["rx"] is None or t["tx"] is None) and a:
                count(t)
        out.append(t)

    for i, a in enumerate(adapters):
        if i in used:
            continue
        found = classify(a, rules)
        if not found:
            continue
        kind, conf = found
        t = _tunnel(f"pc:if:{a.get('guid') or a['luid']}", kind, a.get("alias") or a.get("description"),
                    ["adapter"], conf, link=_up(a))
        _attach(t, a)
        count(t)
        out.append(t)

    for t in out:
        t["default_route"] = t["if_index"] is not None and t["if_index"] == route_if
    out.sort(key=lambda t: (t["confidence"] != "known", t["id"]))
    return out


# ---------- реестр: L2TP без IPsec ----------

RASMAN_PARAMS = r"SYSTEM\CurrentControlSet\Services\RasMan\Parameters"


def _read_registry(path: str, name: str):
    """Значение из HKLM (путь, имя); нет ключа или значения — None. Только чтение."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def prohibit_ipsec(reader=None) -> bool | None:
    """ProhibitIpSec = 1: Windows соединяет L2TP без шифрования IPsec (общий параметр, не на каждое подключение).
    True / False; None — не прочитано (не Windows, нет доступа). Нет значения — по умолчанию IPsec включён (False)."""
    if reader is None:
        if os.name != "nt":
            return None
        reader = _read_registry
    try:
        value = reader(RASMAN_PARAMS, "ProhibitIpSec")
    except Exception:
        return None
    return value == 1 and not isinstance(value, bool)


# ---------- сбор ----------

def collect(anchor: str | None = None, *, api=None, run=subprocess.run, now=time.time, route=None,
            rules=None, registry=None) -> dict:
    """Туннели этого ПК: {"tunnels", "checked", "errors", "route": {if_index, tunnel} | None}.
    Сбой одного источника попадает в errors и не мешает остальным."""
    rules = rules or load_rules()
    errors: dict[str, str] = {}
    checked: list[str] = []

    def step(name, fn, default):
        try:
            value = fn()
        except Exception as e:  # источник упал — остальные работают
            errors[name] = str(e) or type(e).__name__
            return default, False
        return value, True

    ads, ok = step("adapters", lambda: adapters(api), [])
    if ok:
        checked.append("adapters")
    svcs, ok = step("services", lambda: services(rules, api), [])
    if ok:
        checked.append("services")
    ents, ok1 = step("ras", lambda: ras_entries(api), [])
    conns, ok2 = step("ras_conn", lambda: ras_connections(api), [])
    if "ras_conn" in errors:
        errors["ras"] = "; ".join(filter(None, [errors.get("ras"), errors.pop("ras_conn")]))
    if ok1 and ok2:
        checked.append("ras")
    pbk, _ = step("pbk", pbk_kinds, {})
    errors.pop("pbk", None)  # телефонные книги — только уточнение вида, не источник состояния

    wg: dict[str, dict] = {}
    calls = good = 0
    exes: dict[str, str | None] = {}
    for s in svcs:
        if not s["running"]:
            continue
        exe = exes.setdefault(s["kind"], wg_exe(s["kind"]))
        if not exe:
            wg[s["tunnel"]] = {"peers": [], "error": "wg.exe не найден — рукопожатия не видно"}
            continue
        calls += 1
        wg[s["tunnel"]] = res = wg_peers(exe, s["tunnel"], run=run, now=now)
        good += not res["error"]
    if calls and good == calls:
        checked.append("wg")

    def cnt(i):
        try:
            return counters(i, api)
        except Exception:
            return None

    route_if, route_info = None, None
    if anchor:
        try:
            route_if = (route or _default_route)(anchor)["if_index"]
        except Exception as e:
            errors["route"] = str(e) or type(e).__name__
    tunnels = merge(ads, svcs, ents, conns, pbk, wg, cnt, route_if, rules)
    if any("ras" in t["source"] for t in tunnels):
        ipsec_off = prohibit_ipsec(registry)  # общий для всех записей VPN Windows; None — не прочитано
        for t in tunnels:
            if "ras" in t["source"]:
                t["prohibit_ipsec"] = ipsec_off
    if route_if is not None:
        route_info = {"if_index": route_if,
                      "tunnel": next((t["id"] for t in tunnels if t["default_route"]), None)}
    return {"tunnels": tunnels, "checked": checked, "errors": errors, "route": route_info}


def _default_route(anchor: str) -> dict:
    from lanmap import probe
    return probe.route(anchor)
