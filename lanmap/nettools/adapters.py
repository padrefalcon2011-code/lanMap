"""«Адаптеры»: понятный аналог ipconfig /all. Только чтение (GetAdaptersAddresses, GetAdaptersInfo), пакеты не шлёт.

collect(api=None) → список адаптеров; им же пользуются «Узнать адрес» (dns.py) и «Мои DNS» (mydns.py).
Чтение системы — read_adapters / read_leases (ctypes, api подменяется), чистая сборка строк — build (тестируется без Windows).
"""
from __future__ import annotations

import ctypes
import ipaddress
from datetime import datetime

from lanmap import nettools, probe
from lanmap.collectors import vpn_local as _vl
from lanmap.nettools import pcfmt, settings
from lanmap.util import UserError

GAA_SKIP_ANYCAST, GAA_SKIP_MULTICAST, GAA_INCLUDE_GATEWAYS = 0x2, 0x4, 0x80
GAA_FLAGS = GAA_SKIP_ANYCAST | GAA_SKIP_MULTICAST | GAA_INCLUDE_GATEWAYS   # DNS-серверы не пропускаем
FLAG_DHCP4 = 0x4                 # IP_ADAPTER_DHCP_ENABLED
IF_TYPES = {6: "Ethernet", 71: "Wi-Fi", 23: "PPP", 131: "туннель"}
IF_LOOPBACK = 24
UNKNOWN_SPEED = 0xFFFFFFFFFFFFFFFF
UNKNOWN_MTU = 0xFFFFFFFF


class _Adapter(_vl._AdapterAddresses):
    """IP_ADAPTER_ADDRESSES_LH дальше Luid: поле Dhcpv4Server (остальное нам не нужно)."""
    _fields_ = [("Dhcpv4Server", _vl._SocketAddress)]


class _Unicast(_vl._UnicastAddress):
    """IP_ADAPTER_UNICAST_ADDRESS_LH дальше Address."""
    _fields_ = [("PrefixOrigin", ctypes.c_int), ("SuffixOrigin", ctypes.c_int), ("DadState", ctypes.c_int),
                ("ValidLifetime", ctypes.c_uint32), ("PreferredLifetime", ctypes.c_uint32),
                ("LeaseLifetime", ctypes.c_uint32), ("OnLinkPrefixLength", ctypes.c_ubyte)]


class _IpAddrString(ctypes.Structure):
    _fields_ = [("Next", ctypes.c_void_p), ("IpAddress", ctypes.c_char * 16), ("IpMask", ctypes.c_char * 16),
                ("Context", ctypes.c_uint32)]


class _AdapterInfo(ctypes.Structure):  # IP_ADAPTER_INFO
    _fields_ = [("Next", ctypes.c_void_p), ("ComboIndex", ctypes.c_uint32), ("AdapterName", ctypes.c_char * 260),
                ("Description", ctypes.c_char * 132), ("AddressLength", ctypes.c_uint32),
                ("Address", ctypes.c_ubyte * 8), ("Index", ctypes.c_uint32), ("Type", ctypes.c_uint32),
                ("DhcpEnabled", ctypes.c_uint32), ("CurrentIpAddress", ctypes.c_void_p),
                ("IpAddressList", _IpAddrString), ("GatewayList", _IpAddrString), ("DhcpServer", _IpAddrString),
                ("HaveWins", ctypes.c_int), ("PrimaryWinsServer", _IpAddrString),
                ("SecondaryWinsServer", _IpAddrString), ("LeaseObtained", ctypes.c_int64),
                ("LeaseExpires", ctypes.c_int64)]


# --- чтение системы ---------------------------------------------------------------------------

def _ip_of(sock_addr) -> str | None:
    ptr, length = sock_addr.lpSockaddr, sock_addr.iSockaddrLength
    if not ptr or length < 8:
        return None
    raw = ctypes.string_at(ptr, min(length, 28))
    family = int.from_bytes(raw[:2], "little")
    try:
        if family == _vl.AF_INET:
            return str(ipaddress.IPv4Address(raw[4:8]))
        if family == _vl.AF_INET6 and len(raw) >= 24:
            return str(ipaddress.IPv6Address(raw[8:24]))
    except ValueError:
        return None
    return None


def _call_sized(call):
    """Вызов вида f(буфер, размер) → код: сначала узнаём размер, дальше до трёх попыток."""
    size, buf, err = ctypes.c_uint32(0), None, 0
    for _ in range(4):
        err = call(buf, ctypes.byref(size))
        if err != _vl.ERROR_BUFFER_OVERFLOW:
            break
        buf = ctypes.create_string_buffer(size.value + size.value // 4 + 1024)
        size = ctypes.c_uint32(len(buf))
    if err or buf is None:
        raise OSError(f"код {err}")
    return buf


def read_adapters(api=None) -> list[dict]:
    """Адаптеры как есть (GetAdaptersAddresses): сырые поля для build()."""
    lib = _vl._lib(api, "iphlpapi")
    try:
        buf = _call_sized(lambda b, s: lib.GetAdaptersAddresses(_vl.AF_UNSPEC, GAA_FLAGS, None, b, s))
    except OSError as exc:
        raise OSError(f"GetAdaptersAddresses: {exc}") from None
    out = []
    for a in _vl._walk(ctypes.addressof(buf), _Adapter):
        unicast = []
        for u in _vl._walk(a.FirstUnicast, _Unicast):
            ip = _ip_of(u.Address)
            if ip:
                unicast.append((ip, int(u.OnLinkPrefixLength)))
        out.append({
            "if_index": int(a.IfIndex), "guid": a.AdapterName.decode("ascii", "replace") if a.AdapterName else None,
            "name": a.FriendlyName, "description": a.Description, "if_type": int(a.IfType),
            "up": a.OperStatus == 1, "mac": bytes(a.PhysicalAddress[:min(a.PhysicalAddressLength, 8)]),
            "mtu": int(a.Mtu), "speed_bps": int(a.TransmitLinkSpeed), "dns_suffix": a.DnsSuffix or None,
            "dhcp_flag": bool(a.Flags & FLAG_DHCP4), "unicast": unicast,
            "gateways": [ip for ip in (_ip_of(g.Address) for g in _vl._walk(a.FirstGateway, _vl._UnicastAddress)) if ip],
            "dns": [ip for ip in (_ip_of(d.Address) for d in _vl._walk(a.FirstDns, _vl._UnicastAddress)) if ip],
            "dhcp_server": _ip_of(a.Dhcpv4Server)})
    return out


def read_leases(api=None) -> dict:
    """GetAdaptersInfo: {GUID: {"dhcp": bool, "obtained": секунды, "expires": секунды}} — срок аренды DHCP."""
    lib = _vl._lib(api, "iphlpapi")
    buf = _call_sized(lambda b, s: lib.GetAdaptersInfo(b, s))
    out = {}
    for a in _vl._walk(ctypes.addressof(buf), _AdapterInfo):
        guid = a.AdapterName.decode("ascii", "replace").upper()
        out[guid] = {"dhcp": bool(a.DhcpEnabled), "obtained": int(a.LeaseObtained), "expires": int(a.LeaseExpires)}
    return out


# --- сборка строк ------------------------------------------------------------------------------

def mac_text(raw) -> str | None:
    raw = bytes(raw or b"")
    return ":".join(f"{b:02X}" for b in raw) if raw else None


def _iso(ts) -> str | None:
    try:
        return datetime.fromtimestamp(int(ts)).isoformat(timespec="seconds") if ts and int(ts) > 0 else None
    except (OverflowError, OSError, ValueError):
        return None


def build(raw: list[dict], leases: dict | None = None, link_local: bool = False) -> list[dict]:
    """Сырые адаптеры → строки таблицы. Петля не показывается, включённые — первыми, fe80:: — только если link_local."""
    leases = leases or {}
    rows = []
    for a in raw:
        if a.get("if_type") == IF_LOOPBACK:
            continue
        v4, v6 = [], []
        for ip, prefix in a.get("unicast") or []:
            parsed = pcfmt.parse_ip(ip)
            if parsed is None:
                continue
            if parsed.version == 4:
                v4.append(f"{ip}/{prefix}")
            elif link_local or not parsed.is_link_local:
                v6.append(ip if prefix in (0, 128) else f"{ip}/{prefix}")
        lease = leases.get((a.get("guid") or "").upper()) or {}
        dhcp_on = bool(a.get("dhcp_flag") or lease.get("dhcp"))
        speed = a.get("speed_bps")
        speed_mbit = int(speed // 1_000_000) if isinstance(speed, int) and 0 < speed < UNKNOWN_SPEED else None
        mtu = a.get("mtu")
        dns = [ip for ip in a.get("dns") or [] if not ip.lower().startswith("fec0:")]   # заглушки IPv6 — не DNS
        rows.append({
            "name": a.get("name"), "description": a.get("description"),
            "type": IF_TYPES.get(a.get("if_type"), "другое"), "up": bool(a.get("up")),
            "mac": mac_text(a.get("mac")), "ipv4": v4, "ipv6": v6, "gateway": list(a.get("gateways") or []),
            "dns": dns,
            "dhcp": {"enabled": dhcp_on, "server": a.get("dhcp_server") if dhcp_on else None,
                     "lease_until": _iso(lease.get("expires")) if dhcp_on else None},
            "speed": speed_mbit, "mtu": mtu if isinstance(mtu, int) and 0 < mtu < UNKNOWN_MTU else None,
            "dns_suffix": a.get("dns_suffix"), "if_index": a.get("if_index"), "guid": a.get("guid"),
            "if_type": a.get("if_type"),
        })
    rows.sort(key=lambda r: (not r["up"], r["if_index"] or 0))
    return rows


def collect(api=None, link_local: bool = False) -> list[dict]:
    """Адаптеры этого ПК понятной таблицей. Сбой чтения — OSError."""
    raw = read_adapters(api)
    try:
        leases = read_leases(api)
    except (OSError, AttributeError):    # без аренды живём: срок DHCP — не главное
        leases = {}
    return build(raw, leases, link_local)


def default_route(pub: str | None = None) -> dict | None:
    """Маршрут по умолчанию (до первого публичного DNS из настроек): {"if_index", "next_hop", …} или None."""
    if pub is None:
        try:
            pub = settings.load()["public_dns"][0]
        except UserError:
            pub = settings.DEFAULT_PUBLIC_DNS[0]
    try:
        return probe.route(pub)
    except (UserError, OSError, AttributeError):
        return None


# --- инструмент ------------------------------------------------------------------------------

def run(target, opts, ctx) -> dict:
    try:
        rows = collect()
    except (OSError, AttributeError) as exc:
        raise UserError(f"Не удалось прочитать сетевые адаптеры: {exc}") from None
    route = default_route()
    main_index = route.get("if_index") if route else None
    main = next((r for r in rows if r["if_index"] == main_index and r["up"]), None)
    for r in rows:
        r["primary"] = r is main
    up = [r for r in rows if r["up"]]
    apipa = [r for r in up if any(a.startswith("169.254.") for a in r["ipv4"])]
    summary = {"adapters": len(rows), "up": len(up), "primary": main["name"] if main else None,
               "gateway": (route or {}).get("next_hop")}
    if apipa:
        level, verdict = "warn", f"У «{apipa[0]['name']}» адрес не получен от роутера (DHCP) — сети нет"
    elif not any(r["gateway"] for r in up):
        level, verdict = "warn", "Нет шлюза — интернета не будет"
    else:
        level = "ok"
        verdict = f"{pcfmt.count(len(up), 'адаптер', 'адаптера', 'адаптеров')} в сети" + \
                  (f", основной — {main['name']}" if main else "")
    return nettools.result("adapters", target, level, verdict, summary=summary, rows=rows, ctx=ctx)


def text(res: dict) -> list[str]:
    lines = []
    for r in res.get("rows") or []:
        mark = " — основной" if r.get("primary") else ""
        lines.append(f"  {r['name']} ({r['type']}, {'в сети' if r['up'] else 'отключён'}){mark}")
        if r.get("description") and r["description"] != r["name"]:
            lines.append(f"    устройство: {r['description']}")
        if r.get("mac"):
            lines.append(f"    MAC: {r['mac']}")
        for a in r["ipv4"]:
            try:
                mask = f" (маска {ipaddress.ip_network(a, strict=False).netmask})"
            except ValueError:
                mask = ""
            lines.append(f"    IPv4: {a}{mask}")
        for a in r["ipv6"]:
            lines.append(f"    IPv6: {a}")
        if r["gateway"]:
            lines.append("    шлюз: " + ", ".join(r["gateway"]))
        if r["dns"]:
            lines.append("    DNS: " + ", ".join(r["dns"]))
        if r.get("dns_suffix"):
            lines.append(f"    суффикс DNS: {r['dns_suffix']}")
        d = r["dhcp"]
        if d["enabled"]:
            extra = (f", сервер {d['server']}" if d["server"] else "") + \
                    (f", аренда до {d['lease_until'].replace('T', ' ')}" if d["lease_until"] else "")
            lines.append("    DHCP: включён" + extra)
        else:
            lines.append("    DHCP: выключен (адрес задан вручную)")
        bits = []
        if r.get("speed"):
            bits.append(f"{r['speed']} Мбит/с")
        if r.get("mtu"):
            bits.append(f"MTU {r['mtu']}")
        if bits:
            lines.append("    " + ", ".join(bits))
    return lines
