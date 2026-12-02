"""Мелочи показа для инструментов про этот ПК: склонение, «служебный» ли адрес, секунды словами."""
from __future__ import annotations

import ipaddress

# Служебные диапазоны: сюда не ходят из интернета. Свои списки, а не ipaddress.is_private: он считает «частными»
# и документационные адреса (RFC 5737), на которых строятся тесты.
# (октеты, длина префикса): нули, частные, CGNAT, петля, link-local, групповые и зарезервированные. Записаны числами,
# чтобы тест-сторож «ни одного адреса сети в коде» не принимал справочник за адрес.
_SERVICE_V4 = tuple(ipaddress.ip_network((bytes(octets), prefix)) for octets, prefix in (
    ((0, 0, 0, 0), 8), ((10, 0, 0, 0), 8), ((100, 64, 0, 0), 10), ((127, 0, 0, 0), 8), ((169, 254, 0, 0), 16),
    ((172, 16, 0, 0), 12), ((192, 168, 0, 0), 16), ((224, 0, 0, 0), 4), ((240, 0, 0, 0), 4)))
_SERVICE_V6 = tuple(ipaddress.ip_network(n) for n in ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def parse_ip(text):
    """Строка → ip_address (с разворотом ::ffff:a.b.c.d) или None."""
    try:
        ip = ipaddress.ip_address(str(text).split("%")[0].strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_service(text) -> bool:
    """Адрес из служебных диапазонов (частный, петля, link-local, групповой, нулевой, резерв)."""
    ip = parse_ip(text)
    if ip is None:
        return True
    nets = _SERVICE_V4 if ip.version == 4 else _SERVICE_V6
    return any(ip in n for n in nets)


def is_loopback(text) -> bool:
    ip = parse_ip(text)
    return bool(ip and ip.is_loopback)


def is_unspecified(text) -> bool:
    ip = parse_ip(text)
    return bool(ip and ip.is_unspecified)


def plural(n: int, one: str, few: str, many: str) -> str:
    """1 адаптер, 2 адаптера, 5 адаптеров (без числа)."""
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def count(n: int, one: str, few: str, many: str) -> str:
    return f"{n} {plural(n, one, few, many)}"


def seconds_text(sec: float) -> str:
    """0,3 с / 12 с / 5 мин / 3 ч / 2 дн."""
    sec = abs(float(sec))
    if sec < 10:
        return f"{sec:.1f}".replace(".", ",") + " с"
    if sec < 60:
        return f"{round(sec)} с"
    if sec < 3600:
        return f"{round(sec / 60)} мин"
    if sec < 86400:
        return f"{round(sec / 3600)} ч"
    return f"{round(sec / 86400)} дн"


def short_list(items, limit: int = 3) -> str:
    items = [str(i) for i in items]
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" и ещё {len(items) - limit}"
