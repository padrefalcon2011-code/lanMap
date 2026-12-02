"""Пробросы портов из всех источников среза: модуль роутера (главный) и UPnP IGD (без пароля).

Модуль роутера видит и UPnP-, и статические пробросы. IGD — только UPnP, зато без входа в роутер.
Совпадающие записи (ключ — fw_key ниже; changes берёт его отсюда) не дублируются: остаётся запись роутера.
"""
from __future__ import annotations


def fw_key(f: dict) -> tuple:
    """Ключ проброса: вид, протокол, внешний порт, адрес и порт назначения."""
    return (f.get("kind"), (f.get("protocol") or "").lower(), str(f.get("port") or ""),
            f.get("to_ip"), str(f.get("to_port") or ""))


def vpn_doors(model: dict) -> list[dict]:
    """Двери-VPN: включённый WireGuard-сервер роутера с известным портом слушает интернет сам, без проброса.
    Вид "vpn", адрес назначения — шлюз; описание — метка туннеля (без адресов)."""
    router = model.get("router") or {}
    gateway = next((d for d in model.get("devices") or [] if d.get("is_gateway") and d.get("ips")), None)
    if not gateway or "wireguard" not in (router.get("vpn_kinds") or ()):
        return []
    out = []
    for t in router.get("vpn") or []:
        port = t.get("listen_port")
        if t.get("kind") != "wireguard" or t.get("role") != "server" or t.get("enabled") is not True or not port:
            continue
        label = t.get("label") or t.get("id") or "WireGuard"
        out.append({"kind": "vpn", "protocol": "udp", "port": port, "to_ip": gateway["ips"][0], "to_port": port,
                    "description": f"VPN-сервер «{label}»", "interface": t.get("id")})
    return out


def merged(model: dict) -> list[dict]:
    """Все известные пробросы: сначала роутера, потом из IGD, которых у роутера нет, потом VPN-серверы роутера."""
    out = list((model.get("router") or {}).get("forwards") or [])
    seen = {fw_key(f) for f in out}
    for f in (model.get("igd") or {}).get("forwards") or []:
        if fw_key(f) not in seen:
            seen.add(fw_key(f))
            out.append(f)
    for f in vpn_doors(model):
        if fw_key(f) not in seen:
            seen.add(fw_key(f))
            out.append(f)
    return out


def router_kinds(model: dict) -> set[str]:
    """Виды пробросов, которые модуль роутера прочитал целиком. Упавшее чтение секции не даёт «чисто»;
    модуль, не объявивший вид, — тоже: молчание не значит «пробросов нет»."""
    router = model.get("router")
    if not router:
        return set()
    return set(router.get("forward_kinds") or ())


def upnp_known(model: dict) -> bool:
    """Список UPnP-пробросов известен полностью: роутер прочитал их секцию или IGD прочитан до конца."""
    return "upnp" in router_kinds(model) or bool((model.get("igd") or {}).get("complete"))


def known_kinds(model: dict) -> set[str]:
    """Какие виды пробросов срез видит целиком (static — только через модуль роутера)."""
    kinds = router_kinds(model) | ({"upnp"} if upnp_known(model) else set())
    # VPN-серверы WireGuard роутер читает вместе с туннелями: вид известен, если туннели прочитаны целиком
    if "wireguard" in ((model.get("router") or {}).get("vpn_kinds") or ()):
        kinds.add("vpn")
    return kinds
