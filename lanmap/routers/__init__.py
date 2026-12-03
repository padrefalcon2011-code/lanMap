"""Модули роутеров. Подключаемые; без модуля программа работает на одном сканировании.

Каждый модуль умеет: узнать свой роутер без пароля (detect), прочитать данные с паролем из
диспетчера учётных данных (collect) и перевести их в ОБЩИЙ формат (normalize). Остальная программа
работает только с общим форматом, поэтому новый роутер = один новый файл-переводчик.

Общий формат:
  {"kind", "model", "firmware",
   "clients": [{"mac", "ip", "label" (подпись владельца в роутере), "hostname" (DHCP-имя),
                "registered", "active", "segment" (домашняя/гостевая сеть), "link" (wifi/wired),
                "ssid", "band", "ap", "rssi", "txrate", "port", "speed",
                "uptime_s", "first_seen_s_ago", "last_seen_s_ago", "access", "via",
                "dhcp" (адрес получен этим MAC по DHCP; устройство за мостом аренды не имеет)}],
   "forwards": [{"kind" (upnp/static), "protocol", "port", "to_ip", "to_port", "description", "interface"}],
   "forward_kinds": ["upnp", "static"] — виды пробросов, прочитанные целиком (чтение не упало). Нет ключа или вида
                    в нём — этот вид пробросов НЕ известен («нечем проверить», а не «чисто»),
   "reservations": [{"mac", "ip"}] — резервации DHCP (закреплённые адреса) или None, если модуль их не читает,
   "vpn": [{"id" (имя интерфейса в роутере, стабильное), "kind" (wireguard/openvpn/l2tp/pptp/sstp/ikev2/ipsec),
            "role" (client/server/None — неизвестно), "label" (имя туннеля в роутере), "enabled" (включён в настройках),
            "link" (канал поднят: True/False/None), "uptime_s", "address" (адрес в туннеле), "via" (через какой WAN),
            "amnezia" (WireGuard с обфускацией AmneziaWG: True/False/None — не знаем),
            "listen_port" (порт, на котором WireGuard-сервер роутера слушает снаружи: int или None — не читали),
            "peers": [{"fp" (sha256[:12] публичного ключа), "label", "endpoint" ("хост:порт" сервера или клиента),
                       "last_handshake_s" (секунд назад; None — рукопожатия не было или неизвестно),
                       "handshake" ("never"/"seen"/None), "rx", "tx", "online", "enabled",
                       "keepalive_s", "allowed" (["a.b.c.d/len", …] или None — не читали)}]}],
   "vpn_kinds": [...] — виды VPN, прочитанные целиком (по образцу forward_kinds): вида нет — «нечем проверить»,
                а не «VPN нет». Ключи (приватные, PSK, пароли) в общий формат не попадают никогда,
   "errors": {...}}

Модуль объявляет:
  is_<вид>(host) → модель или None (без пароля), collect(host), normalize(raw),
  FORWARD_KINDS — какие виды пробросов он вообще умеет читать. normalize обрезает forward_kinds до них:
  модуль, который статические пробросы не читает, не может сказать «статических нет».
  VPN_KINDS — какие виды VPN он умеет читать (то же правило для vpn_kinds; нет — VPN модулю неизвестны).
  По желанию: presence(host) и vpn_poll(host) — функции живого опроса (один вход, повтор при 401).
"""
from __future__ import annotations

from lanmap import credentials
from lanmap.routers import keenetic

MODULES = {"keenetic": keenetic}


def detect(host: str) -> tuple[str, str] | None:
    """(вид модуля, модель), если для роутера по адресу host есть модуль. Спрашивает модули по очереди."""
    for kind, module in MODULES.items():
        product = getattr(module, f"is_{kind}")(host)
        if product:
            return kind, product
    return None


def collect(host: str) -> dict:
    """Сырые данные роутера для среза. Без модуля или без входа — объяснение, почему данных нет."""
    found = detect(host)
    if not found:
        return {"host": host, "kind": None, "skipped": "для этого роутера пока нет модуля — работаю на сканировании"}
    kind, product = found
    module = MODULES[kind]
    if not credentials.load(module.credential_target(host)):
        return {"host": host, "kind": kind, "product": product,
                "skipped": "вход в роутер не настроен: python -m lanmap router login"}
    raw = module.collect(host)
    raw["product"] = product
    return raw


def presence(host: str):
    """Для «Найти устройство»: (функция опроса клиентов роутера, None) или (None, почему нельзя).
    Модуль может её не поддерживать — тогда работаем на одном ping."""
    found = detect(host)
    if not found:
        return None, "для роутера нет модуля"
    module = MODULES[found[0]]
    if not hasattr(module, "presence"):
        return None, "модуль роутера не умеет живой опрос"
    if not credentials.load(module.credential_target(host)):
        return None, "вход в роутер не настроен"
    try:
        return module.presence(host), None
    except Exception as exc:
        return None, f"роутер: {exc}"


def normalize(raw: dict | None) -> dict | None:
    """Сырые данные → общий формат. Срез роутера, модуля которого в этой версии нет, — None, а не падение."""
    if not raw or not raw.get("kind") or raw.get("skipped") or raw.get("errors", {}).get("login"):
        return None
    module = MODULES.get(raw["kind"])
    if module is None:
        return None
    out = module.normalize(raw)
    can = set(getattr(module, "FORWARD_KINDS", ()))
    out["forward_kinds"] = [k for k in out.get("forward_kinds") or [] if k in can]
    vpn_can = set(getattr(module, "VPN_KINDS", ()))
    out["vpn_kinds"] = [k for k in out.get("vpn_kinds") or [] if k in vpn_can]
    out["vpn"] = [t for t in out.get("vpn") or [] if t.get("kind") in vpn_can]
    return out


def wan_poll(host: str):
    """Для присмотра за интернетом (C1): (функция → {"internet", "gateway", "dns", "enabled"}, None)
    или (None, почему нельзя). Флаги — True / False / None, без адресов."""
    found = detect(host)
    if not found:
        return None, "для роутера нет модуля"
    module = MODULES[found[0]]
    if not hasattr(module, "wan_poll"):
        return None, "модуль роутера не читает состояние интернета"
    if not credentials.load(module.credential_target(host)):
        return None, "вход в роутер не настроен"
    try:
        return module.wan_poll(host), None
    except Exception as exc:
        return None, f"роутер: {exc}"


def vpn_poll(host: str):
    """Для присмотра за VPN: (функция опроса туннелей роутера в общем формате, None) или (None, почему нельзя)."""
    found = detect(host)
    if not found:
        return None, "для роутера нет модуля"
    module = MODULES[found[0]]
    if not hasattr(module, "vpn_poll"):
        return None, "модуль роутера не читает VPN"
    if not credentials.load(module.credential_target(host)):
        return None, "вход в роутер не настроен"
    try:
        return module.vpn_poll(host), None
    except Exception as exc:
        return None, f"роутер: {exc}"
