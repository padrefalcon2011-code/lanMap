"""Движок здоровья VPN и диагноз (пункт V3 docs/PLAN.md, раздел «Этап 1. VPN»).

Сводит туннели роутера (routers.vpn_poll), этого ПК (collectors.vpn_local) и ручные (data/vpn.json) в один список
со стабильными id: router:<интерфейс>, pc:wg:<имя>, pc:ras:<имя>, pc:if:<GUID>, manual:<n>. По каждому за опрос
собирает улики U1–U8 и выносит сырой итог (judge) по правилу решения плана, при сбое — диагноз человеку
(diagnose) по таблице плана, а устойчивое состояние считает автомат health (Р2).

Отступления от буквы плана (и почему):
  - «выключен» (U1) проверяется раньше «нет интернета» (U7): выключенность видна и без интернета, и она точнее;
  - туннель, через который идёт сам интернет ПК (маршрут к якорю — в него), «нет интернета» не прощает: интернет
    мог пропасть как раз из-за него;
  - маршрут до цели не подтверждён (нечем проверить) — цель всё равно решает, с пометкой; маршрут уходит мимо
    туннеля — цель не решает (её ответ ничего не говорит о VPN), судим по остальным уликам, с пометкой;
  - U4 «tx растёт, rx стоит» — по окну STALL_S, а не между двумя опросами: keepalive WireGuard шлёт пакеты без
    ответа, и между соседними опросами rx стоит и у живого туннеля.

Сеть: цели (U5) и серверы VPN (U6) — только через probe (сторож Р1, причины owner/config), маршрут ПК — probe.route
(без пакетов), маршрут роутера — чтение его таблиц. Ключей здесь нет вообще (их не отдают сборщики); адреса целей и
серверов — только в памяти и в data/, наружу (raw/vpn.json, журнал) не идут.
"""
from __future__ import annotations

import ipaddress
import statistics
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from lanmap import health, probe
from lanmap.util import UserError, data_dir, read_state, write_json

JOB = "vpn"
FRESH_HS = 180           # рукопожатие WireGuard свежее, с
STALL_S = 180            # окно U4: rx не менялся столько, а tx вырос…
STALL_TX = 4096          # …больше чем на столько байт — «пакеты уходят, ответов нет»
RESET_WINDOW = 3600      # переподключения считаем за час…
RESET_LIMIT = 3          # …столько и больше — «переподключается каждые N минут»
SERVER_EVERY = 600       # U6: проба сервера раз в 10 минут…
SERVER_ON_FAIL = 60      # …и при сбое, но не чаще раза в минуту
LOSS_WINDOW = 600        # degraded: потери до цели за 10 минут…
LOSS_MIN = 5             # …если проб в окне не меньше
LOSS_LIMIT = 0.2         # …больше 20 %
RTT_DAY = 86400          # обычный RTT — медиана за сутки
RTT_MIN_SAMPLES = 20
RTT_MIN_SPAN = 3600      # …и наблюдений не меньше часа
RTT_FACTOR = 3
RTT_MIN_GAP = 20.0       # и медленнее обычного хотя бы на столько мс (1 мс → 4 мс — не деградация)
RESOLVE_TTL = 300
ROUTES_TTL = 300         # таблицы маршрутов роутера читаем не чаще раза в 5 минут
TARGET_TIMEOUT_MS = 1500
TCP_TIMEOUT = 3.0
MAX_MANUAL = 20
WG_KINDS = ("wireguard", "amneziawg")
TCP_KINDS = ("sstp",)    # сервер виден по TCP-порту (SSTP — 443); остальные — ICMP
STATE_OF = {"ok": "up", "degraded": "degraded", "fail": "down", "idle": "idle", "off": "off", "unknown": "unknown"}
SENSITIVITY = tuple(health.SENSITIVITY)

# --- тексты (без адресов: идут в журнал и уведомления) ---------------------------------------------------------
CAUSE_ROUTER = "Роутер недоступен — туннели роутера проверить нечем"
CAUSE_ROUTER_UNREAD = "Туннели роутера не читаются: нет модуля для роутера или не настроен вход"
CAUSE_PC_UNREAD = "Источник туннелей этого ПК не прочитан"
PC_SOURCE = {"wg": "services", "ras": "ras", "if": "adapters"}   # id pc:<вид>:… → источник в vpn_local.checked
CAUSE_NO_INTERNET = "Нет интернета — VPN ни при чём"
CAUSE_NO_NET = "У компьютера нет подключения к сети"
CAUSE_NO_GATEWAY = "Нет связи с роутером"
CAUSE_GONE_ROUTER = "Туннеля больше нет в роутере"
CAUSE_GONE_PC = "Туннеля больше нет на этом ПК"
CAUSE_OFF = "Выключен владельцем"
CAUSE_OFF_MUST = "Выключен, а должен работать всегда"
# Адаптер без службы (enabled None): выключил ли его владелец или он упал — не различить
CAUSE_NOT_CONNECTED = "Не подключён"
CAUSE_NOT_CONNECTED_MUST = "Не подключён, а должен работать всегда"
CAUSE_LINK_DOWN = "Включён, но канал не поднят"
CAUSE_NO_ADDRESS = "Канал поднят, но адреса в туннеле нет"
CAUSE_LINK_UNKNOWN = "Состояние канала не видно"
CAUSE_HS_NEVER = "Рукопожатия с сервером не было ни разу"
CAUSE_HS_OLD = "Рукопожатие с сервером давно не обновлялось"
CAUSE_HS_UNKNOWN = "Рукопожатие не видно — проверить нечем"
CAUSE_IDLE = "Включён, трафика нет — проверить нечем; задай цель за VPN"
CAUSE_TARGET = "Цель за VPN не отвечает"
CAUSE_TARGET_UNKNOWN = "Цель сейчас не проверить"
CAUSE_SERVER_DOWN = "Сервер VPN включён, но его интерфейс не поднят"
CAUSE_STALLED = "Пакеты уходят, ответов нет"

DIAG_SERVER_UP = ("Сервер VPN в сети, но туннель не поднимается: ключ, срок подписки "
                  "или провайдер мешает протоколу")
DIAG_SERVER_GONE = "Сервер VPN не отвечает: упал сервер или путь до него"
DIAG_SERVER_NEVER = "Сервер не отвечает на ping, поэтому судим только по рукопожатию"
DIAG_TARGET = ("Туннель есть, но до цели не доходит: маршрут (AllowedIPs, политика роутера) "
               "или цель выключена")
DIAG_RECONNECTS = "Туннель переподключается каждые {} мин"
DIAG_CARRIES = "Интернет пропал вместе с этим VPN: весь трафик идёт через него"

NOTE_ROUTE_UNCONFIRMED = "Маршрут до цели не подтверждён: не видно, уходит ли она в этот туннель"
NOTE_ROUTE_OTHER = "Цель уходит мимо этого туннеля — её ответ о VPN ничего не говорит; проверь цель или маршрут"
NOTE_MAYBE = "Возможно, это VPN (адаптер незнакомый) — подтверди в настройках"

WHERE = {"router": "роутер", "pc": "этот ПК", "manual": "вручную"}


# --- настройки владельца: data/vpn.json -------------------------------------------------------------------------

def settings_path() -> Path:
    return data_dir() / "vpn.json"


def _host(value, what: str) -> str:
    """Адрес или имя хоста из настроек; диапазоны, групповые и служебные адреса — ошибка (сторож Р1)."""
    if not isinstance(value, str) or not value.strip():
        raise UserError(f"vpn.json: {what} — адрес или имя хоста")
    text = value.strip()
    try:
        return str(probe.parse_target(text))
    except probe.Denied as exc:
        if probe.valid_hostname(text):
            return text.rstrip(".").lower()
        raise UserError(f"vpn.json: {what} {text[:40]!r} не годится — {exc}") from None


def _endpoint(value, what: str) -> dict | None:
    """{"host", "port"} — цель или сервер. port None — ICMP. Пусто — None."""
    if value is None:
        return None
    if isinstance(value, str):
        value = {"host": value}
    if not isinstance(value, dict):
        raise UserError(f"vpn.json: {what} — объект {{host, port}}")
    port = value.get("port")
    if port is not None:
        try:
            probe.parse_port(port)
        except probe.Denied:
            raise UserError(f"vpn.json: {what}.port — число 1–65535 или null (ICMP)") from None
    return {"host": _host(value.get("host"), f"{what}.host"), "port": port}


def _flag(item: dict, key: str, default: bool, what: str) -> bool:
    value = item.get(key, default)
    if type(value) is not bool:
        raise UserError(f"vpn.json: {what}.{key} — true или false")
    return value


def _tunnel_cfg(item, what: str) -> dict:
    if not isinstance(item, dict):
        raise UserError(f"vpn.json: {what} — объект JSON")
    sens = item.get("sensitivity", "normal")
    if sens not in SENSITIVITY:
        raise UserError(f"vpn.json: {what}.sensitivity — {', '.join(SENSITIVITY)}")
    label = item.get("label")
    if label is not None and not isinstance(label, str):
        raise UserError(f"vpn.json: {what}.label — строка")
    out = {"must_be_up": _flag(item, "must_be_up", False, what), "notify": _flag(item, "notify", True, what),
           "sensitivity": sens, "label": (label or "").strip()[:60] or None,
           "target": _endpoint(item.get("target"), f"{what}.target")}
    if "watch" in item:
        out["watch"] = _flag(item, "watch", True, what)
    return out


def load_settings(path: Path | None = None) -> dict:
    """data/vpn.json → {"tunnels": {id: cfg}, "manual": [{id, label, target, server, …cfg}]}. Нет файла — пусто.
    cfg: watch (нет ключа — по умолчанию: знакомые туннели — да), must_be_up, notify, sensitivity, label, target."""
    return parse_settings(read_state(path or settings_path(), {}))


def parse_settings(data) -> dict:
    """Проверка содержимого data/vpn.json (общая для чтения и записи из интерфейса)."""
    if not isinstance(data, dict):
        raise UserError("vpn.json: ожидается объект JSON")
    tunnels = data.get("tunnels", {})
    if not isinstance(tunnels, dict):
        raise UserError("vpn.json: tunnels — объект {id туннеля: настройки}")
    out = {"tunnels": {}, "manual": []}
    for tid, item in tunnels.items():
        if not isinstance(tid, str) or not tid.startswith(("router:", "pc:")):
            raise UserError(f"vpn.json: {str(tid)[:40]!r} — id туннеля вида router:… или pc:…")
        out["tunnels"][tid] = _tunnel_cfg(item, tid)
    manual = data.get("manual", [])
    if not isinstance(manual, list) or len(manual) > MAX_MANUAL:
        raise UserError(f"vpn.json: manual — список до {MAX_MANUAL} туннелей")
    seen = set()
    for n, item in enumerate(manual, 1):
        what = f"manual[{n}]"
        cfg = _tunnel_cfg(item, what)
        mid = item.get("id") or f"manual:{n}"
        if not isinstance(mid, str) or not mid.startswith("manual:") or mid in seen:
            raise UserError(f"vpn.json: {what}.id — уникальный, вида manual:<n>")
        seen.add(mid)
        if not cfg["target"]:
            raise UserError(f"vpn.json: {what} — у ручного туннеля нужна цель (target)")
        cfg.update(id=mid, server=_endpoint(item.get("server"), f"{what}.server"))
        out["manual"].append(cfg)
    return out


def config_for(t: dict, settings: dict) -> dict:
    """Настройки одного туннеля с умолчаниями. Следим по умолчанию за знакомыми и ручными; «возможно, VPN» — нет."""
    cfg = settings["tunnels"].get(t["id"]) or next((m for m in settings["manual"] if m["id"] == t["id"]), None) or {}
    watch = cfg.get("watch", t.get("confidence", "known") == "known")
    return {"watch": watch, "must_be_up": cfg.get("must_be_up", False), "notify": cfg.get("notify", True),
            "sensitivity": cfg.get("sensitivity", "normal"), "label": cfg.get("label"),
            "target": cfg.get("target"), "server": cfg.get("server")}


# --- запись настроек из интерфейса (V5) ----------------------------------------------------------------------

LABEL_MAX = 60


def ui_endpoint(host, port, what: str) -> dict | None:
    """Ввод владельца «адрес + порт» → {"host", "port"}; пустой адрес — None, пустой порт — ICMP.
    Адрес — один IP или имя хоста; диапазоны, групповые и служебные адреса — отказ (сторож Р1)."""
    if host is None or (isinstance(host, str) and not host.strip()):
        return None
    if not isinstance(host, str) or len(host) > 253:
        raise UserError(f"{what}: адрес или имя хоста")
    text = host.strip()
    try:
        text = str(probe.parse_target(text))
    except probe.Denied as exc:
        # «192.0.2.1-9» — формально имя хоста, а по смыслу диапазон: отказ
        if not probe.valid_hostname(text) or not text.strip(".0123456789-"):
            raise UserError(f"{what}: {exc}") from None
        text = text.rstrip(".").lower()
    if port in (None, ""):
        port = None
    else:
        try:
            port = probe.parse_port(int(port) if isinstance(port, str) and port.strip().isdigit() else port)
        except probe.Denied:
            raise UserError(f"{what}: порт — число 1–65535 или пусто (тогда ping)") from None
    return {"host": text, "port": port}


def _ui_cfg(fields: dict) -> dict:
    """Поля окна «Настроить» → запись туннеля для data/vpn.json (только известные ключи)."""
    if not isinstance(fields, dict):
        raise UserError("Настройки туннеля — объект JSON")
    out = {}
    for key in ("watch", "must_be_up", "notify"):
        if key in fields:
            if type(fields[key]) is not bool:
                raise UserError(f"{key}: true или false")
            out[key] = fields[key]
    if "sensitivity" in fields:
        if fields["sensitivity"] not in SENSITIVITY:
            raise UserError("Чувствительность: " + ", ".join(SENSITIVITY))
        out["sensitivity"] = fields["sensitivity"]
    if "label" in fields:
        label = fields["label"]
        if label is not None and not isinstance(label, str):
            raise UserError("Своё имя — строка")
        label = " ".join((label or "").split())[:LABEL_MAX]
        if label:
            out["label"] = label
    if "target" in fields:
        t = fields["target"] or {}
        if not isinstance(t, dict):
            raise UserError("Цель — {host, port}")
        target = ui_endpoint(t.get("host"), t.get("port"), "Цель за VPN")
        if target:
            out["target"] = target
    return out


def _ui_server(value) -> dict | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise UserError("Сервер VPN — {host, port}")
    return ui_endpoint(value.get("host"), value.get("port"), "Сервер VPN")


def _manual_list(data: dict) -> list:
    """Ручные туннели с явными id: без id load_settings даёт manual:<номер>, и удаление сдвинуло бы номера."""
    manual = data.get("manual") if isinstance(data.get("manual"), list) else []
    return [{**m, "id": m.get("id") or f"manual:{n}"} if isinstance(m, dict) else m for n, m in enumerate(manual, 1)]


def _save(data: dict, path: Path | None) -> dict:
    parse_settings(data)  # та же проверка, что при чтении: испорченное не записываем
    write_json(path or settings_path(), data)
    return data


def set_tunnel(tid: str, fields: dict, path: Path | None = None) -> dict:
    """«Настроить» туннель: записывает его настройки целиком (поля, которых нет в fields, сбрасываются).
    Ручной туннель (manual:…) — правится в списке manual, цель у него обязательна."""
    if not isinstance(tid, str) or not tid.startswith(("router:", "pc:", "manual:")) or len(tid) > 200:
        raise UserError("Неизвестный туннель")
    data = read_state(path or settings_path(), {})
    if not isinstance(data, dict):
        raise UserError("vpn.json: ожидается объект JSON")
    cfg = _ui_cfg(fields)
    if tid.startswith("manual:"):
        manual = _manual_list(data)
        n = next((i for i, m in enumerate(manual) if isinstance(m, dict) and m["id"] == tid), None)
        if n is None:
            raise UserError("Такого ручного туннеля нет — обнови страницу")
        if not cfg.get("target"):
            raise UserError("У ручного туннеля нужна цель за VPN: по ней LanMap и судит")
        server = _ui_server(fields["server"]) if "server" in fields else manual[n].get("server")
        manual[n] = {"id": tid, **cfg, **({"server": server} if server else {})}
        data["manual"] = manual
    else:
        tunnels = data.get("tunnels") if isinstance(data.get("tunnels"), dict) else {}
        tunnels[tid] = cfg
        data["tunnels"] = tunnels
    _save(data, path)
    return cfg


def add_manual(fields: dict, path: Path | None = None) -> str:
    """«Добавить туннель вручную» (роутер без модуля): своё имя, цель (обязательна), сервер по желанию."""
    data = read_state(path or settings_path(), {})
    if not isinstance(data, dict):
        raise UserError("vpn.json: ожидается объект JSON")
    manual = _manual_list(data)
    if len(manual) >= MAX_MANUAL:
        raise UserError(f"Ручных туннелей уже {MAX_MANUAL} — больше нельзя")
    cfg = _ui_cfg(fields)
    if not cfg.get("target"):
        raise UserError("Нужна цель за VPN — адрес, который отвечает только через туннель")
    server = _ui_server(fields.get("server"))
    used = {m["id"] for m in manual if isinstance(m, dict)}
    n = 1
    while f"manual:{n}" in used:
        n += 1
    mid = f"manual:{n}"
    manual.append({"id": mid, **cfg, **({"server": server} if server else {})})
    data["manual"] = manual
    _save(data, path)
    return mid


def remove_manual(mid: str, path: Path | None = None) -> None:
    data = read_state(path or settings_path(), {})
    if not isinstance(data, dict):
        raise UserError("vpn.json: ожидается объект JSON")
    manual = _manual_list(data)
    rest = [m for m in manual if not (isinstance(m, dict) and m["id"] == mid)]
    if len(rest) == len(manual):
        raise UserError("Такого ручного туннеля нет — обнови страницу")
    data["manual"] = rest
    _save(data, path)


# --- общий вид туннеля -----------------------------------------------------------------------------------------

def split_endpoint(text) -> dict | None:
    """«хост:порт», «[v6]:порт», «хост» → {"host", "port"}; адрес 0.0.0.0 и пустое — None."""
    if not isinstance(text, str) or not text.strip():
        return None
    s = text.strip()
    host, port = s, None
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else None
    elif s.count(":") == 1:
        host, port = s.split(":")
    try:
        port = int(port) if port else None
    except ValueError:
        port = None
    if host in ("", "0.0.0.0", "::") or (port is not None and not 1 <= port <= 65535):
        return None
    return {"host": host, "port": port}


def _peers_summary(peers: list) -> dict:
    seen = [p["last_handshake_s"] for p in peers if p.get("last_handshake_s") is not None]
    hs = [p.get("handshake") for p in peers]
    rx = [p["rx"] for p in peers if isinstance(p.get("rx"), int)]
    tx = [p["tx"] for p in peers if isinstance(p.get("tx"), int)]
    return {"handshake_s": min(seen) if seen else None,
            "handshake": "seen" if seen else ("never" if hs and all(h == "never" for h in hs) else None),
            "rx": sum(rx) if rx and len(rx) == len(peers) else None,
            "tx": sum(tx) if tx and len(tx) == len(peers) else None,
            "server": next((e for e in (split_endpoint(p.get("endpoint")) for p in peers) if e), None),
            "keepalive_s": next((p["keepalive_s"] for p in peers if p.get("keepalive_s")), None),
            "peers": len(peers), "peers_online": sum(1 for p in peers if p.get("online"))}


def from_router(t: dict, routes: dict | None = None) -> dict:
    """Туннель роутера (общий формат routers) → общий вид V3. routes — таблицы и клиенты роутера (RouterSource):
    по ним поле users — кто ходит через туннель (у сервера VPN не считается: его клиенты — пиры)."""
    s = _peers_summary(t.get("peers") or [])
    kind = "amneziawg" if t.get("kind") == "wireguard" and t.get("amnezia") else t.get("kind")
    users = tunnel_users(t["id"], routes, t.get("address")) if t.get("role") != "server" else None
    return {"id": f"router:{t['id']}", "where": "router", "iface": t["id"], "kind": kind, "role": t.get("role"),
            "users": users,
            "label": t.get("label"), "enabled": t.get("enabled"), "link": t.get("link"),
            "address": bool(t.get("address")), "uptime_s": t.get("uptime_s"), "if_index": None,
            "confidence": "known", "default_route": False,
            "server": s["server"] if t.get("role") != "server" else None, **{k: s[k] for k in (
                "handshake_s", "handshake", "rx", "tx", "keepalive_s", "peers", "peers_online")}}


def from_pc(t: dict) -> dict:
    """Туннель ПК (collectors.vpn_local) → общий вид V3."""
    peers = t.get("peers") or []
    s = _peers_summary(peers)
    return {"id": t["id"], "where": "pc", "iface": None, "kind": t.get("kind"), "role": "client",
            "label": t.get("label"), "enabled": t.get("enabled"), "link": t.get("link"),
            "address": bool(t.get("link")), "uptime_s": t.get("uptime_s"), "if_index": t.get("if_index"),
            "confidence": t.get("confidence", "known"), "default_route": bool(t.get("default_route")),
            "server": s["server"], "handshake_s": s["handshake_s"], "handshake": s["handshake"],
            "rx": s["rx"] if peers else t.get("rx"), "tx": s["tx"] if peers else t.get("tx"),
            "keepalive_s": None, "peers": len(peers), "peers_online": 0,
            "prohibit_ipsec": t.get("prohibit_ipsec")}


def from_manual(m: dict) -> dict:
    return {"id": m["id"], "where": "manual", "iface": None, "kind": None, "role": "client", "label": m.get("label"),
            "enabled": True, "link": None, "address": False, "uptime_s": None, "if_index": None,
            "confidence": "known", "default_route": False, "server": m.get("server"), "handshake_s": None,
            "handshake": None, "rx": None, "tx": None, "keepalive_s": None, "peers": 0, "peers_online": 0}


def gone(tid: str) -> dict:
    """Туннель есть в настройках, а в источнике его нет."""
    where = tid.split(":", 1)[0]
    return {**from_manual({"id": tid}), "where": where, "enabled": None, "missing": True}


# --- маршрут -----------------------------------------------------------------------------------------------------

def router_route(routes: dict | None, ip: str, policy: str | None = None) -> str | None:
    """В какой интерфейс роутер отправит адрес: самый длинный префикс, при равенстве — меньшая метрика.
    policy — таблица политики (её нет в ответе — основная таблица). Нет таблиц или подходящей строки — None."""
    if not routes:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    table = (routes.get("tables") or {}).get(policy) if policy else None
    rows = table if table else routes.get("main") or []
    best = None
    for r in rows:
        try:
            net = ipaddress.ip_network(r["dest"], strict=False)
        except (KeyError, ValueError):
            continue
        if addr.version == net.version and addr in net:
            key = (net.prefixlen, -(r.get("metric") or 0))
            if best is None or key > best[0]:
                best = (key, r["iface"])
    return best[1] if best else None


def _table_mode(rows: list, iface: str, own: str | None) -> tuple[str | None, int]:
    """Что таблица маршрутов отдаёт туннелю: ("full", 0) — путь по умолчанию (весь интернет), ("part", N) — только
    N направлений, (None, 0) — ничего. Маршрут в подсеть самого туннеля (адрес туннеля внутри) не считается."""
    defaults = [r for r in rows if r.get("dest") == "0.0.0.0/0" and r.get("iface")]
    if defaults and min(defaults, key=lambda r: r.get("metric") or 0)["iface"] == iface:
        return "full", 0
    try:
        mine = ipaddress.ip_address(own) if own else None
    except ValueError:
        mine = None
    part = 0
    for r in rows:
        if r.get("iface") != iface or r.get("dest") == "0.0.0.0/0":
            continue
        try:
            net = ipaddress.ip_network(r["dest"], strict=False)
        except (KeyError, ValueError):
            continue
        if mine is None or mine.version != net.version or mine not in net:
            part += 1
    return ("part", part) if part else (None, 0)


def tunnel_users(iface: str, routes: dict | None, own: str | None = None) -> dict | None:
    """Кто из клиентов роутера ходит через его туннель iface — по таблицам политик и основной таблице.
    {"policies": [{id, name, mode, routes}] — политики, которые ведут в туннель;
     "users": [{mac, name, active, policy, mode}] — клиенты этих политик поимённо;
     "rest": {mode, routes, count, online} | None — клиенты без своей политики (основная таблица): их много,
     поэтому только числом}. Таблиц или клиентов роутер не дал — None (нечем проверить)."""
    if not routes or routes.get("hosts") is None:
        return None
    tables = routes.get("tables") or {}
    names = routes.get("names") or {}
    modes = {pid: _table_mode(rows, iface, own) for pid, rows in tables.items()}
    rest_mode, rest_routes = _table_mode(routes.get("main") or [], iface, own)
    users, rest = [], []
    for h in routes["hosts"]:
        pid = h.get("policy")
        if pid not in tables:  # без политики или политика без таблицы — основная таблица (как router_route)
            rest.append(h)
            continue
        mode = modes[pid][0]
        if mode:
            users.append({"mac": h.get("mac"), "name": h.get("name"), "active": bool(h.get("active")),
                          "policy": names.get(pid) or pid, "mode": mode})
    users.sort(key=lambda u: (not u["active"], u["mode"] != "full", (u["name"] or "").lower(), u["mac"] or ""))
    return {"policies": [{"id": pid, "name": names.get(pid) or pid, "mode": m, "routes": n}
                         for pid, (m, n) in modes.items() if m],
            "users": users,
            "rest": {"mode": rest_mode, "routes": rest_routes, "count": len(rest),
                     "online": sum(1 for h in rest if h.get("active"))} if rest_mode and rest else None}


def route_kind(t: dict, ip: str | None, ctx: dict) -> str | None:
    """Маршрут до цели: "tunnel" — уходит в этот туннель, "other" — мимо, None — не подтвердить.
    ctx: pc_route(ip) → if_index | None, lan_if, routes (таблицы роутера), policy (политика этого ПК)."""
    if not ip:
        return None
    pc_if = ctx["pc_route"](ip) if ctx.get("pc_route") else None
    if t["where"] == "pc":
        if pc_if is None or t.get("if_index") is None:
            return None
        return "tunnel" if pc_if == t["if_index"] else "other"
    if t["where"] == "router":
        if pc_if is not None and ctx.get("lan_if") is not None and pc_if != ctx["lan_if"]:
            return "other"  # с этого ПК цель уходит не к роутеру (свой VPN ПК и т. п.)
        iface = router_route(ctx.get("routes"), ip, ctx.get("policy"))
        if iface is None:
            return None
        return "tunnel" if iface == t["iface"] else "other"
    return None


def carries_internet(t: dict, ctx: dict) -> bool:
    """Идёт ли интернет этого ПК (маршрут к якорю) через туннель: тогда «нет интернета» его не оправдывает."""
    if t.get("missing"):
        return False
    if t["where"] == "pc":
        return bool(t.get("default_route"))
    if t["where"] == "router" and ctx.get("anchor"):
        return route_kind(t, ctx["anchor"], ctx) == "tunnel"
    return False


# --- U4: счётчики ------------------------------------------------------------------------------------------------

class Traffic:
    """Рост счётчиков туннеля по окну STALL_S и переподключения (счётчик или uptime пошли назад)."""

    def __init__(self):
        self.rx = self.tx = self.uptime = None
        self.first = self.rx_at = self.tx_at = None
        self.tx_since_rx = 0
        self.resets: deque = deque()

    def feed(self, rx, tx, uptime, now: float) -> dict:
        while self.resets and now - self.resets[0] > RESET_WINDOW:
            self.resets.popleft()
        up_back = isinstance(uptime, int) and isinstance(self.uptime, int) and uptime < self.uptime
        if not isinstance(rx, int) or not isinstance(tx, int):
            # счётчиков нет — переподключение видно только по uptime
            if up_back:
                self.resets.append(now)
            self.uptime = uptime if isinstance(uptime, int) else self.uptime
            return self._out(now, known=False, reset=up_back)
        back = up_back or (self.rx is not None and (rx < self.rx or tx < self.tx))
        if self.rx is None or back:
            if back:
                self.resets.append(now)
            self.rx, self.tx, self.first, self.rx_at, self.tx_at, self.tx_since_rx = rx, tx, now, None, None, 0
        else:
            if rx > self.rx:
                self.rx_at, self.tx_since_rx = now, 0
            if tx > self.tx:
                self.tx_at = now
                if rx == self.rx:
                    self.tx_since_rx += tx - self.tx
            self.rx, self.tx = rx, tx
        self.uptime = uptime if isinstance(uptime, int) else self.uptime
        return self._out(now, known=True, reset=back)

    def _out(self, now: float, known: bool, reset: bool = False) -> dict:
        watched = known and self.first is not None and now > self.first
        grew = (lambda at: (at is not None and now - at <= STALL_S) if watched else None)
        quiet_since = self.rx_at if self.rx_at is not None else self.first
        stalled = bool(watched and self.tx_since_rx > STALL_TX and quiet_since is not None
                       and now - quiet_since >= STALL_S)
        every = None
        if len(self.resets) >= RESET_LIMIT:
            span = self.resets[-1] - self.resets[0]
            every = max(1, round(span / (len(self.resets) - 1) / 60))
        return {"rx_grew": grew(self.rx_at), "tx_grew": grew(self.tx_at), "stalled": stalled, "reset": reset,
                "resets": len(self.resets), "reset_every_min": every}


# --- U5: цель, degraded ------------------------------------------------------------------------------------------

class TargetStats:
    """Пробы цели за сутки: потери за 10 минут и «медленнее обычного» (обычный RTT — медиана за сутки)."""

    def __init__(self):
        self.samples: deque = deque(maxlen=4000)

    def add(self, now: float, rtt: float | None) -> None:
        self.samples.append((now, rtt))
        while self.samples and now - self.samples[0][0] > RTT_DAY:
            self.samples.popleft()

    def degraded(self, now: float) -> str | None:
        recent = [r for t, r in self.samples if now - t <= LOSS_WINDOW]
        if len(recent) >= LOSS_MIN:
            loss = recent.count(None) / len(recent)
            if loss > LOSS_LIMIT:
                return f"Потери до цели {loss:.0%} за 10 минут"
        day = [r for _, r in self.samples if r is not None]
        cur = [r for r in recent if r is not None]
        if cur and len(day) >= RTT_MIN_SAMPLES and now - self.samples[0][0] >= RTT_MIN_SPAN:
            usual, now_med = statistics.median(day), statistics.median(cur)
            if now_med > RTT_FACTOR * usual and now_med - usual >= RTT_MIN_GAP:
                return f"Цель отвечает медленно: {now_med:.0f} мс вместо обычных {usual:.0f}"
        return None


# --- U6: привычка сервера отвечать ------------------------------------------------------------------------------

class ServerBook:
    """Отвечает ли сервер VPN на пробы — запоминается (data/vpn_state.json), чтобы молчание сервера, который не
    отвечал никогда, не считалось уликой. Пишется только при смене."""

    def __init__(self, path: Path | None = None, wall=time.time):
        self.path = path
        self.wall = wall
        self.data: dict | None = None
        self.probed: dict[str, float] = {}   # id → монотонное время последней пробы (в памяти)

    def _load(self) -> dict:
        if self.data is None:
            raw = read_state(self.path, {}) if self.path else {}
            servers = raw.get("servers") if isinstance(raw, dict) else None
            servers = servers if isinstance(servers, dict) else {}   # не тот вид — начинаем с чистого листа
            self.data = {k: v for k, v in servers.items() if isinstance(v, dict)}
        return self.data

    def get(self, tid: str) -> dict:
        return dict(self._load().get(tid) or {})

    def record(self, tid: str, ok: bool) -> dict:
        """Итог пробы → {"now", "ever" (отвечал хоть раз, включая сейчас), "before" (отвечал раньше)}."""
        book = self._load()
        rec = book.get(tid) or {}
        before = bool(rec.get("answered"))
        if ok and not before or rec.get("ok") is not ok:
            rec = {**rec, "ok": ok, "at": self.wall()}
            if ok:
                rec["answered"] = rec["at"]
            book[tid] = rec
            if self.path:
                try:
                    write_json(self.path, {"servers": book})
                except OSError:
                    pass
        return {"now": ok, "ever": before or ok, "before": before}

    def last(self, tid: str) -> dict | None:
        rec = self.get(tid)
        if "ok" not in rec:
            return None
        return {"now": rec["ok"], "ever": bool(rec.get("answered")), "before": bool(rec.get("answered")),
                "stale": True}


def state_path() -> Path:
    return data_dir() / "vpn_state.json"


# --- правило решения и диагноз -----------------------------------------------------------------------------------

@dataclass
class Evidence:
    """Улики одного туннеля за опрос (кроме полей самого туннеля: U1–U4 лежат в нём)."""
    reachable: bool = True              # U8: источник туннеля (роутер) ответил
    source_cause: str | None = None
    blocked: str | None = None          # U7: нет интернета / нет сети — причина unknown
    carries: bool = False               # интернет ПК идёт через этот туннель
    internet_down: bool = False
    target: dict | None = None          # {"ok": True/False/None, "rtt_ms", "route": tunnel/other/None, "why"}
    degraded: str | None = None
    traffic: dict = field(default_factory=dict)
    server: dict | None = None          # {"now", "ever", "before"} или None — не пробовали


def _fresh(t: dict) -> bool:
    return t.get("handshake_s") is not None and t["handshake_s"] <= FRESH_HS


def judge(t: dict, cfg: dict, ev: Evidence) -> tuple[str, str | None, list[str]]:
    """Сырой итог опроса: (ok/degraded/fail/idle/off/unknown, причина, пометки). Правило решения V3."""
    notes: list[str] = []
    if t.get("confidence") == "maybe":
        notes.append(NOTE_MAYBE)
    if not ev.reachable:
        return "unknown", ev.source_cause or CAUSE_ROUTER, notes
    if t.get("missing"):
        return "unknown", CAUSE_GONE_ROUTER if t["where"] == "router" else CAUSE_GONE_PC, notes
    # U1: выключен. У адаптера без службы (enabled None) «выключил» и «упал» не различить — считаем «не подключён»
    off = t.get("enabled") is False or (t["where"] == "pc" and t.get("enabled") is None and t.get("link") is False)
    if off:
        if cfg.get("must_be_up"):
            return "fail", CAUSE_OFF_MUST if t.get("enabled") is False else CAUSE_NOT_CONNECTED_MUST, notes
        return "off", CAUSE_OFF if t.get("enabled") is False else CAUSE_NOT_CONNECTED, notes
    if t.get("role") == "server":
        if ev.blocked and not ev.carries:
            return "unknown", ev.blocked, notes
        if t.get("link") is False:
            return "fail", CAUSE_SERVER_DOWN, notes
        return ("ok", None, notes) if t.get("link") else ("unknown", CAUSE_LINK_UNKNOWN, notes)
    if ev.blocked and not ev.carries:
        return "unknown", ev.blocked, notes
    # U5: цель
    tg = ev.target
    if tg is not None:
        if tg.get("route") == "other":
            notes.append(NOTE_ROUTE_OTHER)
        elif tg.get("ok") is None:
            notes.append(f"{CAUSE_TARGET_UNKNOWN}: {tg['why']}" if tg.get("why") else CAUSE_TARGET_UNKNOWN)
        else:
            if tg.get("route") is None and t["where"] != "manual":
                notes.append(NOTE_ROUTE_UNCONFIRMED)
            if tg["ok"]:
                return ("degraded", ev.degraded, notes) if ev.degraded else ("ok", None, notes)
            return "fail", CAUSE_TARGET, notes
    if t["where"] == "manual":
        return "unknown", CAUSE_TARGET_UNKNOWN, notes
    tr = ev.traffic or {}
    if tr.get("reset_every_min"):
        notes.append(DIAG_RECONNECTS.format(tr["reset_every_min"]))
    if t.get("kind") in WG_KINDS:
        if t.get("link") is False:
            return "fail", CAUSE_LINK_DOWN, notes
        if tr.get("stalled"):
            return "fail", CAUSE_STALLED, notes
        if _fresh(t):
            return "ok", None, notes
        never = t.get("handshake") == "never"
        if t.get("handshake") is None and t.get("handshake_s") is None:
            # рукопожатия не видно (на ПК нет wg.exe) — остаются счётчики адаптера
            return ("ok", None, notes) if tr.get("rx_grew") else ("unknown", CAUSE_HS_UNKNOWN, notes)
        if tr.get("tx_grew") or (tr.get("tx_grew") is None and t.get("keepalive_s")):
            return "fail", CAUSE_HS_NEVER if never else CAUSE_HS_OLD, notes
        return "idle", CAUSE_IDLE, notes
    # Остальные виды: канал поднят и есть адрес
    if t.get("link") is True:
        return ("ok", None, notes) if t.get("address") else ("fail", CAUSE_NO_ADDRESS, notes)
    if t.get("link") is False:
        return "fail", CAUSE_LINK_DOWN, notes
    return "unknown", CAUSE_LINK_UNKNOWN, notes


def diagnose(t: dict, cause: str | None, ev: Evidence) -> str | None:
    """Диагноз при сбое — первая подходящая строка таблицы плана; ничего не подошло — сама причина."""
    if cause in (CAUSE_OFF_MUST, CAUSE_NOT_CONNECTED_MUST, CAUSE_SERVER_DOWN) or t.get("missing"):
        return cause
    if ev.carries and ev.internet_down:
        return DIAG_CARRIES
    wg = t.get("kind") in WG_KINDS
    alive = _fresh(t) if wg else t.get("link") is True
    srv = ev.server or {}
    if srv.get("now") is True and not alive:
        return DIAG_SERVER_UP
    if srv.get("now") is False and srv.get("before"):
        return DIAG_SERVER_GONE
    if srv.get("now") is False and not srv.get("ever") and wg and not (ev.target and ev.target.get("ok") is False):
        return DIAG_SERVER_NEVER
    if alive and ev.target and ev.target.get("ok") is False:
        return DIAG_TARGET
    tr = ev.traffic or {}
    if tr.get("stalled"):
        return CAUSE_STALLED
    if tr.get("reset_every_min"):
        return DIAG_RECONNECTS.format(tr["reset_every_min"])
    return cause


# --- проверки снаружи (через сторож Р1) -------------------------------------------------------------------------

class Prober:
    """Цели и серверы — только probe.icmp / probe.tcp_connect; имена — probe.resolve (с кэшем); маршрут ПК —
    probe.route. Каждый метод возвращает {"ok": True/False/None, "rtt_ms", "why"}; None — проверить нельзя."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.names: dict[str, tuple[float, str | None]] = {}

    def address(self, host: str) -> str | None:
        try:
            return str(probe.parse_target(host))
        except probe.Denied:
            pass
        hit = self.names.get(host)
        if hit and self.clock() - hit[0] < RESOLVE_TTL:
            return hit[1]
        try:
            ips = [ip for ip in probe.resolve(host) if ":" not in ip]
        except UserError:
            ips = []
        self.names[host] = (self.clock(), ips[0] if ips else None)
        return self.names[host][1]

    def check(self, ip: str, port: int | None, reason: str, retry: bool = False) -> dict:
        try:
            if port:
                r = probe.tcp_connect(ip, port, reason, TCP_TIMEOUT, retry=retry)
                return {"ok": r["ok"], "rtt_ms": r["rtt_ms"], "why": None if r["ok"] else r["why"]}
            rtt = probe.icmp(ip, reason, TARGET_TIMEOUT_MS, retry=retry)
            return {"ok": rtt is not None, "rtt_ms": rtt, "why": None if rtt is not None else "нет ответа"}
        except probe.Denied as exc:
            return {"ok": None, "rtt_ms": None, "why": str(exc)}

    def pc_route(self, ip: str) -> int | None:
        try:
            return probe.route(ip)["if_index"]
        except (UserError, OSError, KeyError, AttributeError):
            return None


# --- движок ------------------------------------------------------------------------------------------------------

def _wanted_server(t: dict, cfg: dict) -> tuple[dict | None, str]:
    if cfg.get("server"):
        return cfg["server"], "owner"
    srv = t.get("server")
    if not srv:
        return None, "config"
    port = srv.get("port") if t.get("kind") in TCP_KINDS else None
    return {"host": srv["host"], "port": port}, "config"


class Engine:
    """Опрос всех туннелей: улики → judge → diagnose → health. Держит автоматы, счётчики, статистику целей и
    привычки серверов между опросами. oneshot — устойчивое состояние = сырой итог (для `vpn status`)."""

    def __init__(self, settings=load_settings, prober: Prober | None = None, book: ServerBook | None = None,
                 clock=time.monotonic, wall=time.time, feed=None, oneshot: bool = False):
        self.settings = settings
        self.prober = prober or Prober(clock)
        self.book = book if book is not None else ServerBook(None, wall)
        self.clock = clock
        self.wall = wall
        self.feeder = feed          # feed(subject, health, result, cause, rtt_ms, info) — присмотр (vpn_watch)
        self.oneshot = oneshot
        self.health: dict[str, health.Health] = {}
        self.traffic: dict[str, Traffic] = {}
        self.targets: dict[str, TargetStats] = {}
        self.router_health = health.Health()
        self.last: dict | None = None

    def _feed(self, subject: str, h: health.Health, result: str, cause: str | None, rtt,
              info: dict | None = None) -> health.Step:
        """info — что нужно присмотру для текста события: {"name", "notify", "where"} (V4)."""
        if self.feeder is not None:
            return self.feeder(subject, h, result, cause, rtt, info or {})
        return h.feed(result, self.clock(), cause)

    def _target(self, t: dict, cfg: dict, ctx: dict, retry: bool) -> dict | None:
        spec = cfg.get("target")
        if not spec:
            return None
        ip = self.prober.address(spec["host"])
        if ip is None:
            return {"ok": None, "rtt_ms": None, "why": "имя цели не разрешилось", "route": None}
        res = self.prober.check(ip, spec.get("port"), "owner", retry)
        res["route"] = route_kind(t, ip, ctx)
        return res

    def _server(self, t: dict, cfg: dict, prelim: str, retry: bool) -> dict | None:
        spec, reason = _wanted_server(t, cfg)
        if not spec:
            return None
        now = self.clock()
        last = self.book.probed.get(t["id"])
        due = (last is None or now - last >= SERVER_EVERY or
               (prelim == "fail" and now - last >= SERVER_ON_FAIL))
        if not due:
            return self.book.last(t["id"])
        ip = self.prober.address(spec["host"])
        if ip is None:
            return None
        res = self.prober.check(ip, spec.get("port"), reason, retry)
        if res["ok"] is None:
            return self.book.last(t["id"])
        self.book.probed[t["id"]] = now
        return self.book.record(t["id"], bool(res["ok"]))

    def observe(self, src: dict, retry: bool = False) -> dict:
        """Один опрос. src (см. gather): router {tunnels, error, routes, policy} | None, pc (vpn_local.collect) | None,
        internet {internet, cause} | None, lan_if, anchor, pc_route(ip). Возвращает отчёт для показа и среза."""
        settings = self.settings()
        now = self.clock()
        router = src.get("router")
        pc = src.get("pc")
        net = src.get("internet") or {}
        ctx = {"pc_route": src.get("pc_route"), "lan_if": src.get("lan_if"), "anchor": src.get("anchor"),
               "routes": (router or {}).get("routes"), "policy": (router or {}).get("policy")}
        router_ok = router is not None and not router.get("error")

        tunnels: list[dict] = []
        if router_ok:
            tunnels += [from_router(t, ctx["routes"]) for t in router.get("tunnels") or []]
        if pc is not None:
            tunnels += [from_pc(t) for t in pc.get("tunnels") or []]
        tunnels += [from_manual(m) for m in settings["manual"]]
        have = {t["id"] for t in tunnels}
        for tid, cfg in settings["tunnels"].items():
            if tid not in have and cfg.get("watch", True):
                tunnels.append(gone(tid))

        blocked_net = None
        internet_down = net.get("internet") == "fail"
        if internet_down:
            blocked_net = CAUSE_NO_INTERNET
        elif net.get("internet") == "unknown" and net.get("cause") in (CAUSE_NO_NET, CAUSE_NO_GATEWAY):
            blocked_net = net["cause"]

        out, retries = [], []
        for t in tunnels:
            cfg = config_for(t, settings)
            ev = Evidence(internet_down=internet_down)
            if t["where"] == "router" and not router_ok:
                ev.reachable = False
                ev.source_cause = CAUSE_ROUTER if router is not None else CAUSE_ROUTER_UNREAD
            elif t["where"] == "pc" and t.get("missing") and PC_SOURCE.get(t["id"].split(":")[1]) not in \
                    ((pc or {}).get("checked") or []):
                ev.reachable = False
                ev.source_cause = CAUSE_PC_UNREAD
            ev.blocked = blocked_net
            ev.carries = carries_internet(t, ctx)
            tr = self.traffic.setdefault(t["id"], Traffic())
            ev.traffic = tr.feed(t.get("rx"), t.get("tx"), t.get("uptime_s"), now)
            if ev.reachable and not t.get("missing") and cfg["watch"]:
                ev.target = self._target(t, cfg, ctx, retry)
                if ev.target is not None and ev.target.get("ok") is not None and ev.target.get("route") != "other":
                    stats = self.targets.setdefault(t["id"], TargetStats())
                    stats.add(now, ev.target["rtt_ms"] if ev.target["ok"] else None)
                    ev.degraded = stats.degraded(now)
            result, cause, notes = judge(t, cfg, ev)
            if cfg["watch"] and ev.reachable and not t.get("missing") and result in ("ok", "fail", "idle", "degraded"):
                ev.server = self._server(t, cfg, result, retry)
            diagnosis = diagnose(t, cause, ev) if result == "fail" else None
            rtt = ev.target.get("rtt_ms") if ev.target else None
            if self.oneshot or not cfg["watch"]:
                state, step = STATE_OF[result], None
            else:
                h = self.health.setdefault(t["id"], health.Health())
                if h.sensitivity != cfg["sensitivity"]:
                    h.set_sensitivity(cfg["sensitivity"])
                step = self._feed(t["id"], h, result, diagnosis or cause, rtt,
                                  {"name": cfg["label"] or t.get("label"), "id": t["id"], "notify": cfg["notify"],
                                   "where": t["where"]})
                state = step.state
                if step.retry_in:
                    retries.append(step.retry_in)
            out.append({**t, "label": cfg["label"] or t.get("label"), "src_label": t.get("label"), "watch": cfg["watch"],
                        "must_be_up": cfg["must_be_up"], "notify": cfg["notify"],
                        "target_set": bool(cfg.get("target")), "result": result, "state": state, "cause": cause,
                        "diagnosis": diagnosis, "notes": notes, "carries_internet": ev.carries,
                        "route": ev.target.get("route") if ev.target else None, "target_rtt_ms": rtt,
                        "server_answers": (ev.server or {}).get("now"), "traffic": ev.traffic, "step": step})

        router_state = None
        if router is not None:
            r_result = "ok" if router_ok else ("unknown" if blocked_net == CAUSE_NO_NET else "fail")
            cause = None if router_ok else CAUSE_ROUTER
            if self.oneshot:
                router_state = {"state": STATE_OF[r_result], "cause": cause}
            else:
                step = self._feed("router", self.router_health, r_result, cause, None,
                                  {"name": None, "id": "router", "notify": True, "where": "router"})
                router_state = {"state": step.state, "cause": cause, "step": step}
        self.last = {"at": self.wall(), "tunnels": out, "router": router_state,
                     "router_error": (router or {}).get("error"), "internet": src.get("internet"),
                     "pc_errors": (pc or {}).get("errors") or {}, "retry_in": min(retries) if retries else None}
        return self.last


# --- сбор источников по-настоящему -------------------------------------------------------------------------------

class RouterSource:
    """Опрос туннелей роутера (vpn_poll) и его таблиц маршрутов (не чаще ROUTES_TTL)."""

    def __init__(self, host: str, mac: str | None, clock=time.monotonic):
        self.host, self.mac, self.clock = host, mac, clock
        self.poll = None
        self.why = None
        self.routes: dict | None = None
        self.routes_at: float | None = None

    def __call__(self) -> dict | None:
        from lanmap import routers
        if self.poll is None:
            self.poll, self.why = routers.vpn_poll(self.host)
            if self.poll is None:
                # нет модуля или входа — роутерных туннелей нет совсем; недоступен — ошибка (unknown)
                if self.why and self.why.startswith("роутер:"):
                    return {"tunnels": [], "error": self.why}
                return None
        try:
            tunnels = self.poll()
        except Exception as exc:
            self.poll = None  # следующий опрос заново узнаёт роутер и входит
            return {"tunnels": [], "error": str(exc) if isinstance(exc, UserError) else
                    f"роутер не ответил ({type(exc).__name__})"}
        now = self.clock()
        if hasattr(self.poll, "routes") and (self.routes_at is None or now - self.routes_at >= ROUTES_TTL):
            try:
                self.routes, self.routes_at = self.poll.routes(self.mac), now
            except Exception:
                self.routes, self.routes_at = None, now
        r = self.routes or {}
        return {"tunnels": tunnels, "error": None, "routes": r or None, "policy": r.get("policy")}


def gather(host: str | None = None, router: RouterSource | None = None, prober: Prober | None = None) -> dict:
    """Источники для Engine.observe: сеть ПК, туннели ПК и роутера, интернет (U7), маршруты."""
    from lanmap import internet, ops
    from lanmap.collectors import vpn_local
    prober = prober or Prober()
    try:
        net = ops.pick_network(allow_large=True)
    except UserError:
        net = None
    if net is not None:
        probe.GUARD.set_local_networks([net.network])
    try:
        anchors = internet.load_settings()["anchors"]
    except UserError:
        anchors = list(internet.DEFAULT_ANCHORS)
    pc = vpn_local.collect(anchors[0])
    obs = internet.check_once(anchors)
    src = {"pc": pc, "internet": {"internet": obs.internet, "cause": obs.cause}, "anchor": anchors[0],
           "lan_if": net.if_index if net else None, "pc_route": prober.pc_route, "router": None}
    gw = host or (net.gateway if net else None)
    if gw:
        router = router or RouterSource(gw, net.mac if net else None)
        src["router"] = router()
    return src


def status(host: str | None = None) -> dict:
    """`vpn status`: один проход — состояние и причина по каждому туннелю (без серий автомата)."""
    prober = Prober()
    engine = Engine(prober=prober, book=ServerBook(state_path()), oneshot=True)
    return engine.observe(gather(host, prober=prober))


EXIT_OK, EXIT_DEGRADED, EXIT_DOWN, EXIT_UNKNOWN = 0, 1, 2, 3


def exit_code(report: dict) -> int:
    """Код выхода `vpn status` для внешнего мониторинга — по отслеживаемым (watch) туннелям:
    есть down — 2, иначе degraded — 1, иначе unknown — 3, иначе 0 (up / idle / off; отслеживаемых нет — тоже 0)."""
    states = {t.get("state") for t in (report or {}).get("tunnels") or [] if t.get("watch")}
    if "down" in states:
        return EXIT_DOWN
    if "degraded" in states:
        return EXIT_DEGRADED
    if "unknown" in states:
        return EXIT_UNKNOWN
    return EXIT_OK


def current_fields(tid: str, path: Path | None = None) -> dict:
    """Что сейчас записано в data/vpn.json про туннель — в виде полей для set_tunnel (чтобы правка одного поля
    не сбросила остальные). Нет записи — пусто (всё по умолчанию). Для ручного туннеля — ещё server."""
    data = read_state(path or settings_path(), {})
    if not isinstance(data, dict):
        raise UserError("vpn.json: ожидается объект JSON")
    if tid.startswith("manual:"):
        item = next((m for m in _manual_list(data) if isinstance(m, dict) and m.get("id") == tid), None)
        if item is None:
            raise UserError("Такого ручного туннеля нет (список: python -m lanmap vpn list)")
    else:
        tunnels = data.get("tunnels") if isinstance(data.get("tunnels"), dict) else {}
        item = tunnels.get(tid) or {}
    keys = ("watch", "must_be_up", "notify", "sensitivity", "label", "target")
    out = {k: item[k] for k in keys if item.get(k) is not None}
    if isinstance(out.get("target"), str):
        out["target"] = {"host": out["target"]}
    return out


# --- срез: raw/vpn.json по белому списку (Р5) --------------------------------------------------------------------

def snapshot_raw(host: str | None = None) -> dict:
    """Один проход движка для среза → сырой файл raw/vpn.json."""
    prober = Prober()
    engine = Engine(prober=prober, book=ServerBook(state_path()), oneshot=True)
    return raw(engine.observe(gather(host, prober=prober)))


RAW_FIELDS = ("id", "where", "kind", "role", "label", "confidence", "enabled", "link", "uptime_s", "handshake",
              "handshake_s", "peers", "peers_online", "rx", "tx", "default_route", "missing", "watch", "must_be_up",
              "target_set", "result", "state", "cause", "diagnosis", "notes", "route", "carries_internet",
              "notify", "src_label", "users", "prohibit_ipsec")
# поля под другим именем: в имени сырого поля не должно быть target/server (тест-сторож Р5 ловит адреса по имени)
RAW_RENAMED = {"target_rtt_ms": "rtt_ms", "server_answers": "echo_ok"}


def raw(report: dict) -> dict:
    """Отчёт движка → сырой файл среза: только поля из RAW_FIELDS. Адресов целей и серверов, ключей и отпечатков нет."""
    return {"at": report.get("at"),
            "tunnels": [{**{k: t.get(k) for k in RAW_FIELDS}, **{new: t.get(old) for old, new in RAW_RENAMED.items()}}
                        for t in report.get("tunnels") or []],
            "router": {k: v for k, v in (report.get("router") or {}).items() if k in ("state", "cause")} or None,
            "router_error": report.get("router_error"),
            "internet": {k: (report.get("internet") or {}).get(k) for k in ("internet", "cause")}
            if report.get("internet") else None,
            "pc_errors": dict(report.get("pc_errors") or {})}
