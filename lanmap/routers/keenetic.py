"""Keenetic (KeeneticOS) через RCI — только чтение.

Вход: «вызов — ответ» (X-NDM-Challenge): пароль по сети не передаётся, только хэш.
Клиент умеет делать ТОЛЬКО GET-запросы к /rci/… (плюс POST /auth для входа). Любая запись
невозможна на уровне кода: метода для неё нет. Переадресации (3xx) не выполняются: иначе роутер (или кто-то
на его адресе) мог бы увести запрос — с хэшем пароля и cookie — за пределы локальной подсети.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import ipaddress
import json
import re
import urllib.error
import urllib.request

from lanmap import credentials
from lanmap.util import norm_mac

USER_AGENT = "LanMap (read-only)"
FORWARD_KINDS = ("upnp", "static")  # какие пробросы модуль умеет читать (routers.normalize)
VPN_KINDS = ("wireguard", "openvpn", "l2tp", "pptp", "sstp", "ikev2", "ipsec")  # какие VPN читаем (routers.normalize)
# Тип интерфейса в show/interface → вид VPN. На живом роутере проверен только Wireguard (KeeneticOS 5.1);
# остальные типы — по документации KeeneticOS, НЕ ПРОВЕРЕНО на живом роутере.
VPN_TYPES = {"wireguard": "wireguard", "openvpn": "openvpn", "l2tp": "l2tp", "pptp": "pptp", "sstp": "sstp",
             "ike": "ikev2", "ikev2": "ikev2", "ipsec": "ipsec"}
NEVER = 2147483647  # last-handshake: рукопожатия не было ни разу
# Чтение всей конфигурации (GET interface) отдаёт пароли Wi-Fi — его НЕТ. Для WireGuard читается только узкая
# ветка interface/<имя>/wireguard (публичный ключ пира, адрес сервера, keepalive, allow-ips, параметры AmneziaWG),
# и из неё сразу берутся поля по белому списку (_wg_conf).
WG_CONF = "interface/{}/wireguard"
_IFACE_ID = re.compile(r"[A-Za-z][A-Za-z0-9]{0,31}")
_SECRET_KEY = re.compile(r"private|psk|secret|password|passwd|pre-?shared", re.I)

# Что читаем с роутера: имя в срезе → путь RCI. Всё — чтение (show/… и чтение конфигурации).
READS = {
    "version": "show/version",
    "system": "show/system",
    "hotspot": "show/ip/hotspot",          # клиенты: имя, IP, MAC, Wi-Fi/кабель, сигнал, время
    "known_hosts": "known/host",           # зарегистрированные владельцем устройства (подписи)
    "dhcp_bindings": "show/ip/dhcp/bindings",
    "dhcp_hosts": "ip/dhcp/host",          # резервации DHCP (чтение конфигурации): закреплённые адреса
    "associations": "show/associations",   # Wi-Fi-ассоциации
    "mws": "show/mws/member",              # mesh-узлы (если есть)
    "static_nat": "ip/static",             # пробросы портов (конфигурация)
    "upnp_redirects": "show/upnp/redirect",
    "upnp_config": "upnp",
    "interfaces": "show/interface",
    "internet": "show/internet/status",    # выход в интернет глазами роутера (C1): берём только флаги
}


class KeeneticError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """3xx не выполняется, а приходит как HTTPError: запросы идут только на адрес шлюза."""

    def redirect_request(self, *args, **kwargs):
        return None


def _opener(*handlers) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(), *handlers)


def credential_target(host: str) -> str:
    return f"router:{host}"


def is_keenetic(host: str, timeout: float = 4) -> str | None:
    """Модель (X-NDM-Product), если по адресу отвечает Keenetic. Без входа."""
    opener = _opener()
    try:
        opener.open(urllib.request.Request(f"http://{host}/auth", headers={"User-Agent": USER_AGENT}), timeout=timeout)
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.headers.get("X-NDM-Challenge"):
            return exc.headers.get("X-NDM-Product") or exc.headers.get("X-NDM-Realm") or "Keenetic"
    except Exception:
        return None
    return None


class KeeneticClient:
    def __init__(self, host: str, timeout: float = 6):
        self.base = f"http://{host}"
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = _opener(urllib.request.HTTPCookieProcessor(self.jar))

    def _request(self, path: str, data: bytes | None = None):
        headers = {"User-Agent": USER_AGENT}
        if data is not None:
            headers["Content-Type"] = "application/json"
        return self.opener.open(urllib.request.Request(self.base + path, data=data, headers=headers), timeout=self.timeout)

    def login(self, username: str, password: str) -> None:
        try:
            self._request("/auth")
            return  # уже авторизованы
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code != 401:
                raise KeeneticError(f"роутер ответил HTTP {exc.code} на /auth")
            realm = exc.headers.get("X-NDM-Realm", "")
            challenge = exc.headers.get("X-NDM-Challenge", "")
        if not challenge:
            raise KeeneticError("роутер не прислал X-NDM-Challenge — это не Keenetic?")
        md5 = hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()
        answer = hashlib.sha256((challenge + md5).encode()).hexdigest()
        body = json.dumps({"login": username, "password": answer}).encode()
        try:
            self._request("/auth", body)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code == 401:
                raise KeeneticError("неверный логин или пароль") from None
            raise KeeneticError(f"вход не удался: HTTP {exc.code}") from None

    def get(self, rci_path: str):
        """Только чтение: GET /rci/<путь>."""
        try:
            with self._request("/rci/" + rci_path.lstrip("/")) as resp:
                return json.loads(resp.read().decode("utf-8", "replace") or "null")
        except urllib.error.HTTPError as exc:
            exc.close()
            raise KeeneticError(f"{rci_path}: HTTP {exc.code}") from None


def check_login(host: str, username: str, password: str) -> None:
    """Проверить логин и пароль входом в роутер (только /auth). Ошибка — KeeneticError без пароля в тексте."""
    KeeneticClient(host).login(username, password)


def connect(host: str) -> KeeneticClient:
    cred = credentials.load(credential_target(host))
    if not cred:
        raise KeeneticError("нет сохранённого входа в роутер: python -m lanmap router login")
    client = KeeneticClient(host)
    client.login(*cred)
    return client


def collect(host: str) -> dict:
    """Все чтения из READS. Ошибки отдельных путей сохраняются, а не роняют срез."""
    out: dict = {"host": host, "kind": "keenetic", "data": {}, "errors": {}}
    try:
        client = connect(host)
    except Exception as exc:
        out["errors"]["login"] = str(exc)
        return out
    for name, path in READS.items():
        try:
            out["data"][name] = hide_keys(client.get(path))
        except Exception as exc:
            out["errors"][name] = str(exc)
    if isinstance(out["data"].get("interfaces"), dict):
        out["data"]["vpn_conf"] = {}
        _read_wg_conf(client, out["data"]["interfaces"], out["data"]["vpn_conf"], out["errors"])
    return out


def key_fp(key) -> str | None:
    """Короткий отпечаток публичного ключа (Р5): сопоставить пира между опросами, не храня ключ."""
    return hashlib.sha256(key.encode()).hexdigest()[:12] if isinstance(key, str) and key else None


def hide_keys(value):
    """Ответ роутера без ключей: public-key → public-key-fp (отпечаток), поля с private/psk/secret/password — прочь."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k == "public-key":
                out["public-key-fp"] = key_fp(v)
            elif not _SECRET_KEY.search(str(k)):
                out[k] = hide_keys(v)
        return out
    if isinstance(value, list):
        return [hide_keys(v) for v in value]
    return value


def _vpn_kind(iface) -> str | None:
    return VPN_TYPES.get(str(iface.get("type") or "").lower()) if isinstance(iface, dict) else None


def _prefix(mask) -> int | None:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def _wg_conf(conf) -> dict | None:
    """Узкая ветка конфигурации WireGuard → только нужные поля. Ключ пира — отпечатком, остальное отбрасывается."""
    if not isinstance(conf, dict):
        return None
    asc = conf.get("asc") if isinstance(conf.get("asc"), dict) else {}

    def num(name, default=0):
        try:
            return int(asc.get(name, default))
        except (TypeError, ValueError):
            return default
    # AmneziaWG: мусорные пакеты (jc), сдвиги (s1, s2) или свои заголовки (h1–h4 ≠ 1–4 стандартного WireGuard)
    amnezia = bool(asc) and (num("jc") > 0 or num("s1") > 0 or num("s2") > 0
                             or any(num(f"h{i}", i) not in (0, i) for i in range(1, 5)))
    peers = []
    for p in _list(conf.get("peer")):
        if not isinstance(p, dict):
            continue
        keepalive = (p.get("keepalive-interval") or {}).get("interval") if isinstance(p.get("keepalive-interval"), dict) else None
        allowed = []
        for a in _list(p.get("allow-ips")):
            if isinstance(a, dict) and a.get("address"):
                length = _prefix(a.get("mask") or "255.255.255.255")
                allowed.append(f"{a['address']}/{length}" if length is not None else a["address"])
        endpoint = p.get("endpoint")
        peers.append({
            "fp": key_fp(p.get("key")),
            "label": p.get("comment") or None,
            "endpoint": (endpoint.get("address") if isinstance(endpoint, dict) else None) or None,
            "keepalive_s": int(keepalive) if str(keepalive or "").isdigit() else None,
            "allowed": allowed,
        })
    return {"amnezia": amnezia, "peers": peers}


def _read_wg_conf(client, ifaces: dict, conf: dict, errors: dict, missing_only: bool = False) -> None:
    """Конфигурация каждого WireGuard-интерфейса в conf[имя]. Сбой одного — строка в errors["vpn_conf"]."""
    failed = []
    for iid, iface in ifaces.items():
        if _vpn_kind(iface) != "wireguard" or not _IFACE_ID.fullmatch(str(iid)) or (missing_only and iid in conf):
            continue
        try:
            conf[iid] = _wg_conf(client.get(WG_CONF.format(iid)))
        except KeeneticError as exc:
            if "HTTP 401" in str(exc):
                raise
            failed.append(f"{iid}: {exc}")
    if failed:
        errors["vpn_conf"] = "; ".join(failed)


def vpn_poll(host: str):
    """Для присмотра: функция, которая читает show/interface и отдаёт туннели в общем формате (vpn).
    Конфигурацию WireGuard читает один раз на интерфейс (и для новых); вход повторяется, только если роутер
    забыл сессию (401)."""
    client = connect(host)
    conf: dict = {}

    def once() -> list[dict]:
        ifaces = hide_keys(client.get(READS["interfaces"]))
        if not isinstance(ifaces, dict):
            raise KeeneticError("show/interface: неожиданный ответ")
        _read_wg_conf(client, ifaces, conf, {}, missing_only=True)
        return _vpn({"interfaces": ifaces, "vpn_conf": conf}, {})[0]

    def again(fn):
        nonlocal client
        try:
            return fn()
        except KeeneticError as exc:
            if "HTTP 401" not in str(exc):
                raise
            client = connect(host)
            return fn()

    def poll() -> list[dict]:
        return again(once)

    def routes(mac: str | None = None) -> dict:
        """Куда роутер отправит адрес (для V3: «цель уходит в туннель?»): основная таблица (show/ip/route),
        таблицы политик (show/ip/policy) и политика этого ПК по его MAC (поле policy клиента в show/ip/hotspot).
        {"main": [{dest, iface, metric}], "tables": {политика: [...]}, "names": {политика: описание},
         "policy": имя или None (основная таблица),
         "hosts": [{mac, policy, active, name}] — клиенты роутера и их политики (None — клиентов не прочитали)}."""
        def read():
            main = _routes(client.get(READS_ROUTES["route"]))
            try:
                pol = client.get(READS_ROUTES["policy"])
            except KeeneticError as exc:
                if "HTTP 401" in str(exc):
                    raise
                pol = {}
            items = [(name, v) for name, v in (pol.items() if isinstance(pol, dict) else ()) if isinstance(v, dict)]
            tables = {name: _routes(((v.get("route4") or {}).get("route")) if isinstance(v.get("route4"), dict)
                                    else None) for name, v in items}
            names = {name: str(v["description"]) for name, v in items if v.get("description")}
            try:
                raw_hosts = client.get(READS["hotspot"])
            except KeeneticError as exc:
                if "HTTP 401" in str(exc):
                    raise
                raw_hosts = None
            hosts = None
            if raw_hosts is not None:
                raw_hosts = raw_hosts.get("host") if isinstance(raw_hosts, dict) else raw_hosts
                hosts = [{"mac": norm_mac(h.get("mac")), "policy": h.get("policy") or None,
                          "active": bool(h.get("active")),
                          "name": clean_label(h.get("name")) if h.get("registered") else (h.get("hostname") or None)}
                         for h in _list(raw_hosts) if isinstance(h, dict) and norm_mac(h.get("mac"))]
            policy = None
            if mac and hosts:
                want = norm_mac(mac)
                policy = next((h["policy"] for h in hosts if h["mac"] == want), None)
            return {"main": main, "tables": tables, "names": names, "policy": policy, "hosts": hosts}
        return again(read)

    poll.routes = routes
    return poll


# Маршруты для проверки цели (V3). Проверено на живом роутере (KeeneticOS 5.1); принадлежность клиента к политике —
# поле policy в show/ip/hotspot (пусто — политика по умолчанию, то есть основная таблица).
READS_ROUTES = {"route": "show/ip/route", "policy": "show/ip/policy"}


def _routes(rows) -> list[dict]:
    """Строки таблицы маршрутов → [{dest "a.b.c.d/len", iface, metric}]; отвергающие (rejecting) — прочь."""
    out = []
    for r in _list(rows):
        if not isinstance(r, dict) or r.get("rejecting") or not r.get("interface"):
            continue
        try:
            dest = str(ipaddress.ip_network(str(r.get("destination")), strict=False))
        except ValueError:
            continue
        metric = r.get("metric") if isinstance(r.get("metric"), int) and not isinstance(r.get("metric"), bool) else 0
        out.append({"dest": dest, "iface": str(r["interface"]), "metric": metric})
    return out


def _vpn(data: dict, errors: dict) -> tuple[list[dict], list[str]]:
    """Туннели из show/interface (+ конфигурация WireGuard) → (vpn, vpn_kinds). show/interface не прочитан — VPN
    неизвестны: ([], []). Прочитан — все виды из VPN_KINDS известны целиком: туннелей нет — значит, их нет."""
    ifaces = data.get("interfaces")
    if not isinstance(ifaces, dict) or "interfaces" in errors:
        return [], []
    conf_all = data.get("vpn_conf") or {}
    tunnels = []
    for iid, f in ifaces.items():
        kind = _vpn_kind(f)
        if not kind:
            continue
        layer = (f.get("summary") or {}).get("layer") or {}
        if layer.get("conf"):
            enabled = layer["conf"] != "disabled"
        else:
            enabled = {"up": True, "down": False}.get(f.get("state"))
        link = {"yes": True, "no": False}.get(f.get("connected"), {"up": True, "down": False}.get(f.get("link")))
        conf = conf_all.get(iid) if kind == "wireguard" else None
        conf_peers = {p["fp"]: p for p in (conf or {}).get("peers") or [] if p.get("fp")}
        wg = f.get("wireguard") if isinstance(f.get("wireguard"), dict) else {}
        peers = []
        for p in _list(wg.get("peer")):
            if not isinstance(p, dict):
                continue
            fp = p.get("public-key-fp") or key_fp(p.get("public-key"))
            c = conf_peers.get(fp, {})
            addr, port = p.get("remote-endpoint-address"), p.get("remote-port")
            endpoint = f"{addr}:{port}" if addr and addr not in ("0.0.0.0", "::") and port else c.get("endpoint")
            hs = p.get("last-handshake")
            if isinstance(hs, int) and not isinstance(hs, bool) and 0 <= hs < NEVER:
                last, handshake = hs, "seen"
            elif isinstance(hs, int) and hs >= NEVER:
                last, handshake = None, "never"
            else:
                last, handshake = None, None
            peers.append({
                "fp": fp, "label": p.get("description") or c.get("label"), "endpoint": endpoint,
                "last_handshake_s": last, "handshake": handshake,
                "rx": p.get("rxbytes"), "tx": p.get("txbytes"),
                "online": p.get("online") if isinstance(p.get("online"), bool) else None,
                "enabled": p.get("enabled") if isinstance(p.get("enabled"), bool) else None,
                "keepalive_s": c.get("keepalive_s"), "allowed": c.get("allowed") if c else None,
            })
        if kind != "wireguard":
            role = "client"  # OpenVPN/L2TP/PPTP/SSTP/IKE-интерфейсы Keenetic — подключения к серверу (по документации)
        elif conf is None:
            role = None
        elif any(p.get("endpoint") for p in conf["peers"]):
            role = "client"   # у пира задан адрес сервера — мы подключаемся
        else:
            role = "server" if conf["peers"] else None  # пиры без адреса — подключаются к нам
        lp = wg.get("listen-port")
        listen_port = lp if isinstance(lp, int) and not isinstance(lp, bool) and 0 < lp < 65536 else None
        via = next((p.get("via") for p in _list(wg.get("peer")) if isinstance(p, dict) and p.get("via")), None)
        address = f.get("address") if f.get("address") not in (None, "", "0.0.0.0") else None
        uptime = f.get("uptime") if isinstance(f.get("uptime"), int) and not isinstance(f.get("uptime"), bool) else None
        tunnels.append({
            "id": iid, "kind": kind, "role": role, "label": f.get("description") or None,
            "enabled": enabled, "link": link, "uptime_s": uptime, "address": address, "via": via,
            "amnezia": conf.get("amnezia") if conf else None, "listen_port": listen_port, "peers": peers,
        })
    return tunnels, list(VPN_KINDS)


def wan_status(data) -> dict:
    """show/internet/status → {"internet", "gateway" (виден ли шлюз провайдера), "dns", "enabled"}: только флаги
    True / False / None, без адресов и имён интерфейсов."""
    if not isinstance(data, dict):
        raise KeeneticError("show/internet/status: неожиданный ответ")
    flag = lambda v: v if isinstance(v, bool) else None  # noqa: E731
    return {"internet": flag(data.get("internet")), "gateway": flag(data.get("gateway-accessible")),
            "dns": flag(data.get("dns-accessible")), "enabled": flag(data.get("enabled"))}


def wan_poll(host: str):
    """Для присмотра за интернетом (C1): функция, которая читает show/internet/status и отдаёт wan_status.
    Вход повторяется, только если роутер забыл сессию (401)."""
    client = connect(host)

    def poll() -> dict:
        nonlocal client
        try:
            return wan_status(client.get(READS["internet"]))
        except KeeneticError as exc:
            if "HTTP 401" not in str(exc):
                raise
            client = connect(host)
            return wan_status(client.get(READS["internet"]))
    return poll


def presence(host: str):
    """Для «Найти устройство»: функция, которая читает только список клиентов (show/ip/hotspot) в общем формате.
    Вход один раз; повторный — только если роутер забыл сессию."""
    client = connect(host)

    def poll() -> list[dict]:
        nonlocal client
        try:
            data = client.get(READS["hotspot"])
        except KeeneticError as exc:
            if "HTTP 401" not in str(exc):
                raise
            client = connect(host)
            data = client.get(READS["hotspot"])
        return normalize({"data": {"hotspot": data}})["clients"]

    return poll


def _list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


_AUTO_LABEL = re.compile(r"\s+-\s+[^-]*\bnetwork\s+-\s+\d{4}-\d\d-\d\d.*$", re.I)
_MAC_LIKE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.I)


def clean_label(name: str | None) -> str | None:
    """Keenetic подписывает новые устройства как «<имя> - Home network - <дата>»: оставляем только имя.
    Если вместо имени MAC-адрес — подписи по сути нет."""
    if not name:
        return None
    name = _AUTO_LABEL.sub("", name).strip()
    return None if not name or _MAC_LIKE.match(name) else name


def normalize(raw: dict) -> dict:
    """Ответы Keenetic → общий формат модулей роутеров (см. lanmap.routers.normalize_doc)."""
    data = raw.get("data", {})
    ifaces = data.get("interfaces") or {}
    version = data.get("version") or {}

    def band(ap: str | None) -> str | None:
        if not ap:
            return None
        channel = (ifaces.get(ap.split("/")[0]) or {}).get("channel")
        try:
            return "2,4 ГГц" if int(channel) <= 14 else "5 ГГц"
        except (TypeError, ValueError):
            return None

    clients = []
    for h in _list((data.get("hotspot") or {}).get("host")):
        iface = h.get("interface") or {}
        ap = h.get("ap")
        wifi = bool(ap or h.get("ssid"))
        link = None
        if h.get("active"):
            link = "wifi" if wifi else ("wired" if h.get("port") is not None else None)
        clients.append({
            "mac": h.get("mac"),
            "ip": h.get("ip") if h.get("ip") not in (None, "", "0.0.0.0") else None,
            "label": clean_label(h.get("name")) if h.get("registered") else None,
            "hostname": h.get("hostname") or None,
            "registered": bool(h.get("registered")),
            "active": bool(h.get("active")),
            "segment": iface.get("name") or iface.get("description"),
            "link": link,
            "ssid": h.get("ssid"),
            "band": band(ap),
            "ap": ap,
            "rssi": h.get("rssi"),
            "txrate": h.get("txrate"),
            "port": h.get("port"),
            "speed": h.get("speed"),
            "uptime_s": h.get("uptime"),
            "first_seen_s_ago": h.get("first-seen"),
            "last_seen_s_ago": h.get("last-seen"),
            "access": h.get("access"),
            "via": h.get("via"),
            "dhcp": bool(h.get("dhcp")),   # адрес выдан этому MAC по DHCP (у устройства за мостом аренды нет)
        })

    forwards = []
    for e in _list((data.get("upnp_redirects") or {}).get("entry")):
        forwards.append({"kind": "upnp", "protocol": e.get("protocol"), "port": e.get("port"),
                         "to_ip": e.get("to-address"), "to_port": e.get("to-port"),
                         "description": e.get("description"), "interface": e.get("interface")})
    for e in _list(data.get("static_nat")):
        if isinstance(e, dict):
            forwards.append({"kind": "static", "protocol": e.get("protocol"), "port": e.get("port"),
                             "to_ip": e.get("to-host") or e.get("to-address"), "to_port": e.get("to-port") or e.get("port"),
                             "description": e.get("comment") or e.get("description"), "interface": e.get("interface")})
    # Резервации DHCP. В старых срезах чтения не было (или оно не удалось) — тогда None: «нечем проверить»
    reservations = None
    if "dhcp_hosts" in data and "dhcp_hosts" not in (raw.get("errors") or {}):
        reservations = [{"mac": (h.get("mac") or "").lower(), "ip": h.get("ip")}
                        for h in _list(data.get("dhcp_hosts")) if isinstance(h, dict) and h.get("mac")]
    # Виды пробросов, прочитанные целиком: чтение не упало и секция есть в срезе
    errors = raw.get("errors") or {}
    forward_kinds = [kind for kind, name in (("upnp", "upnp_redirects"), ("static", "static_nat"))
                     if name in data and name not in errors]
    vpn, vpn_kinds = _vpn(data, errors)
    return {
        "vpn": vpn,
        "vpn_kinds": vpn_kinds,
        "kind": "keenetic",
        "model": version.get("model") or version.get("device"),
        "firmware": version.get("title") or version.get("release"),
        "clients": clients,
        "forwards": forwards,
        "forward_kinds": forward_kinds,
        "reservations": reservations,
        "errors": raw.get("errors", {}),
    }
