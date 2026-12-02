"""Точечная перепроверка одной находки: заново собрать только нужные улики и прогнать ту же проверку.

Только чтение и только локальная подсеть, те же сборщики, что у среза. Итог:
- present — находка на месте;
- gone — исчезла. Только если есть доказательство, что устройство на связи и по адресу то же
  устройство (ARP, ответ порта, ping): выключенная приставка не должна выглядеть исправленной;
- unknown — нечем проверить (не ответило, адрес занял другой, нет входа в роутер).

Порт: отказ (RST) — устройство на связи и порт закрыт, это gone сразу. Молчание порта у живого устройства —
unknown с пометкой silent: так бывает и при сбое, и при файрволе с DROP. Серию молчаний считает
security.record_recheck: после SILENT_STREAK перепроверок подряд (с паузой) молчание считается закрытием.
"""
from __future__ import annotations

import concurrent.futures
import copy
import socket
from pathlib import Path

from lanmap import security
from lanmap.collectors import ScanContext
from lanmap.util import read_json

PORTS = {"TELNET_OPEN": [23], "CAMERA_XM_PORT": [34567], "ADB_EXPOSED": [5555],
         "NAS_EXTRA_SERVICES": sorted(security.NAS_EXTRA_PORTS)}
SMB_CHECKS = {"SMB_SIGNING", "SMB1_ENABLED"}
FORWARD_CHECKS = {"UPNP_PORT_MAPPINGS", "STATIC_PORT_FORWARD"}
VPN_CHECKS = {"VPN_PPTP", "VPN_L2TP_NO_IPSEC", "VPN_STALE_PEER", "VPN_SERVER_OPEN"}
SUPPORTED = set(PORTS) | SMB_CHECKS | FORWARD_CHECKS | VPN_CHECKS | {"CAMERA_ONVIF_ANON", "CAMERA_PASSWORD_LEAK"}

GONE = {
    "TELNET_OPEN": "порт 23 закрыт",
    "CAMERA_XM_PORT": "порт 34567 закрыт",
    "ADB_EXPOSED": "порт 5555 закрыт",
    "NAS_EXTRA_SERVICES": "лишние службы закрыты",
    "SMB_SIGNING": "подпись SMB обязательна (или SMB выключен)",
    "SMB1_ENABLED": "SMB1 больше не принимается",
    "CAMERA_ONVIF_ANON": "ONVIF просит пароль или не отвечает",
    "CAMERA_PASSWORD_LEAK": "без пароля камера больше не выдаёт адрес кадра с паролем",
    "UPNP_PORT_MAPPINGS": "у роутера нет UPnP-пробросов к устройству",
    "STATIC_PORT_FORWARD": "у роутера нет пробросов к устройству",
    "VPN_PPTP": "PPTP-туннелей больше нет",
    "VPN_L2TP_NO_IPSEC": "IPsec для L2TP больше не запрещён",
    "VPN_STALE_PEER": "забытых ключей у VPN-сервера больше нет",
    "VPN_SERVER_OPEN": "VPN-сервер роутера выключен",
}


class Probes:
    """Все сетевые вызовы перепроверки. Тесты подставляют свои."""

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx

    def tcp(self, ip: str, port: int) -> str:
        """open — соединился; closed — устройство ответило отказом (значит, на связи); silent — тишина."""
        try:
            with socket.create_connection((ip, port), timeout=1.5, source_address=(self.ctx.local_ip, 0)):
                return "open"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "silent"

    def mac(self, ip: str) -> str | None:
        from lanmap.collectors import discovery
        return discovery._send_arp((ip, self.ctx.local_ip)).get("mac")

    def ping(self, ip: str) -> bool:
        from lanmap.collectors import live
        try:
            return any(live.icmp_echo(ip, 800) for _ in range(2))
        except Exception:  # не Windows
            return False

    def smb(self, ip: str) -> dict:
        from lanmap.collectors import protocols
        return protocols.smb_probe(self.ctx, ip)

    def onvif(self, url: str) -> dict:
        from lanmap.collectors import protocols
        return protocols.onvif_info(self.ctx, url)

    def onvif_leak(self, ip: str, url: str) -> dict:
        from lanmap.collectors import onvif
        return onvif.snapshot_leak(self.ctx, ip, url)

    def windows(self) -> dict:
        from lanmap.collectors import windows
        return windows.collect()

    def router(self) -> dict | None:
        from lanmap import routers
        return routers.collect(self.ctx.gateway) if self.ctx.gateway else None

    def vpn_pc(self) -> dict:
        """VPN этого ПК: службы, VPN Windows и параметр реестра (только чтение)."""
        from lanmap.collectors import vpn_local
        return vpn_local.collect()

    def igd(self, descriptions: list[dict]) -> dict:
        from lanmap.collectors import igd
        return igd.collect(self.ctx, descriptions)


def _out(result: str, detail: str) -> dict:
    return {"result": result, "detail": detail}


def run(check_id: str, finding: dict, model: dict, snapshot: Path, ctx: ScanContext, probes: Probes | None = None) -> dict:
    """Перепроверить находку последнего среза → {"result": present|gone|unknown, "detail"}."""
    probes = probes or Probes(ctx)
    check = security.BY_ID.get(check_id)
    if check is None or check_id not in SUPPORTED:
        return _out("unknown", "эту проверку пока можно повторить только новым срезом")
    raw = Path(snapshot) / "raw"
    snap_net = ((model.get("meta") or {}).get("interface") or {}).get("network")
    if snap_net and snap_net != ctx.network:
        return _out("unknown", f"компьютер сейчас в другой сети ({ctx.network}), а срез — из {snap_net}")
    if check_id in FORWARD_CHECKS:
        return _forwards(check, finding, model, raw, probes, ctx)
    if check_id in VPN_CHECKS:
        return _vpn(check, finding, model, raw, probes, ctx)

    ips = [x for x in finding.get("ips") or [] if ctx.in_scope(x)]
    if not ips:
        return _out("unknown", "адрес устройства вне локальной подсети")
    dev = next((d for d in model.get("devices") or [] if d["key"] == finding["key"]), None)
    if dev is None:
        return _out("unknown", "устройства нет в последнем срезе")

    local = bool(dev.get("is_local")) or ctx.local_ip in ips
    ip, alive = (ctx.local_ip if ctx.local_ip in ips else ips[0]), local
    if not local:
        # Адресов несколько (у камер Xiongmai заводской адрес бывает общим на несколько камер): берём тот,
        # где по ARP отвечает этот же MAC. Ответил чужой MAC, а своего нет — адрес занял другой
        want = (dev.get("mac") or "").upper()
        answers = [(x, (probes.mac(x) or "").upper()) for x in ips]
        mine = [x for x, mac in answers if mac and (not want or mac == want)]
        if mine:
            ip, alive = mine[0], True
        elif any(mac for _, mac in answers):
            return _out("unknown", "по адресу устройства теперь другое устройство — сделай новый срез")

    if check_id == "ADB_EXPOSED" and finding.get("port") is None:
        # ADB найден только по объявлению mDNS (беспроводная отладка Android 11+ — на случайном порту)
        return _out("unknown", "ADB виден только по объявлению в сети — перепроверит новый срез")

    fresh = copy.deepcopy(dev)
    fresh["alive"] = True
    facts = fresh.setdefault("facts", {})
    windows = model.get("windows")

    # Дал ли опрос определённый ответ: без него отсутствие находки — не «исчезла», а «нечем проверить»
    definite, silent = True, False
    if check_id in PORTS:
        ports = PORTS[check_id]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(ports)) as pool:
            states = dict(zip(ports, pool.map(lambda p: probes.tcp(ip, p), ports)))
        alive = alive or any(s != "silent" for s in states.values())
        # Решают только порты самой находки (у хранилища — те, что были открыты): прочие могут молчать всегда
        relevant = [p for p in finding.get("ports") or ([finding["port"]] if finding.get("port") else ports)
                    if p in states] or ports
        silent = any(states[p] == "silent" for p in relevant)
        definite = not silent
        fresh["services"] = ([s for s in fresh.get("services") or [] if s["port"] not in states]
                             + [{"port": p} for p, s in states.items() if s == "open"])
        facts["mdns_services"] = []  # объявления mDNS заново не слушаем: решает порт
    elif check_id in SMB_CHECKS:
        s = probes.smb(ip)
        alive = alive or s.get("smb1") is not None or bool(s.get("status"))
        facts["smb"] = s if s.get("dialect") else None
        facts["smb1"] = s.get("smb1")
        if check_id == "SMB1_ENABLED":
            definite = s.get("smb1") is not None
            if local:
                windows = probes.windows()
        else:
            definite = bool(s.get("status")) or bool(s.get("port_closed"))
    elif check_id == "CAMERA_ONVIF_ANON":
        known = next((o.get("url") for o in read_json(raw / "onvif.json", []) or [] if o.get("ip") == ip), None)
        o = probes.onvif(known or f"http://{ip}/onvif/device_service")
        if o.get("anonymous"):
            facts["onvif"] = {**(o.get("fields") or {}), "anonymous": True}
        else:
            facts["onvif"] = {"auth_required": True} if o.get("auth_required") else {}
        definite = bool(o.get("anonymous") or o.get("auth_required") or str(o.get("error") or "").startswith("HTTP"))
        alive = alive or definite
    elif check_id == "CAMERA_PASSWORD_LEAK":
        known = next((o.get("url") for o in read_json(raw / "onvif.json", []) or [] if o.get("ip") == ip), None)
        o = probes.onvif_leak(ip, known or f"http://{ip}/onvif/device_service")
        facts["onvif_leak"] = o.get("leak")
        definite = o.get("leak") is not None
        alive = alive or definite

    mini = {"devices": [fresh], "meta": {}, "windows": windows}
    ok, hits = check.detect(security.Ctx(model=mini, raw=raw, tested=None))
    if not ok:
        return _out("unknown", check.needs or "нет нужных данных")
    hit = next((h for h in hits if h["key"] == finding["key"]), None)
    if hit:
        return _out("present", hit["detail"])
    if not alive and not probes.ping(ip):
        return _out("unknown", "устройство не ответило — включено ли оно?")
    if silent:
        quiet = ", ".join(str(p) for p in relevant if states[p] == "silent")
        return {**_out("unknown", f"устройство на связи, а порт {quiet} молчит — закрыт файрволом или сбой"),
                "silent": True}
    if not definite:
        return _out("unknown", "устройство на связи, но не ответило на проверку — попробуй позже или сделай срез")
    return _out("gone", GONE[check_id])


def _forwards(check, finding: dict, model: dict, raw: Path, probes: Probes, ctx: ScanContext) -> dict:
    """Пробросы: заново спросить роутер (модуль) и шлюз по UPnP. Устройство само может быть выключено."""
    from lanmap import routers
    from lanmap.collectors import igd
    gateway = next((d for d in model.get("devices") or [] if d.get("is_gateway")), None)
    want = ((gateway or {}).get("mac") or "").upper()
    now = (probes.mac(ctx.gateway) or "").upper() if ctx.gateway else ""
    if want and now and want != now:
        return _out("unknown", "сейчас другой роутер, не тот, что в срезе")
    router_error = None
    try:
        raw_router = probes.router()
        # Хоть одно чтение роутера не удалось — список пробросов мог прийти неполным
        if raw_router and raw_router.get("errors"):
            router_error = "роутер ответил не на все запросы: " + ", ".join(sorted(raw_router["errors"]))
            raw_router = None
        router = routers.normalize(raw_router)
    except Exception as exc:
        router = None
        router_error = f"роутер: {exc.__class__.__name__}"
    gw = None
    if check.id == "UPNP_PORT_MAPPINGS" and router is None:
        try:
            gw = igd.normalize(probes.igd(read_json(raw / "upnp.json", []) or []))
        except Exception:
            gw = None
    mini = {"devices": model.get("devices") or [], "meta": {}, "router": router, "igd": gw}
    ok, hits = check.detect(security.Ctx(model=mini, raw=raw, tested=None))
    if not ok:
        return _out("unknown", router_error or check.needs or "роутер не ответил")
    ips = set(finding.get("ips") or [])
    hit = next((h for h in hits if h["key"] == finding["key"] or ips & set(h.get("ips") or [])), None)
    if hit:
        return _out("present", hit["detail"])
    return _out("gone", GONE[check.id])


def _vpn(check, finding: dict, model: dict, raw: Path, probes: Probes, ctx: ScanContext) -> dict:
    """VPN: находка про роутер — перечитать роутер; про этот ПК — перечитать туннели ПК. «Исчезла» — только если
    нужный источник прочитан целиком (иначе unknown)."""
    from lanmap import routers, vpn
    on_router = bool(finding.get("router_based"))
    mini = {"devices": model.get("devices") or [], "meta": {}, "router": model.get("router"), "vpn": model.get("vpn")}
    if on_router:
        gateway = next((d for d in mini["devices"] if d.get("is_gateway")), None)
        want = ((gateway or {}).get("mac") or "").upper()
        now = (probes.mac(ctx.gateway) or "").upper() if ctx.gateway else ""
        if want and now and want != now:
            return _out("unknown", "сейчас другой роутер, не тот, что в срезе")
        try:
            raw_router = probes.router()
            if raw_router and raw_router.get("errors"):
                return _out("unknown", "роутер ответил не на все запросы: " + ", ".join(sorted(raw_router["errors"])))
            mini["router"] = routers.normalize(raw_router)
        except Exception as exc:
            return _out("unknown", f"роутер: {exc.__class__.__name__}")
        if mini["router"] is None:
            return _out("unknown", check.needs or "роутер не ответил")
    else:
        try:
            pc = probes.vpn_pc()
        except Exception as exc:
            return _out("unknown", f"этот компьютер: {exc.__class__.__name__}")
        mini["vpn"] = {"tunnels": [vpn.from_pc(t) for t in pc.get("tunnels") or []],
                       "pc_errors": dict(pc.get("errors") or {})}
    ok, hits = check.detect(security.Ctx(model=mini, raw=raw, tested=None))
    if not ok:
        return _out("unknown", check.needs or "нет нужных данных")
    hit = next((h for h in hits if h["key"] == finding["key"]), None)
    if hit:
        return _out("present", hit["detail"])
    # Источник мог не читаться (PPTP: роутер без вида pptp при живом ПК; L2TP: параметр реестра не прочитан)
    if on_router:
        kinds = ("pptp",) if check.id == "VPN_PPTP" else ("wireguard",)
        known = security.vpn_router_known(mini, *kinds)
    else:
        known = security.vpn_pc_known(mini)
        if check.id == "VPN_L2TP_NO_IPSEC":
            l2tp = [t for t in mini["vpn"]["tunnels"] if t.get("kind") == "l2tp"]
            known = known and not any(t.get("prohibit_ipsec") is None for t in l2tp)
    if not known:
        return _out("unknown", check.needs or "нет нужных данных")
    return _out("gone", GONE[check.id])
