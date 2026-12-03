"""«Что изменилось»: сравнение двух моделей среза (devices.json) по ключу устройства.

Сеть не трогает. Сопоставление каскадом: точный ключ → серийник (часть ключа после #) →
MAC (если он единственный с обеих сторон) → общий IP у устройства без MAC.
Защиты от ложных изменений:
- в базовом срезе не было данных роутера → его «только роутерные» устройства и пробросы
  не новые, а «впервые увидены через роутер» (и наоборот для пропавших);
- порт «закрылся» только если устройство отвечало в обоих срезах и порт проверялся оба раза;
- устройства с частным (случайным) MAC появляются и пропадают при каждом подключении —
  они считаются одной строкой.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

from lanmap import checklist as cl_mod
from lanmap import forwards as fw_mod
from lanmap.util import read_json

MOBILE_TYPES = {"phone", "wearable"}


def previous_snapshot(snapshot: Path) -> Path | None:
    """База сравнения: ближайший более ранний срез (по имени папки) — чтобы пересборка старого среза давала то же
    сравнение. Только завершённый, с целыми файлами (snapshot.verify) и из той же сети: иначе сбой или ноутбук
    в чужой сети дали бы ложные «изменения»."""
    from lanmap import snapshot as snap_mod
    snapshot = Path(snapshot)
    parent = snapshot.parent
    if not parent.is_dir():
        return None
    me = snap_mod.order_key(snapshot)
    mine = snap_mod.network_id(snapshot)
    older = sorted((p for p in parent.iterdir() if p.is_dir() and snap_mod.is_snapshot_name(p.name)
                    and snap_mod.order_key(p) < me), key=snap_mod.order_key, reverse=True)
    for p in older:
        m = snap_mod.meta(p)
        if (snap_mod.finished(p, m) and not snap_mod.network_diff(mine, snap_mod.network_id(p, m))
                and snap_mod.verify(p)["ok"]):
            return p
    return None


def tested_ports(snapshot: Path) -> set[int] | None:
    tested = (read_json(Path(snapshot) / "raw" / "ports.json", {}) or {}).get("tested")
    return set(tested) if tested else None


# --- сопоставление -------------------------------------------------------------------------

def _key_serial(dev: dict) -> str | None:
    return dev["key"].partition("#")[2] or None


def _serial(dev: dict) -> str | None:
    """Серийник из ключа или самоописания (ONVIF, UPnP). Может повторяться: камера через соседа отдаёт чужой."""
    facts = dev.get("facts") or {}
    upnp_sn = (facts.get("upnp") or {}).get("serialNumber") or [None]
    return _key_serial(dev) or (facts.get("onvif") or {}).get("SerialNumber") or upnp_sn[0]


def _unique_pairs(old_left: list[dict], new_left: list[dict], attr) -> list[tuple[dict, dict]]:
    """Пары по признаку attr(dev), только когда признак встречается ровно один раз с каждой стороны."""
    def index(devs):
        idx: dict = {}
        for d in devs:
            v = attr(d)
            if v:
                idx.setdefault(v, []).append(d)
        return idx
    o, n = index(old_left), index(new_left)
    return [(o[v][0], n[v][0]) for v in o if v in n and len(o[v]) == 1 and len(n[v]) == 1]


def match(old_devs: list[dict], new_devs: list[dict]) -> tuple[list[tuple[dict, dict]], list[dict], list[dict]]:
    """→ (пары старое/новое, только в старом, только в новом)."""
    pairs: list[tuple[dict, dict]] = []
    old_left, new_left = list(old_devs), list(new_devs)

    def take(found):
        for a, b in found:
            if a in old_left and b in new_left:
                pairs.append((a, b))
                old_left.remove(a)
                new_left.remove(b)

    take(_unique_pairs(old_left, new_left, lambda d: d["key"]))
    take(_unique_pairs(old_left, new_left, _key_serial))
    take(_unique_pairs(old_left, new_left, _serial))
    take(_unique_pairs(old_left, new_left, lambda d: _serial(d) and (_serial(d), tuple(sorted(d["ips"])))))
    take(_unique_pairs(old_left, new_left, lambda d: d.get("mac")))
    # Устройство без MAC (ключ ip:…) — по общему адресу
    for a in [d for d in old_left if d["key"].startswith("ip:")]:
        cands = [b for b in new_left if set(b["ips"]) & set(a["ips"])]
        if len(cands) == 1:
            take([(a, cands[0])])
    for b in [d for d in new_left if d["key"].startswith("ip:")]:
        cands = [a for a in old_left if set(a["ips"]) & set(b["ips"])]
        if len(cands) == 1:
            take([(cands[0], b)])
    return pairs, old_left, new_left


# --- сравнение -----------------------------------------------------------------------------

def _ip_sort(ips):
    return sorted(ips, key=ipaddress.ip_address)


def _brief(dev: dict) -> dict:
    return {"key": dev["key"], "title": dev.get("title") or dev["key"], "subtitle": dev.get("subtitle") or "",
            "ips": _ip_sort(dev["ips"]), "mac": dev.get("mac"),
            "type": (dev.get("identity") or {}).get("type") or "unknown"}


def _port_text(service: dict) -> str:
    return f'{service["port"]}' + (f' {service["name"]}' if service.get("name") else "")


def _router_names(dev: dict) -> dict:
    r = dev.get("router") or {}
    return {"label": r.get("label"), "hostname": r.get("hostname")}


def _device_changes(old: dict, new: dict, tested_old: set[int] | None, tested_new: set[int] | None) -> list[dict]:
    items: list[dict] = []
    if old["ips"] and new["ips"] and set(old["ips"]) != set(new["ips"]):
        items.append({"what": "ip", "short": "IP", "old": _ip_sort(old["ips"]), "new": _ip_sort(new["ips"]),
                      "text": f'IP: {", ".join(_ip_sort(old["ips"]))} → {", ".join(_ip_sort(new["ips"]))}'})

    # Имена сравниваются только из роутера: «имя в сети» в выводе зависит от того, были ли данные роутера
    ro, rn = _router_names(old), _router_names(new)
    for field, label in (("label", "подпись в роутере"), ("hostname", "DHCP-имя")):
        if ro[field] and rn[field] and ro[field] != rn[field]:
            items.append({"what": "name", "short": "имя", "old": ro[field], "new": rn[field],
                          "text": f"{label}: «{ro[field]}» → «{rn[field]}»"})

    so, sn = _serial(old), _serial(new)
    other_device = bool(so and sn and so != sn)
    if other_device:
        items.append({"what": "serial", "short": "другой серийник",
                      "text": f"отвечает устройство с другим серийным номером ({so} → {sn}): возможно, это уже другое "
                              "устройство или камера, которая выходит в сеть через соседнюю"})

    of, nf = old["identity"].get("firmware"), new["identity"].get("firmware")
    if of and nf and of != nf and not other_device:
        items.append({"what": "firmware", "short": "прошивка", "old": of, "new": nf, "text": f"прошивка: {of} → {nf}"})

    if old["alive"] and new["alive"]:
        old_ports = {s["port"]: s for s in old["services"]}
        new_ports = {s["port"]: s for s in new["services"]}
        for port in sorted(set(new_ports) - set(old_ports)):
            # Порт, который в прошлый раз просто не проверяли, — не «открылся»
            if tested_old is not None and port not in tested_old and tested_new is not None and port in tested_new:
                continue
            items.append({"what": "port_open", "short": f"+{port}", "port": port,
                          "text": f"открыт порт {_port_text(new_ports[port])}"})
        # Телефоны и часы закрывают порты при блокировке экрана — закрытие у них не новость (открытие — новость)
        mobile = new.get("private_mac") or new["identity"].get("type") in MOBILE_TYPES
        for port in sorted(set(old_ports) - set(new_ports)):
            if mobile or (tested_new is not None and port not in tested_new):
                continue
            items.append({"what": "port_closed", "short": f"−{port}", "port": port,
                          "text": f"закрыт порт {_port_text(old_ports[port])}"})
    return items


_fw_key = fw_mod.fw_key


def _findings_diff(old: dict, new: dict, pairs: list[tuple[dict, dict]], tested_old: set[int] | None,
                   tested_new: set[int] | None) -> tuple[list[dict], list[dict], int]:
    """Появившиеся и исчезнувшие находки безопасности. → (появились, исчезли, впервые проверены).

    Находка «исчезла» только если проверка работала в обоих срезах, устройство отвечало и (для порта) порт
    проверялся. Иначе это не исправление, а просто «нечем было проверить».
    """
    so, sn = old.get("security"), new.get("security")
    if not so or not sn:
        return [], [], 0
    to_new = {a["key"]: b["key"] for a, b in pairs}
    to_old = {v: k for k, v in to_new.items()}
    old_devs = {d["key"]: d for d in old["devices"]}
    new_devs = {d["key"]: d for d in new["devices"]}
    old_f = {(f["id"], to_new.get(f["key"], f["key"])): f for f in so.get("findings") or []}
    new_f = {(f["id"], f["key"]): f for f in sn.get("findings") or []}

    def comparable(f: dict, dev: dict | None, tested: set[int] | None) -> bool:
        if f.get("router_based") or dev is None:
            return True
        if not dev["alive"]:
            return False
        return f.get("port") is None or tested is None or f["port"] in tested

    added, removed, first = [], [], 0
    for k, f in new_f.items():
        if k in old_f:
            continue
        if not (so.get("evaluated") or {}).get(f["id"]):
            first += 1
            continue
        if comparable(f, old_devs.get(to_old.get(f["key"], f["key"])), tested_old):
            added.append(f)
    for k, f in old_f.items():
        if k in new_f or not (sn.get("evaluated") or {}).get(f["id"]):
            continue
        dev = new_devs.get(k[1])
        if dev is None:
            continue  # устройство пропало — это уже видно в «Пропали»
        if comparable(f, dev, tested_new):
            removed.append({**f, "key": dev["key"], "title": dev.get("title") or dev["key"], "ips": dev["ips"]})
    return added, removed, first


def _regressed(old: dict, new: dict, pairs) -> list[dict]:
    """Находки, которые вернулись именно в этом срезе (A3): «регресс» сейчас, а в прошлом срезе — нет
    (её не было или отметка «исправлено» была поставлена после него)."""
    so, sn = old.get("security") or {}, new.get("security") or {}
    to_new = {a["key"]: b["key"] for a, b in pairs}
    before = {(f["id"], to_new.get(f["key"], f["key"])): f.get("status") for f in so.get("findings") or []}
    return [f for f in sn.get("findings") or []
            if f.get("status") == "regress" and before.get((f["id"], f["key"])) != "regress"]


VPN_STATES = {"up": "работает", "degraded": "с перебоями", "down": "не работает", "idle": "без трафика",
              "off": "выключен", "unknown": "нечем проверить"}


def _vpn_changes(old: dict | None, new: dict | None) -> list[str]:
    """Туннели появились / исчезли / сменили состояние. Нет файла VPN в одном из срезов — не сравниваем."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return []
    o = {t["id"]: t for t in old.get("tunnels") or [] if t.get("id")}
    n = {t["id"]: t for t in new.get("tunnels") or [] if t.get("id")}
    out = []
    for tid, t in n.items():
        name = f'VPN «{t.get("label") or tid}»'
        if tid not in o:
            out.append(f"{name}: появился")
        else:
            a, b = o[tid].get("state") or "unknown", t.get("state") or "unknown"
            if a != b:
                out.append(f"{name}: {VPN_STATES.get(a, a)} → {VPN_STATES.get(b, b)}")
    out += [f'VPN «{t.get("label") or tid}»: исчез' for tid, t in o.items() if tid not in n]
    return out


def compare(old: dict, new: dict, tested_old: set[int] | None = None, tested_new: set[int] | None = None) -> dict:
    """Две модели (как в devices.json) → блок изменений для отчёта."""
    old_router, new_router = old.get("router"), new.get("router")
    pairs, gone_raw, new_raw = match(old["devices"], new["devices"])

    from lanmap import snapshot as snap_mod
    result: dict = {
        "baseline": old.get("snapshot"),
        "baseline_started": (old.get("meta") or {}).get("started"),
        # Сравнили срезы разных сетей (только вручную: build --compare) — совпадения устройств условны
        "other_network": snap_mod.network_diff(snap_mod.model_network_id(old), snap_mod.model_network_id(new)),
        "new": [], "gone": [], "online": [], "offline": [], "changed": [],
        "private": {"new": 0, "gone": 0},
        "first_seen_router": {"devices": 0, "forwards": 0},
        "forwards_added": [], "forwards_removed": [],
        "router": [], "notes": [],
        "has_router": bool(new_router),
        "by_key": {},
    }

    for dev in new_raw:
        if dev.get("router_only") and not old_router:
            result["first_seen_router"]["devices"] += 1
        elif dev.get("private_mac"):
            result["private"]["new"] += 1
        else:
            result["new"].append(_brief(dev))
            result["by_key"][dev["key"]] = [{"what": "new", "short": "новое", "text": "в прошлом срезе этого устройства не было"}]
    for dev in gone_raw:
        if dev.get("router_only") and not new_router:
            continue  # в новом срезе просто нет данных роутера
        if dev.get("private_mac"):
            result["private"]["gone"] += 1
        else:
            result["gone"].append(_brief(dev))

    for a, b in pairs:
        items = _device_changes(a, b, tested_old, tested_new)
        if a["alive"] and not b["alive"]:
            result["offline"].append(_brief(b))
            items.insert(0, {"what": "offline", "short": "ушло из сети", "text": "в прошлый раз отвечало, сейчас нет"})
        elif b["alive"] and not a["alive"]:
            result["online"].append(_brief(b))
            items.insert(0, {"what": "online", "short": "в сети", "text": "в прошлый раз не отвечало, сейчас в сети"})
        real = [x for x in items if x["what"] not in ("online", "offline")]
        if real:
            result["changed"].append({**_brief(b), "items": real})
        if items:
            result["by_key"][b["key"]] = items

    # Пробросы сравниваются только тех видов, что оба среза видят целиком (статические — только через
    # модуль роутера, UPnP — ещё и через IGD без пароля)
    kinds = fw_mod.known_kinds(old) & fw_mod.known_kinds(new)
    if kinds:
        of = {_fw_key(f): f for f in fw_mod.merged(old) if f.get("kind") in kinds}
        nf = {_fw_key(f): f for f in fw_mod.merged(new) if f.get("kind") in kinds}
        result["forwards_added"] = [nf[k] for k in nf if k not in of]
        result["forwards_removed"] = [of[k] for k in of if k not in nf]
    if fw_mod.known_kinds(new) - fw_mod.known_kinds(old):
        result["first_seen_router"]["forwards"] = sum(
            1 for f in fw_mod.merged(new) if f.get("kind") in fw_mod.known_kinds(new) - fw_mod.known_kinds(old))
    if old_router and new_router and old_router.get("firmware") and new_router.get("firmware") \
            and old_router["firmware"] != new_router["firmware"]:
        result["router"].append(f'прошивка роутера: {old_router["firmware"]} → {new_router["firmware"]}')

    result["vpn"] = _vpn_changes(old.get("vpn"), new.get("vpn"))

    added, removed, first = _findings_diff(old, new, pairs, tested_old, tested_new)
    result["findings_added"], result["findings_removed"] = added, removed
    result["regressed"] = _regressed(old, new, pairs)
    result["checklist"] = cl_mod.compare(old.get("checklist"), new.get("checklist"))
    for f in added:
        result["by_key"].setdefault(f["key"], []).append(
            {"what": "finding", "short": "находка", "priority": f["priority"], "text": f'новая находка: {f["detail"]}'})
    if first:
        result["notes"].append(f"Находок, которые в прошлом срезе нечем было проверить: {first}. Это не значит, "
                               "что они появились только сейчас.")

    fs = result["first_seen_router"]
    if fs["devices"] or fs["forwards"]:
        result["notes"].append(
            f'В прошлом срезе не было данных роутера: {fs["devices"]} устройств и {fs["forwards"]} пробросов '
            "увидены через роутер впервые — это не значит, что они новые.")
    elif old_router and not new_router:
        result["notes"].append(
            "В этом срезе нет данных роутера: статические пробросы и устройства, известные только роутеру, не "
            "сравнивались (UPnP-пробросы сравнены по ответу роутера без пароля)." if "upnp" in kinds else
            "В этом срезе нет данных роутера: пробросы и устройства, известные только роутеру, не сравнивались.")
    if tested_old and tested_new and tested_old != tested_new:
        result["notes"].append("Набор проверяемых портов в срезах разный: сравниваются только порты, проверенные оба раза.")

    result["total"] = (len(result["new"]) + len(result["gone"]) + len(result["changed"]) + len(result["online"])
                       + len(result["offline"]) + result["private"]["new"] + result["private"]["gone"]
                       + len(result["forwards_added"]) + len(result["forwards_removed"]) + len(result["router"]) + len(result["vpn"])
                       + len(added) + len(removed))
    if result["checklist"]:
        result["total"] += len(result["checklist"]["better"]) + len(result["checklist"]["worse"])
    _classify(result, new)
    return result


# --- B3: важное и мелочи ------------------------------------------------------------------------------

# Порты, через которые устройством управляют или берут файлы: новый такой порт — важное изменение
DANGEROUS_PORTS = {21: "FTP", 23: "Telnet", 139: "NetBIOS", 445: "SMB", 3389: "RDP", 5555: "ADB", 5900: "VNC"}


def floating(dev: dict, port: int) -> bool:
    """Порт «плавает»: уже бывал открыт в прошлых срезах, но меньше чем в половине тех, где устройство отвечало
    (считая этот). Впервые открытый порт не плавает — он новый."""
    h = dev.get("history") or {}
    seen = (h.get("ports") or {}).get(port) or (h.get("ports") or {}).get(str(port)) or 0
    if not seen:
        return False
    return 2 * (seen + 1) < (h.get("alive_old") or 0) + 1


def _reserved(model: dict, dev: dict) -> bool:
    """Адрес устройства закреплён в роутере (резервация DHCP): смена такого адреса — не обычная аренда."""
    mac = (dev.get("mac") or "").upper()
    res = (model.get("router") or {}).get("reservations") or []
    return bool(mac) and any(str(r.get("mac") or "").upper() == mac for r in res)


def _item_minor(item: dict, dev: dict, model: dict) -> bool:
    what = item["what"]
    if what in ("new", "finding", "firmware", "serial"):
        return False
    if what == "port_open":
        return item["port"] not in DANGEROUS_PORTS or floating(dev, item["port"])
    if what == "ip":
        return not _reserved(model, dev)   # смена адреса по DHCP без резервации — мелочь
    return True                            # имя, закрытый порт, ушло из сети, снова в сети


def _classify(result: dict, model: dict) -> None:
    """Каждому изменению устройства — поле minor; итоги important + minor = total (устройство с хотя бы одним
    важным изменением — важное)."""
    devs = {d["key"]: d for d in model.get("devices") or []}
    for key, items in result["by_key"].items():
        dev = devs.get(key) or {}
        for item in items:
            item["minor"] = _item_minor(item, dev, model)
    changed_important = sum(1 for d in result["changed"] if any(not x.get("minor") for x in d["items"]))
    important = (len(result["new"]) + changed_important + len(result["forwards_added"]) + len(result["router"])
                 + len(result.get("findings_added") or []) + len((result.get("checklist") or {}).get("worse") or []))
    result["important"] = important
    result["minor"] = result["total"] - important


def summary(changes: dict) -> str:
    """Одна строка для консоли."""
    parts = [f'важных {changes.get("important", 0)} · мелочей {changes.get("minor", 0)}',
             f'новых {len(changes["new"])}', f'пропало {len(changes["gone"])}', f'изменилось {len(changes["changed"])}']
    if changes["forwards_added"] or changes["forwards_removed"]:
        parts.append(f'пробросы +{len(changes["forwards_added"])}/−{len(changes["forwards_removed"])}')
    if changes.get("findings_added") or changes.get("findings_removed"):
        parts.append(f'находки +{len(changes["findings_added"])}/−{len(changes["findings_removed"])}')
    cl = changes.get("checklist")
    if cl and cl["old"] != cl["new"]:
        parts.append(f'порядок в сети {cl["old"]} → {cl["new"]}')
    if changes.get("vpn"):
        parts.append(f'VPN изменений {len(changes["vpn"])}')
    other = f' ВНИМАНИЕ: срезы разных сетей — {changes["other_network"]}.' if changes.get("other_network") else ""
    return f'С прошлого среза ({changes["baseline"]}): ' + ", ".join(parts) + other
