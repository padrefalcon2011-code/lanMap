"""Из сырых улик среза → модель устройств (devices.json) и HTML-отчёт. Сеть не трогает."""
from __future__ import annotations

import ipaddress
from pathlib import Path

from lanmap import actions, changes, checklist, devices, identify, oui, registry, routers, security
from lanmap import history
from lanmap import snapshot as snapshot_mod
from lanmap.collectors import igd
from lanmap.report import render
from lanmap.util import data_dir, now_iso, read_json, write_json

OFFLINE = "Сейчас не в сети (известны роутеру)"
GROUP_ORDER = ["Сеть", "Компьютеры", "Хранилища", "Камеры", "ТВ и приставки", "Колонки", "Печать",
               "Умный дом", "Телефоны и планшеты", "Не опознаны", OFFLINE]


def _vpn_settings() -> dict:
    """Настройки VPN для показа; испорченный файл не роняет отчёт — раздел скажет, что не прочитано."""
    from lanmap import vpn
    from lanmap.util import UserError
    try:
        return vpn.load_settings()
    except UserError as exc:
        return {"tunnels": {}, "manual": [], "error": str(exc)}


def vpn_history(raw: dict | None, journal=None) -> dict:
    """Доступность и полоса суток туннелей из журнала присмотра (data/stats, data/journal). Нет присмотра — {}."""
    from lanmap import report_vpn
    from lanmap.journal import Journal
    ids = [t["id"] for t in (raw or {}).get("tunnels") or [] if isinstance(t, dict) and t.get("id")]
    if not ids:
        return {}
    try:
        return report_vpn.history(journal or Journal(data_dir()), ids)
    except OSError:
        return {}


def _sort_key(dev: dict):
    group = dev["identity"]["group"]
    order = GROUP_ORDER.index(group) if group in GROUP_ORDER else len(GROUP_ORDER)
    first = ipaddress.ip_address(dev["ips"][0]) if dev["ips"] else ipaddress.ip_address("255.255.255.255")
    return order, first, dev["title"].lower()


def display(dev: dict) -> tuple[str, str]:
    """Заголовок и подзаголовок карточки."""
    ident, reg = dev["identity"], dev.get("registry") or {}
    what = " ".join(x for x in (ident["vendor"], ident["model"]) if x)
    if ident["model"] and ident["vendor"] and ident["vendor"].lower().split(" ")[0] in ident["model"].lower():
        what = ident["model"]
    kind = f"{ident['type_label']} {what}".strip()
    if reg.get("name") and (reg.get("confirmed") or not (dev.get("router") or {}).get("label")):
        return reg["name"], kind
    label = (dev.get("router") or {}).get("label")
    if label:
        return label, kind
    found_name = ident.get("name")
    return kind, found_name or ""


def make_model(snapshot: Path, reg: dict | None = None) -> dict:
    """Модель среза по текущим правилам и реестру. Ничего не записывает."""
    snapshot = Path(snapshot)
    meta = {k: v for k, v in (read_json(snapshot / "meta.json", {}) or {}).items() if k != "manifest"}
    reg = reg if reg is not None else registry.load()
    devs = devices.build(snapshot, registry.aliases(reg))
    keys = {d["key"] for d in devs}
    for dev in devs:
        # У MAC-двойников запись по одному MAC неоднозначна: берём только запись по ключу MAC#серийник,
        # а если ключ сменился — по закреплённому адресу
        entry = registry.entry_for(reg, dev["key"], None if dev["duplicate_mac"] else dev["mac"])
        if entry is None and dev["duplicate_mac"]:
            found = registry.entry_by_ip(reg, dev["ips"], exclude=keys)
            entry = found[1] if found else None
        dev["registry"] = entry
        dev["identity"] = identify.resolve(dev, entry)
        dev["actions"] = actions.build(dev)
        dev["title"], dev["subtitle"] = display(dev)
        if not dev["alive"] and dev.get("router"):
            dev["identity"]["group"] = OFFLINE
    devs.sort(key=_sort_key)
    model = {
        "built": now_iso(),
        "snapshot": snapshot.name,
        "meta": meta,
        "oui_available": oui.available(),
        "data_dir": str(data_dir()),
        "registry_drafts": sum(1 for e in reg["devices"].values() if not e.get("confirmed")),
        "router": routers.normalize(read_json(snapshot / "raw" / "router.json")),
        "router_skipped": (read_json(snapshot / "raw" / "router.json") or {}).get("skipped"),
        # UPnP-пробросы, прочитанные у шлюза без пароля (в старых срезах файла нет — тогда None)
        "igd": igd.normalize(read_json(snapshot / "raw" / "upnp_igd.json")),
        # Этот компьютер: то, что по сети не видно (клиент SMB1). В старых срезах файла нет — None
        "windows": read_json(snapshot / "raw" / "windows.json"),
        # VPN на момент среза (в старых срезах файла нет — None: «нечем проверить», а не «VPN нет»)
        "vpn": read_json(snapshot / "raw" / "vpn.json"),
        # текущие настройки владельца (data/vpn.json): своё имя, цель, «следить» — отчёт показывает их сразу
        "vpn_settings": _vpn_settings(),
        "devices": devs,
    }
    model["vpn_history"] = vpn_history(model.get("vpn"))
    model["security"] = security.evaluate(model, snapshot, changes.tested_ports(snapshot))
    model["checklist"] = checklist.evaluate(model)
    return model


def output_dir(snapshot: Path) -> Path:
    """Куда писать devices.json и report.html: в папку среза, если она внутри каталога данных.

    Срез, лежащий вне него (принесли с другого компьютера), — только источник: в его папке производные файлы
    с MAC и адресами не защищены .gitignore, поэтому они пишутся в data/external/<имя среза>."""
    snapshot = Path(snapshot).resolve()
    data = data_dir().resolve()
    if snapshot.is_relative_to(data):
        return snapshot
    out = data / "external" / snapshot.name
    out.mkdir(parents=True, exist_ok=True)
    return out


def build(snapshot: Path, baseline: Path | None = None) -> dict:
    """Модель + сравнение с прошлым (или указанным) срезом → devices.json и report.html (папка — output_dir)."""
    snapshot = Path(snapshot)
    reg = registry.load()
    model = make_model(snapshot, reg)
    # Прерванный или испорченный срез собрать можно (build <путь>), но отчёт должен об этом сказать
    model["snapshot_check"] = snapshot_mod.verify(snapshot)
    # Календарь наблюдений: в каких из последних срезов той же сети было каждое устройство
    hist = history.observe(snapshot, model["devices"], aliases=registry.aliases(reg))
    model["history_snapshots"] = hist["snapshots"]
    seen = history.monitor_seen()
    for dev in model["devices"]:
        dev["history"] = hist["by_key"].get(dev["key"])
        dev["last_seen"] = history.last_seen(dev, seen, (model.get("meta") or {}).get("started"))
    # B4: книга «впервые / последний раз в сети» — только для срезов из своей папки данных
    day = ((model.get("meta") or {}).get("started") or "")[:10]
    from lanmap.scan import snapshots_dir
    own = snapshot.resolve().parent == snapshots_dir().resolve()
    book = history.remember(model["devices"], day, write=own)
    for dev in model["devices"]:
        b = book.get(dev["key"]) or {}
        dev["last_seen"] = max((x for x in (dev["last_seen"], b.get("alive")) if x), default=None)
        dev["known_since"] = b.get("first")
    baseline = Path(baseline) if baseline else changes.previous_snapshot(snapshot)
    model["changes"] = None
    if baseline and baseline.resolve() != snapshot.resolve():
        try:
            # Старый срез пересобирается текущими правилами: иначе улучшение правил выглядело бы как «изменение» в сети
            old = make_model(baseline, reg)
            model["changes"] = changes.compare(old, model, changes.tested_ports(baseline), changes.tested_ports(snapshot))
        except Exception as exc:  # сравнение — дополнительный блок, отчёт без него всё равно нужен
            model["changes"] = {"error": f"Не удалось сравнить со срезом {baseline.name}: {exc}", "baseline": baseline.name}
    out = output_dir(snapshot)
    write_json(out / "devices.json", model)
    (out / "report.html").write_text(render(model), encoding="utf-8")
    return model
