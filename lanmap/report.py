"""Статический HTML-отчёт по срезу: показатели, «что изменилось», пробросы, плитки устройств.

Минимум текста: тип — иконкой, состояние — точкой, уверенность — шкалой, изменения — значками.
Подробности (факты, улики, правила) свёрнуты внутри плитки: опознание остаётся объяснимым.
Файл самодостаточный (без внешних скриптов и шрифтов) и лежит в папке среза — данные личные.
"""
from __future__ import annotations

import html
import ipaddress
import json
import ssl
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlencode

from lanmap import aiparse as aiparse_mod
from lanmap import askai as askai_mod
from lanmap import forwards as fw_mod
from lanmap import security as sec_mod
from lanmap import report_vpn as vpn_ui
from lanmap import share as share_mod
from lanmap import snapshot as snapshot_mod
from lanmap.recheck import SUPPORTED as RECHECKABLE
from lanmap import devices as dev_mod
from lanmap.devices import CERT_SOON, connection_text
from lanmap.identify import GROUPS, LEVEL_NAMES, TYPES
from lanmap.glossary import g, gn, term, terms
from lanmap.report_assets import ASK_JS, CSS, ICONS, JS, PREFS_HEAD_JS, PREFS_JS, SETUP_JS, prefs_html

SOURCE_NAMES = {
    "registry": "реестр владельца", "upnp": "UPnP", "onvif": "ONVIF", "mdns": "mDNS", "netbios": "NetBIOS",
    "router_dns": "DNS роутера", "dns": "обратный DNS", "oui": "MAC (IEEE)", "http": "HTTP", "tls": "TLS",
    "ssh": "SSH", "rtsp": "RTSP", "ssdp": "SSDP", "wsd": "WS-Discovery", "smb": "SMB", "mac": "MAC",
    "ttl": "TTL", "banner": "баннер", "local": "система", "router": "роутер", "dhcp": "DHCP-имя",
    "conflict": "адрес",
}
FIELD_NAMES = {"type": "Тип", "vendor": "Производитель", "model": "Модель", "firmware": "Прошивка",
               "os": "ОС", "name": "Имя", "group": "Группа"}
OFFLINE_GROUP = "Сейчас не в сети (известны роутеру)"
GROUP_ICONS = {"Сеть": "router", "Компьютеры": "computer", "Хранилища": "nas", "Камеры": "camera",
               "ТВ и приставки": "tv", "Колонки": "speaker", "Печать": "printer", "Умный дом": "iot",
               "Телефоны и планшеты": "phone", "Не опознаны": "unknown", OFFLINE_GROUP: "offline"}
GROUP_SHORT = {OFFLINE_GROUP: "Не в сети"}
# Цвет группы — для узнаваемости вместе с иконкой (смысл не держится на одном цвете). Красный не берём:
# он занят под опасность.
GROUP_COLORS = {"Сеть": "#2a78d6", "Компьютеры": "#6250d6", "Хранилища": "#14a374", "Камеры": "#eb6834",
                "ТВ и приставки": "#d6457f", "Колонки": "#d99400", "Печать": "#0e94b0", "Умный дом": "#3e9a1f",
                "Телефоны и планшеты": "#8a4fd8", "Не опознаны": "#7a8290", OFFLINE_GROUP: "#5b6b82"}


def gstyle(group: str) -> str:
    return f'style="--g:{GROUP_COLORS.get(group, "#7a8290")}"'
# Порты, открытость которых — уже повод насторожиться (подробные проверки — следующий этап)
RISKY_PORTS = {23: "Telnet: пароль идёт открытым текстом", 5555: "ADB: удалённое управление Android без пароля"}
MAX_TILE_PORTS = 6


def e(value) -> str:
    return html.escape(str(value), quote=True)


def icon(name: str, cls: str = "", label: str | None = None) -> str:
    aria = f' role="img" aria-label="{e(label)}"' if label else ' aria-hidden="true"'
    title = f"<title>{e(label)}</title>" if label else ""
    return f'<svg class="i {cls}"{aria}>{title}<use href="#i-{name}"/></svg>'


def live(data: dict) -> str:
    """JSON для кнопки в атрибуте data-…: веб-интерфейса (data-sign и др.) или «Помочь опознать» (data-share)."""
    return e(json.dumps(data, ensure_ascii=False))


def _script_json(data: dict) -> str:
    """JSON внутри <script>: без «</», иначе браузер закроет тег раньше времени."""
    return json.dumps(data, ensure_ascii=False).replace("</", "<\\/")


def _advice_button(prompt: dict[str, str], label: str = "Разобрать с ИИ") -> str:
    return (f'<button type="button" class="act" data-advice="{live(prompt)}">'
            f'{icon("bot", "s")}<span class="lbl">{e(label)}</span></button>')


def _advice_assets() -> str:
    data = {"intro": askai_mod.ADVICE_INTRO, "setup": askai_mod.SETUP_ADVICE, "camera": askai_mod.CAMERA_ADVICE}
    return f'<script type="application/json" id="aiadvice">{_script_json(data)}</script><script>{ASK_JS}</script>'


def tip(text: str) -> str:
    """Плавающая подсказка (CSS, работает и с клавиатуры) + подпись для экранного диктора."""
    return f'data-tip="{e(text)}" aria-label="{e(text)}"'


def type_icon(dev_type: str | None) -> str:
    return dev_type if dev_type in TYPES else "unknown"


def _source_label(source: str) -> str:
    if source.startswith("rule:"):
        return "правило " + source[5:]
    if source.startswith("registry-draft:"):
        return "черновик реестра (" + source.split(":", 1)[1] + ")"
    return SOURCE_NAMES.get(source, source)


def _short_ips(old: list[str], new: list[str]) -> tuple[str, str]:
    """«·10» вместо «192.0.2.10», если все адреса из одной /24."""
    try:
        nets = {ipaddress.ip_network(f"{ip}/24", strict=False) for ip in old + new}
    except ValueError:
        nets = set()
    if len(nets) == 1:
        return ", ".join("·" + ip.rsplit(".", 1)[1] for ip in old), ", ".join("·" + ip.rsplit(".", 1)[1] for ip in new)
    return ", ".join(old), ", ".join(new)


# --- значки изменений ------------------------------------------------------------------------

def change_chip(item: dict) -> str:
    """Одно изменение → компактный значок. Полный текст — в подсказке и для экранного диктора."""
    what, text = item["what"], e(item["text"])
    attrs = f'title="{text}" aria-label="{text}"'
    if what == "new":
        return f'<span class="pc add" {attrs}>{icon("plus", "s")}новое</span>'
    if what == "gone":
        return f'<span class="pc del" {attrs}>{icon("minus", "s")}пропало</span>'
    if what == "port_open":
        cls = "crit" if item.get("port") in RISKY_PORTS else "add"
        return f'<span class="pc {cls}" {attrs}>+{e(item["port"])}</span>'
    if what == "port_closed":
        return f'<span class="pc del" {attrs}>{icon("minus", "s")}<s>{e(item["port"])}</s></span>'
    if what == "ip":
        old, new = _short_ips(item.get("old") or [], item.get("new") or [])
        return f'<span class="pc trans" {attrs}>IP <s>{e(old)}</s>{icon("arrow", "s")}<span class="to">{e(new)}</span></span>'
    if what == "online":
        return f'<span class="pc trans" {attrs}><i class="dot off"></i>{icon("arrow", "s")}<i class="dot"></i></span>'
    if what == "offline":
        return f'<span class="pc trans del" {attrs}><i class="dot"></i>{icon("arrow", "s")}<i class="dot off"></i></span>'
    if what == "name":
        return f'<span class="pc" {attrs}>{icon("pencil", "s")}{e(item.get("new") or "")}</span>'
    if what == "firmware":
        return f'<span class="pc" {attrs}>{icon("chip", "s")}прошивка</span>'
    if what == "finding":
        return f'<span class="pc p{e(item.get("priority", 2))}" {attrs}>{icon("shield", "s")}находка</span>'
    if what == "serial":
        return f'<span class="pc warn" {attrs}>{icon("barcode", "s")}≠ серийник</span>'
    return f'<span class="pc" {attrs}>{e(item.get("short") or what)}</span>'


# --- плитка устройства -----------------------------------------------------------------------

def _connection(r: dict) -> str:
    if not r or not r.get("active"):
        return ""
    tip = connection_text(r).removeprefix("Роутер: ")
    if r.get("link") == "wifi":
        rssi = r.get("rssi")
        bars = 3 if rssi is None or rssi >= -60 else 2 if rssi >= -72 else 1
        return icon(f"wifi{bars}", "s", "Wi-Fi: " + tip)
    if r.get("link") == "wired":
        return icon("cable", "s", "Кабель: " + tip)
    return ""


def _meter(conf: int) -> str:
    conf = min(conf, 4)
    cells = "".join(f'<i class="{"f" if n < conf else ""}"></i>' for n in range(4))
    label = f"Уверенность опознания: {LEVEL_NAMES[conf]}"
    return f'<span class="meter" title="{e(label)}" role="img" aria-label="{e(label)}">{cells}</span>'


def _cert_text(c: dict) -> str:
    """«сертификат до 05.03.2027 (12 дн.)» — на момент среза."""
    try:
        until = datetime.fromtimestamp(ssl.cert_time_to_seconds(c["not_after"]), timezone.utc).strftime("%d.%m.%Y")
    except (ValueError, KeyError, OSError):
        until = "?"
    d = c.get("days")
    left = "истёк" if d is not None and d < 0 else f"{d} дн." if d is not None else ""
    return f"сертификат HTTPS до {until}" + (f" ({left} на момент среза)" if left else "")


def _cert_soon(s: dict) -> bool:
    d = (s.get("cert") or {}).get("days")
    return d is not None and d < CERT_SOON


def _port_chip(s: dict, full: bool = False) -> str:
    name = s.get("name") or ""
    cert = s.get("cert") or {}
    tip = " · ".join(x for x in (name, (s.get("http") or {}).get("title"), RISKY_PORTS.get(s["port"]),
                                 _cert_text(cert) if cert else "") if x)
    cls = "crit" if s["port"] in RISKY_PORTS else ""
    label = f'{s["port"]}' + (f" {name}" if full and name else "")
    warn = icon("alert", "s") if s["port"] in RISKY_PORTS else ""
    soon = ""
    if _cert_soon(s):
        expired = cert["days"] < 0
        soon = (f'<span class="certw{" crit" if expired else ""}">{icon("lock", "s")}'
                f'{"истёк" if expired else str(cert["days"]) + " дн."}</span>')
    return f'<span class="pc port {cls}" title="{e(tip)}">{warn}{e(label)}{soon}</span>'


def _flags(dev: dict) -> str:
    out = []
    r = dev.get("router") or {}
    reg = dev.get("registry") or {}
    if reg.get("confirmed"):
        out.append(f'<span class="flag acc">{icon("check", "s", "Подписано владельцем")}</span>')
    if dev["is_local"]:
        out.append(f'<span class="flag acc">{icon("user", "s", "Этот компьютер")}</span>')
    if dev["is_gateway"]:
        out.append(f'<span class="flag acc">{icon("router", "s", "Шлюз (выход в интернет)")}</span>')
    if dev["private_mac"]:
        out.append(f'<span class="flag">{icon("shuffle", "s", "Частный (случайный) MAC телефона или ноутбука")}</span>')
    soon = [s for s in dev["services"] if _cert_soon(s)]
    if soon:
        expired = any(s["cert"]["days"] < 0 for s in soon)
        label = "; ".join("Порт " + str(s["port"]) + ": " + _cert_text(s["cert"]) for s in soon)
        out.append(f'<span class="flag {"crit" if expired else "warn"}">{icon("lock", "s", label)}</span>')
    if dev.get("duplicate_mac"):
        out.append(f'<span class="flag warn">{icon("link", "s", "Общий MAC с другим устройством: мост или ретранслятор")}</span>')
    if dev.get("contested"):
        out.append(f'<span class="flag warn">{icon("alert", "s", "Спорный адрес: " + ", ".join(c["ip"] for c in dev["contested"]) + " — по нему видны разные MAC")}</span>')
    if r.get("segment") and r["segment"].lower() not in ("home", "домашняя сеть"):
        out.append(f'<span class="pc warn" title="Сегмент сети по данным роутера">{e(r["segment"])}</span>')
    if len(dev["ips"]) > 1:
        out.append(f'<span class="pc warn" title="Один MAC — несколько IP">{len(dev["ips"])} IP</span>')
    return "".join(out)


# В простом режиме (B1) прячутся адреса: подпись и значение получают класс tech
TECH_FACTS = {"IP": ' class="tech"', "MAC": ' class="tech"'}

LAUNCH_ICONS = {"ssh": "computer", "smb": "folder", "rdp": "computer", "telnet": "alert", "vlc": "media",
                "wol": "power"}
LAUNCH_HINTS = {"rdp": "Открыть удалённый рабочий стол (mstsc)"}


def _detail(dev: dict, found: list[dict] | None = None, devs: list[dict] | None = None) -> str:
    ident, reg, r = dev["identity"], dev.get("registry") or {}, dev.get("router") or {}
    facts = [("IP", ", ".join(dev["ips"]) or "—"), ("MAC", dev["mac"] or "не получен")]
    facts += [(FIELD_NAMES[k], ident[k]) for k in ("vendor", "model", "firmware", "os") if ident.get(k)]
    if r:
        facts.append(("Подключение", connection_text(r).removeprefix("Роутер: ")))
        if r.get("hostname") and r.get("hostname") != dev["title"]:
            facts.append(("DHCP-имя", r["hostname"]))
    facts += [(label, reg[k]) for k, label in (("place", "Место"), ("owner", "Владелец"), ("purpose", "Назначение"))
              if reg.get(k)]
    facts_html = "".join(f'<span{TECH_FACTS.get(k, "")}>{term(k) if k in ("MAC",) else terms(k)}</span>'
                         f'<b class="{"mono" if k == "MAC" else ""}{" tech" if k in TECH_FACTS else ""}">{e(v)}</b>'
                         for k, v in facts)
    ports = "".join(_port_chip(s, full=True) for s in dev["services"]) or '<span class="muted">открытых TCP-портов нет</span>'

    acts = []
    for a in dev["actions"]:
        danger = " danger" if "⚠" in a["label"] else ""
        # с полем launch в веб-интерфейсе вместо ссылки или копирования — кнопка запуска программы
        static = " static-only" if a.get("static_only") or a.get("launch") else ""
        if a.get("launch"):
            acts.append(f'<button class="act live-only{danger}" data-launch="{live({"key": dev["key"], "action": a["launch"]})}" '
                        f'title="{e(a.get("hint", "") or LAUNCH_HINTS.get(a["launch"], ""))}">'
                        f'{icon(LAUNCH_ICONS.get(a["launch"], "open"), "s")}<span class="lbl">{e(a["label"])}</span></button>')
        if a["kind"] == "launch":
            continue
        if a["kind"] == "link":
            acts.append(f'<a class="act{danger}{static}" href="{e(a["url"])}" target="_blank" rel="noopener" title="{e(a.get("hint", ""))}">'
                        f'{icon("open", "s")}<span class="lbl">{e(a["label"])}</span></a>')
        else:
            acts.append(f'<button class="act{danger}{static}" data-copy="{e(a["value"])}" title="{e(a.get("hint", "") or a["value"])}">'
                        f'{icon("copy", "s")}<span class="lbl">{e(a["label"])}</span></button>')
    if dev.get("mac"):
        pre = {"name": reg.get("name") or r.get("label") or "", "place": reg.get("place") or "",
               "owner": reg.get("owner") or ""}
        acts.insert(0, f'<button class="act live-only sign" data-sign="{live({"key": dev["key"], **pre})}" '
                       f'data-id="s|{e(dev["key"])}">{icon("pencil", "s")}<span class="lbl">Подписать</span></button>')
    if (dev.get("facts") or {}).get("onvif") or (dev.get("facts") or {}).get("onvif_urls"):
        acts.insert(1 if dev.get("mac") else 0,
                    f'<button class="act live-only" data-snap="{e(dev["key"])}" title="Стоп-кадр с камеры по ONVIF: '
                    f'видно, куда она смотрит. Пароль камеры вводишь ты">{icon("camera", "s")}<span class="lbl">Кадр</span></button>')
    # B4: склейка MAC и «забыть» — только в веб-интерфейсе
    merged = list((reg or {}).get("also_macs") or [])
    cands = merge_candidates(dev, devs or [])
    if cands or merged:
        acts.append(f'<button class="act live-only" data-merge="{live({"key": dev["key"], "title": dev["title"], "candidates": cands, "merged": merged})}" '
                    f'data-id="m|{e(dev["key"])}" title="Это одно устройство с другим MAC: телефон сменил случайный MAC, ноутбук с двумя адаптерами">'
                    f'{icon("link", "s")}<span class="lbl">Склеить{" · " + str(len(merged)) if merged else ""}</span></button>')
    if not dev.get("alive"):
        gone = _hidden(dev)
        acts.append(f'<button class="act live-only" data-forget="{live({"key": dev["key"], "hidden": not gone})}" '
                    f'title="{"Снова показывать в «Не в сети»" if gone else "Спрятать из «Не в сети»; вернуть можно через «показать скрытые»"}">'
                    f'{icon("undo" if gone else "eye", "s")}<span class="lbl">{"Вернуть" if gone else "Забыть"}</span></button>')
    target = _own_ip(dev)
    if target and not dev.get("is_local") and dev.get("alive"):
        acts.append(f'<button class="act live-only" data-link="{e(target)}" title="Минуту пинговать устройство и роутер: '
                    f'где теряется связь">{icon("wifi3", "s")}<span class="lbl">Тест связи</span></button>')
    if target and not dev.get("is_local"):
        acts.append(f'<a class="act live-only" href="/tools?{e(urlencode({"tool": "ping", "target": target}))}" '
                    f'title="Сетевые инструменты для этого адреса: ping, путь, порт, DNS">{icon("wrench", "s")}'
                    f'<span class="lbl">Инструменты</span></a>')
    acts.append(f'<button class="act" data-share="{live(share_mod.payload(dev))}" title="Обезличенный рассказ об устройстве '
                f'для заявки на GitHub: так LanMap научится его узнавать">{icon("question", "s")}'
                f'<span class="lbl">Помочь опознать</span></button>')
    acts.append(f'<button class="act" data-ai="{e(dev["key"])}" data-id="a|{e(dev["key"])}" title="Промт для твоего ИИ: что это за устройство. '
                f'Ответ ИИ можно вставить обратно — в реестр и в правило опознания">{icon("bot", "s")}'
                f'<span class="lbl">Разобрать с ИИ</span></button>')

    chosen = "".join(
        f'<li><b>{FIELD_NAMES.get(k, k)}:</b> {e(v["value"] if k != "type" else ident["type_label"])} '
        f'<span class="src">← {e(_source_label(v["source"]))}; {e(v["why"])}</span></li>'
        for k, v in ident["chosen"].items())
    evidence = "".join(
        f'<li><span class="tag">{e(SOURCE_NAMES.get(x["source"], x["source"]))}</span> {e(x["text"])}'
        f'{(" <span class=src>(" + e(x["ip"]) + ")</span>") if x.get("ip") and len(dev["ips"]) > 1 else ""}</li>'
        for x in dev["evidence"])
    problems = "".join(f'<li class="conflict">⚠ {e(c)}</li>' for c in ident["conflicts"])
    problems += "".join(f'<li>ℹ {e(n)}</li>' for n in ident["notes"])
    if reg.get("notes"):
        problems += f'<li>📝 {e(reg["notes"])}</li>'
    why = (f'<details class="why"><summary>Почему так: {e(LEVEL_NAMES[min(ident["confidence"], 4)])}, '
           f'{len(dev["evidence"])} улик</summary>'
           f'<h4>Вывод</h4><ul>{chosen or "<li>ничего не известно</li>"}</ul>'
           f'{"<h4>Внимание</h4><ul>" + problems + "</ul>" if problems else ""}'
           f'<h4>Улики</h4><ul>{evidence or "<li>улик нет</li>"}</ul>'
           f'<p class="src">Правила: {e(", ".join(ident["rules"]) or "нет")}</p></details>')
    slines = "".join(
        f'<div class="sline"><span class="pc p{f["priority"]}">{icon("shield", "s")}{g(f"p{f['priority']}")}</span>'
        f'<a href="#sec-{e(f["id"])}">{e(sec_mod.BY_ID[f["id"]].title)}</a>{_status_chip(f)}</div>'
        for f in found or [])
    slines += "".join(
        f'<div class="sline">{icon("alert", "s")}<span title="Два устройства с одним адресом (например, заводской адрес '
        f'камер), устройство за ретранслятором или устаревшая запись">Спорный адрес <b>{e(c["ip"])}</b>: '
        f'{e("; ".join(dev_mod.SOURCE_NAMES.get(o["source"], o["source"]) + " — " + o["mac"] for o in c["observations"]))}'
        f'</span><button class="sbtn live-only" data-ipcheck="{e(c["ip"])}" title="Спросить адрес по ARP пять раз: '
        f'ответят ли разные устройства">{icon("refresh", "s")}перепроверить</button>'
        f'{_advice_button(askai_mod.address_conflict(c["observations"]))}</div>'
        for c in dev.get("contested") or [])
    slines += _history(dev)
    # шапка боковой панели: на карте подробности открываются сбоку (или снизу), а не внутри плитки
    head = (f'<div class="dhead"><span class="ticon" {gstyle(ident["group"])}>{icon(type_icon(ident["type"]), "", ident["type_label"])}'
            f'</span><span class="tmain"><b>{e(dev["title"])}</b><span class="sub">{e(dev.get("subtitle") or ident.get("type_label") or "")}</span></span>'
            f'<button class="iconbtn dclose" title="Закрыть (Esc)" aria-label="Закрыть">{icon("x", "s")}</button></div>')
    return (f'<div class="tdetail" hidden>{head}<div class="dgrid"><div class="facts">{facts_html}</div>'
            f'<div class="ports tech">{ports}</div></div>{slines}<div class="acts">{"".join(acts)}</div>'
            f'<div class="linkres" hidden></div>{why}</div>')


def _own_ip(dev: dict) -> str | None:
    """Адрес, который точно принадлежит устройству: выданный роутером, иначе первый неспорный.
    Общий заводской адрес камер (спорный) отвечает за кого попало — по нему не мерить."""
    ips = dev.get("ips") or []
    rip = (dev.get("router") or {}).get("ip")
    if rip in ips:
        return rip
    contested = {c["ip"] for c in dev.get("contested") or []}
    return next((ip for ip in ips if ip not in contested), ips[0] if ips else None)


def _day(stamp: str | None) -> str:
    """«2026-11-18T08:16» → «18.11»."""
    return f"{stamp[8:10]}.{stamp[5:7]}" if stamp and len(stamp) >= 10 else "?"


HIST_DOT = {"1": ("h1", "в сети"), "0": ("h0", "известно, но не в сети"), "·": ("hx", "не было")}


def _history(dev: dict) -> str:
    """История наблюдений: точка на каждый из последних срезов той же сети (старые слева)."""
    h = dev.get("history") or {}
    marks = h.get("marks") or ""
    if len(marks) < 2:
        return ""
    dots = "".join(f'<i class="{HIST_DOT.get(m, HIST_DOT["·"])[0]}"></i>' for m in marks)
    last = f' · в сети {_day(h["last_alive"])}' if h.get("last_alive") else " · в сети не было"
    tip = ("Последние срезы той же сети, старые слева: зелёная — в сети, серая — известно, но не в сети, "
           "пустая — не было. Срезы нерегулярные: пропуск — это и «не было замера»")
    return (f'<div class="sline hist" title="{e(tip)}">{icon("grid", "s")}<span>История: <b>{h.get("seen", 0)}</b> '
            f'из {len(marks)} срезов · впервые {_day(h.get("first"))}{last}</span><span class="dots">{dots}</span></div>')


def _sec_chip(found: list[dict]) -> str:
    """Один значок на плитке: самый высокий приоритет среди открытых находок устройства и их число."""
    live = [f for f in found if f["status"] not in sec_mod.QUIET_STATUSES]
    if not live:
        return ""
    top = min(f["priority"] for f in live)
    names = "; ".join(sec_mod.BY_ID[f["id"]].title for f in live)
    more = f"·{len(live)}" if len(live) > 1 else ""
    return f'<span class="pc p{top}" title="{e("Находки: " + names)}">{icon("shield", "s")}{g(f"p{top}")}{more}</span>'


LONG_AGO_DAYS = 60


def _hidden(dev: dict) -> bool:
    """«Забыто» владельцем и сейчас не в сети (вернувшееся в сеть видно как обычно)."""
    return bool((dev.get("registry") or {}).get("hidden")) and not dev.get("alive")


def _long_ago(dev: dict, day: str) -> bool:
    """Не в сети дольше LONG_AGO_DAYS: по последнему разу в сети (срезы и присмотр). Ни разу не видели в сети,
    а знаем дольше — тоже давно; совсем ничего не знаем — не давно."""
    if dev.get("alive") or not day:
        return False
    import datetime as dt
    last = dev.get("last_seen") or dev.get("known_since") or ((dev.get("history") or {}).get("first") or "")[:10] or None
    try:
        return last is not None and (dt.date.fromisoformat(day) - dt.date.fromisoformat(last)).days > LONG_AGO_DAYS
    except ValueError:
        return False


def _names_of(dev: dict) -> set[str]:
    r, facts = dev.get("router") or {}, dev.get("facts") or {}
    names = [r.get("hostname"), r.get("label"), (facts.get("netbios") or {}).get("computer")]
    names += list(facts.get("mdns_hosts") or [])
    return {str(x).removesuffix(".local").lower() for x in names if x}


MAX_CANDIDATES = 8


def merge_candidates(dev: dict, devs: list[dict]) -> list[dict]:
    """Кого склеить с устройством (B4): то же DHCP-, mDNS- или NetBIOS-имя; или старый случайный MAC с тем же
    типом и производителем. Только устройства с MAC, без MAC-двойников."""
    if not dev.get("mac") or "#" in dev["key"]:
        return []
    names = _names_of(dev)
    ident = dev["identity"]
    out = []
    for d in devs:
        if d is dev or not d.get("mac") or "#" in d["key"] or d["mac"] == dev["mac"]:
            continue
        same = names & _names_of(d)
        if same:
            why = "то же имя «" + sorted(same)[0] + "»"
        elif (d.get("private_mac") and not d.get("alive") and ident.get("type") not in (None, "unknown")
              and d["identity"].get("type") == ident.get("type") and d["identity"].get("vendor")
              and d["identity"].get("vendor") == ident.get("vendor")):
            why = "старый случайный MAC, тот же тип и производитель"
        else:
            continue
        out.append({"mac": d["mac"], "title": d["title"], "why": why, "last": d.get("last_seen") or "",
                    "alive": bool(d.get("alive"))})
    return sorted(out, key=lambda x: (x["alive"], x["last"]), reverse=True)[:MAX_CANDIDATES]


def _tile(dev: dict, changes: dict | None, found: list[dict] | None = None, devs: list[dict] | None = None,
          sub: str = "") -> str:
    ident = dev["identity"]
    conf = ident["confidence"]
    found = found or []
    items = ((changes or {}).get("by_key") or {}).get(dev["key"]) or []
    risky = any(s["port"] in RISKY_PORTS for s in dev["services"]) or any(
        f["priority"] <= 2 and f["status"] not in sec_mod.QUIET_STATUSES for f in found)
    status = "on" if dev["alive"] else "off"
    is_new = any(x["what"] == "new" for x in items)
    live_found = any(f["status"] not in sec_mod.QUIET_STATUSES for f in found)
    dot_label = "в сети" if dev["alive"] else "не отвечало"

    ports = dev["services"]
    shown = sorted(ports, key=lambda s: (s["port"] not in RISKY_PORTS, s["port"]))[:MAX_TILE_PORTS]
    port_chips = "".join(_port_chip(s) for s in shown)
    if len(ports) > MAX_TILE_PORTS:
        port_chips += f'<span class="pc port" title="ещё портов">+{len(ports) - MAX_TILE_PORTS}</span>'
    chg = "".join(change_chip(x) for x in items)
    marks = (f'{_sec_chip(found)}{chg}{port_chips}{_flags(dev)}')

    search = " ".join([dev["title"], dev["subtitle"], " ".join(dev["ips"]), dev["mac"] or "", ident["type_label"],
                       ident.get("vendor") or "", ident.get("model") or "",
                       " ".join(str(s["port"]) + " " + (s.get("name") or "") for s in dev["services"])]).lower()
    cls = " ".join(x for x in ("tile", "off" if not dev["alive"] else "", "changed" if items else "",
                               "risky" if risky else "") if x)
    ip = ", ".join(dev["ips"]) or (dev["mac"] or "")
    return (f'<article class="{cls}" id="d-{e(dev["key"])}" data-group="{e(ident["group"])}" data-status="{status}" '
            f'data-conf="{conf}" data-changed="{1 if items else 0}" data-new="{1 if is_new else 0}" '
            f'data-find="{1 if live_found else 0}" data-slot="{e(map_slot(dev))}" data-search="{e(search)}"'
            f'{" data-hidden=1" if _hidden(dev) else ""}{(" data-sub=" + sub) if sub else ""}>'
            f'<button class="thead" aria-expanded="false">'
            f'<span class="ticon" {gstyle(ident["group"])}>{icon(type_icon(ident["type"]), "", ident["type_label"])}'
            f'<i class="dot {"" if dev["alive"] else "off"}" title="{dot_label}"></i></span>'
            f'<span class="tmain"><b>{e(dev["title"])}</b>'
            f'{"<span class=sub>" + e(dev["subtitle"]) + "</span>" if dev["subtitle"] else ""}'
            f'<span class="ip mono">{e(ip)}</span></span>'
            f'<span class="tside">{_meter(conf)}{_connection(dev.get("router") or {})}</span>'
            f'<span class="tmarks">{marks}</span><span class="tone">{_one_mark(dev, items, found)}</span></button>'
            f'{_detail(dev, found, devs)}</article>')


def _one_mark(dev: dict, items: list[dict], found: list[dict]) -> str:
    """Один главный признак для компактной плитки на карте: находка → новое → опасный порт → изменение → подпись."""
    sec = _sec_chip(found)
    if sec:
        return sec
    new = next((x for x in items if x["what"] == "new"), None)
    if new:
        return change_chip(new)
    risky = next((s for s in dev["services"] if s["port"] in RISKY_PORTS), None)
    if risky:
        return _port_chip(risky)
    if items:
        return change_chip(items[0]) + (f'<span class="pc">+{len(items) - 1}</span>' if len(items) > 1 else "")
    if (dev.get("registry") or {}).get("confirmed"):
        return f'<span class="flag acc">{icon("check", "s", "Подписано владельцем")}</span>'
    return ""


# --- карта сети ------------------------------------------------------------------------------
# Дерево строится по данным роутера: сегмент (домашняя / гостевая сеть) → кабель с портом / Wi-Fi с диапазоном.
# Без модуля роутера карты нет — остаются плитки и список.

SEGMENT_NAMES = {"home": "Домашняя сеть", "guest": "Гостевая сеть"}
HUB_HINT = 3  # столько устройств за одним портом роутера — там, скорее всего, коммутатор или ретранслятор


def map_slot(dev: dict) -> str:
    """Место устройства на карте: gw, off (не в сети), scan (роутер о нём не знает) или seg|<сегмент>|<вид>|<порт или диапазон>."""
    if dev.get("is_gateway"):
        return "gw"
    if not dev.get("alive"):
        return "off"
    r = dev.get("router") or {}
    seg = str(r.get("segment") or "").replace("|", "/")
    if not seg:
        return "scan"
    port = "" if r.get("port") in (None, "") else str(r["port"])
    if r.get("link") == "wired" or (r.get("link") is None and port and not (r.get("band") or r.get("ap"))):
        return f"seg|{seg}|wired|{port or '?'}"
    if r.get("link") == "wifi" or r.get("band") or r.get("ap"):
        return f"seg|{seg}|wifi|{r.get('band') or ''}"
    return f"seg|{seg}|other|"


def has_map(model: dict) -> bool:
    return any(map_slot(d).startswith("seg|") for d in model["devices"])


def _port_order(p: str):
    return (0, int(p), "") if p.isdigit() else (1, 0, p)


def _branch(title: str, ico: str, slot: str, n: int, hint: str = "") -> str:
    return (f'<details class="branch" open><summary>{icon("chevron", "s chev")}{icon(ico, "s")}{e(title)}'
            f' <span class="n">{n}</span>{"<span class=bhint>" + e(hint) + "</span>" if hint else ""}</summary>'
            f'<div class="nodes" data-slot="{e(slot)}"></div></details>')


def _segment(name: str, slots: Counter) -> str:
    mine = {s: n for s, n in slots.items() if s.startswith(f"seg|{name}|")}
    total = sum(mine.values())
    kinds = {}
    for s in mine:
        _, kind, val = s.rsplit("|", 2)
        kinds.setdefault(kind, []).append(val)
    left = right = ""
    if "wired" in kinds:
        ports = sorted(kinds["wired"], key=_port_order)
        subs = "".join(_branch(f"Порт {p}" if p != "?" else "Порт не известен", "link", f"seg|{name}|wired|{p}",
                               mine[f"seg|{name}|wired|{p}"],
                               "коммутатор или ретранслятор?" if mine[f"seg|{name}|wired|{p}"] >= HUB_HINT else "")
                       for p in ports)
        n = sum(mine[f"seg|{name}|wired|{p}"] for p in ports)
        left = (f'<details class="branch" open><summary>{icon("chevron", "s chev")}{icon("cable", "s")}Кабель'
                f' <span class="n">{n}</span></summary>{subs}</details>')
    for band in sorted(kinds.get("wifi", []), key=lambda b: (not b, b)):
        right += _branch(f"Wi-Fi {band}".strip(), "wifi3", f"seg|{name}|wifi|{band}", mine[f"seg|{name}|wifi|{band}"])
    if "other" in kinds:
        right += _branch("Подключение не известно", "question", f"seg|{name}|other|", mine[f"seg|{name}|other|"])
    low = name.lower()
    title = SEGMENT_NAMES.get(low, name)
    hint = "" if low == "home" else '<span class="hint">отдельный сегмент роутера</span>'
    return (f'<section class="segcol{" guest" if low != "home" else ""}"><div class="seghead">'
            f'{icon("home" if low == "home" else "lock", "s")}{e(title)} <span class="n">{total}</span>{hint}</div>'
            f'<div class="seginner">{"<div>" + left + "</div>" if left else ""}{"<div>" + right + "</div>" if right else ""}</div></section>')


def _map(model: dict) -> str:
    devs = model["devices"]
    slots = Counter(map_slot(d) for d in devs)
    segs = sorted({s.rsplit("|", 2)[0].removeprefix("seg|") for s in slots if s.startswith("seg|")},
                  key=lambda n: (n.lower() != "home", -sum(c for s, c in slots.items() if s.startswith(f"seg|{n}|")), n))
    by_ip = {ip: d for d in devs for ip in d["ips"]}
    doors = []
    for f in fw_mod.merged(model):
        dev = by_ip.get(f.get("to_ip"))
        name = dev["title"] if dev else (f.get("to_ip") or "?")
        goto = f' data-goto="{e(dev["key"])}"' if dev else ""
        doors.append(f'<button class="mdoor"{goto} title="Проброс из интернета: {e((f.get("kind") or "").upper())} '
                     f'{e((f.get("protocol") or "").upper())} {e(f.get("port") or "")}">{icon("arrow", "s")}'
                     f':{e(f.get("port") or "?")} → {e(name)}</button>')
    main_seg = _segment(segs[0], slots) if segs else ""
    side = "".join(_segment(n, slots) for n in segs[1:])
    if slots.get("scan"):
        side += (f'<section class="segcol scan"><div class="seghead">{icon("search", "s")}Без данных роутера '
                 f'<span class="n">{slots["scan"]}</span><span class="hint">видно только сканированием: за мостом '
                 f'или роутер о нём не знает</span></div><div class="nodes" data-slot="scan"></div></section>')
    off = (f'<details class="offline"><summary>{icon("offline", "s")}Не в сети <span class="n">{slots["off"]}</span>'
           f'<span class="muted">— известны по прошлым срезам и роутеру</span></summary>'
           f'<div class="nodes" data-slot="off"></div></details>' if slots.get("off") else "")
    return (f'<div id="mapv" class="mapbox"><div class="trunk"><div class="inet"><span class="cloud">{icon("globe", "s")}Интернет</span>'
            f'{"".join(doors)}</div><div class="wire{" hot" if doors else ""}"></div><div class="nodes gw" data-slot="gw"></div>'
            f'<div class="wire"></div></div><div class="segs{"" if side else " one"}">{main_seg}'
            f'{"<div class=side>" + side + "</div>" if side else ""}</div>{off}</div>')


# --- панели ----------------------------------------------------------------------------------

def _who(d: dict, present: set[str]) -> str:
    """Имя устройства с иконкой; если оно есть в этом срезе — кнопка перехода к плитке."""
    color = GROUP_COLORS.get(GROUPS.get(type_icon(d.get("type")), ""), "inherit")
    inner = f'<span style="color:{color};display:inline-flex">{icon(type_icon(d.get("type")))}</span>{e(d["title"])}'
    if d["key"] in present:
        return f'<button class="who" data-goto="{e(d["key"])}" title="Показать плитку">{inner}</button>'
    return f'<span class="who">{inner}</span>'


def _fw_row(f: dict, by_ip: dict, present: set[str], chip: str = "") -> str:
    dev = by_ip.get(f.get("to_ip"))
    target = (_who({"key": dev["key"], "title": dev["title"], "type": dev["identity"]["type"]}, present)
              if dev else f'<span class="who">{icon("unknown", "s")}{e(f.get("to_ip") or "?")}</span>')
    proto = (f.get("protocol") or "").upper()
    kind = (f.get("kind") or "").upper()
    tag = f'<span class="pc warn">{icon("shield", "s")}VPN-сервер</span>' if f.get("kind") == "vpn" else ""
    return (f'<div class="door">{chip}<span class="src" title="{e(kind)}: порт снаружи">{icon("globe")}'
            f'{e(proto)} {e(f.get("port") or "")}</span><span class="arr">{icon("arrow")}</span>{target}{tag}'
            f'<span class="mono muted">{e(f.get("to_ip") or "")}:{e(f.get("to_port") or "")}</span>'
            f'{"<span class=desc>" + e(f["description"]) + "</span>" if f.get("description") else ""}</div>')


def _changes(model: dict) -> str:
    """Панель «Что изменилось с прошлого среза»."""
    c = model.get("changes")
    if not c:
        return ""
    if c.get("error"):
        return f'<div class="note">{icon("alert", "s")}{e(c["error"])}</div>'
    devs = model["devices"]
    present = {d["key"] for d in devs}
    by_ip = {ip: d for d in devs for ip in d["ips"]}
    when = (c.get("baseline_started") or "")[:16].replace("T", " ") or c.get("baseline")
    p = c.get("private") or {}

    def cnt(n: int, cls: str, ico: str, label: str) -> str:
        return (f'<span class="cnt {cls}{" zero" if not n else ""}" title="{e(label)}" aria-label="{e(label)}: {n}">'
                f'{icon(ico, "s")}{n}</span>')

    counters = (cnt(len(c["new"]), "add", "plus", "Новые устройства") + cnt(len(c["gone"]), "del", "minus", "Пропали")
                + cnt(len(c["changed"]), "", "delta", "Изменились")
                + cnt(len(c["online"]), "", "arrow", "Снова в сети"))
    if c["forwards_added"]:
        counters += cnt(len(c["forwards_added"]), "crit", "globe", "Новые пробросы из интернета")
    if c.get("findings_added"):
        counters += cnt(len(c["findings_added"]), "crit", "shield", "Новые находки безопасности")
    cl = c.get("checklist")
    if cl and cl["old"] != cl["new"]:
        counters += (f'<span class="cnt {"add" if cl["new"] > cl["old"] else "crit"}" title="Порядок в сети: было '
                     f'{cl["old"]}, стало {cl["new"]}">{icon("check", "s")}{cl["old"]}{icon("arrow", "s")}{cl["new"]}</span>')
    other = (f'<span class="pc warn" title="{e(c["other_network"])}">{icon("alert", "s")}другая сеть</span>'
             if c.get("other_network") else "")
    head = (f'<summary><h2>{icon("delta")}Изменения</h2><span class="muted">с {e(when)}</span>{other}'
            f'<span class="counters">{counters}</span>{icon("chevron", "chev")}</summary>')
    notes = "".join(f'<div class="note">{icon("info", "s")}<span>{e(n)}</span></div>' for n in c.get("notes") or [])
    if c.get("other_network"):
        notes = (f'<div class="awarn">{icon("alert", "s")}<span>Сравнение со срезом другой сети — '
                 f'{e(c["other_network"])}. Совпадения устройств и «изменения» здесь условны.</span></div>') + notes
    if not c.get("total"):
        return (f'<details class="panel" id="changes">{head}<div class="panel-body">'
                f'<div class="note">{icon("check", "s")}Ничего заметного не изменилось.</div>{notes}</div></details>')

    parts, small = [], []   # B3: важное — сразу, мелочи — свёрнуты

    def group(title: str, rows: list[str], minor: bool = False) -> None:
        if rows:
            (small if minor else parts).append(f'<div class="cgroup"><h3>{e(title)}</h3>{"".join(rows)}</div>')

    def row(d: dict, chips: str, cls: str = "") -> str:
        ip = f'<span class="ip mono">{e(", ".join(d["ips"]))}</span>' if d.get("ips") else ""
        return f'<div class="crow {cls}">{_who(d, present)}{ip}{chips}</div>'

    group("Новые пробросы из интернета",
          [_fw_row(f, by_ip, present, f'<span class="pc crit">{icon("plus", "s")}</span>') for f in c["forwards_added"]])
    def frow(f: dict, gone: bool = False) -> str:
        chip = (f'<span class="pc del">{icon("check", "s")}нет</span>' if gone else
                f'<span class="pc p{f["priority"]}">{icon("shield", "s")}{g(f"p{f['priority']}")}</span>')
        return row(f, f'{chip}<span>{terms(sec_mod.BY_ID[f["id"]].title)}</span>')

    if cl:
        crit = sec_mod.CRITERIA
        group("Порядок в сети стал хуже",
              [f'<div class="crow"><span class="pc crit">{icon("alert", "s")}<span class="tech">{e(k)}</span></span>'
               f'<span>снова не выполнен: {e(crit[k])}</span></div>' for k in cl["worse"]])
        group("Порядок в сети стал лучше",
              [f'<div class="crow"><span class="pc add">{icon("check", "s")}<span class="tech">{e(k)}</span></span>'
               f'<span>выполнен: {e(crit[k])}</span></div>' for k in cl["better"]], True)
    group("Новые находки безопасности", [frow(f) for f in c.get("findings_added") or []])
    group("Находок больше нет", [frow(f, True) for f in c.get("findings_removed") or []], True)
    group("Новые устройства", [row(d, change_chip({"what": "new", "text": "в прошлом срезе этого устройства не было"}))
                               for d in c["new"]])

    def chips(d: dict, minor: bool) -> str:
        return "".join(change_chip(x) for x in d["items"] if bool(x.get("minor")) == minor)
    group("Изменились", [row(d, chips(d, False)) for d in c["changed"] if chips(d, False)])
    group("Роутер", [f'<div class="crow">{icon("router", "s")}<span>{e(t)}</span></div>' for t in c["router"]])
    group("Изменились по мелочи", [row(d, chips(d, True)) for d in c["changed"] if chips(d, True)], True)
    group("Пропали", [row(d, change_chip({"what": "gone", "text": "в этом срезе устройства нет"}), "gone")
                      for d in c["gone"]], True)
    group("Закрытые пробросы",
          [_fw_row(f, by_ip, present, f'<span class="pc del">{icon("minus", "s")}</span>') for f in c["forwards_removed"]],
          True)
    group("VPN", [f'<div class="crow">{icon("shield", "s")}<span>{e(t)}</span></div>' for t in c.get("vpn") or []], True)
    offline_title = "Вышли из сети (роутер их помнит)" if c.get("has_router") else "Не ответили в этот раз"
    group(offline_title, [row(d, change_chip({"what": "offline", "text": "в прошлый раз отвечало, сейчас нет"}))
                          for d in c["offline"]], True)
    group("Снова в сети", [row(d, change_chip({"what": "online", "text": "в прошлый раз не отвечало, сейчас в сети"}))
                           for d in c["online"]], True)
    if p.get("new") or p.get("gone"):
        small.append(f'<div class="note">{icon("shuffle", "s")}<span>Случайный MAC: '
                     f'+{p.get("new", 0)} / −{p.get("gone", 0)}. Телефоны меняют такой MAC, поштучно не сравниваются.</span></div>')
    imp, minor = c.get("important", 0), c.get("minor", 0)
    lead = (f'<div class="clead"><b class="{"add" if imp else "good"}">{imp} {_word(imp, ("важное", "важных", "важных"))}</b>'
            f' · {minor} {_word(minor, ("мелочь", "мелочи", "мелочей"))}</div>')
    if not parts:
        parts.append(f'<div class="note">{icon("check", "s")}Важного не случилось: новых устройств, находок и дверей нет.</div>')
    tail = (f'<details class="cminor"><summary>{icon("chevron", "s chev")}ещё {minor} '
            f'{_word(minor, ("мелочь", "мелочи", "мелочей"))}</summary>{"".join(small)}</details>' if small else "")
    return (f'<details class="panel" id="changes">{head}<div class="panel-body">{notes}{lead}{"".join(parts)}{tail}'
            f'</div></details>')


# --- порядок в сети (чек-лист E1–E9) ------------------------------------------------------------

CRIT_ICONS = {"E1": "barcode", "E2": "globe", "E3": "grid", "E4": "lock", "E5": "power", "E6": "chip",
              "E7": "bot", "E8": "folder", "E9": "link"}
# Исход критерия: (иконка, класс, подсказка)
CRIT_STATES = {"ok": ("check", "ok", "выполнен"), "fail": ("x", "no", "не выполнен"),
               "owner": ("pencil", "own", "отмечаешь ты"), "unknown": ("question", "unk", "нечем проверить")}


def _crit_row(c: dict, present: set[str], advice: askai_mod.Advice) -> str:
    ico, cls, label = CRIT_STATES[c["status"]]
    if c["status"] == "fail" and c.get("likely"):
        label += " (вероятно)"
    bar = ""
    if c.get("total"):
        share = round(100 * c["done"] / c["total"])
        bar = (f'<span class="mini" title="{c["done"]} из {c["total"]}"><i style="width:{share}%"></i></span>'
               f'<span class="frac">{c["done"]}/{c["total"]}</span>')
    body = []
    for grp in c.get("findings") or []:
        if grp["open"]:
            body.append(f'<a class="pc p{grp["priority"]}" href="#sec-{e(grp["id"])}" title="К карточке находки">'
                        f'{icon("shield", "s")}{g(f"p{grp['priority']}")} · {terms(grp["title"])}{" ×" + str(grp["open"]) if grp["open"] > 1 else ""}</a>')
        if grp["quiet"]:
            body.append(f'<a class="pc" href="#sec-{e(grp["id"])}">{icon("check", "s")}оставлено осознанно · '
                        f'{terms(grp["title"])}{" ×" + str(grp["quiet"]) if grp["quiet"] > 1 else ""}</a>')
    devs = c.get("devices") or []
    if devs:
        lead = {"E1": "Незнакомые", "E3": "Камеры и умный дом", "E9": "Без закреплённого адреса"}.get(c["id"], "")
        body.append(f'<div class="edevs"><span class="lbl2">{e(lead)}</span>{"".join(_who(d, present) for d in devs)}</div>')
    if c.get("near"):
        body.append(f'<div class="edevs"><span class="lbl2">в одной сети с ними</span>'
                    f'{"".join(_who(d, present) for d in c["near"])}</div>')
    if c.get("unseen"):
        body.append(f'<div class="enote">{icon("question", "s")}<span>Ещё '
                    f'{plural(c["unseen"], ("устройство", "устройства", "устройств"))}: роутер не сообщил их сеть, '
                    f'проверить нечем.</span></div>')
    hint = {"E1": "Подпиши в роутере или командой python -m lanmap sign <IP> --name «…».",
            "E3": "Камеры и умный дом — в гостевую или отдельную сеть, чтобы из них не было пути к ПК и NAS. "
                  "Изоляцию гостевой сети срез не проверяет.",
            "E9": "На роутере закрепи за ними адреса (резервация DHCP). Если адрес задан на самом устройстве "
                  "вручную, LanMap этого не видит."}.get(c["id"]) if c["status"] == "fail" else None
    if c["status"] in ("owner", "unknown") or c["id"] in ("E6", "E8"):
        hint = c["why"]
    if hint:
        body.append(f'<div class="enote">{icon("info", "s")}<span>{e(hint)}</span></div>')
    if c.get("mark"):
        when = (c["mark"].get("updated") or "")[:10]
        note = f' — {c["mark"]["note"]}' if c["mark"].get("note") else ""
        body.append(f'<div class="enote">{icon("check", "s")}<span>Отмечено {e(when)}{e(note)}</span></div>')
    if c["id"] in ("E6", "E8"):
        cmd = (f'python -m lanmap check set {c["id"]} open' if c["status"] == "ok"
               else f'python -m lanmap check set {c["id"]} done --note "…"')
        mark = {"code": c["id"], "done": c["status"] == "ok", "note": (c.get("mark") or {}).get("note") or ""}
        body.append(f'<div class="cli" data-mark="{live(mark)}" data-id="c|{e(c["id"])}">'
                    f'{"Снять отметку" if c["status"] == "ok" else "Отметить"}: <code>{e(cmd)}</code>'
                    f'<button class="act" data-copy="{e(cmd)}" title="Скопировать команду">{icon("copy", "s")}'
                    f'<span class="lbl">копировать</span></button></div>')
    if c.get("skipped"):
        body.append(f'<div class="enote">{icon("question", "s")}<span>Не проверялось: '
                    f'{e("; ".join(s.lower() for s in c["skipped"]))}</span></div>')
    if c["status"] != "ok" or c["id"] in ("E6", "E8"):
        body.append(_advice_button(advice.criterion(c)))
    return (f'<details class="erow {cls}"><summary><span class="est {cls}" title="{e(label)}" aria-label="{e(label)}">'
            f'{icon(ico)}</span><span class="ecode tech">{e(c["id"])}</span>'
            f'<span class="eico">{icon(CRIT_ICONS.get(c["id"], "info"))}</span><span class="etitle">{terms(c["title"][:1].upper() + c["title"][1:])}</span>'
            f'{bar}{icon("chevron", "s chev")}</summary><div class="ebody">{"".join(body)}</div></details>')


def _checklist(model: dict) -> str:
    """Панель «Порядок в сети: X из 9»: строка на критерий, по нажатию — что мешает."""
    cl = model.get("checklist")
    if not cl:
        return ""
    present = {d["key"] for d in model["devices"]}
    advice = askai_mod.Advice(model)
    share = round(100 * cl["score"] / cl["total"]) if cl["total"] else 0
    diff = (model.get("changes") or {}).get("checklist")
    was = ""
    if diff and diff["old"] != diff["new"]:
        up = diff["new"] > diff["old"]
        was = (f'<span class="cnt {"add" if up else "crit"}" title="С прошлого среза">'
               f'{icon("arrow" if up else "alert", "s")}было {diff["old"]}</span>')
    n = Counter(c["status"] for c in cl["criteria"])
    kept = cl.get("accepted") or 0
    kept_note = (f' <small class="kept" title="Выполнены только потому, что находки оставлены осознанно">'
                 f'({kept} {_word(kept, ("оставлен", "оставлены", "оставлены"))})</small>' if kept else "")
    legend = "".join(f'<span class="est {CRIT_STATES[k][1]} sm" title="{e(CRIT_STATES[k][2])}">{icon(CRIT_STATES[k][0])}</span>'
                     f'<span class="muted">{n[k]}</span>' for k in ("ok", "fail", "owner", "unknown") if n[k])
    head = (f'<summary><h2>{icon("check")}Порядок в сети</h2><span class="score"><b>{cl["score"]}</b> из {cl["total"]}{kept_note}</span>'
            f'<span class="sbar" title="{cl["score"]} из {cl["total"]} критериев"><i style="width:{share}%"></i></span>'
            f'{was}<span class="counters">{legend}</span>{icon("chevron", "chev")}</summary>')
    rows = "".join(_crit_row(c, present, advice) for c in cl["criteria"])
    return f'<details class="panel" id="order">{head}<div class="panel-body erows">{rows}</div></details>'


# --- безопасность ----------------------------------------------------------------------------

WHO_ICONS = {"internet": "globe", "lan": "home"}
STAKE_ICONS = {"files": "folder", "video": "eye", "network": "router", "device": "chip", "passwords": "key"}
CONF_ICONS = {"confirmed": "check", "likely": "question", "verify": "search"}
STATUS_CHIPS = {
    "in_progress": ("wrench", "в работе", ""),
    "fixed_pending": ("check", "отмечена исправленной, ждёт перепроверки", "good"),
    "fixed_verified": ("check", "исправлена — перепроверено", "good"),
    "regress": ("alert", "исправляли, но вернулась", "crit"),
    "accepted": ("check", "принята осознанно", ""),
    "na": ("minus", "не применимо", ""),
}


# Оговорка к UPnP-карточке по внешнему адресу роутера (его сообщает сам роутер по UPnP)
REACH_NOTES = {
    "public": "Внешний адрес роутера — настоящий, из интернета: двери, скорее всего, видны снаружи. "
              "Сам вход снаружи LanMap не проверял.",
    "cgnat": "Внешний адрес роутера — из сети провайдера (CGNAT): перед роутером ещё один NAT, и снаружи эти двери, "
             "скорее всего, не видны. Но провайдер может выдать «белый» адрес — и они откроются.",
    "private": "Внешний адрес роутера — частный: перед ним ещё один NAT (провайдер или второй роутер), снаружи двери, "
               "скорее всего, не видны. Если наверху тоже включён UPnP — могут открыться и там.",
}


def _status_chip(f: dict) -> str:
    if f["status"] not in STATUS_CHIPS:
        return ""
    ico, text, cls = STATUS_CHIPS[f["status"]]
    reason = f' — {f["reason"]}' if f.get("reason") else ""
    via = STATUS_VIA.get(f.get("status_via") or "")
    if via:
        reason += f" (отметка найдена {via}: ключ устройства сменился)"
    chip = f'<span class="st {cls}" title="{e(text + reason)}">{icon(ico, "s")}{e(text)}</span>'
    if f.get("review"):
        chip += (f'<span class="st warn" title="Оставлено больше {sec_mod.REVIEW_DAYS} дней назад: проверь, '
                 f'не пора ли исправить">{icon("refresh", "s")}пора пересмотреть</span>')
    return chip


STATUS_VIA = {"ip": "по адресу", "serial": "по серийному номеру", "mac": "по MAC"}
RECHECK_CHIPS = {"present": ("refresh", "на месте", "crit"), "unknown": ("question", "не проверить", "")}


def _recheck_chip(f: dict) -> str:
    """Итог перепроверки, если он свежее среза. «Исчезла» уже видно по статусу «исправлена — перепроверено»."""
    c = f.get("checked") or {}
    if c.get("result") not in RECHECK_CHIPS:
        return ""
    ico, text, cls = RECHECK_CHIPS[c["result"]]
    at = (c.get("at") or "")[11:16]
    title = f'Перепроверено{" в " + at if at else ""}: {sec_mod.RECHECK_NAMES[c["result"]]} — {c.get("detail") or ""}'
    return f'<span class="st {cls}" title="{e(title)}">{icon(ico, "s")}{e(at + " " + text if at else text)}</span>'


def _word(n: int, forms: tuple[str, str, str]) -> str:
    """Слово без числа: число уже крупно рядом."""
    return plural(n, forms).split(" ", 1)[1]


def plural(n: int, forms: tuple[str, str, str]) -> str:
    """1 дверь, 2 двери, 5 дверей."""
    k = 0 if n % 10 == 1 and n % 100 != 11 else 1 if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else 2
    return f"{n} {forms[k]}"


def _dev_node(items: list[dict], sub: str) -> str:
    """Узел схемы «устройства находки»: до трёх — по именам, больше — числом."""
    types = {type_icon(f.get("type")) for f in items}
    ico = types.pop() if len(types) == 1 else "devices"
    color = GROUP_COLORS.get(GROUPS.get(ico, ""), "var(--accent)") if ico != "devices" else "var(--accent)"
    names = (", ".join(f["title"] for f in items) if len(items) <= 3
             else plural(len(items), ("устройство", "устройства", "устройств")))
    return (f'<div class="sn dev" style="--g:{color}"><span class="snc">{icon(ico)}</span><b>{e(names)}</b>'
            f'{"<small>" + e(sub) + "</small>" if sub else ""}</div>')


def _scheme(check, items: list[dict]) -> str:
    """Схема «кто → куда»: узлы и подписанные стрелки."""
    if not check.scheme:
        return ""
    n_fw = sum(len(f.get("forwards") or []) for f in items)
    parts = []
    for i, (ico, label, sub, tone) in enumerate(check.scheme):
        if i:
            text, way = check.links[i - 1] if i - 1 < len(check.links) else ("", "r")
            text = text.replace("{forwards}", plural(n_fw, ("дверь", "двери", "дверей")) if n_fw else "двери")
            parts.append(f'<div class="sl {way} {tone or check.scheme[i - 1][3]}"><small>{e(text)}</small>'
                         f'{icon("arrow")}</div>')
        if ico == "@dev":
            parts.append(_dev_node(items, sub))
        else:
            parts.append(f'<div class="sn {tone}"><span class="snc">{icon(ico)}</span><b>{e(label)}</b>'
                         f'{"<small>" + e(sub) + "</small>" if sub else ""}</div>')
    return f'<div class="scheme" role="img" aria-label="{e(check.risk)}">{"".join(parts)}</div>'


def _dev_row(check, f: dict, present: set[str], rvendor: str | None, advice: askai_mod.Advice, *,
             expanded: bool = False) -> str:
    """Устройство находки: строка, по нажатию — инструкция именно для него и команда отметки."""
    conf = (f'<span class="conf {f["confidence"]}" title="Степень подтверждения">'
            f'{e(sec_mod.CONFIDENCE_NAMES[f["confidence"]])}</span>')
    ip = f'<span class="ip mono">{e(", ".join(f["ips"]))}</span>' if f.get("ips") else ""
    color = GROUP_COLORS.get(GROUPS.get(type_icon(f.get("type")), ""), "inherit")
    goto = (f'<button class="act goto" data-goto="{e(f["key"])}" title="Показать плитку устройства">'
            f'{icon("open", "s")}</button>' if f["key"] in present else "")
    steps, exact, rname = sec_mod.device_steps(check, f, rvendor)
    target_name = (f.get("platform") or "").capitalize() or f.get("vendor") or "это устройство"
    kind = (f'<span class="vend">{icon("check", "s")}под {e(target_name)}</span>' if exact
            else f'<span class="vend gen">{icon("info", "s")}общая инструкция: названия пунктов у разных '
                 f'производителей отличаются</span>')
    if rname:
        kind += f'<span class="vend">{icon("check", "s")}роутер — под {e(rname.capitalize())}</span>'
    target = f["ips"][0] if f.get("ips") else f["key"]
    cmd = f'python -m lanmap finding set {check.id} {target} accepted --reason "…"'
    quiet = " quiet" if f["status"] in sec_mod.QUIET_STATUSES else ""
    now = {"fixed_pending": "fixed", "fixed_verified": "fixed", "regress": "open"}.get(f["status"], f["status"])
    mark = {"check": check.id, "key": f["key"], "status": now, "reason": f.get("reason") or "",
            "recheck": check.id in RECHECKABLE}
    compact = check.id == "NAS_EXTRA_SERVICES"
    commands = (f'Отметить (in_progress, fixed, accepted — оставляю осознанно): <code>{e(cmd)}</code>'
                f'<button class="act" data-copy="{e(cmd)}" title="Скопировать команду">{icon("copy", "s")}'
                f'<span class="lbl">копировать</span></button>{_recheck_cmd(check, target)}')
    if compact:
        commands = (f'<details class="more"><summary>{icon("copy", "s")}Команды для статуса и перепроверки</summary>'
                    f'<div class="cli">{commands}</div></details>')
    actions = (f'<div class="cli" data-finding="{live(mark)}" data-id="f|{e(check.id)}|{e(f["key"])}">'
               f'{commands}</div>')
    status, checked = _status_chip(f), _recheck_chip(f)
    detail = f'<span class="det">{e(f["detail"])}</span>'
    summary = f'{ip}{detail}{conf}{status}{checked}'
    remaining = steps[1:] if compact else steps
    ol = "".join(f"<li>{e(s)}</li>" for s in remaining)
    verify = f'<b>Как проверить</b> · {e(check.verify)}'
    prompt = _advice_button(advice.finding(check, f))
    if compact:
        labels = [sec_mod.NAS_EXTRA_PORTS[p] for p in f.get("ports") or [] if p in sec_mod.NAS_EXTRA_PORTS]
        services = ", ".join(label.split(" (", 1)[0] for label in labels)
        status = status or f'<span class="st">{e(sec_mod.STATUSES["open"])}</span>'
        summary = f'<span class="det">{e(services)}</span>{status}' if services else status
        title = f'Инструкция для {target_name}' if exact else "Инструкция"
        instructions = f'<ol start="2">{ol}</ol>' if ol else ""
        first = f'<p class="fstep">{e(steps[0])}</p>' if steps else ""
        body = (f'{first}{actions}{checked}'
                f'<details class="more"><summary>{icon("wrench", "s")}{e(title)}</summary>'
                f'{kind}{instructions}<p class="vfy">{verify}</p>{prompt}</details>'
                f'<details class="more"><summary>{icon("info", "s")}Что обнаружил срез</summary>'
                f'<div class="fdata">{ip}{detail}{conf}</div></details>')
    else:
        body = f'{kind}<ol>{ol}<li class="vfy">{verify}</li></ol>{prompt}{actions}'
    return (f'<details class="drow{quiet}"{" open" if expanded else ""}><summary>{icon("chevron", "s chev")}'
            f'<span class="who"><span style="color:{color};display:inline-flex">{icon(type_icon(f.get("type")))}</span>'
            f'{e(f["title"])}</span>{summary}{goto}</summary><div class="dbody">{body}</div></details>')


def _recheck_cmd(check, target: str) -> str:
    """Команда перепроверки для отчёта без сервера (в веб-интерфейсе вместо неё кнопка)."""
    if check.id not in RECHECKABLE:
        return ""
    cmd = f"python -m lanmap finding recheck {check.id} {target}"
    return (f'<br>Исправил — перепроверь: <code>{e(cmd)}</code><button class="act" data-copy="{e(cmd)}" '
            f'title="Скопировать команду">{icon("copy", "s")}<span class="lbl">копировать</span></button>')


def _finding_card(check, items: list[dict], present: set[str], rvendor: str | None, advice: askai_mod.Advice) -> str:
    """Карточка проверки с устройствами, риском и инструкциями."""
    live = [f for f in items if f["status"] not in sec_mod.QUIET_STATUSES]
    prio = min(f["priority"] for f in (live or items))
    compact = check.id == "NAS_EXTRA_SERVICES"
    first = live[0] if compact and live else None
    rows = "".join(_dev_row(check, f, present, rvendor, advice, expanded=f is first) for f in items)
    start = (f'<article class="scard p{prio}{" quiet" if not live else ""}{" compact" if compact else ""}" '
             f'id="sec-{e(check.id)}">')
    priority = f'<span class="prio">{icon("alert", "s")}{g(f"p{prio}_name")}</span>'
    more_label = "Подробнее о риске" if compact else "Подробнее"
    more = (f'<details class="more"><summary>{icon("info", "s")}{more_label}</summary><p class="frisk">{e(check.risk)}</p>'
            f'<div class="hgrid"><div class="hbox"><b>{icon("alert", "s")}Что может сломаться</b>{e(check.breaks)}</div>'
            f'<div class="hbox"><b>{icon("undo", "s")}Как вернуть</b>{e(check.rollback)}</div>'
            f'<div class="hbox"><b>{icon("check", "s")}Как убедиться</b>{e(check.verify)}</div></div></details>')
    if compact:
        return (f'{start}<div class="fhead"><h3>{terms(check.title)}</h3>{priority}</div>'
                f'<p class="frisk">При слишком широких разрешениях другие устройства в сети могут получить доступ к файлам.</p>'
                f'<div class="fobjs">{rows}</div>{more}</article>')
    who = (f'<span class="facet {"net" if check.who == "internet" else ""}" '
           f'{tip("Кто может воспользоваться: " + sec_mod.WHO_NAMES[check.who])}>{icon(WHO_ICONS[check.who])}</span>')
    stakes = "".join(f'<span class="facet" {tip("Под угрозой: " + sec_mod.STAKE_NAMES[x])}>'
                     f'{icon(STAKE_ICONS[x])}</span>' for x in check.stake)

    threat = f'<span class="tarr">{icon("arrow", "s")}</span>'.join(
        f'<span class="tch">{icon(ico)}{e(text)}</span>' for ico, text in check.threat)
    types = {type_icon(f.get("type")) for f in items}
    dev_ico = types.pop() if len(types) == 1 else "devices"
    todo = "".join(f'<li><span class="nm">{i}</span>{icon(dev_ico if ico == "@dev" else ico)}<span>{e(text)}</span></li>'
                   for i, (ico, text) in enumerate(check.todo, 1))
    note_text = REACH_NOTES.get(next((f.get("reach") for f in items if f.get("reach")), None), check.note)
    note = f'<div class="fnote">{icon("info", "s")}<span>{e(note_text)}</span></div>' if note_text else ""
    return (f'{start}'
            f'<div class="fhead"><span class="fico">{icon(check.icon)}</span><h3>{terms(check.title)}</h3>'
            f'{priority}<span class="facets">{who}<i class="sep"></i>{stakes}</span></div>'
            f'{_scheme(check, items)}'
            f'{"<div class=threat><span class=lbl2>Чем грозит</span>" + threat + "</div>" if threat else ""}'
            f'{"<ol class=todo>" + todo + "</ol>" if todo else ""}'
            f'<div class="fobjs"><span class="lbl2">{icon("wrench", "s")}Где что нажать — открой устройство</span>{rows}</div>'
            f'{note}{more}</article>')


def _security(model: dict) -> str:
    """Панель «Безопасность»: карточка на проверку, внутри — устройства, риск и свёрнутая инструкция."""
    sec = model.get("security")
    if not sec:
        return ""
    present = {d["key"] for d in model["devices"]}
    advice = askai_mod.Advice(model)
    by_check: dict[str, list[dict]] = {}
    for f in sec["findings"]:
        by_check.setdefault(f["id"], []).append(f)
    live = sec_mod.open_findings(sec)

    def cnt(p: int) -> str:
        n = sum(1 for f in live if f["priority"] == p)
        label = sec_mod.PRIORITY_NAMES[p]
        return (f'<span class="cnt p{p}{" zero" if not n else ""}" title="{e(label)}" aria-label="{e(label)}: {n}">'
                f'{icon("shield", "s")}{g(f"p{p}")} · {n}</span>')

    regress = sum(1 for f in sec["findings"] if f["status"] == "regress")
    counters = cnt(1) + cnt(2) + cnt(3)
    if regress:
        counters += f'<span class="cnt crit" title="Исправленное вернулось">{icon("alert", "s")}вернулось · {regress}</span>'
    top = min((f["priority"] for f in live), default=0)
    head = (f'<summary><h2>{icon("shield")}Безопасность</h2><span class="counters">{counters}</span>'
            f'{icon("chevron", "chev")}</summary>')

    def order(cid: str) -> tuple:
        items = by_check[cid]
        quiet = all(f["status"] in sec_mod.QUIET_STATUSES for f in items)
        return quiet, min(f["priority"] for f in items), list(sec_mod.BY_ID).index(cid)

    rvendor = sec_mod.router_vendor(model)
    cards = "".join(_finding_card(sec_mod.BY_ID[cid], by_check[cid], present, rvendor, advice)
                    for cid in sorted(by_check, key=order))
    if not live:
        cards = f'<div class="ok-big">{icon("check", "l")}Открытых находок нет.</div>' + cards
    skipped = "".join(
        f'<div class="note skipnote">{icon("info", "s")}<span>Не проверялось: {e(sec_mod.BY_ID[cid].title.lower())} — {e(why)}</span>'
        f'{_advice_button(advice.skipped(sec_mod.BY_ID[cid], why))}</div>'
        for cid, why in (sec.get("skipped") or {}).items())
    return (f'<details class="panel{" crit" if top == 1 else ""}" id="security">{head}'
            f'<div class="panel-body">{cards}{skipped}</div></details>')


def _forwards(model: dict) -> str:
    fw = fw_mod.merged(model)
    if not fw:
        return ""
    devs = model["devices"]
    present = {d["key"] for d in devs}
    by_ip = {ip: d for d in devs for ip in d["ips"]}
    rows = "".join(_fw_row(f, by_ip, present) for f in fw)
    return (f'<details class="panel crit" id="doors"><summary><h2>{icon("globe")}Открыто из интернета: {len(fw)}</h2>'
            f'<span class="muted">каждый проброс — дверь снаружи; оставь только осознанные (например, VPN)</span>'
            f'{icon("chevron", "chev")}</summary><div class="panel-body">{rows}</div></details>')


def _about(model: dict) -> str:
    """«О срезе»: одна строка под заголовком; сеть, роутер, права, база, охват — по нажатию.
    Чего не хватило для полной проверки — одной заметной плашкой «проверка неполная»."""
    meta, router = model["meta"], model.get("router")
    iface = meta.get("interface") or {}
    warns = []  # (текст, нужна ли кнопка «Настроить» — в веб-интерфейсе открывает окно настройки)
    for text in snapshot_mod.problems(model.get("snapshot_check") or {"finished": True}):
        warns.append((text[0].upper() + text[1:] + ".", False))
    for text in meta.get("warnings") or []:
        warns.append((text[0].upper() + text[1:] + ".", False))
    passport = meta.get("passport") or []
    # Роутер без модуля или без входа уже сказан своей плашкой — второй раз в счёт не идёт
    gaps = [x for x in passport if x.get("status") != "ok"
            and not (x.get("id") == "router" and x.get("status") == "skipped" and model.get("router_skipped"))]
    if gaps:
        warns.append(("Не все этапы среза прошли: " + ", ".join(
            f'{snapshot_mod.STAGES.get(x["id"], x["id"])} ({snapshot_mod.PASS_NAMES.get(x["status"], x["status"])})'
            for x in gaps) + ".", False))
    if not router and model.get("router_skipped"):
        warns.append((f'Данные роутера недоступны: {model["router_skipped"]}. Без них нет карты подключений и пробросов.', True))
    if not meta.get("admin"):
        warns.append(("Срез сделан без прав администратора: часть проверок этого компьютера (SMB, DISM) недоступна.", False))
    if not model.get("oui_available"):
        warns.append(("Нет базы производителей IEEE: производитель по MAC не определяется.", True))
    stages = meta.get("stages") or []
    duration = f'{stages[-1]["at_s"]:.0f} с' if stages else "?"
    devs = model["devices"]
    alive = [d for d in devs if d["alive"]]
    sure = sum(1 for d in alive if d["identity"]["confidence"] >= 3)
    circ = 2 * 3.14159 * 15
    ring = (f'<svg class="ring" viewBox="0 0 38 38" aria-hidden="true"><circle class="bg" cx="19" cy="19" r="15"/>'
            f'<circle class="fg" cx="19" cy="19" r="15" stroke-dasharray="{circ * (sure / len(alive) if alive else 0):.1f} '
            f'{circ:.1f}"/></svg>')
    signed = sum(1 for d in devs if (d.get("registry") or {}).get("confirmed"))
    if router:
        clients = router.get("clients") or []
        rtext = (f'{router.get("model") or "роутер"} · прошивка {router.get("firmware") or "?"} · клиентов {len(clients)}, '
                 f'сейчас в сети {sum(1 for c in clients if c.get("active"))}')
    else:
        rtext = "нет данных"
    facts = [("router", "Роутер", rtext), ("devices", "Сеть", f'{iface.get("network", "?")} · интерфейс «{iface.get("alias", "?")}»'),
             ("computer", "Компьютер", f'{meta.get("hostname", "?")} · права администратора: {"есть" if meta.get("admin") else "нет"}'),
             ("search", "Проверено", f'портов: {meta.get("ports_tested", "?")} · длительность {duration}'),
             ("barcode", "База производителей", "есть" if model.get("oui_available") else "нет"),
             ("check", "Подписаны тобой", str(signed))]
    if model.get("data_dir"):
        facts.append(("folder", "Данные LanMap", model["data_dir"]))
    rows = "".join(f'<div>{icon(i, "s")}<span>{e(k)}</span><b>{e(v)}</b></div>' for i, k, v in facts)
    rows = (f'<div class="sure" title="Опознаны с высокой уверенностью среди отвечавших">{ring}<span>Опознаны уверенно</span>'
            f'<b>{sure} из {len(alive)}</b></div>') + rows
    setup = f'<button class="sbtn live-only" data-setup>{icon("gear", "s")}Настроить</button>'
    marks = {"ok": ("check", "good"), "partial": ("alert", "warn"), "skipped": ("minus", "skip"), "error": ("x", "crit")}
    stages = "".join(
        f'<div class="{marks.get(x.get("status"), ("question", ""))[1]}" '
        f'title="{e(snapshot_mod.PASS_NAMES.get(x.get("status"), "?"))}">'
        f'{icon(marks.get(x.get("status"), ("question", ""))[0], "s", snapshot_mod.PASS_NAMES.get(x.get("status")))}'
        f'<span>{e(snapshot_mod.STAGES.get(x.get("id"), x.get("id") or "?"))}</span>'
        f'<b>{e(x.get("detail") or snapshot_mod.PASS_NAMES.get(x.get("status"), ""))}</b></div>' for x in passport)
    stages = f'<div class="tech"><div class="ptitle">Что удалось проверить</div><div class="agrid pass">{stages}</div></div>' if stages else ""
    wl = "".join(f'<div class="awarn">{icon("alert", "s")}<span>{e(t)}</span>{setup if s else ""}</div>' for t, s in warns)
    help_btn = (_advice_button(askai_mod.Advice(model).coverage(gaps), "Разобрать неполный срез с ИИ") if warns else "")
    short = " · ".join(x for x in (f'{router.get("model") or "роутер"} {router.get("firmware") or ""}'.strip() if router else "",
                                   f'портов {meta.get("ports_tested")}' if meta.get("ports_tested") else "") if x)
    flag = (f'<span class="pc warn">{icon("alert", "s")}{g("incomplete")} · {len(warns)}</span>' if warns
            else f'<span class="pc good">{icon("check", "s")}{g("full")}</span>')
    return (f'<details class="about"><summary>{icon("info", "s")}{g("about")}<span class="tech">{" · " + e(short) if short else ""}</span> {flag}</summary>'
            f'<div class="abody">{wl}{help_btn}<div class="agrid">{rows}</div>{stages}'
            f'{_stale_setting()}'
            f'<p class="muted">LanMap только читает сеть и ничего не меняет на устройствах.</p></div></details>')


STALE_DAYS = 7  # через столько дней по умолчанию отчёт напоминает о новом срезе
STALE_CHOICES = (1, 3, 7, 14, 30)


def _stale_setting() -> str:
    """Порог «пора обновить срез»: выбирает владелец, хранится в браузере (возраст считается при открытии)."""
    opts = "".join(f'<option value="{d}"{" selected" if d == STALE_DAYS else ""}>{d} дн.</option>' for d in STALE_CHOICES)
    return (f'<label class="stale">{icon("refresh", "s")}<span>Напоминать о новом срезе через</span>'
            f'<select id="stale">{opts}<option value="0">не напоминать</option></select></label>')


def _summary(model: dict) -> str:
    """Сводка сверху: главная находка крупно и показатели, каждый ведёт к своему разделу или фильтру."""
    devs = model["devices"]
    alive = sum(1 for d in devs if d["alive"])
    cards = []
    sec = model.get("security")
    if sec:
        live = sec_mod.open_findings(sec)
        if live:
            f = min(live, key=lambda x: x["priority"])
            dev = next((d for d in devs if d["key"] == f.get("key")), None)
            more = gn(len(live), "finding_sec")
            cards.append(f'<button class="alert p{f["priority"]}" data-sec="{e(f["id"])}" data-kpi="security">'
                         f'<span class="aico">{icon("shield")}</span><span class="atext">'
                         f'<span class="atag">{g(f"p{f['priority']}_name")}</span>'
                         f'<b>{terms(sec_mod.BY_ID[f["id"]].title)}</b>'
                         f'<span class="amore">{e(dev["title"]) + " · " if dev else ""}всего {more}</span></span>'
                         f'{icon("arrow", "s")}</button>')
        elif sec_mod.accepted(sec):
            # B2: оставленные срочные и важные не прячем — жёлтая рамка, а не зелёная
            kept = sec_mod.accepted(sec)
            urgent = sum(1 for f in kept if f["priority"] == 1)
            parts = [f"{urgent} {_word(urgent, ('срочная', 'срочные', 'срочных'))}" if urgent else "",
                     f"{len(kept) - urgent} {_word(len(kept) - urgent, ('важная', 'важные', 'важных'))}"
                     if len(kept) > urgent else ""]
            review = sum(1 for f in kept if f.get("review"))
            single = len(kept) == 1
            more = " и ".join(p for p in parts if p) + (" оставлена тобой" if single else " оставлены тобой")
            if review:
                more += f" · пора пересмотреть: {review}"
            cards.append(f'<button class="alert p3 kept" data-kpi="security"><span class="aico">{icon("eye")}</span>'
                         f'<span class="atext"><b>{g("no_findings")}</b><span class="amore">{e(more)}</span></span>'
                         f'{icon("arrow", "s")}</button>')
        else:
            cards.append(f'<button class="alert ok" data-kpi="security"><span class="aico">{icon("check")}</span>'
                         f'<span class="atext"><b>{g("no_findings")}</b><span class="amore">проверки — '
                         f'в разделе «Безопасность»</span></span></button>')

    def kpi(key: str, ico: str, big: str, label: str, cls: str = "", sub: str = "") -> None:
        cards.append(f'<button class="kpi {cls}" data-kpi="{key}"><span class="ico">{ico}</span><span><b>{big}</b>'
                     f'<span class="l">{label if label.startswith("<") else e(label)}</span>{"<span class=sub>" + e(sub) + "</span>" if sub else ""}</span></button>')

    c = model.get("changes")
    if c and not c.get("error"):
        new = sum(1 for items in (c.get("by_key") or {}).values() for x in items if x["what"] == "new")
        kpi("new", icon("plus"), str(new), _word(new, ("новое устройство", "новых устройства", "новых устройств")),
            "add" if new else "")
        minor = c.get("minor", 0)   # B3: крупно — только важные, мелочи — подписью
        kpi("changes", icon("delta"), str(c.get("important", c.get("total", 0))), g("changes_kpi"),
            sub=f"ещё {minor} {_word(minor, ('мелочь', 'мелочи', 'мелочей'))}" if minor else "")
    kpi("online", '<i class="dot"></i>', str(alive), "в сети",
        sub=f"ещё {len(devs) - alive} не отвечали" if len(devs) > alive else "")
    cl = model.get("checklist")
    if cl:
        kept = cl.get("accepted") or 0
        kpi("order", icon("check"), f'{cl["score"]} <small>из {cl["total"]}</small>', "порядок в сети",
            "good" if cl["score"] == cl["total"] and not kept else "",
            sub=f"{kept} {_word(kept, ('оставлен', 'оставлены', 'оставлены'))} тобой" if kept else "")
    vk = vpn_ui.kpi(model)
    if vk:
        cards.append(f'<button class="kpi {vk[0]}" data-kpi="vpn">{vk[1]}</button>')
    if fw_mod.upnp_known(model):
        fw = fw_mod.merged(model)
        kpi("doors", icon("globe"), str(len(fw)), _word(len(fw), ("дверь", "двери", "дверей")) + " из интернета",
            "crit" if fw else "good")
    return f'<div class="sum">{"".join(cards)}</div>'


def _legend() -> str:
    rows = [
        ('<i class="dot"></i>', "в сети"), ('<i class="dot off"></i>', "не отвечало"),
        (_meter(3), "уверенность опознания (4 деления — точно)"),
        (icon("wifi3", "s") + icon("wifi1", "s"), "Wi-Fi: сильный / слабый сигнал"), (icon("cable", "s"), "кабель"),
        ('<span class="pc add">+80</span>', "порт открылся с прошлого среза"),
        (f'<span class="pc del">{icon("minus", "s")}<s>80</s></span>', "порт закрылся"),
        (f'<span class="pc crit">{icon("alert", "s")}23</span>', "опасный порт (Telnet, ADB)"),
        (f'<span class="pc p1">{icon("shield", "s")}П1</span><span class="pc p2">П2</span><span class="pc p3">П3</span>',
         "находка безопасности: срочно / важно / желательно"),
        (icon("globe", "s") + icon("home", "s"), "кто может воспользоваться: из интернета / изнутри сети"),
        (f'<span class="pc trans">IP <s>·10</s>{icon("arrow", "s")}<span class="to">·20</span></span>', "сменился адрес"),
        (f'<span class="pc warn">{icon("barcode", "s")}≠</span>', "по адресу отвечает другой серийник"),
        (icon("check", "s"), "подписано владельцем"), (icon("user", "s"), "этот компьютер"),
        (icon("shuffle", "s"), "частный (случайный) MAC"), (icon("link", "s"), "общий MAC: мост или ретранслятор"),
    ]
    cells = "".join(f'<div>{a}<span>{e(b)}</span></div>' for a, b in rows)
    return (f'<details class="panel" id="legend"><summary><h2>{icon("question")}Что значат значки</h2>'
            f'{icon("chevron", "chev")}</summary><div class="panel-body legend">{cells}</div></details>')


TOOL_EXAMPLES = {"ping": "example.com", "trace": "example.com", "port": "example.com --port 443", "mtu": "example.com",
                 "site": "example.com", "dns": "example.com"}


def _tools() -> str:
    """Раздел «Инструменты» для файла отчёта (без сервера): команды для копирования. В веб-интерфейсе — кнопками."""
    from lanmap.nettools import TOOLS
    from lanmap.tools_page import GROUPS
    groups = []
    for group, items in GROUPS:
        rows = []
        for name, emoji, title, _hint in items:
            if name not in TOOLS:
                continue
            cmd = f"python -m lanmap tool {name}" + (f" {TOOL_EXAMPLES[name]}" if name in TOOL_EXAMPLES else "")
            rows.append(f'<li><span class="tl-i" aria-hidden="true">{emoji}</span><b>{e(title)}</b>'
                        f'<code>{e(cmd)}</code><button class="act" data-copy="{e(cmd)}" title="Скопировать команду">'
                        f'{icon("copy", "s")}</button></li>')
        groups.append(f'<h3>{e(group)}</h3><ul class="tools-l">{"".join(rows)}</ul>')
    return (f'<div class="panel tools-c"><p class="note">{icon("info", "s")}Кнопками — в веб-интерфейсе '
            f'(<code>python -m lanmap serve</code>). Здесь — команды для командной строки.</p>{"".join(groups)}</div>')


def _nav_badge(n: int, cls: str) -> str:
    return f'<em class="nb {cls}">{n}</em>' if n else ""


def render(model: dict) -> str:
    meta = model["meta"]
    iface = meta.get("interface", {})
    devs = model["devices"]
    changes = model.get("changes")
    groups: list[str] = []
    for d in devs:
        if d["identity"]["group"] not in groups:
            groups.append(d["identity"]["group"])
    count = Counter(d["identity"]["group"] for d in devs)
    found_by_key: dict[str, list[dict]] = {}
    for f in (model.get("security") or {}).get("findings") or []:
        found_by_key.setdefault(f["key"], []).append(f)

    gfilters = "".join(
        f'<button class="gf" {gstyle(g)} data-group="{e(g)}" data-tip="{e(GROUP_SHORT.get(g, g))} · {count[g]}" '
        f'aria-label="{e(g)}: {count[g]}">{icon(GROUP_ICONS.get(g, "unknown"))}'
        f'<span class="badge">{count[g]}</span></button>' for g in groups)
    sections = []
    started_day = (meta.get("started") or "")[:10]
    for gname in groups:
        members = [d for d in devs if d["identity"]["group"] == gname]
        # B4: в «Не в сети» — давно не виденные свёрнуты отдельно, «забытые» спрятаны до «показать скрытые»
        old = [d for d in members if gname == OFFLINE_GROUP and _long_ago(d, started_day)]
        recent = [d for d in members if d not in old]
        tiles = "".join(_tile(d, changes, found_by_key.get(d["key"]), devs) for d in recent)
        hidden = sum(1 for d in members if _hidden(d))
        shown = count[gname] - hidden
        extra = ""
        if old:
            extra += (f'<details class="longago"><summary>{icon("chevron", "s chev")}давно не видели (больше '
                      f'{LONG_AGO_DAYS} дней) <span class="n">{sum(1 for d in old if not _hidden(d))}</span></summary>'
                      f'<div class="grid old">{"".join(_tile(d, changes, found_by_key.get(d["key"]), devs, "old") for d in old)}'
                      f'</div></details>')
        if hidden:
            extra += (f'<button class="sbtn showhid" type="button" data-showhid>{icon("eye", "s")}'
                      f'<span>показать скрытые: {hidden}</span></button>')
        is_open = "" if gname == OFFLINE_GROUP else " open"
        sections.append(f'<details class="group" data-g="{e(gname)}" {gstyle(gname)}{is_open}><summary>{icon("chevron", "s chev")}'
                        f'<span class="gico">{icon(GROUP_ICONS.get(gname, "unknown"))}</span>{e(gname)} '
                        f'<span class="n">{shown}</span></summary>'
                        f'<div class="grid">{tiles}</div>{extra}</details>')
    has_changes = any(((changes or {}).get("by_key") or {}).get(d["key"]) for d in devs)
    changed_btn = (f'<button class="iconbtn" id="f-changed">{icon("delta", "s")}<span>изменились</span></button>'
                   if has_changes else "")
    has_new = any(x["what"] == "new" for items in ((changes or {}).get("by_key") or {}).values() for x in items)
    new_btn = f'<button data-quick="new">{icon("plus", "s")}Новые</button>' if has_new else ""
    find_btn = (f'<button data-quick="find">{icon("shield", "s")}С находками</button>'
                if sec_mod.open_findings(model.get("security")) else "")
    started = meta.get("started", "")[:16].replace("T", " ")
    mapped = has_map(model)
    map_btn = (f'<button class="tip-l" data-view="map" {tip("Карта: кто куда подключён")}>{icon("devices", "s")}</button>'
               if mapped else "")

    secs = [("overview", "grid", "Обзор", f"{_about(model)}{_summary(model)}", "")]
    vpn_sec = ("vpn", "lock", "VPN", vpn_ui.section(model), vpn_ui.nav_badge(model)) if vpn_ui.has_section(model) else None
    if vpn_sec and vpn_ui.first(model):
        secs.append(vpn_sec)
        vpn_sec = None
    network = f"""<div class="bar">
  <label class="search">{icon("search", "s")}<input id="q" type="search" placeholder="IP, MAC, имя, порт…" autocomplete="off"></label>
  <span class="seg quick" role="group" aria-label="Показать">
    <button data-quick="" class="on">Все</button>{new_btn}{find_btn}
  </span>
  <details class="more"><summary class="iconbtn" aria-label="Ещё фильтры">{icon("expand", "s")}<span class="mlbl">Ещё</span>
    <span class="mbadge" hidden></span></summary>
    <div class="pop">
      <h4>Группы</h4><nav class="gfilters" aria-label="Группы устройств">{gfilters}</nav>
      <h4>Состояние</h4><div class="lv">
        <span class="seg" role="group" aria-label="Состояние">
          <button data-status="">все</button>
          <button data-status="on"><i class="dot"></i>в сети</button>
          <button data-status="off"><i class="dot off"></i>не отвечали</button>
        </span>
        {changed_btn}
        <button class="iconbtn" id="f-low">{icon("question", "s")}<span>опознаны неуверенно</span></button>
      </div>
    </div>
  </details>
  <span class="spacer"></span>
  <span class="seg" role="group" aria-label="Вид">
    {map_btn}<button class="tip-l" data-view="tiles" {tip("Плитки")}>{icon("grid", "s")}</button>
    <button class="tip-l" data-view="list" {tip("Список")}>{icon("list", "s")}</button>
  </span>
  <button class="iconbtn tip-l" id="expand" {tip("Развернуть / свернуть все")}>{icon("expand", "s")}</button>
</div>
<main data-map="{1 if mapped else 0}">{_map(model) if mapped else ""}{''.join(sections)}<p id="empty" class="note hidden">{icon("search", "s")}Ничего не найдено.</p></main>
{_legend()}"""
    secs.append(("network", "devices", "Сеть", network, ""))
    sec_open = sec_mod.open_findings(model.get("security"))
    fw_count = len(fw_mod.merged(model))
    new_count = sum(1 for items in ((changes or {}).get("by_key") or {}).values() for x in items if x["what"] == "new")
    for key, ico, title, body, badge in (
            ("security", "shield", "Безопасность", _security(model),
             _nav_badge(len(sec_open), "crit" if any(f["priority"] == 1 for f in sec_open) else "warn")),
            ("changes", "delta", "Изменения", _changes(model), _nav_badge(new_count, "add")),
            ("doors", "globe", "Двери из интернета", _forwards(model), _nav_badge(fw_count, "crit")),
            ("order", "check", "Порядок", _checklist(model), "")):
        if body:
            secs.append((key, ico, title, body, badge))
    if vpn_sec:  # отслеживаемых туннелей нет — раздел в конце
        secs.append(vpn_sec)
    secs.append(("tools", "wrench", "Инструменты", _tools(), ""))   # только в файле: в веб-интерфейсе — страница /tools
    static = {"tools"}
    nav = "".join(
        f'<a class="nav{" static-only" if k in static else ""}" href="#{k}" data-go="{k}" data-title="{e(t)}" '
        f'aria-label="{e(t)}" title="{e(t)}">{icon(ico)}<span>{e(t)}</span>{badge}</a>' for k, ico, t, _, badge in secs)
    body = "".join(f'<section class="sec{" on" if i == 0 else ""}{" static-only" if k in static else ""}" data-sec="{k}" '
                   f'aria-label="{e(t)}">{html_}</section>' for i, (k, _, t, html_, _) in enumerate(secs))

    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LanMap — срез {e(model['snapshot'])}</title>
<script>{PREFS_HEAD_JS}</script><style>{CSS}</style></head><body>
{ICONS}
<div class="app" id="app">
<aside class="sidebar" id="side" aria-label="Разделы">
  <div class="brand"><span class="logo">{icon("devices", "s")}</span><span>LanMap</span></div>
  <nav class="navs" id="sidenav">{nav}<!-- nav-journal --></nav>
  <button class="nav navmini" id="navmini" type="button" aria-label="Свернуть панель" title="Свернуть панель">{icon("chevron", "chev")}<span>Свернуть</span></button>
</aside>
<div class="scrim" id="scrim" hidden></div>
<div class="content">
<div class="wrap">
<header>
  <div class="top">
    <button class="iconbtn navbtn" id="navbtn" type="button" aria-controls="side" aria-expanded="false" aria-label="Разделы">{icon("list", "s")}</button>
    <h1 id="sectitle">{e(secs[0][2])}</h1>
    <span class="when"><span class="tech">Сеть {e(iface.get('network', '?'))} · </span>{e(started)}</span>
    <button class="age" id="age" data-started="{e(meta.get("started", ""))}" hidden>{icon("refresh", "s")}<span>{g("age")} <i class="n"></i> дн.</span></button>
    <span class="spacer"></span>
    <span id="scanst" class="scanst" hidden></span>
    <button class="iconbtn live-only findbtn" id="find" {tip("Найти устройство: выключи или включи его — увидишь, какое это")}>{icon("search", "s")}<span>Найти устройство</span></button>
    <!-- tray-controls -->
    <button class="iconbtn live-only scanbtn" id="scan" {tip("Сделать новый срез сети")}>{icon("refresh", "s")}<span>{g("scan")}</span></button>
    <button class="iconbtn askbtn tip-l" id="askai" data-askai="{live({"text": askai_mod.text(model), "raw": askai_mod.raw(model)})}" {tip("Обезличенный отчёт для чата с ИИ")}>{icon("bot", "s")}<span>Спросить ИИ</span></button>
    <button class="iconbtn live-only tip-l" id="setup" {tip("Настройка: база производителей, вход в роутер, паспорт роутера")}>{icon("gear", "s")}</button>
    {prefs_html(mode=True)}
    <button class="iconbtn live-only quitbtn tip-l" id="quit" {tip("Выключить LanMap и закрыть вкладку")}>{icon("power", "s")}</button>
  </div>
</header>
{body}
<footer>LanMap {e(meta.get('lanmap_version', ''))} · только чтение сети · отчёт содержит личные данные, не публикуй его</footer>
</div>
</div>
</div>
<script type="application/json" id="aiprompt">{_script_json({"prompt": aiparse_mod.PROMPT})}</script>
{_advice_assets()}
<script>{PREFS_JS}{SETUP_JS}{JS}</script>
</body></html>"""


def empty_page() -> str:
    """Первый запуск веб-интерфейса, срезов ещё нет: шаги «база → роутер → срез». Отдаёт только сервер."""
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LanMap — первый запуск</title>
<script>{PREFS_HEAD_JS}</script><style>{CSS}</style></head><body>
{ICONS}
<div class="first">
<div class="top"><h1>{icon("devices", "l")}LanMap</h1><span class="spacer"></span>{prefs_html()}<!-- tray-controls -->
<button class="iconbtn quitbtn" id="quit" title="Выключить LanMap" aria-label="Выключить LanMap">{icon("power", "s")}</button></div>
<p class="muted">Срезов ещё нет. Два шага настройки необязательны, но с ними устройства опознаются лучше.
Программа только читает сеть и ничего не меняет на устройствах.</p>
<div id="setupbox"></div>
<div class="lv go"><button class="sbtn save" id="go">{icon("refresh", "s")}<span>Сделать первый срез</span></button>
<span id="st" class="scanst"></span></div>
</div>
{_advice_assets()}
<script>{PREFS_JS}{SETUP_JS}
(function(){{const L=window.LANMAP;if(!L)return;
window.lanmapSetup.mount(document.getElementById('setupbox'),true);
const st=document.getElementById('st'),go=document.getElementById('go');
async function poll(){{let j;try{{const r=await fetch('/api/scan',{{headers:{{'X-LanMap-Token':L.token}}}});j=await r.json();}}
 catch(e){{st.className='scanst crit';st.textContent='сервер не отвечает';go.classList.remove('busy');return;}}
 if(j.running){{go.classList.add('busy');st.className='scanst';st.textContent=j.stages.slice(-1)[0]||'начинаю…';setTimeout(poll,1500);return;}}
 go.classList.remove('busy');
 if(j.error){{st.className='scanst crit';st.textContent='срез не удался: '+j.error;st.title=j.error;}}
 else if(j.snapshot)location.reload();}}
go.addEventListener('click',async()=>{{const r=await fetch('/api/scan',{{method:'POST',
 headers:{{'Content-Type':'application/json','X-LanMap-Token':L.token}},body:'{{}}'}});
 if(!r.ok&&r.status!==409){{const j=await r.json().catch(()=>({{}}));st.className='scanst crit';st.textContent=j.error||('ошибка '+r.status);return;}}
 poll();}});
document.getElementById('quit').addEventListener('click',async()=>{{if(!confirm('Выключить LanMap?'))return;
 const r=await fetch('/api/shutdown',{{method:'POST',headers:{{'Content-Type':'application/json','X-LanMap-Token':L.token}},body:'{{}}'}})
  .catch(()=>null);
 if(!r||!r.ok){{const j=r?await r.json().catch(()=>({{}})):{{}};st.className='scanst crit';st.textContent=j.error||'сервер не отвечает';return;}}
 const bye=document.createElement('div');bye.className='bye';
 bye.innerHTML='<div><b>LanMap выключен</b><span class="muted">Эту вкладку можно закрыть. Запустить снова — LanMap.bat</span></div>';
 document.body.appendChild(bye);
 setTimeout(()=>window.close(),300);}});
poll();}})();
</script>
</body></html>"""
