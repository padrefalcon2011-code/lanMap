"""Раздел «VPN» отчёта и веб-интерфейса (пункт V5 docs/PLAN.md).

Карточка туннеля: состояние крупным значком, где он (роутер, этот ПК, вручную), вид и роль, своё имя, «с какого
времени», рукопожатие, трафик, отклик цели, диагноз одной строкой. В файле отчёта — состояние на момент среза
(raw/vpn.json); в веб-интерфейсе «Проверить сейчас» отдаёт этот же раздел, собранный по свежему проходу движка
(ops.vpn_check → body). Настройки владельца (своё имя, цель, «следить», «должен работать всегда») берутся текущие
из data/vpn.json — model["vpn_settings"] — и после «Сохранить» действуют сразу.

Доступность за 24 ч / 7 дней и полоса суток считает присмотр (V4); до него — серые места «нет данных».
«Разобрать с ИИ» — без адресов, имён и ключей (Р5): вид, роль, где, состояние, причина, пометки.
"""
from __future__ import annotations

import time
from datetime import datetime

from lanmap import anonymize as anon_mod
from lanmap import report as R
from lanmap import vpn as vpn_mod

KIND_NAMES = {"wireguard": "WireGuard", "amneziawg": "AmneziaWG", "openvpn": "OpenVPN", "l2tp": "L2TP/IPsec",
              "pptp": "PPTP", "sstp": "SSTP", "ipsec": "IPsec", "ikev2": "IKEv2", "tailscale": "Tailscale",
              "zerotier": "ZeroTier", "cisco-anyconnect": "Cisco AnyConnect", "fortinet": "FortiClient",
              "globalprotect": "GlobalProtect", "checkpoint": "Check Point", "wintun": "Wintun", "ras": "VPN Windows"}
# состояние → (значок, слово, класс тона)
STATES = {"up": ("check", "работает"), "degraded": ("alert", "с перебоями"), "down": ("x", "не работает"),
          "idle": ("minus", "без трафика"), "off": ("power", "выключен"), "unknown": ("question", "нечем проверить")}
ORDER = {"down": 0, "degraded": 1, "unknown": 2, "idle": 3, "up": 4, "off": 5}
WHERE_ICONS = {"router": "router", "pc": "computer", "manual": "pencil"}
STRIP_HOURS = 24
DAY, WEEK = 86400, 7 * 86400
EVENTS_SHOWN = 3
NOT_YET = "считается, когда включён присмотр («Свернуть в трей»)"


def kind_name(kind: str | None) -> str:
    return KIND_NAMES.get(kind or "", kind or "VPN")


def default_name(t: dict) -> str:
    """Имя туннеля, если владелец своё не дал: подпись источника, иначе имя интерфейса или службы."""
    if t.get("src_label"):
        return t["src_label"]
    tid = t.get("id") or ""
    if tid.startswith("router:"):
        return tid[7:]
    if tid.startswith(("pc:wg:", "pc:ras:")):
        return tid.split(":", 2)[2]
    if tid.startswith("manual:"):
        return "Ручной туннель"
    return t.get("label") or "Адаптер VPN"


def _ago(seconds) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s} с"
    if s < 3600:
        return f"{s // 60} мин"
    if s < 86400:
        h, m = divmod(s // 60, 60)
        return f"{h} ч {m} мин" if m and h < 10 else f"{h} ч"
    return f"{s // 86400} дн."


def _size(n) -> str:
    n = float(n)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            text = f"{n:.0f}" if unit == "Б" or n >= 100 else f"{n:.1f}".replace(".", ",")
            return f"{text} {unit}"
        n /= 1024
    return ""


def _since(t: dict, at) -> str:
    up = t.get("uptime_s")
    if not isinstance(up, (int, float)) or not isinstance(at, (int, float)) or up < 0:
        return ""
    start = datetime.fromtimestamp(at - up)
    now = datetime.fromtimestamp(at)
    when = start.strftime("%H:%M") if start.date() == now.date() else start.strftime("%d.%m %H:%M")
    return f"с {when} ({_ago(up)})"


# --- история присмотра (V4): почасовые итоги журнала ------------------------------------------------------

def history(journal, ids: list[str], now: float | None = None) -> dict:
    """По туннелю: доступность за 24 ч и 7 дней, полоса суток по часам, последние события. Нет присмотра — {}."""
    from lanmap import journal as journal_mod
    now = time.time() if now is None else now
    rows = journal.stats(vpn_mod.JOB, now - WEEK, now)
    events = journal.read(now - WEEK, now, job=vpn_mod.JOB)
    out = {}
    hours = [journal_mod.hour_of(now - i * 3600) for i in range(STRIP_HOURS - 1, -1, -1)]
    day_lo = hours[0]
    for tid in ids:
        mine = [r for r in rows if r.get("subject") == tid]
        evs = [e for e in events if e.get("subject") == tid and e.get("text")]
        if not mine and not evs:
            continue
        by_hour = {r["hour"]: r for r in mine}
        out[tid] = {"day": journal_mod.availability([r for r in mine if r["hour"] >= day_lo]),
                    "week": journal_mod.availability(mine),
                    "strip": [_cell(h, by_hour.get(h)) for h in hours],
                    "events": [{"at": e["at"], "text": e["text"], "kind": e.get("kind")}
                               for e in evs[-EVENTS_SHOWN:]][::-1]}
    return out


def _cell(hour: str, row: dict | None) -> list:
    """[класс, подсказка]: g — работал весь час, y — с перерывами, r — почти не работал, "" — не наблюдали."""
    label = hour[-2:] + ":00"
    if not row or not row.get("ok", 0) + row.get("fail", 0):
        return ["", f"{label} — не наблюдали"]
    ratio = row["ok"] / (row["ok"] + row["fail"])
    cls = "g" if ratio >= 0.99 else "y" if ratio >= 0.5 else "r"
    return [cls, f"{label} — работал {_pct(ratio)}"]


def _pct(ratio) -> str:
    if ratio is None:
        return "—"
    text = "100" if ratio >= 1 else f"{ratio * 100:.1f}".rstrip("0").rstrip(".")
    return text.replace(".", ",") + " %"


def merged(model: dict) -> list[dict]:
    """Туннели среза (или свежей проверки) с текущими настройками владельца: имя, следить, цель."""
    raw = model.get("vpn") or {}
    settings = model.get("vpn_settings") or {"tunnels": {}, "manual": []}
    if settings.get("error"):
        settings = {"tunnels": {}, "manual": []}
    out = []
    for t in raw.get("tunnels") or []:
        if not isinstance(t, dict) or not t.get("id"):
            continue
        cfg = vpn_mod.config_for(t, settings)
        out.append({**t, "name": cfg["label"] or default_name(t), "watch": cfg["watch"], "cfg": cfg,
                    "must_be_up": cfg["must_be_up"], "target_set": bool(cfg.get("target")),
                    "hist": (model.get("vpn_history") or {}).get(t["id"])})
    return out


def counts(tunnels: list[dict]) -> dict:
    """«Работают X из Y»: как `vpn status` — среди отслеживаемых и не выключенных."""
    watched = [t for t in tunnels if t["watch"]]
    live = [t for t in watched if t.get("state") != "off"]
    return {"watched": len(watched), "live": len(live), "ok": sum(t.get("state") in ("up", "degraded") for t in live),
            "down": [t for t in live if t.get("state") == "down"],
            "degraded": [t for t in live if t.get("state") == "degraded"],
            "off": len(watched) - len(live), "unwatched": len(tunnels) - len(watched)}


def has_section(model: dict) -> bool:
    return model.get("vpn") is not None


def first(model: dict) -> bool:
    """Раздел «VPN» сразу после «Обзора» — если есть хоть один отслеживаемый туннель (иначе — в конце)."""
    return any(t["watch"] for t in merged(model))


def nav_badge(model: dict) -> str:
    c = counts(merged(model))
    if c["down"]:
        return R._nav_badge(len(c["down"]), "crit")
    return R._nav_badge(len(c["degraded"]), "warn")


def kpi(model: dict) -> tuple[str, str] | None:
    """Плитка сводки «VPN X из Y»: (класс, содержимое кнопки). Клик ведёт к разделу (data-kpi="vpn" → #vpn)."""
    if not has_section(model):
        return None
    tunnels = merged(model)
    c = counts(tunnels)
    if not c["watched"]:
        return None
    if c["down"]:
        cls, sub = "crit", (f"«{c['down'][0]['name']}» не работает" if len(c["down"]) == 1
                            else R.plural(len(c["down"]), ("не работает", "не работают", "не работают")))
    elif c["degraded"]:
        cls, sub = "", f"«{c['degraded'][0]['name']}» с перебоями"
    elif not c["live"]:
        cls, sub = "", "все выключены"
    else:
        cls, sub = "good", ""
    inner = (f'<span class="ico">{R.icon("lock")}</span><span><b>{c["ok"]} <small>из {c["live"]}</small></b>'
             f'<span class="l">VPN работают</span>{"<span class=sub>" + R.e(sub) + "</span>" if sub else ""}</span>')
    return cls, inner


# --- карточка туннеля -------------------------------------------------------------------------------------------

def _chip(text: str, ico: str | None = None, cls: str = "", tip: str | None = None) -> str:
    title = f' title="{R.e(tip)}"' if tip else ""
    return f'<span class="vt-chip {cls}"{title}>{R.icon(ico, "s") if ico else ""}{R.e(text)}</span>'


def _msg(text: str, cls: str, ico: str = "info") -> str:
    return f'<div class="vt-msg {cls}">{R.icon(ico, "s")}<span>{R.e(text)}</span></div>'


def _fact(label: str, value: str, tip: str | None = None) -> str:
    title = f' title="{R.e(tip)}"' if tip else ""
    return f'<div class="vt-fact"{title}><small>{R.e(label)}</small><b>{R.e(value)}</b></div>'


def _first_fact(t: dict) -> str:
    if t.get("kind") in vpn_mod.WG_KINDS:
        if t.get("handshake") == "never":
            hs = "не было"
        elif isinstance(t.get("handshake_s"), (int, float)):
            hs = _ago(t["handshake_s"]) + " назад"
        else:
            hs = "—"
        return _fact("Рукопожатие", hs, "Когда сервер VPN последний раз отвечал на рукопожатие WireGuard")
    link = {True: "поднят", False: "не поднят"}.get(t.get("link"), "—")
    return _fact("Канал", link)


def _target_fact(t: dict) -> str:
    if not t["target_set"]:
        return _fact("До цели", "нет цели", "Цель — адрес, который отвечает только через этот туннель. Задай в «Настроить»")
    if isinstance(t.get("rtt_ms"), (int, float)):
        return _fact("До цели", f"{t['rtt_ms']:.0f} мс")
    if t.get("cause") == vpn_mod.CAUSE_TARGET:
        return _fact("До цели", "молчит")
    return _fact("До цели", "—", "На момент проверки цель не проверялась")


def _strip(hist: dict | None) -> str:
    if not hist:
        cells = "<i></i>" * STRIP_HOURS
        return (f'<div class="vt-day" title="Полоса суток: {R.e(NOT_YET)}"><div class="vt-strip">{cells}</div>'
                f'<div class="vt-sl"><span>сутки назад</span><span>нет данных</span><span>сейчас</span></div></div>')
    cells = "".join(f'<i class="{c}" title="{R.e(tip)}"></i>' for c, tip in hist["strip"])
    seen = sum(1 for c, _ in hist["strip"] if c)
    mid = "не наблюдали" if not seen else f"наблюдали {seen} ч из {STRIP_HOURS}"
    return (f'<div class="vt-day" aria-label="Полоса суток по часам"><div class="vt-strip">{cells}</div>'
            f'<div class="vt-sl"><span>сутки назад</span><span>{R.e(mid)}</span><span>сейчас</span></div></div>')


def _day_fact(hist: dict | None) -> str:
    if not hist:
        return _fact("За 24 ч", "—", NOT_YET)
    day, week = hist["day"], hist["week"]
    tip = (f"За 7 дней: {_pct(week['ratio'])}"
           + (f"; без ответа «нечем проверить» — {day['unknown']} проверок за сутки" if day["unknown"] else ""))
    return _fact("За 24 ч", _pct(day["ratio"]) if day["ratio"] is not None else "не наблюдали", tip)


def _events(hist: dict | None) -> str:
    if not hist or not hist.get("events"):
        return ""
    rows = "".join(f'<li><time>{R.e(datetime.fromtimestamp(ev["at"]).strftime("%d.%m %H:%M"))}</time>'
                   f'<span>{R.e(ev["text"])}</span></li>' for ev in hist["events"])
    return f'<ul class="vt-ev" aria-label="Последние события">{rows}</ul>'


def _state_since(t: dict, at) -> str:
    """«с 11:02 (3 ч 12 мин)» по присмотру — когда туннель вошёл в нынешнее состояние."""
    since = t.get("state_since")
    if not isinstance(since, (int, float)) or not isinstance(at, (int, float)):
        return ""
    return _since({"uptime_s": max(0, int(at - since))}, at)


def _peers(t: dict, model: dict) -> str:
    """У сервера VPN — его клиенты: в сети / давно не было. Ключи — только отпечатком, адресов нет."""
    if t.get("role") != "server" or not (t.get("id") or "").startswith("router:"):
        return ""
    iface = t["id"][7:]
    src = next((x for x in (model.get("router") or {}).get("vpn") or [] if x.get("id") == iface), None)
    peers = (src or {}).get("peers") or []
    if not peers:
        return ""
    rows = []
    for p in peers:
        name = p.get("label") or (f"ключ {p['fp']}" if p.get("fp") else "клиент")
        hs = p.get("last_handshake_s")
        if p.get("online"):
            state, cls = "в сети", "good"
        elif p.get("handshake") == "never" or hs is None:
            state, cls = "не подключался", ""
        else:
            state, cls = f"был {_ago(hs)} назад", ""
        rows.append(f'<li><span>{R.e(name)}</span>{_chip(state, None, cls)}</li>')
    online = sum(1 for p in peers if p.get("online"))
    return (f'<details class="vt-peers"><summary>{R.icon("user", "s")}Клиенты: в сети {online} из {len(peers)}'
            f'</summary><ul>{"".join(rows)}</ul></details>')


def rest_text(rest: dict | None) -> str:
    """Клиенты роутера без своей политики (основная таблица): «все остальные 40 устройств» / «… к 3 адресам»."""
    if not rest:
        return ""
    n = R.plural(rest["count"], ("устройство", "устройства", "устройств"))
    if rest["mode"] == "full":
        return f"Остальные {n} без своей политики — тоже сюда, весь интернет"
    k = R.plural(rest["routes"], ("адресу", "адресам", "адресам"))
    return f"Остальные {n} без своей политики — сюда только к {k} (маршруты роутера)"


def _users_chip(t: dict) -> str:
    """Шапка карточки: сколько устройств ходит через туннель роутера (по политикам и таблицам маршрутов)."""
    u = t.get("users")
    if not isinstance(u, dict) or t.get("state") == "off":
        return ""
    n = len(u.get("users") or [])
    rest = u.get("rest") or {}
    if rest.get("mode") == "full":
        return _chip("все устройства", "user", tip=rest_text(rest))
    if not n:
        return _chip("никто не ходит", "user", tip=USERS_NONE) if not rest else ""
    return _chip(R.plural(n, ("устройство", "устройства", "устройств")), "user",
                 tip="Столько клиентов роутера выходит в интернет через этот туннель по его политикам")


USERS_NONE = ("Ни одна политика роутера и ни один маршрут не ведут в этот туннель: он поднят, но через него "
              "никто не ходит. Назначь политику устройствам в настройках роутера — или выключи туннель")


def _users(t: dict, model: dict) -> str:
    """Кто ходит через туннель роутера: устройства его политик поимённо (имя — из среза, иначе из роутера),
    в сети ли; остальные клиенты роутера — одной строкой числом."""
    u = t.get("users")
    if not isinstance(u, dict) or t.get("state") == "off":
        return ""
    users = u.get("users") or []
    rest = rest_text(u.get("rest"))
    if not users and not rest:
        return _msg(USERS_NONE, "info", "user")
    devs = {d.get("mac"): d for d in model.get("devices") or [] if d.get("mac")}
    present = {d["key"] for d in devs.values() if d.get("key")}
    rows = []
    for x in users:
        dev = devs.get(x.get("mac"))
        if dev:
            who = R._who({"key": dev["key"], "title": dev.get("title") or x.get("name") or x.get("mac"),
                          "type": (dev.get("identity") or {}).get("type")}, present)
        else:
            who = f'<span class="who">{R.icon("unknown", "s")}{R.e(x.get("name") or x.get("mac") or "?")}</span>'
        chips = _chip("к части адресов", None, tip="По этой политике через туннель идут только некоторые адреса")             if x.get("mode") == "part" else ""
        chips += _chip("в сети", None, "good") if x.get("active") else _chip("не в сети")
        rows.append(f'<li>{who}<span>{chips}</span></li>')
    if rest:
        rows.append(f'<li class="muted">{R.e(rest)}</li>')
    online = sum(1 for x in users if x.get("active"))
    pols = [p["name"] for p in u.get("policies") or []]
    via = f' · {R._word(len(pols), ("политика", "политики", "политики"))} «{"», «".join(pols)}»' if pols else ""
    head = f"Через туннель: {len(users)}, в сети {online}{via}" if users else "Через туннель: без своих политик"
    return (f'<details class="vt-peers vt-users"><summary>{R.icon("user", "s")}{R.e(head)}</summary>'
            f'<ul>{"".join(rows)}</ul></details>')


def _candidates(t: dict, model: dict) -> list[dict]:
    """Подсказки цели: адрес .1 в подсети туннеля роутера — часто это сам сервер внутри туннеля. Только подсказка."""
    tid = t.get("id") or ""
    if not tid.startswith("router:"):
        return []
    src = next((x for x in (model.get("router") or {}).get("vpn") or [] if x.get("id") == tid[7:]), None)
    addr = (src or {}).get("address")
    if not isinstance(addr, str) or addr.count(".") != 3:
        return []
    head, _, last = addr.rpartition(".")
    if last == "1":
        return []
    return [{"host": f"{head}.1", "why": "первый адрес в подсети туннеля — часто это сервер VPN"}]


def _tools_link(t: dict) -> str:
    """Ссылка на страницу «Инструменты» (T5): путь до цели за VPN, а без цели — до сервера. Только в веб-интерфейсе."""
    from urllib.parse import urlencode
    cfg = t["cfg"]
    host = (cfg.get("target") or {}).get("host") or (cfg.get("server") or {}).get("host")
    if not host:
        return ""
    what = "цели за VPN" if (cfg.get("target") or {}).get("host") else "сервера VPN"
    href = "/tools?" + urlencode({"tool": "trace", "target": host})
    return (f'<a class="sbtn live-only" href="{R.e(href)}" title="Путь до {what} по шагам: где теряется связь">'
            f'{R.icon("wrench", "s")}<span>Путь</span></a>')


def _dialog_data(t: dict, model: dict) -> dict:
    cfg = t["cfg"]
    target = cfg.get("target") or {}
    server = cfg.get("server") or {}
    return {"id": t["id"], "name": t["name"], "label": cfg.get("label") or "", "default": default_name(t),
            "target": target.get("host") or "", "port": target.get("port") or "",
            "server": server.get("host") or "", "server_port": server.get("port") or "",
            "sensitivity": cfg.get("sensitivity") or "normal", "watch": cfg["watch"],
            "must_be_up": cfg["must_be_up"], "notify": cfg["notify"], "manual": t.get("where") == "manual",
            "cands": _candidates(t, model)}


def advice(t: dict, model: dict) -> dict[str, str]:
    """«Разобрать с ИИ» по одному туннелю: вид, роль, где, состояние, причина, пометки. Без имён и адресов (Р5)."""
    word = STATES.get(t.get("state"), ("", t.get("state") or "неизвестно"))[1]
    lines = [f"Где: {vpn_mod.WHERE.get(t.get('where'), t.get('where'))}",
             f"Вид VPN: {kind_name(t.get('kind')) if t.get('kind') else 'не указан (туннель добавлен вручную)'}",
             f"Роль: {'сервер (к нему подключаются)' if t.get('role') == 'server' else 'клиент'}",
             f"Состояние: {word}" + ("" if t["watch"] else " (LanMap за ним не следит)")]
    if t.get("cause"):
        lines.append(f"Причина по уликам LanMap: {t['cause']}")
    if t.get("diagnosis"):
        lines.append(f"Диагноз LanMap: {t['diagnosis']}")
    for note in t.get("notes") or []:
        lines.append(f"Пометка: {note}")
    lines.append(f"Включён в настройках: {_yes(t.get('enabled'))}; канал поднят: {_yes(t.get('link'))}")
    if t.get("kind") in vpn_mod.WG_KINDS:
        hs = ("не было ни разу" if t.get("handshake") == "never" else
              f"{_ago(t['handshake_s'])} назад" if isinstance(t.get("handshake_s"), (int, float)) else "не видно")
        lines.append(f"Последнее рукопожатие WireGuard: {hs} (свежее — не старше {vpn_mod.FRESH_HS} с)")
    if isinstance(t.get("rx"), int) and isinstance(t.get("tx"), int):
        lines.append(f"Трафик с подъёма: принято {_size(t['rx'])}, отправлено {_size(t['tx'])}")
    lines.append("Цель за VPN задана: " + ("да" if t["target_set"] else "нет"))
    if t.get("route"):
        lines.append("Маршрут до цели: " + {"tunnel": "уходит в этот туннель", "other": "уходит мимо туннеля"}
                     .get(t["route"], "не подтверждён"))
    if t.get("echo_ok") is not None:
        lines.append("Сервер VPN отвечает на ping: " + ("да" if t["echo_ok"] else "нет"))
    if t.get("carries_internet"):
        lines.append("Через этот туннель идёт весь интернет компьютера")
    if t.get("must_be_up"):
        lines.append("Владелец отметил: должен работать всегда")
    router = model.get("router") or {}
    if t.get("where") == "router" and router.get("kind"):
        lines.append(f"Роутер: {router['kind']}")
    task = ("Разбери состояние одного VPN-туннеля по наблюдениям LanMap: что, скорее всего, происходит и что "
            "проверить по шагам, начиная с самого вероятного. Адресов, имён и ключей здесь нет намеренно — "
            "не проси их. Если для вывода нужны настройки туннеля, скажи, какие пункты меню открыть.")
    return {"task": task, "context": anon_mod.anonymize("\n".join(lines))}


def _yes(v) -> str:
    return {True: "да", False: "нет"}.get(v, "не видно")


def card(t: dict, model: dict, compact: bool = False) -> str:
    state = t.get("state") or "unknown"
    ico, word = STATES.get(state, ("question", state))
    at = (model.get("vpn") or {}).get("at")
    since = (_since(t, at) if state in ("up", "degraded") else "") or _state_since(t, at)
    meta = word + (" " + since if since else "")
    if not t["watch"]:
        meta = f"не отслеживается · {word}"
    chips = [_chip(vpn_mod.WHERE.get(t.get("where"), t.get("where") or "?"), WHERE_ICONS.get(t.get("where")))]
    if t.get("kind"):
        chips.append(_chip(kind_name(t["kind"])))
    chips.append(_chip("сервер" if t.get("role") == "server" else "клиент"))
    if t.get("confidence") not in (None, "known"):
        chips.append(_chip("возможно, VPN", "question", tip=vpn_mod.NOTE_MAYBE))
    if t["target_set"]:
        chips.append(_chip("цель задана", "check", "good"))
    if t.get("must_be_up"):
        chips.append(_chip("должен работать всегда", "lock"))
    if t.get("carries_internet") or t.get("default_route"):
        chips.append(_chip("весь интернет", "globe", tip="Через этот туннель идёт весь интернет компьютера"))
    chips.append(_users_chip(t))
    tone = "crit" if state == "down" else "warn" if state == "degraded" else "info"
    msgs = []
    if compact:
        if t.get("cause") and state != "off":
            msgs.append(_msg(t["cause"], tone))
    else:
        if t.get("diagnosis"):
            msgs.append(_msg(t["diagnosis"], tone, "alert"))
        elif t.get("cause") and state != "up":
            msgs.append(_msg(t["cause"], tone, "alert" if tone != "info" else "info"))
        for note in t.get("notes") or []:
            msgs.append(_msg(note, "info"))
    data = R.live(_dialog_data(t, model))
    acts = (f'<button type="button" class="sbtn live-only" data-vpncfg="{data}">{R.icon("gear", "s")}'
            f'<span>Настроить</span></button>')
    if not compact:
        acts = (f'<button type="button" class="sbtn live-only" data-vpncheck="{R.e(t["id"])}" '
                f'title="Проверить все туннели сейчас">{R.icon("refresh", "s")}<span>Проверить</span></button>'
                + acts + _tools_link(t) + R._advice_button(advice(t, model)))
    body = ""
    if not compact:
        traffic = ""
        if isinstance(t.get("rx"), int) and isinstance(t.get("tx"), int):
            traffic = (f'<div class="vt-meta" title="Принято / отправлено с подъёма туннеля">Трафик: '
                       f'↓ {R.e(_size(t["rx"]))} ↑ {R.e(_size(t["tx"]))}</div>')
        body = (f'<div class="vt-facts">{_first_fact(t)}{_target_fact(t)}{_day_fact(t["hist"])}</div>'
                f'{_strip(t["hist"])}{traffic}{_events(t["hist"])}{_peers(t, model)}{_users(t, model)}')
    return (f'<article class="vt {R.e(state)}{" compact" if compact else ""}" id="vpn-{R.e(t["id"])}">'
            f'<div class="vt-head"><div class="vt-st">{R.icon(ico, "", word)}</div><div class="vt-who">'
            f'<div class="vt-name">{R.e(t["name"])}</div><div class="vt-meta">{R.e(meta)}</div></div></div>'
            f'<div class="vt-chips">{"".join(chips)}</div>{"".join(msgs)}{body}'
            f'<div class="vt-acts">{acts}</div></article>')


# --- раздел ----------------------------------------------------------------------------------------------------

def _when(at) -> str:
    if not isinstance(at, (int, float)):
        return ""
    return datetime.fromtimestamp(at).strftime("%d.%m %H:%M")


def _week_tile(tunnels: list[dict], tile) -> str:
    from lanmap import journal as journal_mod
    hists = [t["hist"]["week"] for t in tunnels if t["watch"] and t.get("hist")]
    if not hists:
        return tile("refresh", "—", "доступность за 7 дней", tip=NOT_YET)
    total = journal_mod.availability([{k: h[k] for k in ("ok", "fail", "unknown")} for h in hists])
    ratio = total["ratio"]
    cls = "" if ratio is None else "good" if ratio >= 0.99 else "crit" if ratio < 0.9 else ""
    return tile("refresh", _pct(ratio), "доступность за 7 дней", cls,
                "Доля удачных проверок отслеживаемых туннелей за неделю присмотра")


def body(model: dict, live: bool = False) -> str:
    """Содержимое раздела (внутри #vpn): показатели, состояние сети, карточки. live — после «Проверить сейчас»."""
    raw = model.get("vpn") or {}
    tunnels = merged(model)
    tunnels.sort(key=lambda t: (not t["watch"], ORDER.get(t.get("state"), 9)))
    c = counts(tunnels)
    main = [t for t in tunnels if t["watch"] and t.get("state") != "off"]
    rest = [t for t in tunnels if t not in main]

    def tile(ico: str, big: str, label: str, cls: str = "", tip: str | None = None) -> str:
        title = f' title="{R.e(tip)}"' if tip else ""
        return (f'<div class="kpi {cls}"{title}><span class="ico">{R.icon(ico)}</span><span><b>{big}</b>'
                f'<span class="l">{R.e(label)}</span></span></div>')

    kpis = [tile("check", f'{c["ok"]} <small>из {c["live"]}</small>', "работают", "good" if c["live"] and
                 c["ok"] == c["live"] else ""),
            tile("x", str(len(c["down"])), "не работают", "crit" if c["down"] else ""),
            tile("power", str(c["off"]), "выключены"),
            _week_tile(tunnels, tile)]

    when = _when(raw.get("at"))
    stamp = ("проверено " if live else "на момент среза ") + when if when else ""
    net = []
    inet = (raw.get("internet") or {}).get("internet")
    if inet:
        net.append(_chip({"ok": "интернет есть", "fail": "интернета нет"}.get(inet, "интернет: нечем проверить"),
                         "globe", {"ok": "good", "fail": "crit"}.get(inet, "")))
    router = raw.get("router")
    if router:
        net.append(_chip("роутер на связи" if router.get("state") == "up" else "роутер недоступен", "router",
                         "good" if router.get("state") == "up" else "crit"))
    elif raw.get("router_error"):
        net.append(_chip("роутер: " + raw["router_error"], "router"))
    bar = (f'<div class="vt-bar"><div class="sum vt-kpis">{"".join(kpis)}</div>'
           f'<div class="vt-tools"><span class="vt-chips">{"".join(net)}</span>'
           f'<span class="vt-stamp" id="vpnstamp">{R.e(stamp)}</span><span class="spacer"></span>'
           f'<span class="scanst" id="vpnst" role="status"></span>'
           f'<button type="button" class="sbtn live-only" data-vpncheck="">{R.icon("refresh", "s")}'
           f'<span>Проверить сейчас</span></button>'
           f'<button type="button" class="sbtn live-only" data-vpnadd="1">{R.icon("plus", "s")}'
           f'<span>Добавить вручную</span></button></div></div>')
    hints = [t for t in main if not t["target_set"] and t.get("state") in ("up", "idle", "degraded")]
    hint = ""
    if hints:
        names = ", ".join(f"«{t['name']}»" for t in hints[:3]) + (" и др." if len(hints) > 3 else "")
        hint = (f'<div class="vt-hint">{R.icon("info", "s")}<span>{"У " + R.e(names)} нет цели за VPN — проверка '
                f'только по самому туннелю. Цель (адрес, который отвечает только через туннель) задаётся в '
                f'«Настроить».</span></div>')
    err = ""
    settings = model.get("vpn_settings") or {}
    if settings.get("error"):
        err = _msg("Настройки VPN не прочитаны: " + settings["error"], "crit", "alert")
    if not tunnels:
        cards = (f'<p class="note">{R.icon("lock", "s")}Туннелей VPN не видно — ни на этом ПК, ни в роутере. '
                 f'Если роутер без модуля LanMap, добавь туннель вручную: имя и цель за VPN.</p>')
    else:
        cards = f'<div class="vt-grid">{"".join(card(t, model) for t in main)}</div>' if main else ""
        if rest:
            cards += (f'<details class="vt-more"{"" if main else " open"}><summary>{R.icon("chevron", "s chev")}'
                      f'Выключенные и неотслеживаемые <span class="n">{len(rest)}</span></summary>'
                      f'<div class="vt-grid">{"".join(card(t, model, compact=True) for t in rest)}</div></details>')
    return f'{bar}{err}{hint}{cards}'


def section(model: dict) -> str:
    return f'<div id="vpn" class="vt-wrap">{body(model)}</div>'
