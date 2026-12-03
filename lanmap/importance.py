"""Уведомления только о важном (A3): что считается важным и настройки категорий.

Важное: новое незнакомое устройство (не подписано и не уже знакомый телефон со случайным MAC); новая открытая
находка П1 или П2 (не «оставляю»); регресс — исправленное вернулось; новая дверь из интернета; VPN;
обрыв интернета дольше N минут. Остальное — только в журнал.

Настройки — data/notify.json: {"categories": {ключ: true|false}, "internet_minutes": N}. В тексте уведомлений
нет ни IP, ни MAC, ни имён (Р4): только вид устройства, производитель, название проверки, порт двери.
"""
from __future__ import annotations

from pathlib import Path

from lanmap.util import UserError, data_dir, is_private_mac, read_state, write_json

# ключ → (подпись в ⚙, включено по умолчанию)
CATEGORIES: dict[str, tuple[str, bool]] = {
    "devices": ("Новое незнакомое устройство", True),
    "findings": ("Новая срочная или важная находка, вернувшаяся проблема", True),
    "doors": ("Новая дверь из интернета", True),
    "vpn": ("VPN упал или работает с перебоями", True),
    "internet": ("Обрыв интернета", True),
    "returns": ("Давно не виденное устройство снова в сети", False),
}
INTERNET_MINUTES = 5
MINUTE_CHOICES = (1, 5, 15, 30, 60)
JOB = "scan"      # события среза в журнале


def settings_path() -> Path:
    return data_dir() / "notify.json"


def defaults() -> dict:
    return {"categories": {k: on for k, (_, on) in CATEGORIES.items()}, "internet_minutes": INTERNET_MINUTES}


def load(path: Path | None = None) -> dict:
    """Настройки с умолчаниями. Неизвестные ключи и кривые значения не берутся (файл правит и человек)."""
    data = read_state(path or settings_path(), {})
    out = defaults()
    if not isinstance(data, dict):
        return out
    cats = data.get("categories")
    if isinstance(cats, dict):
        for k, v in cats.items():
            if k in CATEGORIES and type(v) is bool:
                out["categories"][k] = v
    minutes = data.get("internet_minutes")
    if type(minutes) is int and minutes in MINUTE_CHOICES:
        out["internet_minutes"] = minutes
    return out


def save(changes: dict, path: Path | None = None) -> dict:
    """Сливает изменения с текущими настройками; ошибка ввода — UserError (страница и командная строка)."""
    if not isinstance(changes, dict):
        raise UserError("настройки уведомлений: ожидается объект")
    path = path or settings_path()
    cur = load(path)
    unknown = set(changes) - {"categories", "internet_minutes"}
    if unknown:
        raise UserError(f"настройки уведомлений: неизвестное поле {sorted(unknown)[0]!r}")
    cats = changes.get("categories", {})
    if not isinstance(cats, dict):
        raise UserError("categories — объект {категория: true|false}")
    for k, v in cats.items():
        if k not in CATEGORIES:
            raise UserError(f"нет такой категории уведомлений: {str(k)[:40]!r}")
        if type(v) is not bool:
            raise UserError(f"категория {k}: true или false")
        cur["categories"][k] = v
    if "internet_minutes" in changes:
        m = changes["internet_minutes"]
        if type(m) is not int or m not in MINUTE_CHOICES:
            raise UserError("обрыв интернета: минут — " + ", ".join(map(str, MINUTE_CHOICES)))
        cur["internet_minutes"] = m
    write_json(path, cur)
    return cur


def dispatcher_settings(settings: dict) -> dict:
    """Настройки для notify.Dispatcher.configure: категории и порог обрыва в секундах."""
    return {**settings["categories"], "internet_delay": settings["internet_minutes"] * 60}


# --- что важного принёс срез ------------------------------------------------------------------------

def _kind_text(dev: dict) -> str:
    ident = dev.get("identity") or {}
    label = ident.get("type_label") or "устройство"
    vendor = ident.get("vendor")
    return f"{label} {vendor}".strip() if vendor else label


def _familiar(dev: dict, devices: list[dict], new_keys: set[str]) -> bool:
    """Телефон или ноутбук со случайным MAC, чьё имя уже было у другого (не нового) устройства этой сети."""
    if not (dev.get("private_mac") or is_private_mac(dev.get("mac"))):
        return False
    names = {n.lower() for n in _names(dev)}
    if not names:
        return False
    return any(d["key"] != dev["key"] and d["key"] not in new_keys and names & {n.lower() for n in _names(d)}
               for d in devices)


def _names(dev: dict) -> set[str]:
    r, facts = dev.get("router") or {}, dev.get("facts") or {}
    names = [r.get("hostname"), r.get("label"), (facts.get("netbios") or {}).get("computer")]
    names += list(facts.get("mdns_hosts") or [])
    return {str(x).removesuffix(".local") for x in names if x}


def scan_events(model: dict) -> list[dict]:
    """Важное из сравнения со прошлым срезом: [{kind, category, text, anchor}]. Без сравнения — ничего:
    первый срез сети — исходная точка, не тревога."""
    c = model.get("changes")
    if not c or c.get("error"):
        return []
    devices = model.get("devices") or []
    by_key = {d["key"]: d for d in devices}
    new_keys = {k for k, items in (c.get("by_key") or {}).items() if any(x["what"] == "new" for x in items)}
    out = []
    for key in sorted(new_keys):
        dev = by_key.get(key)
        if dev is None or (dev.get("registry") or {}).get("confirmed") or _familiar(dev, devices, new_keys):
            continue
        out.append({"kind": "new", "category": "devices", "text": f"Новое устройство: {_kind_text(dev)}",
                    "anchor": f"d-{key}"})
    from lanmap import security as sec_mod
    quiet = sec_mod.QUIET_STATUSES
    for f in c.get("findings_added") or []:
        if f.get("priority", 3) <= 2 and f.get("status", "open") not in quiet:
            word = "срочная" if f["priority"] == 1 else "важная"
            out.append({"kind": "finding", "category": "findings",
                        "text": f"Новая {word} находка: {sec_mod.BY_ID[f['id']].title}", "anchor": f"sec-{f['id']}"})
    for f in c.get("regressed") or []:
        out.append({"kind": "regress", "category": "findings",
                    "text": f"Вернулась проблема: {sec_mod.BY_ID[f['id']].title}", "anchor": f"sec-{f['id']}"})
    for fw in c.get("forwards_added") or []:
        port = fw.get("port")
        out.append({"kind": "door", "category": "doors",
                    "text": "Новая дверь из интернета" + (f": порт {port}" if port else ""), "anchor": "doors"})
    return out


def announce(monitor, events: list[dict], snapshot: str) -> list[dict]:
    """События среза — в журнал присмотра и в уведомления (категория решает в notify.Dispatcher)."""
    written = []
    for ev in events:
        try:
            written.append(monitor.journal.write(
                JOB, ev["anchor"], ev["kind"], text=ev["text"],
                fields={"alarm": True, "category": ev["category"], "anchor": ev["anchor"], "snapshot": snapshot}))
        except OSError:
            pass
    if written:
        monitor.notify(written)
    return written
