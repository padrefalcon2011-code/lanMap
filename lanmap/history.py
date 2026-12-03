"""Календарь наблюдений: когда устройство попадало в срезы — по последним HISTORY_LIMIT срезам той же сети.

Берутся только завершённые срезы этой же сети (snapshot.finished, snapshot.network_diff) с уже собранным
devices.json — старые срезы не пересобираются. Устройства сопоставляются с текущими тем же каскадом, что и
блок изменений (changes.match: ключ, серийник, MAC, адрес). Срезы делаются нерегулярно: пустой день —
это «не было замера», а не «не было устройства».
"""
from __future__ import annotations

from pathlib import Path

from lanmap import changes
from lanmap import snapshot as snap_mod
from lanmap.util import read_json

HISTORY_LIMIT = 30


def _older(snapshot: Path, limit: int) -> list[Path]:
    """Завершённые срезы той же сети, раньше этого, с devices.json → от старых к новым, не больше limit."""
    snapshot = Path(snapshot)
    me, mine = snap_mod.order_key(snapshot), snap_mod.network_id(snapshot)
    parent = snapshot.parent
    if not parent.is_dir():
        return []
    out = []
    for p in sorted((p for p in parent.iterdir() if p.is_dir() and snap_mod.is_snapshot_name(p.name)
                     and snap_mod.order_key(p) < me), key=snap_mod.order_key, reverse=True):
        m = snap_mod.meta(p)
        if (p / "devices.json").is_file() and snap_mod.finished(p, m) and not snap_mod.network_diff(
                mine, snap_mod.network_id(p, m)):
            out.append(p)
            if len(out) >= limit:
                break
    return out[::-1]


def _aliased(old: list[dict], aliases: dict[str, str]) -> list[dict]:
    """Старые устройства под ключами склейки (B4): вторичный MAC → основной; из нескольких — отвечавшее."""
    if not aliases:
        return old
    out: dict[str, dict] = {}
    rest = []
    for d in old:
        main = aliases.get(d.get("mac") or "") or aliases.get(d.get("key") or "")
        if not main:
            rest.append(d)
            continue
        d = {**d, "key": main, "mac": main}
        if main not in out or (d.get("alive") and not out[main].get("alive")):
            out[main] = d
    keys = {d.get("key") for d in rest}
    return rest + [d for k, d in out.items() if k not in keys]


def observe(snapshot: Path, devices: list[dict], limit: int = HISTORY_LIMIT,
            aliases: dict[str, str] | None = None) -> dict:
    """→ {"snapshots": [дата срезов, старые → новые, последний — этот], "by_key": {ключ: {...}}}.

    У устройства: marks — по срезу «1» в сети, «0» известно, но не в сети, «·» не было; first — дата первого
    появления, last_alive — последнего раза в сети, seen — в скольких срезах было."""
    snaps = _older(snapshot, limit - 1)
    started = [(snap_mod.meta(p).get("started") or p.name)[:16] for p in snaps]
    started.append(((snap_mod.meta(snapshot).get("started")) or Path(snapshot).name)[:16])
    marks = {d["key"]: [] for d in devices}
    # B3: сколько раз порт был открыт в старых срезах, когда устройство отвечало, — для «плавающих» портов
    ports: dict[str, dict[int, int]] = {d["key"]: {} for d in devices}
    alive_old = {d["key"]: 0 for d in devices}
    for p in snaps:
        try:
            old = (read_json(p / "devices.json", {}) or {}).get("devices") or []
        except ValueError:
            old = []
        old = _aliased(old, aliases or {})
        pairs, _gone, _new = changes.match(old, devices)
        here = {new["key"]: old_dev for old_dev, new in pairs}
        for d in devices:
            o = here.get(d["key"])
            marks[d["key"]].append("·" if o is None else ("1" if o.get("alive") else "0"))
            if o is not None and o.get("alive"):
                alive_old[d["key"]] += 1
                for s in o.get("services") or []:
                    if isinstance(s.get("port"), int):
                        ports[d["key"]][s["port"]] = ports[d["key"]].get(s["port"], 0) + 1
    out = {}
    for d in devices:
        row = marks[d["key"]] + ["1" if d.get("alive") else "0"]
        seen = [i for i, x in enumerate(row) if x != "·"]
        alive = [i for i, x in enumerate(row) if x == "1"]
        out[d["key"]] = {"marks": "".join(row), "seen": len(seen),
                         "first": started[seen[0]] if seen else None,
                         "last_alive": started[alive[-1]] if alive else None,
                         "alive_old": alive_old[d["key"]], "ports": ports[d["key"]]}
    return {"snapshots": started, "by_key": out}


# --- когда видели в последний раз (B4: «давно не видели») -----------------------------------------------

def monitor_seen(path: Path | None = None) -> dict[str, float]:
    """Последнее появление по присмотру (data/monitor.json, раз в две минуты): ключ → время (epoch), по всем сетям."""
    from lanmap.util import data_dir, read_state
    try:
        state = read_state(path or data_dir() / "monitor.json", {}) or {}
    except ValueError:
        return {}
    out: dict[str, float] = {}
    for known in (state.get("networks") or {}).values():
        for key, entry in (known or {}).items():
            t = (entry or {}).get("seen")
            if isinstance(t, (int, float)) and t > out.get(key, 0):
                out[key] = float(t)
    return out


def last_seen(dev: dict, seen: dict[str, float], started: str | None = None) -> str | None:
    """Дата последнего раза в сети (ГГГГ-ММ-ДД): по срезам, присмотру или роутеру (last_seen_s_ago на момент
    среза) — что позже."""
    import datetime as dt
    dates = []
    ago = (dev.get("router") or {}).get("last_seen_s_ago")
    if isinstance(ago, (int, float)) and ago >= 0 and started:
        try:
            dates.append((dt.datetime.fromisoformat(started[:19]) - dt.timedelta(seconds=ago)).strftime("%Y-%m-%d"))
        except ValueError:
            pass
    if (dev.get("history") or {}).get("last_alive"):
        dates.append(dev["history"]["last_alive"][:10])
    t = seen.get(dev.get("key") or "") or seen.get(dev.get("mac") or "")
    if t:
        dates.append(dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d"))
    return max(dates) if dates else None


def remember(devices: list[dict], day: str, path: Path | None = None, write: bool = True) -> dict[str, dict]:
    """Книга «впервые / последний раз в сети» (data/seen.json) — дольше окна календаря: «давно не видели»
    (B4) нужно и через 60 дней ежедневных срезов. Даты только расширяются (min / max), поэтому пересборка
    старого среза ничего не портит. → {ключ: {"first", "alive"}} для устройств модели."""
    from lanmap.util import data_dir, read_state, write_json
    path = path or data_dir() / "seen.json"
    try:
        book = read_state(path, {}) or {}
    except ValueError:
        return {}
    known = book.setdefault("devices", {}) if isinstance(book, dict) else {}
    if not isinstance(known, dict) or not day:
        return {}
    changed = False
    for d in devices:
        key = d.get("key")
        if not key:
            continue
        e = known.setdefault(key, {})
        first = min(x for x in (e.get("first"), ((d.get("history") or {}).get("first") or "")[:10] or None, day) if x)
        alive = max((x for x in (e.get("alive"), d.get("last_seen"), day if d.get("alive") else None) if x),
                    default=None)
        new = {"first": first, **({"alive": alive} if alive else {})}
        if new != e:
            known[key] = new
            changed = True
    if changed and write:
        book["version"] = 1
        write_json(path, book)
    return {d["key"]: known[d["key"]] for d in devices if d.get("key") in known}
