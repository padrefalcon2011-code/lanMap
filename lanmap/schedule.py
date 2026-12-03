"""Срез по расписанию (A2): выключено / каждый день в ЧЧ:ММ / раз в неделю.

Работает внутри присмотра (трей, A1): задание `schedule` раз в минуту смотрит, не пора ли. Пора — если последний
назначенный момент уже прошёл, а завершённого среза после него нет. Так пропущенный срез (ПК был выключен или
спал) догоняется при следующем запуске — один раз, без очереди. Не запускается, если срез уже идёт или включена
экономия заряда Windows. После среза — разбор важного и уведомление только о нём (A3, server._scan).

Настройки — data/schedule.json: {"mode": "off" | "daily" | "weekly", "time": "ЧЧ:ММ", "weekday": 0–6 (пн = 0)}.
"""
from __future__ import annotations

import ctypes
import datetime as dt
import re
from pathlib import Path

from lanmap.util import UserError, data_dir, read_state, write_json

MODES = {"off": "выключено", "daily": "каждый день", "weekly": "раз в неделю"}
WEEKDAYS = ("понедельник", "вторник", "среда", "четверг", "пятница", "суббота", "воскресенье")
DEFAULT = {"mode": "off", "time": "03:00", "weekday": 6}
INTERVAL = 60
JOB = "schedule"
_TIME = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")


def settings_path() -> Path:
    return data_dir() / "schedule.json"


def _check(data: dict) -> dict:
    out = dict(DEFAULT)
    mode = data.get("mode", out["mode"])
    if mode not in MODES:
        raise UserError("расписание: mode — off, daily или weekly")
    time = data.get("time", out["time"])
    if not isinstance(time, str) or not _TIME.fullmatch(time):
        raise UserError("расписание: время — ЧЧ:ММ, например 03:00")
    day = data.get("weekday", out["weekday"])
    if type(day) is not int or not 0 <= day <= 6:
        raise UserError("расписание: день недели — 0 (понедельник) … 6 (воскресенье)")
    return {"mode": mode, "time": time, "weekday": day}


def load(path: Path | None = None) -> dict:
    """Настройки; кривой файл — UserError с понятным текстом (задание не запускает срезы, пока не исправят)."""
    data = read_state(path or settings_path(), {})
    if not isinstance(data, dict):
        raise UserError("schedule.json: ожидается объект JSON")
    return _check(data)


def save(changes: dict, path: Path | None = None) -> dict:
    if not isinstance(changes, dict):
        raise UserError("расписание: ожидается объект")
    unknown = set(changes) - set(DEFAULT)
    if unknown:
        raise UserError(f"расписание: неизвестное поле {sorted(unknown)[0]!r}")
    path = path or settings_path()
    try:
        cur = load(path)
    except UserError:
        cur = dict(DEFAULT)   # испорченный файл чинится сохранением из ⚙ (копия испорченного — рядом)
    new = _check({**cur, **changes})
    write_json(path, new)
    return new


def last_slot(settings: dict, now: dt.datetime) -> dt.datetime | None:
    """Последний назначенный момент не позже now (местное время); выключено — None."""
    if settings["mode"] == "off":
        return None
    h, m = map(int, settings["time"].split(":"))
    slot = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if settings["mode"] == "daily":
        return slot if slot <= now else slot - dt.timedelta(days=1)
    slot -= dt.timedelta(days=(now.weekday() - settings["weekday"]) % 7)
    return slot if slot <= now else slot - dt.timedelta(days=7)


def next_slot(settings: dict, now: dt.datetime) -> dt.datetime | None:
    last = last_slot(settings, now)
    if last is None:
        return None
    return last + dt.timedelta(days=1 if settings["mode"] == "daily" else 7)


def snapshot_time(name: str | None) -> dt.datetime | None:
    """Время среза по имени папки (местное, как его называет scan)."""
    try:
        return dt.datetime.strptime((name or "")[:17], "%Y-%m-%d_%H%M%S")
    except ValueError:
        return None


def due(settings: dict, last_scan: dt.datetime | None, now: dt.datetime) -> dt.datetime | None:
    """Момент, который пора догнать (или None): назначенный уже прошёл, а среза после него нет."""
    slot = last_slot(settings, now)
    if slot is None or (last_scan is not None and last_scan >= slot):
        return None
    return slot


class _PowerStatus(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]


def battery_saver() -> bool:
    """Включена ли экономия заряда Windows (GetSystemPowerStatus, SystemStatusFlag = 1). Не узнать — False."""
    try:
        status = _PowerStatus()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return False
        return status.SystemStatusFlag == 1
    except (AttributeError, OSError):
        return False


def describe(settings: dict, now: dt.datetime | None = None) -> str:
    """«каждый день в 03:00 · следующий — завтра 03:00»."""
    if settings["mode"] == "off":
        return "выключено"
    when = (f"каждый день в {settings['time']}" if settings["mode"] == "daily"
            else f"раз в неделю: {WEEKDAYS[settings['weekday']]}, {settings['time']}")
    nxt = next_slot(settings, now or dt.datetime.now())
    return f"{when} · следующий — {nxt:%d.%m %H:%M}" if nxt else when


class ScheduledScan:
    """Задание присмотра: раз в минуту — не пора ли срез. start() — запуск среза (server.State.start_scan),
    False — срез уже идёт. Один назначенный момент пробуется один раз: упавший срез не повторяется каждую минуту."""

    def __init__(self, start, latest=None, settings=None, now=dt.datetime.now, saver=battery_saver):
        self.start = start
        self.latest = latest or _latest_time
        self.settings = settings or load
        self.now = now
        self.saver = saver
        self.tried: dt.datetime | None = None
        self.last: dict = {"state": "idle", "text": ""}

    def __call__(self, monitor=None) -> None:
        if monitor is not None and monitor.warming():
            return  # старт, пробуждение, смена сети: сеть ещё поднимается — срез подождёт прогрева
        s = self.settings()
        slot = due(s, self.latest(), self.now())
        if slot is None or slot == self.tried:
            return
        if self.saver():
            self.last = {"state": "skipped", "text": "включена экономия заряда — срез отложен"}
            return
        if not self.start():
            self.last = {"state": "busy", "text": "срез уже идёт"}
            return
        self.tried = slot
        self.last = {"state": "started", "text": f"срез по расписанию за {slot:%d.%m %H:%M}"}
        if monitor is not None:
            try:
                monitor.journal.write(JOB, None, "started", text="Срез по расписанию",
                                      fields={"alarm": False, "slot": slot.isoformat(timespec="minutes")})
            except OSError:
                pass


def _latest_time() -> dt.datetime | None:
    from lanmap.scan import latest_snapshot
    snap = latest_snapshot()
    return snapshot_time(snap.name) if snap else None


def attach(monitor, start) -> ScheduledScan:
    """Зарегистрировать задание schedule в планировщике присмотра."""
    from lanmap.monitor import Job
    task = ScheduledScan(start)
    monitor.register(Job(JOB, INTERVAL, task))
    return task
