"""Диспетчер уведомлений трея (правило Р4): не чаще одного на объект за 10 минут, категории, сводка.

submit(events) принимает старые события присутствия из monitor.json ({"id": int, "kind": new|return|gap, "mac"})
и события журнала (lanmap/journal.py: {"id": hex, "job", "subject", "kind", "text", "fields"}).
Подавленное не теряется: оно уже в журнале. В заголовке нет ни IP, ни MAC.
"""
from __future__ import annotations

import threading
import time

SUBJECT_GAP = 600
TITLE_LIMIT = 63          # szInfoTitle в Windows — 64 символа вместе с нулём
CATEGORIES = {"devices": "Новые устройства", "returns": "Вернувшиеся устройства", "vpn": "VPN",
              "internet": "Интернет", "findings": "Находки безопасности", "doors": "Двери из интернета"}
# A3: обрыв интернета — уведомление, только если он длится дольше internet_delay секунд (настройка в ⚙);
# «снова работает» — только после объявленного обрыва. Нестабильность — только в журнал.
INTERNET_SUBJECTS = {"gateway", "internet", "dns"}
NEVER = {"gap", "warmup"}
PRESENCE_TITLES = {"new": "Новое устройство", "return": "Снова в сети", "gap": "Перерыв в наблюдении"}
KIND_TITLES = {"down": "Не работает", "up": "Снова работает", "unstable": "Работает нестабильно",
               "degraded": "Работает с перебоями"}
GENERIC = "Событие в сети"
JOB_NAMES = {"presence": "Устройства", "internet": "Интернет", "monitor": "Присмотр", "findings": "Находки",
             "tools": "Действия на этом ПК", "scan": "Срез"}


def is_presence(event: dict) -> bool:
    return "job" not in event


def job_name(job: str | None) -> str:
    """Человеческое имя задания."""
    if job and job.startswith("vpn"):
        return "VPN"
    return JOB_NAMES.get(job or "", job or "")


def title_of(event: dict) -> str:
    """Заголовок события без IP и MAC, не длиннее TITLE_LIMIT."""
    if is_presence(event):
        title = PRESENCE_TITLES.get(event.get("kind"), GENERIC)
    else:
        title = event.get("text") or KIND_TITLES.get(event.get("kind"), GENERIC)
    title = str(title)
    return title if len(title) <= TITLE_LIMIT else title[:TITLE_LIMIT - 1] + "…"


def category_of(event: dict) -> str | None:
    if is_presence(event):
        return "returns" if event.get("kind") == "return" else "devices"
    job = event.get("job") or ""
    if job.startswith("vpn"):
        return "vpn"
    if job == "scan":
        cat = (event.get("fields") or {}).get("category")
        return cat if cat in CATEGORIES else None
    return job if job in CATEGORIES else None


def subject_key(event: dict) -> tuple:
    if is_presence(event):
        return ("presence", event.get("mac"))
    return (event.get("job"), event.get("subject"))


class Dispatcher:
    def __init__(self, send, clock=time.monotonic, settings: dict | None = None, timer=None):
        self.send = send
        self.clock = clock
        self.settings = dict(settings or {})
        self.lock = threading.Lock()
        self.last: dict[tuple, float] = {}
        self.timer = timer or _timer
        self.pending: dict[tuple, tuple[dict, object]] = {}   # обрыв ждёт порога: событие и таймер
        self.announced: set[tuple] = set()                  # объявленные обрывы: ждём «снова работает»

    def configure(self, settings: dict) -> None:
        with self.lock:
            self.settings = dict(settings)

    def _wanted(self, event: dict) -> bool:
        if event.get("kind") in NEVER or event.get("quiet"):
            return False
        if not is_presence(event) and (event.get("fields") or {}).get("alarm") is False:
            return False
        category = category_of(event)
        return category is None or bool(self.settings.get(category, True))

    def _outage(self, event: dict) -> bool:
        """Обрыв интернета: True — событие забрано (ждёт порога или отброшено), False — показывать сразу."""
        delay = self.settings.get("internet_delay") or 0
        if delay <= 0 or event.get("job") != "internet" or event.get("subject") not in INTERNET_SUBJECTS:
            return False
        key = subject_key(event)
        if event.get("kind") == "down":
            if key not in self.pending and key not in self.announced:
                t = self.timer(delay, self._due, key)
                self.pending[key] = (event, t)
            return True
        if event.get("kind") == "up":
            waiting = self.pending.pop(key, None)
            if waiting is not None:          # короче порога — только в журнал
                _cancel(waiting[1])
                return True
            if key in self.announced:
                self.announced.discard(key)
                self.last.pop(key, None)     # «снова работает» не глушится десятиминутным окном
                return False
            return True
        return True                          # нестабильно, с перебоями — только в журнал

    def _due(self, key: tuple) -> None:
        with self.lock:
            waiting = self.pending.pop(key, None)
            if waiting is None:
                return
            self.announced.add(key)
            self.last[key] = self.clock()
            event = waiting[0]
            item = _item(event)
        self.send([item])

    def submit(self, events: list[dict]) -> None:
        with self.lock:
            now = self.clock()
            shown = []
            for event in events:
                if not self._wanted(event) or self._outage(event):
                    continue
                key = subject_key(event)
                before = self.last.get(key)
                if before is not None and now - before < SUBJECT_GAP:
                    continue
                self.last[key] = now
                shown.append(event)
            self.last = {k: t for k, t in self.last.items() if now - t < SUBJECT_GAP}
            if not shown:
                return
            if len(shown) == 1:
                item = _item(shown[0])
            else:
                item = {"id": None, "title": f"События в сети · {len(shown)}"}
        self.send([item])


def _item(event: dict) -> dict:
    """Уведомление трея: id события журнала, заголовок без IP и MAC, у событий среза — якорь карточки в отчёте."""
    item = {"id": event.get("id"), "title": title_of(event)}
    anchor = (event.get("fields") or {}).get("anchor") if not is_presence(event) else None
    if anchor:
        item["anchor"] = anchor
    return item


def _timer(delay: float, fn, key: tuple):
    t = threading.Timer(delay, fn, (key,))
    t.daemon = True
    t.start()
    return t


def _cancel(t) -> None:
    cancel = getattr(t, "cancel", None)
    if cancel:
        cancel()
