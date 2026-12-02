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
CATEGORIES = {"devices": "Новые и вернувшиеся устройства", "vpn": "VPN", "internet": "Интернет",
              "findings": "Находки безопасности"}
NEVER = {"gap", "warmup"}
PRESENCE_TITLES = {"new": "Новое устройство", "return": "Снова в сети", "gap": "Перерыв в наблюдении"}
KIND_TITLES = {"down": "Не работает", "up": "Снова работает", "unstable": "Работает нестабильно",
               "degraded": "Работает с перебоями"}
GENERIC = "Событие в сети"
JOB_NAMES = {"presence": "Устройства", "internet": "Интернет", "monitor": "Присмотр", "findings": "Находки",
             "tools": "Действия на этом ПК"}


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
        return "devices"
    job = event.get("job") or ""
    if job.startswith("vpn"):
        return "vpn"
    return job if job in CATEGORIES else None


def subject_key(event: dict) -> tuple:
    if is_presence(event):
        return ("presence", event.get("mac"))
    return (event.get("job"), event.get("subject"))


class Dispatcher:
    def __init__(self, send, clock=time.monotonic, settings: dict | None = None):
        self.send = send
        self.clock = clock
        self.settings = dict(settings or {})
        self.lock = threading.Lock()
        self.last: dict[tuple, float] = {}

    def configure(self, settings: dict) -> None:
        with self.lock:
            self.settings = dict(settings)

    def _wanted(self, event: dict) -> bool:
        if event.get("kind") in NEVER:
            return False
        if not is_presence(event) and (event.get("fields") or {}).get("alarm") is False:
            return False
        category = category_of(event)
        return category is None or bool(self.settings.get(category, True))

    def submit(self, events: list[dict]) -> None:
        with self.lock:
            now = self.clock()
            shown = []
            for event in events:
                if not self._wanted(event):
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
                item = {"id": shown[0].get("id"), "title": title_of(shown[0])}
            else:
                item = {"id": None, "title": f"События в сети · {len(shown)}"}
        self.send([item])
