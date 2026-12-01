"""Журнал присмотра и почасовые итоги (правило Р3 из docs/PLAN.md).

События всех заданий — data/journal/<ГГГГ-ММ>.jsonl, только дописываются. Событие:
  {id, at (unix-время), job, subject, kind, state, prev, cause, text, fields}.
Почасовые итоги — data/stats/<задание>-<ГГГГ-ММ>.jsonl: {hour "ГГГГ-ММ-ДДTЧЧ", subject, ok, fail, unknown, rtt_med}.
Доступность = ok / (ok + fail); unknown показывается отдельно («не наблюдали 3 ч»).
Битая строка (сбой питания посреди записи) пропускается, чтение не падает. Хранится KEEP_MONTHS (13) месяцев:
prune() удаляет старые файлы при старте присмотра. Месяц и час — по местному времени компьютера.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import statistics
import threading
import time
from datetime import datetime
from pathlib import Path

from lanmap.util import data_dir

KEEP_MONTHS = 13
_JOB = re.compile(r"[a-z][a-z0-9_]{0,31}")
_MONTH_FILE = re.compile(r"(?:(?P<job>[a-z][a-z0-9_]{0,31})-)?(?P<month>\d{4}-\d\d)\.jsonl")
EVENT_KEYS = ("id", "at", "job", "subject", "kind", "state", "prev", "cause", "text", "fields")


def month_of(at: float) -> str:
    return datetime.fromtimestamp(at).strftime("%Y-%m")


def hour_of(at: float) -> str:
    return datetime.fromtimestamp(at).strftime("%Y-%m-%dT%H")


def _months(since: float, until: float) -> list[str]:
    """Месяцы, которые задевает промежуток [since, until]."""
    first, last = datetime.fromtimestamp(since), datetime.fromtimestamp(until)
    out, y, m = [], first.year, first.month
    while (y, m) <= (last.year, last.month):
        out.append(f"{y:04d}-{m:02d}")
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out


def _read_lines(path: Path) -> list[dict]:
    """Строки JSONL; битые (недописанные) пропускаются."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def availability(rows: list[dict]) -> dict:
    """Доступность по почасовым итогам: {"ratio" (0–1 или None — не наблюдали), "ok", "fail", "unknown"}."""
    ok = sum(r.get("ok", 0) for r in rows)
    fail = sum(r.get("fail", 0) for r in rows)
    unknown = sum(r.get("unknown", 0) for r in rows)
    return {"ratio": ok / (ok + fail) if ok + fail else None, "ok": ok, "fail": fail, "unknown": unknown}


class Journal:
    """Журнал и почасовые итоги. Потокобезопасен: задания пишут из одного планировщика, страница читает из другого."""

    def __init__(self, root: Path | None = None, clock=time.time):
        self.root = Path(root) if root is not None else data_dir()
        self.clock = clock
        self.lock = threading.Lock()
        self.buckets: dict[tuple[str, str], dict] = {}   # (задание, объект) → копящийся час

    @property
    def events_dir(self) -> Path:
        return self.root / "journal"

    @property
    def stats_dir(self) -> Path:
        return self.root / "stats"

    @staticmethod
    def _append(path: Path, row: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
        # Сбой питания мог оставить недописанную строку без перевода строки: новая запись не должна к ней приклеиться
        try:
            with open(path, "rb") as f:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    line = "\n" + line
        except OSError:
            pass  # файла нет или он пуст
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    # --- события -------------------------------------------------------------------------------

    def write(self, job: str, subject: str | None, kind: str, *, state: str | None = None, prev: str | None = None,
              cause: str | None = None, text: str | None = None, fields: dict | None = None,
              at: float | None = None) -> dict:
        """Дописать событие и вернуть его (с id для ссылки из уведомления)."""
        if not _JOB.fullmatch(job or ""):
            raise ValueError("имя задания: латиница, цифры, _")
        at = self.clock() if at is None else at
        event = {"id": f"{int(at * 1000):x}{secrets.token_hex(3)}", "at": at, "job": job,
                 "subject": subject, "kind": kind, "state": state, "prev": prev, "cause": cause,
                 "text": text, "fields": fields or {}}
        with self.lock:
            self._append(self.events_dir / f"{month_of(at)}.jsonl", event)
        return event

    def read(self, since: float | None = None, until: float | None = None, job: str | None = None,
             subject: str | None = None, limit: int | None = None) -> list[dict]:
        """События за промежуток (по умолчанию — последние 31 день), старые первыми; limit — последние N."""
        until = self.clock() if until is None else until
        since = until - 31 * 86400 if since is None else since
        out = []
        for month in _months(since, until):
            for row in _read_lines(self.events_dir / f"{month}.jsonl"):
                at = row.get("at")
                if not isinstance(at, (int, float)) or not since <= at <= until:
                    continue
                if (job and row.get("job") != job) or (subject is not None and row.get("subject") != subject):
                    continue
                out.append({k: row.get(k) for k in EVENT_KEYS})
        out.sort(key=lambda r: r["at"])
        return out[-limit:] if limit else out

    def find(self, event_id: str, days: int = 400) -> dict | None:
        """Событие по id (переход из уведомления)."""
        if not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{6,24}", event_id):
            return None
        return next((e for e in self.read(self.clock() - days * 86400) if e["id"] == event_id), None)

    # --- почасовые итоги -----------------------------------------------------------------------

    def sample(self, job: str, subject: str, result: str, rtt_ms: float | None = None, at: float | None = None) -> None:
        """Одно наблюдение в почасовой итог: result — ok / fail / unknown (degraded считается ok)."""
        if not _JOB.fullmatch(job or ""):
            raise ValueError("имя задания: латиница, цифры, _")
        at = self.clock() if at is None else at
        hour = hour_of(at)
        kind = "ok" if result in ("ok", "degraded") else result
        if kind not in ("ok", "fail", "unknown"):
            return  # idle и off в доступность не входят
        with self.lock:
            key = (job, subject)
            bucket = self.buckets.get(key)
            if bucket and bucket["hour"] != hour:
                self._flush_bucket(job, bucket)
                bucket = None
            if bucket is None:
                bucket = self.buckets[key] = {"hour": hour, "subject": subject, "ok": 0, "fail": 0, "unknown": 0,
                                              "rtts": [], "at": at}
            bucket[kind] += 1
            if rtt_ms is not None and kind == "ok":
                bucket["rtts"].append(float(rtt_ms))

    def _flush_bucket(self, job: str, bucket: dict) -> None:
        rtts = bucket["rtts"]
        row = {"hour": bucket["hour"], "subject": bucket["subject"], "ok": bucket["ok"], "fail": bucket["fail"],
               "unknown": bucket["unknown"], "rtt_med": round(statistics.median(rtts), 1) if rtts else None}
        self._append(self.stats_dir / f"{job}-{month_of(bucket['at'])}.jsonl", row)

    def flush(self) -> None:
        """Записать копящиеся часы (при остановке присмотра)."""
        with self.lock:
            for (job, _subject), bucket in list(self.buckets.items()):
                self._flush_bucket(job, bucket)
            self.buckets.clear()

    def stats(self, job: str, since: float, until: float | None = None, subject: str | None = None) -> list[dict]:
        """Почасовые итоги за промежуток, включая копящийся час. Две записи одного часа (перезапуск посреди
        часа) складываются; медиана — у части, где проверок больше."""
        until = self.clock() if until is None else until
        lo, hi = hour_of(since), hour_of(until)
        rows = []
        for month in _months(since, until):
            rows += _read_lines(self.stats_dir / f"{job}-{month}.jsonl")
        with self.lock:
            rows += [{k: (round(statistics.median(b["rtts"]), 1) if b["rtts"] else None) if k == "rtt_med" else b[k]
                      for k in ("hour", "subject", "ok", "fail", "unknown", "rtt_med")}
                     for (j, _s), b in self.buckets.items() if j == job]
        merged: dict[tuple, dict] = {}
        for r in rows:
            hour = r.get("hour")
            if not isinstance(hour, str) or not lo <= hour <= hi or (subject is not None and r.get("subject") != subject):
                continue
            key = (hour, r.get("subject"))
            counts = {k: r.get(k) if isinstance(r.get(k), int) else 0 for k in ("ok", "fail", "unknown")}
            have = merged.get(key)
            if have is None:
                merged[key] = {"hour": hour, "subject": r.get("subject"), **counts, "rtt_med": r.get("rtt_med"),
                               "_n": counts["ok"]}
            else:
                for k in ("ok", "fail", "unknown"):
                    have[k] += counts[k]
                if counts["ok"] > have["_n"]:
                    have["rtt_med"], have["_n"] = r.get("rtt_med"), counts["ok"]
        return [{k: v for k, v in r.items() if k != "_n"} for _, r in sorted(merged.items())]

    # --- хранение ------------------------------------------------------------------------------

    def prune(self, keep_months: int = KEEP_MONTHS, now: float | None = None) -> list[str]:
        """Удалить файлы журнала и итогов старше keep_months месяцев. Возвращает имена удалённых."""
        now = self.clock() if now is None else now
        today = datetime.fromtimestamp(now)
        index = today.year * 12 + today.month - 1 - (keep_months - 1)
        oldest = f"{index // 12:04d}-{index % 12 + 1:02d}"
        removed = []
        for folder in (self.events_dir, self.stats_dir):
            if not folder.is_dir():
                continue
            for path in folder.iterdir():
                m = _MONTH_FILE.fullmatch(path.name)
                if m and m.group("month") < oldest and path.is_file():
                    try:
                        path.unlink()
                        removed.append(path.name)
                    except OSError:
                        pass
        return removed
