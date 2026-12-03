"""Сетевые инструменты (этап 9): ping, трассировка, порт, MTU, DNS, сведения об этом ПК.

Каждый инструмент — модуль этого пакета с функцией run(target, opts, ctx) → результат общего вида:
  {"tool", "target", "level" (ok/warn/bad), "verdict" (вывод одной строкой человеческим языком),
   "summary" (главные числа), "rows" (таблица подробностей, список словарей), "raw" (технические подробности),
   "stopped" (None / "owner" — остановил владелец / "time" — вышло время), "seconds"}.
Ход выполнения — ctx.progress(...) (для server.Job и командной строки), остановка — ctx.stop (threading.Event).

Правила:
- Р1: пакеты за пределы подсети — только через lanmap.probe с причиной "tool": один адрес, который ввёл владелец
  (или адрес из настроек: DNS этого ПК и роутера, публичный DNS и сервер времени из data/tools.json),
  не чаще раза в секунду на адрес (сторож сам), не дольше MAX_SECONDS, остановка по флагу.
- Р6: ввод — строго имя хоста или IP, порт 1–65535; результаты на диск не пишутся.
- Р6, действия на этом ПК (ACTIONS: flushdns, renew): только по команде владельца, с пояснением, что изменится;
  где нужно подтверждение — без opts["confirm"] модуль бросает NeedConfirm с этим пояснением, ничего не сделав.
  Каждое сделанное (и несостоявшееся после запуска) действие — строка в журнале (ctx.log, задание "tools").
  Программы — только ipconfig.exe из System32 со списком аргументов из белого списка (nettools/winexec.py).
Сам пакет пакетов напрямую не шлёт — никаких своих сокетов и ICMP в обход probe (тест-сторож NET_MODULES).
"""
from __future__ import annotations

import importlib
import ipaddress
import threading
import time

from lanmap import probe
from lanmap.util import UserError

MAX_SECONDS = 600           # Р1: инструмент работает не дольше 10 минут
LEVELS = ("ok", "warn", "bad")

# имя → (модуль, нужна ли цель: "host" — обязательна, "url" — адрес сайта (имя и путь), "optional" — по желанию,
#        "adapter" — имя адаптера, None — без цели; описание)
TOOLS: dict[str, tuple[str, str | None, str]] = {
    "ping": ("ping", "host", "ping: время ответа, потери, разброс"),
    "trace": ("trace", "host", "трассировка: путь до узла по шагам"),
    "port": ("port", "host", "открыт ли порт на узле (нужен --port)"),
    "mtu": ("mtu", "host", "самый большой пакет без дробления до узла"),
    "dns": ("dns", "host", "записи имени у DNS этого ПК, роутера и публичного DNS"),
    "site": ("site", "url", "почему не открывается сайт: DNS, соединение, шифрование, ответ — по шагам"),
    "mydns": ("mydns", None, "DNS-серверы адаптеров и записи в hosts"),
    "adapters": ("adapters", None, "сетевые адаптеры: адреса, шлюз, DNS, DHCP, MAC, скорость"),
    "proxy": ("proxy", None, "прокси Windows и системных служб"),
    "conns": ("sockets", None, "кто ходит в сеть: соединения программ этого ПК"),
    "listen": ("sockets", None, "какие порты этот ПК слушает и какой программой"),
    "time": ("clock", "optional", "насколько часы ПК расходятся с точным временем"),
    "flushdns": ("flushdns", None, "сбросить кэш DNS этого ПК (как ipconfig /flushdns)"),
    "renew": ("renew", "adapter", "заново получить адрес у роутера (DHCP); связь пропадёт на несколько секунд"),
    "fixnet": ("fixnet", None, "как починить сеть Windows: шаги и команды для копирования (сам LanMap их не делает)"),
}

# Действия, которые меняют что-то на этом ПК (Р6): имя → нужно ли подтверждение владельца
ACTIONS: dict[str, bool] = {"flushdns": False, "renew": True}
JOURNAL_JOB = "tools"


class NeedConfirm(UserError):
    """Действие ждёт подтверждения: текст — что изменится. Повторить с opts["confirm"] = True."""


def confirm(opts: dict | None, explain: str) -> None:
    """Без подтверждения владельца — NeedConfirm с пояснением (Р6). Модуль зовёт это до того, как что-то менять."""
    if (opts or {}).get("confirm") is not True:
        raise NeedConfirm(explain)


def adapter_name(text) -> str:
    """Имя сетевого адаптера из ввода: строка без управляющих символов. Есть ли такой адаптер — решает модуль."""
    if not isinstance(text, str) or not text.strip():
        raise UserError("Нужно имя сетевого адаптера (как в «tool adapters»)")
    value = text.strip()
    if len(value) > 256 or any(ord(c) < 32 for c in value):
        raise UserError("Непонятное имя адаптера")
    return value


class Stopped(Exception):
    """Инструмент остановлен (владелец или время вышло) — результат собирается из того, что успели."""


class Context:
    """Ход выполнения, остановка, срок и сторож для одного запуска инструмента.

    on_progress(dict) — колбэк хода; stop — threading.Event («Стоп»); seconds — свой срок (не больше MAX_SECONDS);
    clock/sleep/guard — подменяются в тестах."""

    def __init__(self, on_progress=None, stop: threading.Event | None = None, seconds: float = MAX_SECONDS,
                 clock=time.monotonic, sleep=None, guard: probe.Guard | None = None, journal=None):
        self.on_progress = on_progress
        self.stop = stop or threading.Event()
        self.clock = clock
        self._sleep = sleep
        self.guard = guard or probe.GUARD
        self.started = clock()
        self.deadline = self.started + min(float(seconds), MAX_SECONDS)
        self.stopped: str | None = None
        self.journal = journal          # lanmap.journal.Journal; None — свой при первой записи
        self.logged: bool | None = None  # действие записано в журнал: True / False (не вышло) / None (не было)

    def log(self, subject: str | None, text: str, *, level: str = "ok", cause: str | None = None,
            fields: dict | None = None) -> bool:
        """Строка в журнале о действии на этом ПК (Р6). Сбой записи не отменяет сделанного — тогда False."""
        try:
            if self.journal is None:
                from lanmap.journal import Journal
                self.journal = Journal()
            self.journal.write(JOURNAL_JOB, subject, "action", cause=cause, text=text,
                               fields={"level": level, **(fields or {})})
            self.logged = True
        except (OSError, ValueError, UserError):
            self.logged = False
        return self.logged

    def progress(self, **kw) -> None:
        if self.on_progress:
            try:
                self.on_progress(kw)
            except Exception:  # сбой показа хода не роняет инструмент
                pass

    def should_stop(self) -> bool:
        """Пора ли закончить: «Стоп» или вышло время. Запоминает причину в self.stopped."""
        if self.stopped:
            return True
        if self.stop.is_set():
            self.stopped = "owner"
        elif self.clock() >= self.deadline:
            self.stopped = "time"
        return bool(self.stopped)

    def check(self) -> None:
        """То же, что should_stop, но исключением Stopped — для глубоких циклов."""
        if self.should_stop():
            raise Stopped(self.stopped)

    def wait(self, seconds: float) -> bool:
        """Пауза с проверкой «Стоп» и срока. False — пора заканчивать."""
        end = self.clock() + max(0.0, seconds)
        while True:
            if self.should_stop():
                return False
            left = end - self.clock()
            if left <= 0:
                return True
            step = min(left, 0.2)
            if self._sleep:
                self._sleep(step)
            else:
                self.stop.wait(step)

    def turn(self, ip: str, port: int | None = None, patience: float = 5.0) -> bool:
        """Дождаться, пока сторож Р1 пустит пакет на адрес (раз в секунду). False — остановлены.
        Не пустил за patience секунд (адрес занят другим заданием) — probe.Denied с текстом сторожа."""
        end = self.clock() + patience
        while not self.guard.allowed(ip, "tool", port):
            if self.clock() >= end:
                self.guard.admit(ip, "tool", port=port)  # бросит Denied с понятной причиной
            if not self.wait(0.1):
                return False
        return not self.should_stop()

    def elapsed(self) -> float:
        return round(self.clock() - self.started, 1)


def result(tool: str, target: str | None, level: str, verdict: str, *, summary: dict | None = None,
           rows: list | None = None, raw=None, ctx: Context | None = None) -> dict:
    if level not in LEVELS:
        raise ValueError(f"уровень {level!r} не из {LEVELS}")
    return {"tool": tool, "target": target, "level": level, "verdict": verdict, "summary": summary or {},
            "rows": rows or [], "raw": raw, "stopped": ctx.stopped if ctx else None,
            "seconds": ctx.elapsed() if ctx else None}


# --- проверка ввода (Р6) ---------------------------------------------------------------------

def host(text) -> str:
    """Имя хоста или один IP-адрес; всё прочее — UserError. Возвращает очищенную строку."""
    if not isinstance(text, str) or not text.strip():
        raise UserError("Нужен адрес: имя узла (example.com) или IP")
    value = text.strip()
    if len(value) > 253:
        raise UserError("Слишком длинное имя узла")
    try:
        return str(probe.parse_target(value))
    except probe.Denied as exc:
        denied = str(exc)
    try:
        ipaddress.ip_address(value.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise UserError(denied)  # IP, но служебный, групповой или широковещательный
    if any(c.isspace() for c in value) or "/" in value or "," in value:
        raise UserError("Нужен один адрес, без диапазонов и списков")
    if not probe.valid_hostname(value):
        raise UserError("Нужно имя узла (буквы, цифры, точки, дефисы) или IP-адрес")
    if value.count("-") and all(p.isdigit() for p in value.replace("-", ".").split(".") if p):
        raise UserError("Похоже на диапазон адресов — нужен один адрес")
    return value.rstrip(".").lower()


def resolve_v4(target: str, timeout: float = 3.0, resolver=None) -> tuple[str, str | None]:
    """Цель → (IPv4, имя или None). Имя разрешается системным резолвером; IPv6-цели пока не поддерживаются."""
    name = host(target)
    try:
        ip = probe.parse_target(name)
        if ip.version != 4:
            raise UserError("Пока только IPv4-адреса")
        return str(ip), None
    except probe.Denied:
        pass
    addrs = probe.resolve(name, timeout, resolver) if resolver else probe.resolve(name, timeout)
    v4 = [a for a in addrs if ":" not in a]
    if not v4:
        raise UserError("У имени нет IPv4-адреса (IPv6 пока не поддерживается)")
    probe.parse_target(v4[0])  # имя, которое ведёт на 127.0.0.1 или групповой адрес, — тоже отказ
    return v4[0], name


def option(opts: dict | None, name: str, lo: int, hi: int, default: int | None) -> int | None:
    """Целое из настроек запуска с проверкой границ (одинаково для командной строки и страницы)."""
    value = (opts or {}).get(name)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise UserError(f"{name}: число от {lo} до {hi}")
    return value


def flag(opts: dict | None, name: str) -> bool:
    value = (opts or {}).get(name, False)
    if not isinstance(value, bool):
        raise UserError(f"{name}: да или нет")
    return value


# --- запуск ----------------------------------------------------------------------------------

def module(name: str):
    if name not in TOOLS:
        raise UserError(f"Нет такого инструмента: {name}. Есть: {', '.join(TOOLS)}")
    return importlib.import_module(f"lanmap.nettools.{TOOLS[name][0]}")


# настройки запуска, которые понимают инструменты (командная строка и страница «Инструменты» — одни и те же)
OPTS = ("count", "seconds", "size", "df", "port", "type", "probes", "hops", "continuous", "names", "internet",
        "confirm")


def prepare(name: str, target: str | None = None, opts: dict | None = None) -> tuple[str | None, dict]:
    """Проверить ввод до запуска (сервер отвечает ошибкой сразу, а не из фона): → (цель, настройки).
    Цель нормализуется (имя хоста, адрес сайта, имя адаптера); неизвестные настройки — отказ."""
    mod = module(name)
    need = TOOLS[name][1]
    if target is not None and not isinstance(target, str):
        raise UserError("Адрес — строкой")
    target = (target or "").strip() or None
    if need in ("host", "url") and not target:
        raise UserError(f"{name}: нужен адрес — имя узла или IP")
    if need is None and target:
        raise UserError(f"{name}: адрес не нужен")
    if target:
        if need == "adapter":
            target = adapter_name(target)
        elif need == "url":
            target = mod.normalize(target)
        else:
            target = host(target)
    if opts is not None and not isinstance(opts, dict):
        raise UserError("Настройки — объектом")
    extra = sorted(set(opts or {}) - set(OPTS) - {"tool"})
    if extra:
        raise UserError("Неизвестная настройка: " + ", ".join(str(k)[:20] for k in extra[:3]))
    return target, dict(opts or {})


def run(name: str, target: str | None = None, opts: dict | None = None, ctx: Context | None = None) -> dict:
    """Запустить инструмент по имени. Ошибки ввода и отказ сторожа — UserError с понятным текстом."""
    mod = module(name)
    target, opts = prepare(name, target, opts)
    ctx = ctx or Context()
    opts.setdefault("tool", name)
    try:
        out = mod.run(target, opts, ctx)
    except Stopped:
        out = result(name, target, "warn", "Остановлено до первого результата", ctx=ctx)
    out["stopped"] = ctx.stopped
    out["seconds"] = ctx.elapsed()
    if name in ACTIONS:
        out["logged"] = ctx.logged
    return out


def text(res: dict) -> list[str]:
    """Результат → строки для командной строки: вывод, главные числа, таблица."""
    icon = {"ok": "✓", "warn": "!", "bad": "✗"}[res["level"]]
    lines = [f'{icon} {res["verdict"]}']
    if res.get("stopped"):
        lines.append("  (остановлено владельцем)" if res["stopped"] == "owner" else "  (вышло время)")
    if res.get("logged") is False:
        lines.append("  (записать действие в журнал не удалось)")
    mod = module(res["tool"])
    if hasattr(mod, "text"):
        return lines + list(mod.text(res))
    for k, v in (res.get("summary") or {}).items():
        if v is not None and not isinstance(v, (dict, list)):
            lines.append(f"  {k}: {v}")
    rows = res.get("rows") or []
    if rows:
        cols = list(dict.fromkeys(k for r in rows for k in r))
        width = {c: max(len(str(c)), *(len(_cell(r.get(c))) for r in rows)) for c in cols}
        lines.append("  " + "  ".join(str(c).ljust(width[c]) for c in cols))
        for r in rows:
            lines.append("  " + "  ".join(_cell(r.get(c)).ljust(width[c]) for c in cols))
    return lines


def _cell(v) -> str:
    if v is None:
        return "—"
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v) or "—"
    if isinstance(v, bool):
        return "да" if v else "нет"
    return str(v)
