"""Автомат состояний присмотра без «дребезга» (правило Р2 из docs/PLAN.md).

Проверка (туннель, цель, интернет) за опрос даёт сырой итог — RESULTS:
  ok — работает; degraded — работает с потерями или медленно (окно считает сама проверка);
  fail — не работает; idle — включено, трафика нет, проверить нечем; off — выключено владельцем;
  unknown — нечем проверить (роутер недоступен, нет входа, ПК без сети).
Автомат превращает их в устойчивое состояние — STATES (up / degraded / down / idle / off / unknown):
  - down объявляется после N неудач подряд (чувствительность: fast 2, normal 3, patient 5); после первой
    неудачи автомат подсказывает быстрые перепроверки через 5 и 15 с (Step.retry_in);
  - из down в up — после UP_AFTER (2) удач подряд; при старте первая удача сразу даёт up;
  - unknown серию не ломает и падением не считается; состояние unknown — после N «нечем проверить» подряд;
  - прогрев (после старта, сна, смены сети): WARMUP с down не объявляется, серия копится;
  - нестабилен: FLAP_LIMIT (3) падения за час — одно событие unstable, дальше тревоги молчат, пока состояние
    не продержится FLAP_QUIET (30 мин);
  - интервалы — только по монотонным часам (time.monotonic): перевод часов и сон ничего не ломают.
Автомат ничего не пишет и не шлёт: он отдаёт Step, а журнал и уведомления — дело планировщика.
"""
from __future__ import annotations

from dataclasses import dataclass, field

RESULTS = ("ok", "degraded", "fail", "idle", "off", "unknown")
STATES = ("up", "degraded", "down", "idle", "off", "unknown")
SENSITIVITY = {"fast": 2, "normal": 3, "patient": 5}
UP_AFTER = 2
RETRY_DELAYS = (5.0, 15.0)
WARMUP = 60.0
FLAP_WINDOW = 3600.0
FLAP_LIMIT = 3
FLAP_QUIET = 1800.0


@dataclass
class Step:
    """Итог одного наблюдения."""
    state: str                    # устойчивое состояние после наблюдения
    prev: str                     # состояние до него
    changed: bool = False         # состояние сменилось
    kind: str | None = None       # событие для журнала: down, up, degraded, idle, off, unknown, unstable, stable
    alarm: bool = False           # стоит ли уведомлять (решает ещё диспетчер уведомлений)
    lasted: float | None = None   # сколько длилось прежнее состояние, с (для «поднялся, лежал 3 мин»)
    retry_in: float | None = None  # перепроверь через столько секунд (быстрая перепроверка при сбое)
    cause: str | None = None      # причина от проверки (последняя для down)


@dataclass
class Health:
    """Состояние одного объекта (туннель, цель, интернет). Не потокобезопасен: кормит один поток."""
    sensitivity: str = "normal"
    state: str = "unknown"
    since: float | None = None            # монотонное время входа в состояние
    started: bool = False                 # было ли хоть одно определённое состояние
    fails: int = 0
    oks: int = 0
    unknowns: int = 0
    warm_until: float | None = None
    downs: list = field(default_factory=list)   # моменты падений за последний час
    unstable: bool = False
    cause: str | None = None

    def __post_init__(self):
        if self.sensitivity not in SENSITIVITY:
            raise ValueError(f"чувствительность: {', '.join(SENSITIVITY)}")

    @property
    def threshold(self) -> int:
        return SENSITIVITY[self.sensitivity]

    def set_sensitivity(self, value: str) -> None:
        if value not in SENSITIVITY:
            raise ValueError(f"чувствительность: {', '.join(SENSITIVITY)}")
        self.sensitivity = value

    def warm(self, now: float, seconds: float = WARMUP) -> None:
        """Прогрев: старт, пробуждение, смена сети — до now + seconds down не объявляется."""
        self.warm_until = max(self.warm_until or now, now + seconds)

    def warming(self, now: float) -> bool:
        return self.warm_until is not None and now < self.warm_until

    def _go(self, step: Step, state: str, now: float, kind: str | None = None) -> None:
        if state == self.state and self.started:
            return
        step.changed = True
        step.kind = kind or state
        step.lasted = (now - self.since) if self.since is not None and self.started else None
        self.state, self.since, self.started = state, now, True
        step.state = state

    def feed(self, result: str, now: float, cause: str | None = None) -> Step:
        """Одно наблюдение: сырой итог проверки и монотонное время."""
        if result not in RESULTS:
            raise ValueError(f"итог проверки: {', '.join(RESULTS)}")
        prev = self.state
        step = Step(state=self.state, prev=prev, cause=cause)
        self.downs = [t for t in self.downs if now - t < FLAP_WINDOW]

        if result == "unknown":
            self.unknowns += 1  # серии fails и oks не трогаем
            if self.unknowns >= self.threshold and self.state != "unknown":
                self._go(step, "unknown", now)
        elif result == "fail":
            self.unknowns = 0
            self.oks = 0
            self.fails += 1
            if cause:
                self.cause = cause
            if self.fails >= self.threshold and not self.warming(now):
                if self.state != "down":
                    self._go(step, "down", now)
                    self.downs.append(now)
                    step.alarm = True
            elif self.state != "down" and self.fails <= len(RETRY_DELAYS):
                step.retry_in = RETRY_DELAYS[self.fails - 1]
        elif result in ("ok", "degraded"):
            self.unknowns = 0
            self.fails = 0
            self.oks += 1
            target = "up" if result == "ok" else "degraded"
            if self.state == "down":
                if self.oks >= UP_AFTER:
                    self._go(step, target, now, kind="up" if target == "up" else "degraded")
                    step.alarm = True  # «поднялся, лежал N мин»
            elif self.state != target:
                self._go(step, target, now)
            self.cause = None
        else:  # idle, off — состояние владельца или тишина: без серии и без тревоги
            self.unknowns = self.fails = self.oks = 0
            self._go(step, result, now)
            self.cause = None

        step.cause = cause or (self.cause if self.state == "down" else None)
        # Нестабилен: третье падение за час — одно событие, дальше тихо, пока состояние не устоит
        if step.changed and step.kind == "down" and len(self.downs) >= FLAP_LIMIT and not self.unstable:
            self.unstable = True
            step.kind = "unstable"
        elif self.unstable and step.alarm:
            step.alarm = False
        if self.unstable and not step.changed and self.since is not None and now - self.since >= FLAP_QUIET:
            self.unstable = False
            self.downs.clear()
            step.kind = "stable"
        return step
