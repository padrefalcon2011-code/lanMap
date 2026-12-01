"""Табличные тесты автомата состояний присмотра (lanmap/health.py, правило Р2)."""
import unittest

from lanmap import health
from lanmap.health import Health

F, O, U, D = "fail", "ok", "unknown", "degraded"


def seq(start, step, *results):
    """Наблюдения через равные промежутки: [(t, result), …]."""
    return [(start + i * step, r) for i, r in enumerate(results)]


def cycle(t, fails=3, oks=2, step=10):
    """Падение и восстановление: fails неудач, потом oks удач. Возвращает (наблюдения, следующее t)."""
    out = []
    for _ in range(fails):
        out.append((t, F))
        t += step
    for _ in range(oks):
        out.append((t, O))
        t += step
    return out, t


# Четыре падения подряд за час: на 30/50, 80/100, 130/150, 180/200 секундах.
_obs, _t = [(0, O)], 10
for _n in range(4):
    _c, _t = cycle(_t)
    _obs += _c
FLAP_OBS = _obs
_expected = [(0, "up", "up", False)]
for _n in range(4):
    _down = 30 + 50 * _n
    _expected.append((_down, "down", "unstable" if _n == 2 else "down", _n < 3))
    _expected.append((_down + 20, "up", "up", _n < 2))
_stable_at = 200 + health.FLAP_QUIET
FLAP_OBS += [(_stable_at - 1, O), (_stable_at, O), (_stable_at + 10, O),
             (_stable_at + 20, F), (_stable_at + 30, F), (_stable_at + 40, F)]
FLAP_EXPECTED = _expected + [(_stable_at, "up", "stable", False), (_stable_at + 40, "down", "down", True)]

# (имя, чувствительность, наблюдения, прогревы [(t, секунд)], ожидаемые шаги с kind, подсказки retry_in по t)
# Наблюдение: (t, итог) или (t, итог, причина) или (t, "@fast") — смена чувствительности.
# Ожидаемый шаг: (t, state, kind, alarm[, lasted]) — lasted сверяется, только если указан.
SCENARIOS = [
    ("первая удача при старте — up без тревоги", "normal", seq(0, 10, O, O),
     [], [(0, "up", "up", False, None)], {}),
    ("одиночная потеря не даёт down", "normal", seq(0, 10, O, O, F, O, O),
     [], [(0, "up", "up", False)], {20: 5.0}),
    ("три потери — down с тревогой на третьей", "normal", seq(0, 10, O, F, F, F, F),
     [], [(0, "up", "up", False), (30, "down", "down", True, 30)], {10: 5.0, 20: 15.0, 30: None, 40: None}),
    ("быстро: две потери", "fast", seq(0, 10, O, F, F),
     [], [(0, "up", "up", False), (20, "down", "down", True)], {10: 5.0, 20: None}),
    ("терпеливо: down только на пятой", "patient", seq(0, 10, O, F, F, F, F, F),
     [], [(0, "up", "up", False), (50, "down", "down", True)], {10: 5.0, 20: 15.0, 30: None, 40: None}),
    ("терпеливо: четыре потери и удача — тихо", "patient", seq(0, 10, O, F, F, F, F, O),
     [], [(0, "up", "up", False)], {}),
    ("смена чувствительности на терпеливую посреди серии", "normal",
     [(0, O), (10, F), (20, "@patient"), (30, F), (40, F), (50, F), (60, F)],
     [], [(0, "up", "up", False), (60, "down", "down", True)], {}),
    ("смена на быструю: серия уже достаточна", "patient",
     [(0, O), (10, F), (20, F), (30, "@fast"), (40, F)],
     [], [(0, "up", "up", False), (40, "down", "down", True)], {}),
    ("подсказки перепроверки 5, 15, потом нет", "patient", seq(0, 10, F, F, F, F),
     [], [], {0: 5.0, 10: 15.0, 20: None, 30: None}),
    ("чередование ok/fail не доходит до down", "normal", seq(0, 10, *([O, F] * 8)),
     [], [(0, "up", "up", False)], {10: 5.0, 30: 5.0, 150: 5.0}),
    ("unknown посреди серии не сбрасывает и не считается", "normal", seq(0, 10, O, F, U, F, F),
     [], [(0, "up", "up", False), (40, "down", "down", True)], {10: 5.0, 30: 15.0}),
    ("три unknown подряд — состояние unknown без тревоги", "normal", seq(0, 10, O, U, U, U, U),
     [], [(0, "up", "up", False), (30, "unknown", "unknown", False, 30)], {}),
    ("быстро: два unknown подряд", "fast", seq(0, 10, O, U, U),
     [], [(0, "up", "up", False), (20, "unknown", "unknown", False)], {}),
    ("unknown, затем ok — up без тревоги", "normal", seq(0, 10, O, U, U, U, O),
     [], [(0, "up", "up", False), (30, "unknown", "unknown", False), (40, "up", "up", False, 10)], {}),
    ("unknown с самого старта — тихо, событий нет", "normal", seq(0, 10, U, U, U, U),
     [], [], {}),
    ("восстановление: первая удача ничего, вторая — up с тревогой", "normal", seq(0, 10, O, F, F, F, O, O),
     [], [(0, "up", "up", False), (30, "down", "down", True), (50, "up", "up", True, 20)], {}),
    ("восстановление: потеря между удачами обнуляет серию", "normal", seq(0, 10, O, F, F, F, O, F, O, O),
     [], [(0, "up", "up", False), (30, "down", "down", True), (70, "up", "up", True, 40)], {}),
    ("восстановление: unknown серию удач не ломает", "normal", seq(0, 10, O, F, F, F, O, U, O),
     [], [(0, "up", "up", False), (30, "down", "down", True), (60, "up", "up", True, 30)], {}),
    ("восстановление с потерями — degraded с тревогой", "normal", seq(0, 10, O, F, F, F, D, D),
     [], [(0, "up", "up", False), (30, "down", "down", True), (50, "degraded", "degraded", True)], {}),
    ("down → unknown после N «нечем проверить», тихо", "normal", seq(0, 10, O, F, F, F, U, U, U),
     [], [(0, "up", "up", False), (30, "down", "down", True), (60, "unknown", "unknown", False)], {}),
    ("degraded — тихо, потом ok — up тихо", "normal", seq(0, 10, O, D, D, O),
     [], [(0, "up", "up", False), (10, "degraded", "degraded", False), (30, "up", "up", False)], {}),
    ("degraded не копит неудачи", "normal", seq(0, 10, O, F, F, D, F, F),
     [], [(0, "up", "up", False), (30, "degraded", "degraded", False)], {}),
    ("прогрев: потери не объявляют down, первая после — объявляет", "normal",
     seq(0, 10, O, F, F, F, F, F, F, F, F),
     [(0, 60)], [(0, "up", "up", False), (60, "down", "down", True)], {10: 5.0, 20: 15.0, 30: None}),
    ("прогрев продлевается максимумом", "normal", seq(0, 20, O, F, F, F, F, F, F),
     [(0, 60), (0, 100)], [(0, "up", "up", False), (100, "down", "down", True)], {}),
    ("сон 10 минут сам по себе не роняет", "normal", [(0, O), (10, O), (610, O), (620, O)],
     [], [(0, "up", "up", False)], {}),
    ("сон между потерями: серия по числу, не по времени — одна потеря тихо", "normal",
     [(0, O), (10, F), (610, O), (620, F)],
     [], [(0, "up", "up", False)], {10: 5.0, 620: 5.0}),
    ("огромный скачок вперёд при ok — остаётся up", "normal", [(0, O), (1e9, O), (2e9, O)],
     [], [(0, "up", "up", False)], {}),
    ("idle и off — сразу, без тревоги", "normal", seq(0, 10, O, "idle", "off", O),
     [], [(0, "up", "up", False), (10, "idle", "idle", False, 10), (20, "off", "off", False, 10),
          (30, "up", "up", False, 10)], {}),
    ("idle сбрасывает серию неудач", "normal", seq(0, 10, O, F, F, "idle", F, F, F),
     [], [(0, "up", "up", False), (30, "idle", "idle", False), (60, "down", "down", True)], {}),
    ("off во время down — тихо", "normal", seq(0, 10, O, F, F, F, "off", "off"),
     [], [(0, "up", "up", False), (30, "down", "down", True), (40, "off", "off", False)], {}),
    ("должен быть включён: off, потом потери — down", "normal", seq(0, 10, "off", F, F, F),
     [], [(0, "off", "off", False), (30, "down", "down", True, 30)], {}),
    ("флапы: 4 падения за час, unstable, тишина, stable, снова тревога", "normal",
     FLAP_OBS, [], FLAP_EXPECTED, {}),
    ("три падения, растянутые больше чем на час, — не нестабильность", "normal",
     seq(0, 10, F, F, F, O, O) + seq(2000, 10, F, F, F, O, O) + seq(4000, 10, F, F, F, O, O),
     [], [(20, "down", "down", True), (40, "up", "up", True), (2020, "down", "down", True),
          (2040, "up", "up", True), (4020, "down", "down", True), (4040, "up", "up", True)], {}),
]


class HealthTable(unittest.TestCase):
    def play(self, sens, observations, warms):
        h = Health(sens)
        for at, seconds in warms:
            h.warm(at, seconds)
        got, hints = [], {}
        for t, result, *rest in observations:
            if result.startswith("@"):
                h.set_sensitivity(result[1:])
                continue
            step = h.feed(result, t, rest[0] if rest else None)
            hints[t] = step.retry_in
            if step.kind is not None:
                got.append((t, step.state, step.kind, step.alarm, step.lasted))
        return got, hints

    def test_scenarios(self):
        self.assertGreaterEqual(len(SCENARIOS), 20)
        for name, sens, observations, warms, expected, retries in SCENARIOS:
            with self.subTest(name):
                got, hints = self.play(sens, observations, warms)
                self.assertEqual(len(got), len(expected), got)
                for g, want in zip(got, expected):
                    self.assertEqual(g[:len(want)], tuple(want))
                for t, hint in retries.items():
                    self.assertEqual(hints[t], hint, f"retry_in при t={t}")

    # --- что в таблицу не влезает ---------------------------------------------------------------

    def test_first_ok_state(self):
        step = Health().feed(O, 5.0)
        self.assertEqual((step.state, step.prev, step.kind, step.alarm, step.lasted, step.changed),
                         ("up", "unknown", "up", False, None, True))

    def test_cause_kept_on_down_and_cleared_on_ok(self):
        h = Health()
        h.feed(O, 0)
        h.feed(F, 10, "нет маршрута")
        h.feed(F, 20)
        step = h.feed(F, 30)
        self.assertEqual((step.kind, step.cause), ("down", "нет маршрута"))
        self.assertEqual(h.feed(F, 40).cause, "нет маршрута")
        self.assertEqual(h.feed(F, 50, "таймаут").cause, "таймаут")
        h.feed(O, 60)
        h.feed(O, 70)
        self.assertIsNone(h.cause)
        self.assertIsNone(h.feed(O, 80).cause)

    def test_only_one_unstable_alarm(self):
        h = Health()
        alarms, t = [], 0
        h.feed(O, t)
        for _ in range(5):
            for r in (F, F, F, O, O):
                t += 10
                step = h.feed(r, t)
                if step.kind and step.alarm:
                    alarms.append(step.kind)
        self.assertEqual(alarms, ["down", "up", "down", "up", "unstable"])
        self.assertTrue(h.unstable)

    def test_invalid_values(self):
        with self.assertRaises(ValueError):
            Health("sleepy")
        h = Health()
        with self.assertRaises(ValueError):
            h.set_sensitivity("x")
        self.assertEqual(h.sensitivity, "normal")
        for bad in ("broken", "", "OK"):
            with self.assertRaises(ValueError):
                h.feed(bad, 0)

    def test_threshold_and_warming_api(self):
        self.assertEqual({k: Health(k).threshold for k in health.SENSITIVITY}, {"fast": 2, "normal": 3, "patient": 5})
        h = Health()
        self.assertFalse(h.warming(0))
        h.warm(100, 60)
        self.assertTrue(h.warming(159.9))
        self.assertFalse(h.warming(160))
        h.warm(110, 10)   # короче текущего — не сокращает
        self.assertTrue(h.warming(159))


if __name__ == "__main__":
    unittest.main()
