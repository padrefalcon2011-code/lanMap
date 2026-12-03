"""Дизайн-система (D1): контраст WCAG AA в обеих темах, шрифт в rem, localStorage только через try."""
import colorsys
import re
import unittest

from lanmap import monitor_page, report, report_assets as ra


def _lum(color: str) -> float:
    r, g, b = (int(color[i:i + 2], 16) / 255 for i in (1, 3, 5))
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in (r, g, b)]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_lum(a), _lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


# текст / фон, на которых он реально стоит в отчёте, /monitor и окне «Настройка»
TEXT_PAIRS = [
    ("fg", "bg"), ("fg", "card"), ("fg", "good-soft"), ("fg", "chip"), ("fg", "accent-soft"), ("fg", "crit-soft"), ("fg", "warn-soft"),
    ("muted", "bg"), ("muted", "card"), ("muted", "chip"),
    ("accent", "card"), ("accent", "bg"), ("accent", "accent-soft"), ("add", "add-soft"),
    ("good", "card"), ("good", "good-soft"), ("crit", "card"), ("crit", "crit-soft"),
    ("warn-text", "card"), ("warn-text", "warn-soft"), ("serious", "card"), ("off", "card"),
    ("on-fill", "accent"), ("on-fill", "crit"), ("on-fill", "good"),
]
STATES = ("good", "warn", "crit")


class ThemeTest(unittest.TestCase):
    def test_same_tokens_in_both_themes(self):
        self.assertEqual(set(ra.LIGHT), set(ra.DARK))

    def test_text_contrast_aa(self):
        for name, theme in (("светлая", ra.LIGHT), ("тёмная", ra.DARK)):
            for fg, bg in TEXT_PAIRS:
                with self.subTest(theme=name, fg=fg, bg=bg):
                    self.assertGreaterEqual(contrast(theme[fg], theme[bg]), 4.5)

    def test_states_visible_and_distinct(self):
        for name, theme in (("светлая", ra.LIGHT), ("тёмная", ra.DARK)):
            hues = {}
            for state in STATES:
                with self.subTest(theme=name, state=state):
                    # значки и рамки состояний: не меньше 3:1 к фону (WCAG 1.4.11)
                    self.assertGreaterEqual(contrast(theme[state], theme["card"]), 3)
                    self.assertGreaterEqual(contrast(theme[state], theme["bg"]), 3)
                r, g, b = (int(theme[state][i:i + 2], 16) / 255 for i in (1, 3, 5))
                hues[state] = colorsys.rgb_to_hls(r, g, b)[0] * 360
            for a, b in (("good", "warn"), ("warn", "crit"), ("good", "crit")):
                gap = abs(hues[a] - hues[b])
                with self.subTest(theme=name, pair=(a, b)):
                    self.assertGreaterEqual(min(gap, 360 - gap), 25)

    def test_tokens_in_css(self):
        for key in ra.LIGHT:
            self.assertIn(f"--{key}:{ra.LIGHT[key]}", ra.CSS)
            self.assertIn(f"--{key}:{ra.DARK[key]}", ra.CSS)
        self.assertIn("prefers-color-scheme:dark", ra.CSS)
        self.assertIn("prefers-reduced-motion:reduce", ra.CSS)

    def test_fonts_scale(self):
        # A−/A+ меняют размер шрифта страницы: размеры текста — только в rem/em/%
        self.assertIsNone(re.search(r"font(-size)?:[^;{}]*\dpx", ra.CSS))
        self.assertEqual(ra.FONT_STEPS[0], 87)
        self.assertEqual(ra.FONT_STEPS[-1], 150)
        self.assertIn(str(list(ra.FONT_STEPS)).replace(" ", ""), ra.PREFS_JS)

    def test_local_storage_only_in_try(self):
        for name in ("JS", "PREFS_JS", "PREFS_HEAD_JS", "SETUP_JS", "ASK_JS", "TRAY_JS"):
            code = getattr(ra, name)
            for m in re.finditer(r"localStorage", code):
                with self.subTest(asset=name, at=m.start()):
                    self.assertRegex(code[max(0, m.start() - 12):m.start()], r"try\{(return )?$")

    def test_controls_on_every_page(self):
        pages = {"первая страница": report.empty_page(),
                 "/monitor": monitor_page.render({"events": [], "paused": False, "problem": None, "source": "router",
                                                  "last_poll": None, "return_days": 14}, "t")}
        for name, html in pages.items():
            with self.subTest(page=name):
                for mode in ("light", "auto", "dark"):
                    self.assertIn(f'data-theme-set="{mode}"', html)
                self.assertIn('data-font="-1"', html)
                self.assertIn('data-font="1"', html)
                self.assertIn('id="i-auto"', html)
                # тема — до первой отрисовки, в <head>
                self.assertLess(html.index(ra.PREFS_HEAD_JS), html.index("</head>"))
                self.assertIn(ra.PREFS_JS, html)


if __name__ == "__main__":
    unittest.main()
