"""B1: словарь «подробно / просто» и подсказки на терминах."""
import re
import unittest

from lanmap import glossary
from lanmap.report_assets import CSS, PREFS_HEAD_JS, PREFS_JS, prefs_html


class GlossaryTest(unittest.TestCase):
    def test_words_from_plan(self):
        self.assertEqual(glossary.word("scan"), "Срез")
        self.assertEqual(glossary.word("scan", simple=True), "Проверить сеть")
        self.assertEqual([glossary.word(f"p{i}", True) for i in (1, 2, 3)], ["срочно", "важно", "желательно"])
        self.assertEqual(glossary.word("finding", True), "проблема")

    def test_pair_markup(self):
        html = glossary.g("scan")
        self.assertEqual(html, '<span class="glw"><span class="gd">Срез</span><span class="gs">Проверить сеть</span></span>')

    def test_plural_forms(self):
        self.assertIn("1 находка безопасности", glossary.gn(1, "finding_sec"))
        self.assertIn("3 проблемы", glossary.gn(3, "finding_sec"))
        self.assertIn("11 проблем", glossary.gn(11, "finding_sec"))
        self.assertIn("21 проблема", glossary.gn(21, "finding_sec"))

    def test_every_plan_term_has_hint(self):
        for name in ("ONVIF", "SMB", "UPnP", "NAT", "DHCP", "MAC", "VPN", "CGNAT"):
            self.assertTrue(glossary.TERMS.get(name), name)

    def test_terms_wraps_whole_words_only(self):
        out = glossary.terms("SMB1 и UPnP-проброс, CGNAT, не SMBX и не IPv4 <b>")
        self.assertIn('title="' + glossary.TERMS["SMB1"], out)
        self.assertIn(">UPnP</abbr>-проброс", out)
        self.assertIn(">CGNAT</abbr>", out)
        self.assertNotIn(">NAT</abbr>", out)       # NAT внутри CGNAT — не отдельный термин
        self.assertIn("SMBX", out)
        self.assertNotIn(">SMB</abbr>X", out)
        self.assertIn("&lt;b&gt;", out)           # текст экранируется

    def test_toggle_and_css(self):
        self.assertIn("data-mode-set=\"simple\"", prefs_html(mode=True))
        self.assertNotIn("data-mode-set", prefs_html())
        self.assertIn("lanmap.", PREFS_HEAD_JS)
        self.assertIn("'mode'", PREFS_HEAD_JS)
        self.assertIn("put('mode'", PREFS_JS)
        self.assertIn("html[data-mode=simple] .tech", CSS)
        self.assertIn(".glw>.gs{display:none}", CSS)


class ReportModeTest(unittest.TestCase):
    def test_report_marks_tech_and_words(self):
        from lanmap.report import render
        try:
            from test_core import mdev, model
        except ImportError:
            from tests.test_core import mdev, model
        d = mdev("00:00:5E:00:53:01", ["192.0.2.11"], ports=[80])
        d["identity"] = {"type": "camera", "type_label": "Камера", "group": "Камеры", "vendor": "Test", "model": "X1",
                         "firmware": "1.0", "os": None, "name": None, "confidence": 3, "chosen": {}, "rules": [],
                         "conflicts": [], "notes": []}
        d.update(is_local=False, is_gateway=False, duplicate_mac=False, evidence=[], registry=None, router=None,
                 actions=[], subtitle="Камера")
        m = model([d])
        m["meta"]["interface"] = {"network": "192.0.2.0/24"}
        html = render(m)
        self.assertIn('data-mode-set="simple"', html)
        self.assertIn(glossary.g("scan"), html)
        self.assertIn(glossary.g("about"), html)
        self.assertIn('class="pc port ', html)          # порты прячутся в простом режиме
        self.assertIn('class="ports tech"', html)
        self.assertIn('<span class="tech">Сеть ', html)  # адрес сети в шапке
        self.assertIn('<abbr class="term" title="' + glossary.TERMS["MAC"], html)


if __name__ == "__main__":
    unittest.main()
