"""Диспетчер уведомлений (Р4) и страница /monitor с событиями нового журнала."""
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import HTTPCookieProcessor, build_opener

from lanmap import monitor, monitor_page, notify, server
from lanmap.journal import Journal

MAC = "00:00:5E:00:53:02"
OTHER = "00:00:5E:00:53:03"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def presence(kind="new", mac=MAC, id=1, at=100.0):
    return {"id": id, "kind": kind, "at": at, "mac": mac, "name": "Принтер", "ip": "192.0.2.2",
            "network": "192.0.2.0/24", "segment": "", "source": "router", "seen": None}


def journal(kind="down", job="internet", subject="внешний", id="18f00aabbcc", alarm=True, text=None, at=200.0, **extra):
    return {"id": id, "at": at, "job": job, "subject": subject, "kind": kind, "state": extra.get("state"),
            "prev": extra.get("prev"), "cause": extra.get("cause"), "text": text,
            "fields": {"alarm": alarm, "lasted": extra.get("lasted")}}


class DispatcherTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.sent = []
        self.dispatcher = notify.Dispatcher(self.sent.append, self.clock)

    def test_one_per_subject_per_ten_minutes(self):
        self.dispatcher.submit([journal()])
        self.clock.now += 599
        self.dispatcher.submit([journal(id="18f00aabbcd")])
        self.assertEqual(len(self.sent), 1)
        self.dispatcher.submit([journal(job="vpn1", subject="a", id="18f00aabbce")])
        self.assertEqual(len(self.sent), 2)
        self.clock.now += 2
        self.dispatcher.submit([journal(id="18f00aabbcf")])
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.sent[0], [{"id": "18f00aabbcc", "title": "Не работает"}])

    def test_presence_keyed_by_mac(self):
        self.dispatcher.submit([presence()])
        self.dispatcher.submit([presence("return", id=2)])
        self.dispatcher.submit([presence(mac=OTHER, id=3)])
        self.assertEqual([s[0]["id"] for s in self.sent], [1, 3])
        self.assertEqual(self.sent[0][0]["title"], "Новое устройство")

    def test_many_events_one_summary(self):
        self.dispatcher.submit([presence(), presence(mac=OTHER, id=2), journal()])
        self.assertEqual(self.sent, [[{"id": None, "title": "События в сети · 3"}]])

    def test_suppressed_events_do_not_count_in_summary(self):
        self.dispatcher.submit([presence()])
        self.dispatcher.submit([presence(id=2), presence(mac=OTHER, id=3)])
        self.assertEqual(self.sent[1], [{"id": 3, "title": "Новое устройство"}])

    def test_categories_switch_separately(self):
        self.dispatcher.settings = {"vpn": False, "devices": False}
        self.dispatcher.submit([presence(), journal(job="vpn_home", subject="x")])
        self.assertEqual(self.sent, [])
        self.dispatcher.submit([journal()])
        self.assertEqual(len(self.sent), 1)
        self.dispatcher.configure({"internet": False})
        self.dispatcher.submit([journal(subject="другой")])
        self.assertEqual(len(self.sent), 1)

    def test_unknown_job_defaults_on(self):
        self.dispatcher.submit([journal(job="newjob", subject="s")])
        self.assertEqual(len(self.sent), 1)

    def test_hidden_kinds(self):
        self.dispatcher.submit([journal(alarm=False), journal(kind="warmup", job="monitor", subject=None),
                                presence("gap", mac=None)])
        self.assertEqual(self.sent, [])

    def test_titles_short_and_without_addresses(self):
        long = notify.title_of(journal(text="я" * 200))
        self.assertEqual(len(long), 63)
        self.assertEqual(notify.title_of(journal(kind="unstable")), "Работает нестабильно")
        self.assertEqual(notify.title_of(journal(kind="degraded")), "Работает с перебоями")
        self.assertEqual(notify.title_of(journal(kind="up")), "Снова работает")
        self.assertEqual(notify.title_of(journal(kind="strange")), notify.GENERIC)
        title = notify.title_of(presence())
        self.assertNotIn("192.0.2", title)
        self.assertNotIn(MAC, title)


class PageTest(unittest.TestCase):
    def state(self, events):
        return {**monitor._initial(), "events": events, "problem": None, "source": None}

    def test_merge_and_order(self):
        old = [presence(id=1, at=100.0), presence("return", id=2, at=300.0)]
        new = [journal(id="18f00aa001", at=200.0, text="Интернет пропал")]
        page = monitor_page.render(self.state(old), "t", None, new)
        self.assertLess(page.index('id="event-2"'), page.index('id="event-18f00aa001"'))
        self.assertLess(page.index('id="event-18f00aa001"'), page.index('id="event-1"'))

    def test_journal_card_details_and_escaping(self):
        event = journal(text="<b>Сбой</b>", subject="<x>", state="down", prev="up", cause="нет <ответа>",
                        lasted=7500, id="18f00aa002")
        page = monitor_page.render(self.state([]), "t", "18f00aa002", [event])
        self.assertIn('id="event-18f00aa002" open', page)
        self.assertIn("&lt;b&gt;Сбой&lt;/b&gt;", page)
        self.assertNotIn("<b>Сбой", page)
        self.assertIn("&lt;x&gt;", page)
        self.assertIn("работает → не работает", page)
        self.assertIn("нет &lt;ответа&gt;", page)
        self.assertIn("2 ч 5 мин", page)
        self.assertIn("Интернет", page)

    def test_job_names_and_warmup_line(self):
        self.assertEqual(notify.job_name("vpn_home"), "VPN")
        self.assertEqual(notify.job_name("presence"), "Устройства")
        warm = journal(kind="warmup", job="monitor", subject=None, text="Сон <1>", id="18f00aa003")
        page = monitor_page.render(self.state([]), "t", None, [warm])
        self.assertIn('<p class="gap"><strong>Сон &lt;1&gt;</strong>', page)
        self.assertNotIn("event-18f00aa003", page)

    def test_old_cards_unchanged_and_missing_selection_notice(self):
        page = monitor_page.render(self.state([presence(id=1)]), "t", 1)
        self.assertIn('id="event-1" open', page)
        page = monitor_page.render(self.state([]), "t", "18f00aa099", [])
        self.assertIn("Запись уже вышла из журнала", page)

    def test_server_accepts_hex_event(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            watcher = monitor.Monitor(lambda events: None, poll=lambda: None, path=root / "monitor.json")
            event = watcher.journal.write("internet", "внешний", "down", state="down", prev="up",
                                          fields={"alarm": True, "lasted": 90})
            httpd = server.make_server(0, token="test-notify")
            httpd.state.monitor = watcher
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                url = server.url_for(httpd, "/monitor", event["id"])
                browser = build_opener(HTTPCookieProcessor())
                with browser.open(url, timeout=3) as reply:
                    self.assertTrue(reply.url.endswith("/monitor?e=" + event["id"]))
                    page = reply.read().decode()
                self.assertIn(f'id="event-{event["id"]}" open', page)
                self.assertIn("Не работает", page)
                with browser.open(url.split("?")[0] + "?e=zzzz", timeout=3) as reply:
                    self.assertNotIn("open>", reply.read().decode().split("<h2>")[1])
            finally:
                httpd.shutdown()
                thread.join(3)
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
