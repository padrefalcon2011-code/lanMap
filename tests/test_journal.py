"""Журнал присмотра и почасовые итоги (lanmap/journal.py, правило Р3)."""
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from lanmap import journal
from lanmap.journal import Journal, availability


def ts(*args) -> float:
    return datetime(*args).timestamp()


class JournalBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = [ts(2026, 3, 10, 12)]
        self.j = Journal(self.root, clock=lambda: self.now[0])

    def stats_rows(self, name):
        path = self.root / "stats" / name
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class EventTests(JournalBase):
    def test_roundtrip_all_keys(self):
        at = ts(2026, 3, 10, 11)
        ev = self.j.write("vpn", "work", "down", state="down", prev="up", cause="нет ответа", text="Упал «Работа»",
                          fields={"alarm": True, "lasted": 12.5}, at=at)
        self.assertEqual(tuple(ev), journal.EVENT_KEYS)
        got = self.j.read(at - 10, at + 10)
        self.assertEqual(got, [ev])
        self.assertEqual(got[0]["fields"], {"alarm": True, "lasted": 12.5})
        self.assertEqual(got[0]["text"], "Упал «Работа»")
        self.assertTrue((self.root / "journal" / "2026-03.jsonl").is_file())

    def test_defaults_use_clock_and_empty_fields(self):
        ev = self.j.write("net", None, "up")
        self.assertEqual(ev["at"], self.now[0])
        self.assertEqual(ev["fields"], {})
        self.assertIsNone(ev["subject"])

    def test_ids_unique_even_at_same_instant(self):
        at = ts(2026, 3, 10, 11)
        ids = {self.j.write("net", "a", "up", at=at)["id"] for _ in range(50)}
        self.assertEqual(len(ids), 50)

    def test_month_boundary(self):
        a = self.j.write("net", "a", "down", at=ts(2026, 2, 28, 23, 59))
        b = self.j.write("net", "a", "up", at=ts(2026, 3, 1, 0, 1))
        c = self.j.write("net", "a", "down", at=ts(2025, 12, 31, 23, 0))
        self.assertTrue((self.root / "journal" / "2026-02.jsonl").is_file())
        self.assertTrue((self.root / "journal" / "2026-03.jsonl").is_file())
        got = self.j.read(ts(2026, 2, 1), ts(2026, 3, 5))
        self.assertEqual([e["id"] for e in got], [a["id"], b["id"]])
        # через год: январь, декабрь прошлого года
        got = self.j.read(ts(2025, 12, 1), ts(2026, 3, 5))
        self.assertEqual([e["id"] for e in got], [c["id"], a["id"], b["id"]])

    def test_default_window_is_31_days(self):
        old = self.j.write("net", "a", "x", at=self.now[0] - 40 * 86400)
        fresh = self.j.write("net", "a", "x", at=self.now[0] - 5 * 86400)
        self.assertEqual([e["id"] for e in self.j.read()], [fresh["id"]])
        self.assertNotIn(old["id"], [e["id"] for e in self.j.read()])

    def test_filters_and_limit(self):
        base = ts(2026, 3, 10, 1)
        for i in range(6):
            self.j.write("vpn" if i % 2 else "net", "s1" if i < 4 else "s2", "k", text=str(i), at=base + i)
        lo, hi = base - 1, base + 100
        self.assertEqual([e["text"] for e in self.j.read(lo, hi, job="vpn")], ["1", "3", "5"])
        self.assertEqual([e["text"] for e in self.j.read(lo, hi, subject="s2")], ["4", "5"])
        self.assertEqual([e["text"] for e in self.j.read(lo, hi, job="vpn", subject="s1")], ["1", "3"])
        self.assertEqual([e["text"] for e in self.j.read(lo, hi, limit=2)], ["4", "5"])   # последние N, старые первыми
        self.assertEqual(len(self.j.read(lo, hi)), 6)

    def test_sorted_by_time(self):
        base = ts(2026, 3, 10, 1)
        self.j.write("net", "a", "k", text="late", at=base + 50)
        self.j.write("net", "a", "k", text="early", at=base + 5)
        self.assertEqual([e["text"] for e in self.j.read(base, base + 100)], ["early", "late"])

    def test_broken_lines_skipped(self):
        base = ts(2026, 3, 10, 1)
        self.j.write("net", "a", "k", text="one", at=base)
        path = self.root / "journal" / "2026-03.jsonl"
        with open(path, "a", encoding="utf-8") as f:
            f.write("мусор посреди\n")
            f.write("[1, 2, 3]\n")                      # валидный JSON, но не событие
            f.write('{"at": "вчера", "job": "net"}\n')   # время не число
            f.write("\n")
        self.j.write("net", "a", "k", text="two", at=base + 1)
        with open(path, "a", encoding="utf-8") as f:
            f.write('{"id":"abc","at":' + str(base + 2) + ',"job":"net","su')   # питание пропало на середине
        got = self.j.read(base - 1, base + 100)
        self.assertEqual([e["text"] for e in got], ["one", "two"])

    def test_write_after_torn_last_line_is_not_lost(self):
        """Сбой питания оборвал последнюю строку без перевода строки: следующее событие не должно пропасть."""
        base = ts(2026, 3, 10, 1)
        self.j.write("net", "a", "k", text="before", at=base)
        path = self.root / "journal" / "2026-03.jsonl"
        with open(path, "a", encoding="utf-8") as f:
            f.write('{"id":"abc","at":' + str(base + 2) + ',"job":"net","su')
        self.j.write("net", "a", "k", text="after restart", at=base + 5)
        got = self.j.read(base - 1, base + 100)
        self.assertEqual([e["text"] for e in got], ["before", "after restart"])

    def test_missing_files_give_empty(self):
        self.assertEqual(self.j.read(), [])
        self.assertEqual(self.j.stats("net", 0), [])

    def test_job_name_validation(self):
        for bad in ("Bad-Name", "", "x" * 40, "1abc", "a b", None):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    self.j.write(bad, "s", "k")
                with self.assertRaises(ValueError):
                    self.j.sample(bad, "s", "ok")
        self.j.write("x" * 32, "s", "k")   # ровно 32 символа можно
        self.j.write("a_1", "s", "k")

    def test_find(self):
        ev = self.j.write("net", "a", "down", at=self.now[0] - 3600)
        self.j.write("net", "a", "up", at=self.now[0] - 60)
        self.assertEqual(self.j.find(ev["id"]), ev)
        self.assertIsNone(self.j.find("deadbeefdeadbeef"))
        for bad in ("", "xyz", "../../etc", "ABCDEF123456", "12", None, 123, "a" * 30):
            with self.subTest(bad):
                self.assertIsNone(self.j.find(bad))


class StatsTests(JournalBase):
    def test_hour_change_flushes_one_line(self):
        t = ts(2026, 3, 10, 12, 5)
        self.j.sample("vpn", "work", "ok", 10, at=t)
        self.j.sample("vpn", "work", "ok", 30, at=t + 60)
        self.j.sample("vpn", "work", "degraded", 20, at=t + 120)   # degraded считается ok
        self.j.sample("vpn", "work", "fail", at=t + 180)
        self.j.sample("vpn", "work", "unknown", at=t + 240)
        self.j.sample("vpn", "work", "idle", at=t + 250)           # в итоги не входят
        self.j.sample("vpn", "work", "off", at=t + 260)
        self.assertFalse((self.root / "stats").exists())            # час ещё копится
        self.j.sample("vpn", "work", "ok", 5, at=ts(2026, 3, 10, 13, 1))
        rows = self.stats_rows("vpn-2026-03.jsonl")
        self.assertEqual(rows, [{"hour": "2026-03-10T12", "subject": "work", "ok": 3, "fail": 1, "unknown": 1,
                                 "rtt_med": 20.0}])

    def test_rtt_none_without_samples_and_ignored_for_fail(self):
        t = ts(2026, 3, 10, 12)
        self.j.sample("net", "a", "fail", 999, at=t)
        self.j.sample("net", "a", "ok", None, at=t + 1)
        self.j.flush()
        self.assertEqual(self.stats_rows("net-2026-03.jsonl")[0]["rtt_med"], None)

    def test_subjects_and_jobs_separate(self):
        t = ts(2026, 3, 10, 12)
        self.j.sample("net", "a", "ok", at=t)
        self.j.sample("net", "b", "fail", at=t)
        self.j.sample("vpn", "a", "unknown", at=t)
        self.j.flush()
        self.assertEqual([r["subject"] for r in self.stats_rows("net-2026-03.jsonl")], ["a", "b"])
        self.assertEqual(self.stats_rows("vpn-2026-03.jsonl")[0]["unknown"], 1)

    def test_flush_writes_and_clears(self):
        self.j.sample("net", "a", "ok", at=ts(2026, 3, 10, 12))
        self.j.flush()
        self.j.flush()
        self.assertEqual(len(self.stats_rows("net-2026-03.jsonl")), 1)
        self.assertEqual(self.j.buckets, {})

    def test_stats_includes_current_hour_in_memory(self):
        self.j.sample("net", "a", "ok", 10, at=ts(2026, 3, 10, 11))
        self.j.sample("net", "a", "fail", at=ts(2026, 3, 10, 12, 10))   # час сменился: 11 записан, 12 копится
        self.now[0] = ts(2026, 3, 10, 12, 30)
        rows = self.j.stats("net", ts(2026, 3, 10, 10))
        self.assertEqual([(r["hour"], r["ok"], r["fail"]) for r in rows],
                         [("2026-03-10T11", 1, 0), ("2026-03-10T12", 0, 1)])
        self.assertTrue((self.root / "stats" / "net-2026-03.jsonl").is_file())
        self.assertEqual(len(self.stats_rows("net-2026-03.jsonl")), 1)   # в файле только законченный час

    def test_stats_window_and_subject_filter(self):
        for h in (8, 9, 10):
            self.j.sample("net", "a", "ok", at=ts(2026, 3, 10, h))
            self.j.sample("net", "b", "fail", at=ts(2026, 3, 10, h))
        self.j.flush()
        rows = self.j.stats("net", ts(2026, 3, 10, 9), ts(2026, 3, 10, 10, 30))
        self.assertEqual(sorted({r["hour"] for r in rows}), ["2026-03-10T09", "2026-03-10T10"])
        rows = self.j.stats("net", ts(2026, 3, 10, 8), ts(2026, 3, 10, 11), subject="b")
        self.assertEqual({(r["subject"], r["fail"]) for r in rows}, {("b", 1)})
        self.assertEqual(len(rows), 3)

    def test_stats_across_months(self):
        self.j.sample("net", "a", "ok", at=ts(2026, 2, 28, 23))
        self.j.sample("net", "a", "ok", at=ts(2026, 3, 1, 1))
        self.j.flush()
        rows = self.j.stats("net", ts(2026, 2, 28), ts(2026, 3, 2))
        self.assertEqual([r["hour"] for r in rows], ["2026-02-28T23", "2026-03-01T01"])

    def test_two_partial_lines_same_hour_summed(self):
        """Перезапуск посреди часа: в файле две строки одного часа, итог их складывает."""
        folder = self.root / "stats"
        folder.mkdir()
        lines = [{"hour": "2026-03-10T12", "subject": "a", "ok": 3, "fail": 1, "unknown": 0, "rtt_med": 12.0},
                 {"hour": "2026-03-10T12", "subject": "a", "ok": 5, "fail": 0, "unknown": 2, "rtt_med": 8.0},
                 {"hour": "2026-03-10T12", "subject": "b", "ok": 1, "fail": 1, "unknown": 0, "rtt_med": None}]
        (folder / "net-2026-03.jsonl").write_text("\n".join(json.dumps(r) for r in lines) + "\nпорча\n",
                                                  encoding="utf-8")
        rows = self.j.stats("net", ts(2026, 3, 10, 12), ts(2026, 3, 10, 12, 59))
        a = next(r for r in rows if r["subject"] == "a")
        self.assertEqual((a["ok"], a["fail"], a["unknown"]), (8, 1, 2))
        self.assertEqual(a["rtt_med"], 8.0)      # медиана — у части, где проверок больше
        self.assertNotIn("_n", a)
        self.assertEqual(len(rows), 2)

    def test_file_plus_memory_same_hour_summed(self):
        t = ts(2026, 3, 10, 12)
        self.j.sample("net", "a", "ok", at=t)
        self.j.flush()                                # перезапуск посреди часа
        self.j.sample("net", "a", "fail", at=t + 600)
        self.now[0] = t + 1200
        rows = self.j.stats("net", t - 10)
        self.assertEqual([(r["ok"], r["fail"]) for r in rows], [(1, 1)])

    def test_availability(self):
        rows = [{"ok": 9, "fail": 1, "unknown": 4}, {"ok": 10, "fail": 0, "unknown": 0}]
        self.assertEqual(availability(rows), {"ratio": 19 / 20, "ok": 19, "fail": 1, "unknown": 4})
        self.assertIsNone(availability([{"ok": 0, "fail": 0, "unknown": 5}])["ratio"])
        self.assertEqual(availability([]), {"ratio": None, "ok": 0, "fail": 0, "unknown": 0})
        self.assertEqual(availability([{}])["ratio"], None)


class PruneTests(JournalBase):
    def touch(self, rel):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n", encoding="utf-8")
        return path

    def test_prune_keeps_13_months(self):
        old = [self.touch("journal/2025-02.jsonl"), self.touch("stats/vpn-2025-02.jsonl"),
               self.touch("journal/2019-12.jsonl"), self.touch("stats/net_2-2024-06.jsonl")]
        keep = [self.touch("journal/2025-03.jsonl"), self.touch("stats/vpn-2025-03.jsonl"),
                self.touch("journal/2026-03.jsonl"), self.touch("stats/net-2026-04.jsonl"),
                self.touch("journal/notes.txt"), self.touch("stats/readme.md"),
                self.touch("journal/2019-01.json"), self.touch("stats/Bad-Name-2019-01.jsonl"),
                self.touch("other/2019-01.jsonl")]
        removed = self.j.prune(13, now=ts(2026, 3, 15))
        self.assertEqual(sorted(removed), sorted(p.name for p in old))
        for p in old:
            self.assertFalse(p.exists(), p)
        for p in keep:
            self.assertTrue(p.exists(), p)

    def test_prune_across_year_boundary_and_default(self):
        self.touch("journal/2024-12.jsonl")
        self.touch("journal/2025-01.jsonl")
        # январь 2026, хранить 13: самый старый — 2025-01
        self.assertEqual(self.j.prune(13, now=ts(2026, 1, 20)), ["2024-12.jsonl"])
        self.assertTrue((self.root / "journal" / "2025-01.jsonl").exists())
        self.now[0] = ts(2026, 2, 3)
        self.assertEqual(self.j.prune(), ["2025-01.jsonl"])   # по умолчанию KEEP_MONTHS и часы журнала

    def test_prune_without_dirs(self):
        self.assertEqual(self.j.prune(), [])


if __name__ == "__main__":
    unittest.main()
