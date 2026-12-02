"""«Узнать адрес»: одно и то же имя у DNS этого ПК, роутера и публичного DNS — и сравнение ответов.

Подмена или блокировка DNS видна, когда источники отвечают по-разному. Запросы — только через probe.udp_exchange
(Р1: порт 53, один пакет на адрес и тип, не чаще раза в секунду на адрес). Источники: DNS адаптера с маршрутом по
умолчанию, его шлюз и публичные DNS из настроек (data/tools.json)."""
from __future__ import annotations

import random

from lanmap import nettools, probe
from lanmap.collectors import dnswire
from lanmap.nettools import adapters, pcfmt, settings
from lanmap.util import UserError

QTYPES = {"A": dnswire.TYPE_A, "AAAA": dnswire.TYPE_AAAA, "CNAME": dnswire.TYPE_CNAME, "MX": dnswire.TYPE_MX,
          "TXT": dnswire.TYPE_TXT, "NS": dnswire.TYPE_NS, "SOA": dnswire.TYPE_SOA, "PTR": dnswire.TYPE_PTR}
ALL_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA")
DEFAULT_TYPES = ("A", "AAAA")
TIMEOUT = 2.0
ORDER = ("этот ПК", "роутер", "публичный")
GENITIVE = {"этот ПК": "этого ПК", "роутер": "роутера", "публичный": "публичного"}
NXDOMAIN = 3


# --- ввод --------------------------------------------------------------------------------------

def parse_types(opts: dict | None, is_ip: bool) -> list[str]:
    value = (opts or {}).get("type")
    if value is None:
        return ["PTR"] if is_ip else list(DEFAULT_TYPES)
    if not isinstance(value, str):
        raise UserError("type: одна из " + ", ".join(list(QTYPES) + ["all"]))
    word = value.strip().upper()
    if word == "ALL":
        return ["PTR"] if is_ip else list(ALL_TYPES)
    if word not in QTYPES:
        raise UserError(f"Тип записи {value[:20]!r} не знаю. Есть: " + ", ".join(list(QTYPES) + ["all"]))
    if is_ip and word != "PTR":
        raise UserError("Для IP-адреса есть только запись PTR (имя по адресу)")
    return [word]


def query_name(target: str) -> tuple[str, bool]:
    """Цель → (имя для запроса, это IP?). IP превращается в имя для PTR."""
    ip = pcfmt.parse_ip(target)
    if ip is not None:
        if ip.version != 4:
            raise UserError("Пока только IPv4-адреса")
        return dnswire.ptr_name(str(ip)), True
    name = target.rstrip(".").lower()
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        raise UserError("Имя узла записано неверно") from None
    return name, False


# --- источники ---------------------------------------------------------------------------------

def sources(cfg: dict | None = None, rows: list | None = None) -> list[dict]:
    """[{"ip", "labels": ["этот ПК", "роутер", "публичный"…]}] — совпадающие адреса склеены в один источник."""
    cfg = cfg or settings.load()
    route = adapters.default_route(cfg["public_dns"][0])
    found: dict[str, list[str]] = {}

    def add(ip, label):
        try:
            parsed = probe.parse_target(ip)
        except probe.Denied:
            return                                  # петля, link-local и прочее сторож не пустит — пропускаем
        if parsed.version == 4:
            labels = found.setdefault(str(parsed), [])
            if label not in labels:
                labels.append(label)

    if route:
        if rows is None:
            try:
                rows = adapters.collect()
            except (OSError, AttributeError):
                rows = []
        mine = next((r for r in rows if r["if_index"] == route.get("if_index")), None)
        for ip in (mine or {}).get("dns", []):
            add(ip, "этот ПК")
        if route.get("next_hop"):
            add(route["next_hop"], "роутер")
    for ip in cfg["public_dns"]:
        add(ip, "публичный")
    return [{"ip": ip, "labels": sorted(labels, key=ORDER.index)} for ip, labels in found.items()]


def label_of(src: dict, genitive: bool = False) -> str:
    names = [GENITIVE[x] if genitive else x for x in src["labels"]]
    return " и ".join(names)


# --- запрос ------------------------------------------------------------------------------------

def _value_text(rec: dict) -> str:
    v = rec["value"]
    if isinstance(v, dict) and "pref" in v:
        return f"{v['pref']} {v['host']}"
    if isinstance(v, dict):
        return f"{v['mname']} {v['rname']} серия {v['serial']}"
    return str(v)


def ask(ip: str, name: str, qtype: str, ctx) -> dict:
    """Один запрос к одному DNS → {"ok", "rcode", "answers": [str], "ms"}; ok=False — тишина или отказ сторожа."""
    qid = random.randrange(1, 65536)
    packet = dnswire.build_query(name, QTYPES[qtype], qid=qid, rd=True)

    def mine(data: bytes) -> bool:
        return len(data) >= 12 and int.from_bytes(data[:2], "big") == qid and bool(data[2] & 0x80)

    try:
        if not ctx.turn(ip, 53):
            return {"ok": False, "rcode": None, "answers": [], "ms": None}
        started = ctx.clock()
        data = probe.udp_exchange(ip, 53, packet, "tool", TIMEOUT, guard=ctx.guard, accept=mine)
        ms = round((ctx.clock() - started) * 1000)
    except probe.Denied:
        return {"ok": False, "rcode": None, "answers": [], "ms": None, "denied": True}
    if data is None:
        return {"ok": False, "rcode": None, "answers": [], "ms": None}
    try:
        parsed = dnswire.parse_answer(data)
    except ValueError:
        return {"ok": False, "rcode": None, "answers": [], "ms": None}
    want = QTYPES[qtype]
    answers = [r for r in parsed["answers"] if r["type"] == want]
    return {"ok": True, "rcode": parsed["rcode"], "answers": [_value_text(r) for r in answers],
            "addrs": [r["value"] for r in answers if r["type"] in (dnswire.TYPE_A, dnswire.TYPE_AAAA)],
            "ms": ms}


def system_lookup(name: str, is_ip: bool, timeout: float = 3.0) -> dict:
    """Как имя видит сама Windows (системный резолвер, как у браузера): {"ok", "answers"}.
    Нужен, когда прямые запросы к DNS-серверам молчат: их часто режут антивирус, файрвол или провайдер,
    а служба DNS Windows при этом работает."""
    try:
        if is_ip:
            back = ".".join(reversed(name[:-len(".in-addr.arpa")].split(".")))
            got = probe.reverse(back, timeout)
            return {"ok": got is not None, "answers": [got] if got else []}
        return {"ok": True, "answers": probe.resolve(name, timeout)}
    except UserError:
        return {"ok": False, "answers": []}


# --- сравнение ---------------------------------------------------------------------------------

def rcode_text(rcode) -> str:
    if rcode is None:
        return "нет ответа"
    return dnswire.RCODES.get(rcode, f"код {rcode}")


def judge(per_source: list[dict], address_mode: bool) -> tuple[str, str, dict]:
    """per_source — [{"src", "ok", "rcode", "values": set, "answered": bool}] по главному типу.
    → (уровень, вывод, {"agree": bool})."""
    replied = [s for s in per_source if s["ok"]]
    if not replied:
        return "bad", "DNS не отвечает ни у кого — проверь интернет и DNS-серверы", {"agree": False}
    with_data = [s for s in replied if s["values"]]
    nx = [s for s in replied if s["rcode"] == NXDOMAIN]
    if address_mode:
        bogus = [s for s in with_data if all(pcfmt.is_service(v) for v in s["values"])]
        good = [s for s in with_data if s not in bogus]
    else:
        bogus, good = [], with_data
    if bogus and good:
        who = bogus[0]["src"]
        return "bad", f"DNS {label_of(who, True)} отдаёт не тот адрес — похоже на подмену или блокировку", {"agree": False}
    if nx and with_data:
        who = nx[0]["src"]
        return "bad", f"DNS {label_of(who, True)} говорит, что имени нет, а другие отвечают — похоже на блокировку", \
            {"agree": False}
    silent = [s for s in per_source if not s["ok"]]
    if silent:
        return "warn", f"DNS {label_of(silent[0]['src'], True)} не отвечает", {"agree": False}
    if not with_data:
        if nx:
            return "warn", "Имя не найдено ни у одного DNS — проверь, нет ли опечатки", {"agree": True}
        return "warn", "Записей такого типа нет", {"agree": True}
    sets = [s["values"] for s in good]
    if bogus:      # все отдают служебные адреса — одинаково, но подозрительно
        return "warn", "Все DNS отдают служебный адрес — имя заблокировано или не настроено", {"agree": True}
    common = set.intersection(*sets)
    if any(not (a & b) for i, a in enumerate(sets) for b in sets[i + 1:]):
        return "warn", "Ответы разные — так бывает у больших сайтов (CDN), но может быть и подмена", {"agree": False}
    shown = pcfmt.short_list(sorted(common or set.union(*sets)))
    if all(a == sets[0] for a in sets):
        return "ok", f"Все источники отвечают одинаково: {shown}", {"agree": True}
    return "ok", f"Все источники отвечают, ответы пересекаются: {shown}", {"agree": True}


# --- инструмент --------------------------------------------------------------------------------

def run(target, opts, ctx) -> dict:
    name, is_ip = query_name(target)
    types = parse_types(opts, is_ip)
    cfg = settings.load()
    srcs = sources(cfg)
    table: dict[tuple[str, str], dict] = {}
    for qtype in types:                       # по кругу: у каждого адреса свой «раз в секунду»
        for src in srcs:
            ctx.progress(line=f"{label_of(src)} ({src['ip']}): {qtype}…")
            table[(src["ip"], qtype)] = ask(src["ip"], name, qtype, ctx)
            if ctx.should_stop():
                break
        if ctx.should_stop():
            break
    rows = []
    for src in srcs:
        for qtype in types:
            r = table.get((src["ip"], qtype))
            if r is None:
                continue
            rows.append({"source": label_of(src), "server": src["ip"], "type": qtype, "rcode": rcode_text(r["rcode"]),
                         "answers": r["answers"], "ms": r["ms"]})
    address_mode = bool({"A", "AAAA"} & set(types))
    main = [t for t in types if t in ("A", "AAAA")] if address_mode else types[:1]
    per_source = []
    for src in srcs:
        got = [table[(src["ip"], t)] for t in main if (src["ip"], t) in table]
        ok = [g for g in got if g["ok"]]
        if address_mode:
            values = {a for g in ok for a in g["addrs"]}
        else:
            values = {a for g in ok for a in g["answers"]}
        rcodes = [g["rcode"] for g in ok]
        rcode = NXDOMAIN if NXDOMAIN in rcodes else (rcodes[0] if rcodes else None)
        per_source.append({"src": src, "ok": bool(ok), "rcode": rcode, "values": values})
    system = None
    if ctx.stopped and not any(s["ok"] for s in per_source):
        level, verdict, extra = "warn", "Остановлено до первого ответа", {"agree": False}
    else:
        level, verdict, extra = judge(per_source, address_mode)
        if not any(s["ok"] for s in per_source) and (address_mode or is_ip):
            system = system_lookup(name, is_ip)
            rows.append({"source": "система Windows", "server": None, "type": "/".join(main),
                         "rcode": "ответ есть" if system["ok"] else "нет ответа", "answers": system["answers"],
                         "ms": None})
            if system["ok"]:
                shown = pcfmt.short_list(system["answers"]) or "записей нет"
                level, verdict = "warn", ("Прямые запросы к DNS-серверам не проходят — их режет антивирус, файрвол "
                                          f"или провайдер. Сама Windows имя разрешает: {shown}")
    summary = {"name": name, "types": types, "sources": len(srcs), "agree": extra["agree"],
               "system": system,
               "servers": {label_of(s): s["ip"] for s in srcs}}
    return nettools.result("dns", target, level, verdict, summary=summary, rows=rows, ctx=ctx)


def text(res: dict) -> list[str]:
    lines = []
    for r in res.get("rows") or []:
        answers = "; ".join(r["answers"]) if r["answers"] else "—"
        ms = f", {r['ms']} мс" if r["ms"] is not None else ""
        server = f" ({r['server']})" if r["server"] else ""
        lines.append(f"  {r['source']}{server} {r['type']}: {r['rcode']}{ms}")
        if r["answers"]:
            lines.append(f"    {answers}")
    return lines
