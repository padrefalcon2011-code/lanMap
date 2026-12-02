"""trace: путь до узла по шагам (растущий TTL) и непрерывный режим с потерями по шагам (как MTR).
Пакеты адресованы только цели, шлёт их probe; сторож пускает раз в секунду."""
from __future__ import annotations

from lanmap import nettools, probe
from lanmap.nettools._common import median, resolve_or_bad

TIMEOUT_MS = 1000
SILENT_STOP = 8        # столько шагов подряд тишины — дальше не идём
LOSS_LIMIT = 5.0       # потерь на шаге больше (в %) — считаем потерями


def _name(ip: str | None, on: bool):
    if not on or not ip:
        return None
    try:
        return probe.reverse(ip, 2.0)
    except Exception:  # noqa: BLE001 — имя шага не критично
        return None


def _loss_pct(h: dict) -> float:
    return round(100.0 * (h["sent"] - len(h["rtts"])) / h["sent"], 1) if h["sent"] else 0.0


def _record(h: dict, r: dict) -> str:
    """Учесть ответ в шаге; → "ok" (дошли), "unreachable", "hop" (ответил промежуточный) или "silent"."""
    h["sent"] += 1
    st = r["status"]
    if st == "ok":
        h["from"] = h["from"] or r.get("from")
        if r.get("rtt_ms") is not None:
            h["rtts"].append(r["rtt_ms"])
        return "ok"
    if st == "ttl_expired":
        h["from"] = h["from"] or r.get("from")
        if r.get("rtt_ms") is not None:
            h["rtts"].append(r["rtt_ms"])
        return "hop"
    if st == "unreachable":
        h["from"] = h["from"] or r.get("from")
        h["unreachable"] = True
        return "unreachable"
    return "silent"


def _new(ttl: int) -> dict:
    return {"hop": ttl, "from": None, "name": None, "sent": 0, "rtts": [], "unreachable": False}


def _line(h: dict, kind: str, r: dict) -> str:
    if kind == "silent":
        return f"шаг {h['hop']}: *"
    if kind == "unreachable":
        return f"шаг {h['hop']}: {r.get('from') or 'узел'} сообщает: пути нет"
    return f"шаг {h['hop']}: {r.get('from')}, {r.get('rtt_ms')} мс"


def run(target: str, opts: dict, ctx) -> dict:
    max_hops = nettools.option(opts, "hops", 1, 30, 30)
    probes = nettools.option(opts, "probes", 1, 3, 1)
    names = nettools.flag(opts, "names")
    continuous = nettools.flag(opts, "continuous")
    seconds = nettools.option(opts, "seconds", 10, 600, 60)
    ip, name, bad = resolve_or_bad("trace", target, ctx)
    if bad:
        return bad
    start = ctx.clock()
    hops: list[dict] = []
    reached = None          # номер шага, на котором ответила цель
    unreach = None          # кто сообщил «пути нет»
    silent_run = 0
    halted = False

    for ttl in range(1, max_hops + 1):
        h = _new(ttl)
        hops.append(h)
        end_kind = None
        for _ in range(probes):
            if not ctx.turn(ip):
                halted = True
                break
            r = probe.echo(ip, "tool", TIMEOUT_MS, ttl=ttl, guard=ctx.guard)
            kind = _record(h, r)
            ctx.progress(line=_line(h, kind, r), done=ttl, total=max_hops)
            if kind in ("ok", "unreachable"):
                end_kind = kind
                unreach = h["from"] if kind == "unreachable" else unreach
                break
        if h["sent"] == 0:
            hops.pop()
        else:
            h["name"] = _name(h["from"], names)
        if halted:
            break
        if end_kind == "ok":
            reached = ttl
            break
        if end_kind == "unreachable":
            break
        silent_run = silent_run + 1 if not h["rtts"] else 0
        if silent_run >= SILENT_STOP:
            break

    rounds = 1
    if continuous and not halted and reached is None and unreach is None:
        answered = [h["hop"] for h in hops if h["rtts"]]
        if answered:
            hops = hops[:min(max(answered) + 1, max_hops)]
    if continuous and not halted and unreach is None and hops:
        end_time = start + seconds
        while not halted and ctx.clock() < end_time:
            for h in hops:
                if ctx.clock() >= end_time:
                    break
                if not ctx.turn(ip):
                    halted = True
                    break
                r = probe.echo(ip, "tool", TIMEOUT_MS, ttl=h["hop"], guard=ctx.guard)
                kind = _record(h, r)
                if kind == "ok" and reached is None:
                    reached = h["hop"]
                if h["name"] is None and h["from"]:
                    h["name"] = _name(h["from"], names)
                ctx.progress(line=f"круг {rounds + 1}, " + _line(h, kind, r), done=h["hop"], total=len(hops))
            else:
                rounds += 1

    if continuous:
        level, verdict = _judge_continuous(hops, reached, unreach)
    else:
        level, verdict = _judge(hops, reached, unreach)
    final_rtt = None
    if reached is not None:
        for h in hops:
            if h["hop"] == reached and h["rtts"]:
                final_rtt = median(h["rtts"])
    summary = {"ip": ip, "name": name, "hops": len(hops), "reached": reached is not None,
               "reached_hop": reached, "unreachable_from": unreach, "rtt_ms": final_rtt,
               "continuous": continuous, "rounds": rounds if continuous else 1}
    rows = [_row(h, continuous) for h in hops]
    return nettools.result("trace", target, level, verdict, summary=summary, rows=rows, ctx=ctx)


def _row(h: dict, continuous: bool) -> dict:
    lost = h["sent"] - len(h["rtts"])
    if not continuous:
        return {"hop": h["hop"], "from": h["from"], "name": h["name"], "rtt_ms": list(h["rtts"]), "lost": lost}
    rt = h["rtts"]
    return {"hop": h["hop"], "from": h["from"], "name": h["name"], "sent": h["sent"], "lost": lost,
            "loss_pct": _loss_pct(h), "last": rt[-1] if rt else None, "best": min(rt) if rt else None,
            "median": median(rt), "worst": max(rt) if rt else None}


def _fmt(v) -> str:
    return f"{v:g}"


def _judge(hops: list[dict], reached, unreach) -> tuple[str, str]:
    if not hops:
        return "warn", "остановлено до первого шага"
    if unreach:
        return "bad", f"узел {unreach} сообщает: пути до цели нет"
    if reached is not None:
        last = next(h for h in hops if h["hop"] == reached)
        ms = f", {_fmt(median(last['rtts']))} мс" if last["rtts"] else ""
        return "ok", f"до узла {_steps(reached)}{ms}"
    answered = [h for h in hops if h["rtts"]]
    if not answered:
        return "bad", "ни один узел на пути не ответил: трассировка недоступна или нет связи"
    k = answered[-1]
    return "warn", f"путь обрывается после шага {k['hop']} ({k['from']}): дальше тишина"


def _steps(n: int) -> str:
    if 11 <= n % 100 <= 14:
        return f"{n} шагов"
    return f"{n} шаг" if n % 10 == 1 else (f"{n} шага" if 2 <= n % 10 <= 4 else f"{n} шагов")


def _judge_continuous(hops: list[dict], reached, unreach) -> tuple[str, str]:
    if not hops or all(h["sent"] == 0 for h in hops):
        return "warn", "остановлено до первого шага"
    if unreach:
        return "bad", f"узел {unreach} сообщает: пути до цели нет"
    last = hops[-1]
    if reached is None or not last["rtts"]:
        answered = [h for h in hops if h["rtts"]]
        if not answered:
            return "bad", "ни один узел на пути не ответил: трассировка недоступна или нет связи"
        k = answered[-1]
        return "warn", f"путь обрывается после шага {k['hop']} ({k['from']}): дальше тишина"
    lossy = [_loss_pct(h) > LOSS_LIMIT for h in hops]
    start = None
    for i in range(len(hops) - 1, -1, -1):
        if not lossy[i]:
            break
        start = hops[i]["hop"]
    ms = f", {_fmt(median(last['rtts']))} мс" if last["rtts"] else ""
    if start is not None:
        return "warn", f"потери начинаются на шаге {start} и идут до цели: {_fmt(_loss_pct(last))} % на последнем шаге"
    if any(lossy):
        return "ok", f"до узла {_steps(last['hop'])}{ms}, до цели потерь нет"
    return "ok", f"до узла {_steps(last['hop'])}{ms}, потерь нет"


def text(res: dict) -> list[str]:
    s = res["summary"]
    if s.get("hops") is None:
        return []
    who = s["ip"] + (f" ({s['name']})" if s.get("name") else "")
    lines = [f"  узел: {who}"]
    rows = res["rows"]
    cont = s.get("continuous")
    if cont:
        lines.append(f"  кругов: {s['rounds']}")
        lines.append("  шаг  адрес             потерь %  послед.  лучш.  медиана  худш.")
    for r in rows:
        who_r = r["from"] or "*"
        if r.get("name"):
            who_r += f" ({r['name']})"
        if cont:
            vals = [("—" if r[k] is None else _fmt(r[k])) for k in ("last", "best", "median", "worst")]
            lines.append(f"  {r['hop']:>3}  {who_r:<16}  {_fmt(r['loss_pct']):>7}  " + "  ".join(f"{v:>6}" for v in vals))
        else:
            ms = ", ".join(_fmt(v) for v in r["rtt_ms"]) + " мс" if r["rtt_ms"] else "*"
            lines.append(f"  {r['hop']:>3}  {who_r:<16}  {ms}")
    silent_mid = [r for r in rows if not r["from"] and r["hop"] != (rows[-1]["hop"] if rows else 0)]
    if silent_mid and s.get("reached"):
        lines.append("  некоторые узлы не отвечают на трассировку — это нормально, цель ответила")
    if cont and res["level"] == "ok" and any(r["loss_pct"] > LOSS_LIMIT for r in rows[:-1]):
        lines.append("  потери только на промежуточном узле, а дальше их нет: узел экономит ответы, это не потери")
    return lines
