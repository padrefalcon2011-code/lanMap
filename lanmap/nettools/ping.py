"""ping: время ответа, потери, разброс. Пакеты — только через probe, раз в секунду (сторож Р1)."""
from __future__ import annotations

from lanmap import nettools, probe
from lanmap.nettools._common import median, resolve_or_bad

TIMEOUT_MS = 1000
SLOW_MS = 150          # медиана выше — «медленно»
LOSS_BAD = 20.0        # потерь больше — плохо, а не просто «есть потери»


def _stats(rows: list[dict]) -> dict:
    rtts = [r["rtt_ms"] for r in rows if r["status"] == "ok" and r["rtt_ms"] is not None]
    sent = len(rows)
    received = sum(1 for r in rows if r["status"] == "ok")
    lost = sent - received
    jitter = None
    if len(rtts) > 1:
        jitter = round(sum(abs(b - a) for a, b in zip(rtts, rtts[1:])) / (len(rtts) - 1), 1)
    return {"sent": sent, "received": received, "lost": lost,
            "loss_pct": round(100.0 * lost / sent, 1) if sent else 0.0,
            "min": min(rtts) if rtts else None, "median": median(rtts),
            "avg": round(sum(rtts) / len(rtts), 1) if rtts else None, "max": max(rtts) if rtts else None,
            "jitter": jitter}


def _judge(st: dict, rows: list[dict], size: int, df: bool) -> tuple[str, str]:
    if not st["sent"]:
        return "warn", "остановлено до первого пакета"
    if df and any(r["status"] == "too_big" for r in rows):
        return "warn", (f"пакет {size + 28} байт с «не фрагментировать» не проходит — "
                        f"уменьши размер (см. tool mtu)")
    if not st["received"]:
        gone = [r["from"] for r in rows if r["status"] == "unreachable" and r["from"]]
        if gone:
            return "bad", f"{gone[0]} сообщает: пути до узла нет"
        return "bad", "узел не отвечает: выключен или не отвечает на ping"
    med = st["median"]
    med_s = f"{med:g} мс"
    if st["lost"]:
        text = f"узел отвечает, но теряется {st['loss_pct']:g} % пакетов ({st['lost']} из {st['sent']}), {med_s}"
        return ("bad" if st["loss_pct"] > LOSS_BAD else "warn"), text
    if med > SLOW_MS:
        return "warn", f"узел отвечает, но медленно: {med_s}, потерь нет"
    return "ok", f"узел отвечает, {med_s}, потерь нет"


def run(target: str, opts: dict, ctx) -> dict:
    count = nettools.option(opts, "count", 1, 600, 10)
    seconds = nettools.option(opts, "seconds", 1, 600, None)
    size = nettools.option(opts, "size", 0, 1472, 32)
    df = nettools.flag(opts, "df")
    ip, name, bad = resolve_or_bad("ping", target, ctx)
    if bad:
        return bad
    end = ctx.clock() + seconds if seconds else None
    total = seconds if seconds else count
    rows: list[dict] = []
    while True:
        if end is None and len(rows) >= count:
            break
        if end is not None and ctx.clock() >= end:
            break
        if not ctx.turn(ip):
            break
        if end is not None and ctx.clock() >= end:
            break
        r = probe.echo(ip, "tool", TIMEOUT_MS, size=size, df=df, guard=ctx.guard)
        n = len(rows) + 1
        rows.append({"n": n, "status": r["status"], "rtt_ms": r.get("rtt_ms"), "from": r.get("from")})
        if r["status"] == "ok":
            line = f"{n}: ответ от {ip}, {r['rtt_ms']} мс"
        elif r["status"] == "too_big":
            line = f"{n}: пакет не проходит без дробления"
        elif r["status"] == "unreachable":
            line = f"{n}: {r.get('from') or 'узел'} сообщает: пути нет"
        else:
            line = f"{n}: нет ответа"
        done = int(ctx.clock() - (end - seconds)) if end is not None else n
        ctx.progress(line=line, done=min(done, total), total=total)
    st = _stats(rows)
    level, verdict = _judge(st, rows, size, df)
    summary = {"ip": ip, "name": name, **st, "size": size, "df": df}
    return nettools.result("ping", target, level, verdict, summary=summary, rows=rows,
                           raw={"timeout_ms": TIMEOUT_MS}, ctx=ctx)


def text(res: dict) -> list[str]:
    s = res["summary"]
    if s.get("sent") is None:
        return []
    who = s["ip"] + (f" ({s['name']})" if s.get("name") else "")
    lines = [f"  узел: {who}, пакет {s['size']} байт" + (", без дробления" if s.get("df") else "")]
    lines.append(f"  отправлено {s['sent']}, получено {s['received']}, потеряно {s['lost']} ({s['loss_pct']:g} %)")
    if s["received"]:
        lines.append(f"  время ответа: мин {s['min']:g}, медиана {s['median']:g}, среднее {s['avg']:g}, "
                     f"макс {s['max']:g} мс")
        if s.get("jitter") is not None:
            lines.append(f"  разброс (джиттер): {s['jitter']:g} мс")
    lost = [str(r["n"]) for r in res["rows"] if r["status"] != "ok"]
    if lost:
        shown = ", ".join(lost[:20]) + (" …" if len(lost) > 20 else "")
        lines.append(f"  без ответа: пакеты {shown}")
    return lines
