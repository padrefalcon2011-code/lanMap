"""mtu: самый большой пакет, который проходит до узла без дробления (двоичный поиск, ICMP с флагом DF)."""
from __future__ import annotations

from lanmap import nettools, probe
from lanmap.nettools._common import resolve_or_bad

TIMEOUT_MS = 1000
HEADERS = 28            # 20 байт IP + 8 байт ICMP
MIN_DATA = 548          # 576 байт — минимум, который обязан проходить везде
MAX_DATA = 1472         # 1500 байт — обычный Ethernet


class _Halt(Exception):
    pass


def run(target: str, opts: dict, ctx) -> dict:
    ip, name, bad = resolve_or_bad("mtu", target, ctx)
    if bad:
        return bad
    log: list[dict] = []

    def send(size: int, df: bool) -> str:
        if not ctx.turn(ip):
            raise _Halt()
        r = probe.echo(ip, "tool", TIMEOUT_MS, size=size, df=df, guard=ctx.guard)
        log.append({"size": size + HEADERS, "df": df, "status": r["status"]})
        return r["status"]

    def passes(size: int) -> bool:
        st = send(size, True)
        if st == "timeout":
            st = send(size, True)     # одиночная потеря не должна занижать MTU
        ok = st == "ok"
        ctx.progress(line=f"{size + HEADERS} байт: {'проходит' if ok else 'не проходит'}", done=len(log),
                     total=14)
        return ok

    lo = None          # наибольший проходящий размер данных
    hi = None          # наименьший не проходящий
    try:
        alive = send(32, False) == "ok" or send(32, False) == "ok"
        if not alive:
            summary = {"ip": ip, "name": name, "mtu": None, "probes": len(log)}
            return nettools.result("mtu", target, "bad", "узел не отвечает на ping — MTU так не измерить",
                                   summary=summary, raw=log, ctx=ctx)
        if passes(MAX_DATA):
            lo = MAX_DATA
        else:
            hi = MAX_DATA
            if not passes(MIN_DATA):
                summary = {"ip": ip, "name": name, "mtu": None, "probes": len(log)}
                return nettools.result(
                    "mtu", target, "bad",
                    f"даже пакет {MIN_DATA + HEADERS} байт без дробления не проходит: путь до узла нестабилен "
                    f"или фильтрует ICMP", summary=summary, raw=log, ctx=ctx)
            lo = MIN_DATA
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if passes(mid):
                    lo = mid
                else:
                    hi = mid
    except _Halt:
        pass
    mtu = lo + HEADERS if lo is not None else None
    summary = {"ip": ip, "name": name, "mtu": mtu, "probes": len(log)}
    if ctx.stopped or mtu is None or (hi is not None and hi - lo > 1):
        summary["exact"] = False
        verdict = (f"остановлено: пакеты до {mtu} байт проходят, точное значение не найдено" if mtu
                   else "остановлено до результата")
        return nettools.result("mtu", target, "warn", verdict, summary=summary, raw=log, ctx=ctx)
    summary["exact"] = True
    if mtu >= 1500:
        level, verdict = "ok", "MTU 1500: пакеты полного размера проходят без дробления"
    else:
        level = "warn"
        verdict = (f"MTU {mtu} — меньше обычного 1500. Так бывает за VPN или PPPoE (1492). "
                   f"Если через VPN сайты открываются не до конца — поставь MTU туннеля не больше {mtu}")
    return nettools.result("mtu", target, level, verdict, summary=summary, raw=log, ctx=ctx)


def text(res: dict) -> list[str]:
    s = res["summary"]
    if s.get("probes") is None:
        return []
    who = s["ip"] + (f" ({s['name']})" if s.get("name") else "")
    return [f"  узел: {who}, проб: {s['probes']}"]
