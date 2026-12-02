"""«Часы»: насколько время этого ПК расходится с точным. Один SNTP-запрос (UDP 123) через probe.udp_exchange (Р1).

Сервер — адрес из командной строки, иначе из data/tools.json, иначе из настроек службы времени Windows, иначе умолчание."""
from __future__ import annotations

import struct
import time

from lanmap import nettools, probe
from lanmap.nettools import pcfmt, settings
from lanmap.util import UserError

NTP_EPOCH = 2208988800        # секунд от 1900 до 1970
TIMEOUT = 3.0
ATTEMPTS = 2
OK_LIMIT, BAD_LIMIT = 2.0, 60.0


def to_ntp(t: float) -> bytes:
    sec = int(t) + NTP_EPOCH
    frac = int((t - int(t)) * (1 << 32)) & 0xFFFFFFFF
    return struct.pack(">II", sec & 0xFFFFFFFF, frac)


def from_ntp(raw: bytes) -> float:
    sec, frac = struct.unpack(">II", raw)
    return sec - NTP_EPOCH + frac / (1 << 32)


def request(now: float) -> tuple[bytes, bytes]:
    """→ (пакет, наше время отправки в виде NTP-метки). LI=0, версия 4, режим 3 (клиент)."""
    stamp = to_ntp(now)
    return bytes([0x23]) + bytes(39) + stamp, stamp


def parse_reply(data: bytes, stamp: bytes, t4: float) -> dict | None:
    """Ответ сервера → {"offset", "delay", "stratum", "leap"}; чужой или кривой ответ — None."""
    if len(data) < 48 or data[0] & 7 != 4 or data[24:32] != stamp:
        return None
    t1, t2, t3 = from_ntp(stamp), from_ntp(data[32:40]), from_ntp(data[40:48])
    return {"offset": ((t2 - t1) + (t3 - t4)) / 2, "delay": (t4 - t1) - (t3 - t2), "stratum": data[1],
            "leap": data[0] >> 6}


def pick_server(target, cfg: dict | None = None) -> tuple[str, str]:
    """→ (сервер, откуда: target/settings/windows/default)."""
    if target:
        return target, "target"
    cfg = cfg or settings.load()
    return cfg["time_server"], cfg["time_source"]


def run(target, opts, ctx, now=time.time) -> dict:
    server, source = pick_server(target)
    ip, _name = nettools.resolve_v4(server)
    summary = {"server": server, "address": ip, "source": source, "offset_s": None, "delay_ms": None, "stratum": None}
    reply = None
    for _ in range(ATTEMPTS):
        packet, stamp = request(now())
        ctx.progress(line=f"спрашиваю {server}…")
        try:
            if not ctx.turn(ip, 123):
                break
            data = probe.udp_exchange(ip, 123, packet, "tool", TIMEOUT, guard=ctx.guard,
                                      accept=lambda d, s=stamp: len(d) >= 48 and d[0] & 7 == 4 and d[24:32] == s)
        except probe.Denied as exc:
            raise UserError(str(exc)) from None
        t4 = now()
        reply = parse_reply(data, stamp, t4) if data else None
        if reply or ctx.should_stop():
            break
    if reply is None:
        verdict = "Остановлено до ответа" if ctx.stopped else "Сервер времени не ответил — сравнить часы не с чем"
        return nettools.result("time", target, "warn", verdict, summary=summary, ctx=ctx)
    offset = round(reply["offset"], 3)
    summary.update(offset_s=offset, delay_ms=round(reply["delay"] * 1000, 1), stratum=reply["stratum"])
    if reply["stratum"] == 0:
        return nettools.result("time", target, "warn", "Сервер времени просит не спрашивать так часто (ответ KoD) — "
                               "попробуй другой сервер", summary=summary, ctx=ctx)
    if reply["leap"] == 3:
        return nettools.result("time", target, "warn", "Сервер времени сам не синхронизирован — ему верить нельзя",
                               summary=summary, ctx=ctx)
    gap = abs(offset)
    side = "отстают" if offset > 0 else "спешат"
    if gap < OK_LIMIT:
        return nettools.result("time", target, "ok", f"Часы точные: расхождение {pcfmt.seconds_text(gap)}",
                               summary=summary, ctx=ctx)
    if gap < BAD_LIMIT:
        return nettools.result("time", target, "warn", f"Часы {side} на {pcfmt.seconds_text(gap)} — немного, "
                               "но лучше включить «Установить время автоматически»", summary=summary, ctx=ctx)
    return nettools.result("time", target, "bad", f"Часы {side} на {pcfmt.seconds_text(gap)} — HTTPS и VPN могут "
                           "не работать; включи «Установить время автоматически»", summary=summary, ctx=ctx)


def text(res: dict) -> list[str]:
    s = res.get("summary") or {}
    src = {"target": "указан тобой", "settings": "из data/tools.json", "windows": "из настроек Windows",
           "default": "по умолчанию"}.get(s.get("source"), "")
    lines = [f"  Сервер: {s.get('server')} ({s.get('address')}), {src}"]
    if s.get("offset_s") is not None:
        lines.append(f"  Расхождение: {s['offset_s']:+.3f} с (плюс — часы ПК отстают), задержка {s['delay_ms']} мс, "
                     f"страта {s['stratum']}")
    return lines
