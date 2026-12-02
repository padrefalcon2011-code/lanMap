"""Общее для инструментов связи: цель → IPv4 или готовый результат «имя не найдено»."""
from __future__ import annotations

from lanmap import nettools
from lanmap.util import UserError


def resolve_or_bad(tool: str, target: str, ctx):
    """→ (ip, имя или None, None) или (None, None, результат level=bad), если имя не разрешилось.
    Прочие ошибки ввода (служебный адрес, IPv6) остаются исключением UserError с понятным текстом."""
    try:
        ip, name = nettools.resolve_v4(target)
        return ip, name, None
    except UserError as exc:
        msg = str(exc)
        if "не найдено" in msg:
            verdict = "имя не найдено: проверь написание или DNS"
        elif msg.startswith("Имя не разрешилось"):
            verdict = msg[0].lower() + msg[1:] + ": проверь DNS"
        elif msg.startswith("У имени нет"):
            verdict = msg[0].lower() + msg[1:]
        else:
            raise
        return None, None, nettools.result(tool, target, "bad", verdict, summary={"ip": None, "name": target},
                                           ctx=ctx)


def median(values):
    vals = sorted(values)
    if not vals:
        return None
    mid = len(vals) // 2
    return float(vals[mid]) if len(vals) % 2 else (vals[mid - 1] + vals[mid]) / 2
