"""«Сбросить кэш DNS»: то же, что ipconfig /flushdns (Р6 — действие на этом ПК, строка в журнале).

Сначала DnsFlushResolverCache из dnsapi (ctypes), при сбое — ipconfig.exe /flushdns полным путём (winexec).
Проверка — только код возврата: запросом к DNS не проверить, прямые запросы на ПК может резать антивирус
(итоги T1). Пакетов не шлёт.
"""
from __future__ import annotations

import ctypes

from lanmap import nettools
from lanmap.nettools import winexec

EXPLAIN = ("Windows забудет запомненные адреса сайтов и при следующем открытии спросит DNS заново. "
           "Связь не прерывается, настройки не меняются")
SUBJECT = "Кэш DNS"
TIMEOUT = 30


def flush_api(api=None) -> bool:
    """DnsFlushResolverCache → True, если Windows ответила «сброшено». api подменяется в тестах (атрибут dnsapi)."""
    lib = api.dnsapi if api is not None else ctypes.WinDLL("dnsapi")
    fn = lib.DnsFlushResolverCache
    fn.restype = ctypes.c_int
    fn.argtypes = []
    return bool(fn())


def run(target, opts, ctx, api=None, runner=None) -> dict:
    ctx.progress(line="Сбрасываю кэш DNS…")
    how, ok, message = "dnsapi", False, None
    try:
        ok = flush_api(api)
    except (OSError, AttributeError):
        ok = False
    if not ok:
        how = "ipconfig"
        code, out = winexec.execute(winexec.argv("flushdns"), TIMEOUT, runner)
        ok = code == 0
        message = winexec.last_line(out)
        if code is None:
            message = f"ipconfig не ответил за {TIMEOUT} с"
    if ok:
        level, verdict = "ok", "Кэш DNS сброшен: адреса сайтов Windows спросит заново"
        ctx.log(SUBJECT, "Сброшен кэш DNS", fields={"how": how})
    else:
        level = "bad"
        verdict = ("Сбросить кэш DNS не удалось: нужны права администратора (запусти LanMap от имени администратора)"
                   if winexec.needs_admin(message or "") else "Сбросить кэш DNS не удалось")
        ctx.log(SUBJECT, "Не удалось сбросить кэш DNS", level="bad", cause=message, fields={"how": how})
    return nettools.result("flushdns", None, level, verdict, summary={"how": how, "message": message},
                           raw={"explain": EXPLAIN}, ctx=ctx)


def text(res: dict) -> list[str]:
    s = res.get("summary") or {}
    lines = ["  способ: " + ("служба DNS Windows (dnsapi)" if s.get("how") == "dnsapi" else "ipconfig /flushdns")]
    if s.get("message") and res["level"] != "ok":
        lines.append(f"  Windows: {s['message']}")
    return lines
