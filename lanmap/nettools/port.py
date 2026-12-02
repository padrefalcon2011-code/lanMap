"""port: открыт ли TCP-порт на узле. Одно соединение, которое сразу закрывается, без данных (через probe)."""
from __future__ import annotations

from lanmap import nettools, probe
from lanmap.nettools._common import resolve_or_bad
from lanmap.util import UserError

TIMEOUT = 3.0
NAMES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "почта SMTP", 53: "DNS", 80: "HTTP", 110: "почта POP3",
    123: "время NTP", 139: "общие папки NetBIOS", 143: "почта IMAP", 443: "HTTPS", 445: "общие папки SMB",
    465: "почта SMTPS", 554: "RTSP, видео", 587: "почта SMTP", 993: "почта IMAPS", 995: "почта POP3S",
    1194: "OpenVPN", 1723: "PPTP", 1883: "MQTT", 3306: "MySQL", 3389: "удалённый рабочий стол",
    5000: "Synology", 5001: "Synology", 5432: "PostgreSQL", 5900: "VNC", 8000: "HTTP", 8080: "HTTP",
    8443: "HTTPS", 8554: "RTSP, видео", 9000: "веб-интерфейс",
}


def label(port: int) -> str:
    return f"{port} ({NAMES[port]})" if port in NAMES else str(port)


def run(target: str, opts: dict, ctx) -> dict:
    port = nettools.option(opts, "port", 1, 65535, None)
    if port is None:
        raise UserError("укажи порт: --port 443")
    ip, name, bad = resolve_or_bad("port", target, ctx)
    if bad:
        return bad
    summary = {"ip": ip, "name": name, "port": port, "service": NAMES.get(port), "open": None, "rtt_ms": None,
               "why": None}
    if not ctx.turn(ip, port):
        return nettools.result("port", target, "warn", "остановлено до проверки", summary=summary, ctx=ctx)
    r = probe.tcp_connect(ip, port, "tool", TIMEOUT, guard=ctx.guard)
    why = r.get("why")
    summary.update(open=bool(r["ok"]), rtt_ms=r.get("rtt_ms"), why=why)
    if r["ok"]:
        level, verdict = "ok", f"порт {label(port)} открыт, ответ за {r['rtt_ms']:g} мс"
    elif why == "refused":
        level, verdict = "bad", "порт закрыт: узел отвечает отказом"
    elif why == "timeout":
        level, verdict = "bad", "тишина: порт закрыт фильтром или узел выключен"
    elif why == "unreachable":
        level, verdict = "bad", "до узла нет пути"
    else:
        level, verdict = "bad", "не удалось проверить порт: ошибка при соединении"
    ctx.progress(line=verdict, done=1, total=1)
    return nettools.result("port", target, level, verdict, summary=summary, raw=r, ctx=ctx)


def text(res: dict) -> list[str]:
    s = res["summary"]
    if s.get("port") is None:
        return []
    who = s["ip"] + (f" ({s['name']})" if s.get("name") else "")
    return [f"  узел: {who}, порт {label(s['port'])}"]
