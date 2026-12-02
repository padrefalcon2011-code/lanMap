"""«Починить сеть Windows»: пошаговая инструкция от простого к тяжёлому (Р6).

LanMap сам делает только первые два шага (tool flushdns, tool renew). Сброс сети и netsh — тяжёлое: меняет
настройки всех адаптеров и требует перезагрузки, поэтому только инструкция и команды для копирования.
Ничего не читает и не запускает.
"""
from __future__ import annotations

from lanmap import nettools

STEPS = (
    {"step": "Сбросить кэш DNS", "when": "сайт открывается не тот, старый или «не найден», а у других открывается",
     "command": "ipconfig /flushdns", "lanmap": "python -m lanmap tool flushdns",
     "note": "Связь не прерывается"},
    {"step": "Обновить адрес у роутера", "when": "адрес 169.254.x.x, «нет интернета» после смены роутера или сети",
     "command": "ipconfig /renew", "lanmap": "python -m lanmap tool renew",
     "note": "Связь пропадёт на несколько секунд"},
    {"step": "Перезагрузить роутер и компьютер", "when": "не помогли первые два шага",
     "command": None, "lanmap": None,
     "note": "Роутер — кнопкой или из розетки на 10 секунд; компьютер — «Перезагрузка», а не «Завершение работы»"},
    {"step": "Сброс сети в Параметрах",
     "when": "интернет есть на других устройствах, а на этом ПК — нет, после VPN-клиентов и антивирусов",
     "command": "Параметры → Сеть и Интернет → Дополнительные сетевые параметры → Сброс сети", "lanmap": None,
     "note": "Переустановит адаптеры: VPN-клиенты и адреса, заданные вручную, придётся настроить заново. "
             "Компьютер перезагрузится"},
    {"step": "Сброс Winsock и TCP/IP", "when": "то же, если «Сброса сети» нет или он не помог",
     "command": "netsh winsock reset\nnetsh int ip reset",
     "lanmap": None,
     "note": "В командной строке от имени администратора, потом перезагрузка. Ручные адреса и DNS сбросятся"},
)


def run(target, opts, ctx) -> dict:
    rows = [{"n": i, **s} for i, s in enumerate(STEPS, 1)]
    verdict = ("Пять шагов от простого к тяжёлому — дальше, только если не помог предыдущий. "
               "LanMap сам делает первые два, остальное — ты")
    return nettools.result("fixnet", None, "ok", verdict, rows=rows, ctx=ctx)


def text(res: dict) -> list[str]:
    lines = []
    for r in res.get("rows") or []:
        lines.append(f"  {r['n']}. {r['step']} — {r['when']}")
        if r.get("lanmap"):
            lines.append(f"     LanMap: {r['lanmap']}")
        if r.get("command"):
            label = "Где" if "→" in r["command"] else "Команда"
            for i, part in enumerate(r["command"].split("\n")):
                lines.append(f"     {label}: {part}" if i == 0 else f"     {' ' * len(label)}  {part}")
        if r.get("note"):
            lines.append(f"     {r['note']}")
    return lines
