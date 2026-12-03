"""«Разобрать с ИИ» для сетевых инструментов (T5): промт для ИИ владельца — только копирование, к поставщику не
привязываемся. Локальные адреса — метками (Л1, Л2…; один адрес — одна метка), MAC, UUID и похожие на ключи строки
выбрасываются; имя, которое ввёл владелец, — только под галочкой (names=True), иначе «<узел>».
Публичные адреса остаются: без них не разобрать трассировку и «почему не открывается сайт»."""
from __future__ import annotations

import ipaddress
import re

from lanmap.anonymize import _MAC, _TOKENISH, _UUID

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")

INTRO = ("Помоги разобраться с сетью. Ниже — результат проверки «{title}» из программы LanMap на моём компьютере "
         "(Windows). Локальные адреса заменены метками Л1, Л2…, MAC-адреса и ключи убраны. Объясни простыми словами, "
         "что видно, в чём вероятная причина и что мне сделать по шагам. Если данных мало — скажи, какую проверку "
         "запустить ещё.")


class _Labels:
    def __init__(self):
        self.map: dict[str, str] = {}

    def ip(self, m: re.Match) -> str:
        text = m.group(0)
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text
        if text.startswith("255.") or text == "0.0.0.0":   # маска сети и «любой адрес» — не адрес устройства
            return text
        if not (ip.is_private or ip.is_link_local or ip.is_loopback or ip in _CGNAT):
            return text
        if text not in self.map:
            self.map[text] = f"Л{len(self.map) + 1}"
        return self.map[text]


def clean(text: str, labels: _Labels, name: str | None) -> str:
    text = _UUID.sub("<uuid>", text)
    text = _MAC.sub("<mac>", text)
    text = _IPV4.sub(labels.ip, text)
    if name:
        text = re.sub(re.escape(name), "<узел>", text, flags=re.I)
    return _TOKENISH.sub("<token>", text)


def prompt(res: dict, lines: list[str], title: str, names: bool = False) -> str:
    """Результат инструмента и его строки (nettools.text) → текст для чата с ИИ."""
    labels = _Labels()
    target = res.get("target") or ""
    host = target.split("/", 1)[0]
    try:
        ipaddress.ip_address(host)
        name = None                      # адрес числом: локальный станет меткой, публичный остаётся
    except ValueError:
        name = None if names else (host or None)
    body = [clean(line, labels, name) for line in lines]
    head = INTRO.format(title=title)
    shown = clean(target, labels, name) if target else None
    out = [head, ""]
    if shown:
        out.append(f"Цель: {shown}")
    out.append(f"Итог: {'хорошо' if res.get('level') == 'ok' else 'есть замечание' if res.get('level') == 'warn' else 'плохо'}")
    out += ["", "Результат:", *body]
    return "\n".join(out)
