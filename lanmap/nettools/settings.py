"""Настройки сетевых инструментов: data/tools.json (по желанию владельца).

{"public_dns": ["<IPv4>", …], "time_server": "<имя или IPv4>"}
- public_dns — третий источник для «Узнать адрес» (рядом с DNS этого ПК и роутера), 1–MAX_PUBLIC_DNS адресов;
- time_server — сервер времени для «Часов»; не задан — берётся из настроек Windows (служба времени),
  а если и там пусто — DEFAULT_TIME_SERVER.
Список адресов виден в интерфейсе (Р1); в код зашиты только общеизвестные публичные умолчания.
"""
from __future__ import annotations

from pathlib import Path

from lanmap import probe
from lanmap.util import UserError, data_dir, read_state

DEFAULT_PUBLIC_DNS = ("1.1.1.1", "77.88.8.8")
DEFAULT_TIME_SERVER = "time.windows.com"
MAX_PUBLIC_DNS = 3
W32TIME_PARAMS = r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters"


def path() -> Path:
    return data_dir() / "tools.json"


def windows_time_server(reader=None) -> str | None:
    """Первый сервер из настроек службы времени Windows (NtpServer: «time.windows.com,0x9 …»)."""
    try:
        if reader is None:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, W32TIME_PARAMS) as key:
                value = winreg.QueryValueEx(key, "NtpServer")[0]
        else:
            value = reader(W32TIME_PARAMS, "NtpServer")
    except OSError:
        return None
    for item in str(value or "").split():
        name = item.split(",")[0].strip()
        if name and (probe.valid_hostname(name) or _is_ipv4(name)):
            return name.rstrip(".").lower()
    return None


def _is_ipv4(text: str) -> bool:
    try:
        return probe.parse_target(text).version == 4
    except probe.Denied:
        return False


def load(file: Path | None = None, time_reader=None) -> dict:
    """→ {"public_dns": [IPv4…], "time_server": str, "time_source": "settings"|"windows"|"default"}."""
    data = read_state(file or path(), {})
    data = {} if data is None else data
    if not isinstance(data, dict):
        raise UserError("tools.json: ожидается объект {…}")
    dns = data.get("public_dns", list(DEFAULT_PUBLIC_DNS))
    if not isinstance(dns, list) or not 1 <= len(dns) <= MAX_PUBLIC_DNS:
        raise UserError(f"tools.json: public_dns — список из 1–{MAX_PUBLIC_DNS} IPv4-адресов")
    out: list[str] = []
    for item in dns:
        try:
            ip = probe.parse_target(item)
        except probe.Denied as exc:
            raise UserError(f"tools.json: DNS {str(item)[:40]!r} не годится — {exc}") from None
        if ip.version != 4:
            raise UserError("tools.json: public_dns — только IPv4")
        if str(ip) not in out:
            out.append(str(ip))
    server, source = data.get("time_server"), "settings"
    if server is not None:
        if not isinstance(server, str) or not (probe.valid_hostname(server) or _is_ipv4(server)):
            raise UserError("tools.json: time_server — имя узла или IPv4-адрес")
        server = server.rstrip(".").lower()
    else:
        server, source = windows_time_server(time_reader), "windows"
        if not server:
            server, source = DEFAULT_TIME_SERVER, "default"
    return {"public_dns": out, "time_server": server, "time_source": source}
