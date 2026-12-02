"""Запуск ipconfig.exe для действий на этом ПК (Р6, как в launch.py).

Только полный путь из System32, только аргументы из белого списка ARGS, список без shell, без окна консоли
(из pythonw иначе мелькало бы окно). Имя адаптера для /renew модуль берёт из списка адаптеров Windows, а не из
ввода, и здесь оно ещё раз проверяется: ipconfig понимает * и ? как шаблон и задел бы другие адаптеры.
Пакетов этот модуль не шлёт: ipconfig сам говорит с DHCP-сервером своей подсети.
"""
from __future__ import annotations

import subprocess

from lanmap.launch import _file, _windir
from lanmap.util import UserError

ARGS = {"flushdns": ("/flushdns",), "renew": ("/renew",)}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MESSAGE_LIMIT = 300


def ipconfig() -> str:
    path = _file(_windir() / "System32" / "ipconfig.exe")
    if not path:
        raise UserError("Не нашёл ipconfig.exe в папке Windows\\System32")
    return path


def argv(action: str, adapter: str | None = None, exe: str | None = None) -> list[str]:
    """Команда для действия из белого списка. adapter — только у renew, без шаблонов и управляющих символов."""
    if action not in ARGS:
        raise ValueError(f"действие {action!r} не из белого списка")
    out = [exe or ipconfig(), *ARGS[action]]
    if adapter is not None:
        if action != "renew":
            raise ValueError("адаптер нужен только для renew")
        if not adapter or any(c in "*?" or ord(c) < 32 for c in adapter):
            raise UserError(f"В имени адаптера «{adapter}» есть * или ? — ipconfig поймёт его как шаблон и задел бы "
                            "другие адаптеры. Переименуй адаптер в «Сетевых подключениях»")
        out.append(adapter)
    return out


def decode(data: bytes | None) -> str:
    """Вывод консольной программы: на русской Windows — кодовая страница OEM (cp866)."""
    data = data or b""
    for enc in ("oem", "cp866"):
        try:
            return data.decode(enc, "replace")
        except LookupError:
            continue
    return data.decode("latin-1")


def last_line(text: str) -> str | None:
    """Последняя непустая строка вывода — обычно там ответ Windows об ошибке."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return None
    return lines[-1] if len(lines[-1]) <= MESSAGE_LIMIT else lines[-1][:MESSAGE_LIMIT - 1] + "…"


def execute(cmd: list[str], timeout: float, runner=None) -> tuple[int | None, str]:
    """Запустить и дождаться: (код возврата или None — не дождались за timeout, текст вывода)."""
    runner = runner or subprocess.run
    try:
        proc = runner(cmd, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        return None, ""
    except OSError as exc:
        return -1, f"не удалось запустить ipconfig ({exc.__class__.__name__})"
    return proc.returncode, decode(proc.stdout)


def needs_admin(text: str) -> bool:
    low = (text or "").lower()
    return "elevation" in low or "повышени" in low or "администратор" in low
