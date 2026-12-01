"""Автозапуск LanMap вместе с Windows (A1): задача Планировщика при входе пользователя.

Задача запускает `pythonw.exe -m lanmap serve --tray --no-open` из папки программы: без консоли и браузера,
сразу в трей, с наивысшими правами пользователя (для администратора — без вопроса UAC). Включается только
по действию владельца: галочка в «⚙ Настройка», пункт меню трея или `python -m lanmap autostart on`.
"""
from __future__ import annotations

import ctypes
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

from lanmap.util import REPO_DIR, UserError, data_dir

TASK = "LanMap"
ARGUMENTS = "-m lanmap serve --tray --no-open"
NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TIMEOUT = 15
# Состояния для интерфейса: on — включён и смотрит сюда; moved — задача есть, но запускает другую папку
# или другой Python (программу перенесли или обновили Python); off — задачи нет.
TEXT = {"on": "включён", "off": "выключен", "moved": "путь изменился — включи заново"}


class AutostartError(UserError):
    pass


def _windir() -> Path:
    return Path(os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows")


def _schtasks() -> str:
    return str(_windir() / "System32" / "schtasks.exe")


def pythonw(root: Path = REPO_DIR, executable: str = sys.executable) -> Path | None:
    """Python без консоли: из портативной сборки рядом, иначе — рядом с тем, что запустил LanMap."""
    for candidate in (root / "python" / "pythonw.exe", Path(executable).with_name("pythonw.exe")):
        if candidate.is_file():
            return candidate.resolve()
    return None


def expected(root: Path = REPO_DIR, executable: str = sys.executable) -> dict:
    exe = pythonw(root, executable)
    if exe is None:
        raise AutostartError(f"Не нашёл pythonw.exe рядом с {executable}: без него будет окно консоли. "
                             "Поставь Python с python.org или возьми портативную сборку LanMap.")
    return {"command": str(exe), "arguments": ARGUMENTS, "workdir": str(Path(root).resolve())}


def user_name() -> str:
    """ДОМЕН\\пользователь текущего входа: задача запускается при входе именно его."""
    size = ctypes.c_ulong(0)
    secur = ctypes.WinDLL("secur32")
    secur.GetUserNameExW(2, None, ctypes.byref(size))  # NameSamCompatible: сначала узнать длину
    buf = ctypes.create_unicode_buffer(size.value or 1)
    if size.value and secur.GetUserNameExW(2, buf, ctypes.byref(size)):
        return buf.value
    domain, user = os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", "")
    if not user:
        raise AutostartError("Не удалось узнать имя пользователя Windows")
    return f"{domain}\\{user}" if domain else user


def task_xml(command: str, arguments: str, workdir: str, user: str) -> str:
    """Описание задачи. ExecutionTimeLimit PT0S — иначе Windows остановит LanMap через 72 часа;
    батарея не мешает; второй экземпляр задачи не запускается; при сбое — 3 перезапуска через минуту.
    Задержка 15 с после входа — чтобы область уведомлений успела появиться."""
    e = escape
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>LanMap: присмотр за домашней сетью в трее после входа в Windows</Description>
    <URI>\\{TASK}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{e(user)}</UserId>
      <Delay>PT15S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{e(user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{e(command)}</Command>
      <Arguments>{e(arguments)}</Arguments>
      <WorkingDirectory>{e(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def parse_task(text: str) -> dict:
    """Что запускает задача: команда, аргументы, папка, включена ли."""
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff"))
    root = ET.fromstring(text)
    exec_ = root.find("t:Actions/t:Exec", NS)

    def get(node, path):
        found = node.find(path, NS) if node is not None else None
        return (found.text or "").strip() if found is not None else ""

    enabled = get(root, "t:Settings/t:Enabled").lower() != "false"
    return {"command": get(exec_, "t:Command").strip('"'), "arguments": get(exec_, "t:Arguments"),
            "workdir": get(exec_, "t:WorkingDirectory"), "enabled": enabled}


def _oem() -> str:
    try:
        return f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    except (AttributeError, OSError):
        return "utf-8"


def _decode(raw: bytes) -> tuple[str, str]:
    """schtasks пишет в кодировке OEM (без консоли). Возвращает текст и кодировку, которой он прочитан."""
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        enc = _oem()
        return raw.decode(enc, "replace"), enc


def _same_path(a: str, b: str, enc: str) -> bool:
    # символы вне кодировки OEM schtasks заменяет на «?» — сравниваем, прогнав свой путь через ту же кодировку
    norm = lambda s: os.path.normcase(os.path.normpath(s.encode(enc, "replace").decode(enc, "replace")))  # noqa: E731
    return bool(a) and bool(b) and norm(a) == norm(b)


def _run(args: list[str], run=subprocess.run):
    try:
        return run([_schtasks(), *args], capture_output=True, timeout=TIMEOUT, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AutostartError(f"Планировщик заданий Windows не ответил: {exc}") from exc


def status(run=subprocess.run, want: dict | None = None) -> dict:
    """{state: on|off|moved, text, enabled, command, workdir}. Нет прав прочитать задачу — тоже off."""
    proc = _run(["/Query", "/TN", TASK, "/XML"], run)
    if proc.returncode != 0:
        return {"state": "off", "text": TEXT["off"]}
    text, enc = _decode(proc.stdout)
    try:
        task = parse_task(text)
    except ET.ParseError:
        return {"state": "moved", "text": TEXT["moved"]}
    try:
        want = want or expected()
    except AutostartError:
        want = {}
    same = (_same_path(task["command"], want.get("command", ""), enc)
            and _same_path(task["workdir"], want.get("workdir", ""), enc)
            and task["arguments"] == ARGUMENTS)
    state = "on" if same and task["enabled"] else "moved"
    text = TEXT[state] if task["enabled"] else "задача отключена в Планировщике — включи заново"
    return {"state": state, "text": text, "enabled": task["enabled"],
            "command": task["command"], "workdir": task["workdir"]}


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def enable(run=subprocess.run) -> dict:
    """Создать (или пересоздать) задачу. Нужны права администратора: задача с наивысшими правами."""
    if os.name != "nt":
        raise AutostartError("Автозапуск есть только в Windows")
    if not _is_admin():
        raise AutostartError("Включить автозапуск можно из LanMap с правами администратора "
                             "(запусти LanMap.bat и согласись в окне Windows)")
    want = expected()
    xml = task_xml(want["command"], want["arguments"], want["workdir"], user_name())
    tmp = data_dir() / f"autostart-{os.getpid()}.xml"
    tmp.write_bytes(xml.encode("utf-16"))  # schtasks /XML ждёт UTF-16 с BOM
    try:
        proc = _run(["/Create", "/XML", str(tmp), "/TN", TASK, "/F"], run)
    finally:
        tmp.unlink(missing_ok=True)
    if proc.returncode != 0:
        detail = _decode(proc.stderr or proc.stdout)[0].strip()
        raise AutostartError(f"Планировщик не создал задачу: {detail or 'код ' + str(proc.returncode)}")
    return status(run, want)


def disable(run=subprocess.run) -> dict:
    if status(run)["state"] == "off":
        return {"state": "off", "text": TEXT["off"]}
    proc = _run(["/Delete", "/TN", TASK, "/F"], run)
    if proc.returncode != 0:
        detail = _decode(proc.stderr or proc.stdout)[0].strip()
        raise AutostartError(f"Планировщик не удалил задачу: {detail or 'код ' + str(proc.returncode)}")
    return {"state": "off", "text": TEXT["off"]}


def set_enabled(on: bool, run=subprocess.run) -> dict:
    return enable(run) if on else disable(run)
