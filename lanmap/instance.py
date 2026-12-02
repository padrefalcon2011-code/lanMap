"""Один LanMap на папку данных (A1): второй запуск открывает браузер на работающий, лог режима трея.

Работающий сервер держит именованный мьютекс и пишет `data/run.json` {pid, port, token, started}.
Файл читают только этот пользователь, администраторы и SYSTEM (DACL без наследования): в нём ключ
доступа к веб-интерфейсу. Второй запуск проверяет ключ запросом `/api/ping` — чужой сервер на том же
порту ключа не знает — и открывает ссылку в браузере. Файл удаляется при выходе.
"""
from __future__ import annotations

import ctypes as c
import hashlib
import io
import json
import logging
import logging.handlers
import os
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from ctypes import wintypes as w
from pathlib import Path

from lanmap.util import data_dir

RUN_FILE = "run.json"
LOG_MAX = 1_000_000
LOG_KEEP = 3
PING_TIMEOUT = 3
ERROR_ALREADY_EXISTS, ERROR_ACCESS_DENIED = 183, 5


def run_path() -> Path:
    return data_dir() / RUN_FILE


# --- мьютекс: кто первым захватил, тот и работает ------------------------------------------------

def _mutex_name(folder: Path) -> str:
    digest = hashlib.sha256(os.path.normcase(str(Path(folder).resolve())).encode()).hexdigest()[:24]
    return f"Local\\LanMap-Serve-{digest}"


@contextmanager
def single(folder: Path | None = None):
    """Захватить «LanMap для этой папки данных». Отдаёт True — мы первые, False — уже кто-то работает."""
    if os.name != "nt":
        yield True
        return
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.restype = w.HANDLE
    kernel.CreateMutexW.argtypes = (c.c_void_p, w.BOOL, w.LPCWSTR)
    kernel.CloseHandle.argtypes = (w.HANDLE,)
    handle = kernel.CreateMutexW(None, False, _mutex_name(folder or data_dir()))
    error = c.get_last_error()
    try:
        # нет доступа — мьютекс создал процесс с правами администратора: значит, LanMap уже работает
        yield bool(handle) and error != ERROR_ALREADY_EXISTS
    finally:
        if handle:
            kernel.CloseHandle(handle)


# --- run.json: закрыт для других пользователей --------------------------------------------------

def _user_sid() -> str:
    advapi = c.WinDLL("advapi32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.LocalFree.argtypes = (c.c_void_p,)
    kernel.CloseHandle.argtypes = (w.HANDLE,)
    advapi.OpenProcessToken.argtypes = (w.HANDLE, w.DWORD, c.POINTER(w.HANDLE))
    advapi.GetTokenInformation.argtypes = (w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.POINTER(w.DWORD))
    advapi.ConvertSidToStringSidW.argtypes = (c.c_void_p, c.POINTER(w.LPWSTR))
    token = w.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, c.byref(token)):  # TOKEN_QUERY
        raise c.WinError(c.get_last_error())
    try:
        size = w.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, c.byref(size))  # TokenUser
        buf = c.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, 1, buf, size, c.byref(size)):
            raise c.WinError(c.get_last_error())
        sid = c.cast(buf, c.POINTER(c.c_void_p))[0]  # TOKEN_USER.User.Sid
        text = w.LPWSTR()
        if not advapi.ConvertSidToStringSidW(c.c_void_p(sid), c.byref(text)):
            raise c.WinError(c.get_last_error())
        try:
            return text.value
        finally:
            kernel.LocalFree(c.cast(text, c.c_void_p))
    finally:
        kernel.CloseHandle(token)


def _protect(path: Path) -> None:
    """Права файла: полный доступ только SYSTEM, администраторам и этому пользователю, без наследования."""
    advapi = c.WinDLL("advapi32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    sddl = f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{_user_sid()})"
    advapi.SetFileSecurityW.argtypes = (w.LPCWSTR, w.DWORD, c.c_void_p)
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.c_void_p)
    kernel.LocalFree.argtypes = (c.c_void_p,)
    sd = c.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(sd), None):
        raise c.WinError(c.get_last_error())
    try:
        # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        if not advapi.SetFileSecurityW(str(path), 0x4 | 0x80000000, sd):
            raise c.WinError(c.get_last_error())
    finally:
        kernel.LocalFree(sd)


def publish(port: int, token: str, path: Path | None = None, protect=None) -> Path | None:
    """Записать run.json. Не удалось закрыть права — файла нет: ключ не должен лежать открыто."""
    path = path or run_path()
    protect = protect or (_protect if os.name == "nt" else (lambda p: os.chmod(p, 0o600)))
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    tmp.unlink(missing_ok=True)
    try:
        with open(tmp, "x", encoding="utf-8"):
            pass
        protect(tmp)
        tmp.write_text(json.dumps({"pid": os.getpid(), "port": port, "token": token,
                                   "started": time.time()}), "utf-8")
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        return None
    return path


def withdraw(path: Path | None = None) -> None:
    """Удалить run.json, если он наш."""
    path = path or run_path()
    try:
        if json.loads(path.read_text("utf-8")).get("pid") == os.getpid():
            path.unlink()
    except (OSError, ValueError, AttributeError):
        pass


def read(path: Path | None = None) -> dict | None:
    try:
        info = json.loads((path or run_path()).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(info, dict) or not isinstance(info.get("port"), int) or not isinstance(info.get("token"), str):
        return None
    return info


def url(info: dict, path: str = "/") -> str:
    from urllib.parse import urlencode
    return f"http://127.0.0.1:{info['port']}{path}?{urlencode({'t': info['token']})}"


def alive(info: dict, timeout: float = PING_TIMEOUT) -> bool:
    """Отвечает ли по этому порту LanMap с этим ключом. Прокси не используется."""
    request = urllib.request.Request(f"http://127.0.0.1:{info['port']}/api/ping",
                                     headers={"X-LanMap-Token": info["token"]})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status == 200 and json.loads(response.read()).get("lanmap") is True
    except urllib.error.HTTPError as exc:  # 403 — по этому порту другой ключ: не наш LanMap
        exc.close()
        return False
    except (OSError, ValueError, AttributeError):
        return False


def attention(info: dict, timeout: float = 6.0) -> bool:
    """Позвать открытую вкладку работающего LanMap (server.Presence). True — вкладка откликнулась,
    новую открывать не нужно; любой сбой — False (тогда откроется новая, как раньше)."""
    request = urllib.request.Request(f"http://127.0.0.1:{info['port']}/api/attention", data=b"{}", method="POST",
                                     headers={"X-LanMap-Token": info["token"], "Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status == 200 and json.loads(response.read()).get("page") is True
    except urllib.error.HTTPError as exc:
        exc.close()
        return False
    except (OSError, ValueError, AttributeError):
        return False


def find_running(wait: float = 0.0, path: Path | None = None, sleep=time.sleep) -> dict | None:
    """Сведения о работающем LanMap. wait — сколько ждать, пока стартующий допишет run.json."""
    deadline = time.monotonic() + wait
    while True:
        info = read(path)
        if info and alive(info):
            return info
        if time.monotonic() >= deadline:
            return None
        sleep(1)


# --- лог режима трея (pythonw: консоли нет) ------------------------------------------------------

class LogStream(io.TextIOBase):
    """sys.stdout / sys.stderr → строки лога. Ссылку с ключом сюда не печатаем (см. cli.cmd_serve)."""

    def __init__(self, logger: logging.Logger, level: int = logging.INFO):
        super().__init__()
        self.logger, self.level = logger, level
        self.buf = ""
        self.lock = threading.Lock()

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        with self.lock:
            self.buf += text
            *lines, self.buf = self.buf.split("\n")
        for line in lines:
            if line.strip():
                self.logger.log(self.level, line.rstrip())
        return len(text)

    def flush(self) -> None:
        pass


def log_to_file(folder: Path | None = None) -> Path:
    """Перенаправить вывод в data/logs/lanmap.log: до 1 МБ, три старых файла."""
    import sys
    folder = folder or data_dir() / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "lanmap.log"
    handler = logging.handlers.RotatingFileHandler(path, maxBytes=LOG_MAX, backupCount=LOG_KEEP, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S"))
    logger = logging.getLogger("lanmap.run")
    logger.handlers[:] = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False
    sys.stdout = LogStream(logger)
    sys.stderr = LogStream(logger, logging.ERROR)
    return path
