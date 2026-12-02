"""«Прокси»: ходят ли браузеры и службы Windows через чужой посредник. Только чтение, пакеты не шлёт.

Три места: настройки пользователя (реестр HKCU, как в «Параметры → Прокси»), прокси системных служб (WinHTTP)
и переменные окружения HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY. Логин и пароль из адреса прокси
вырезаются всегда — они не попадают ни в вывод, ни в результат."""
from __future__ import annotations

import ctypes
import os
import re

from lanmap import nettools

REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
REG_NAMES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect")
ENV_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
WINHTTP_NO_PROXY, WINHTTP_NAMED_PROXY = 1, 3
MAX_SHOWN = 160


# --- чтение системы ---------------------------------------------------------------------------

def read_registry(reader=None) -> dict:
    """{"ProxyEnable": …, …} — только то, что задано. reader(путь, имя) → значение или OSError (для тестов)."""
    out = {}
    key = None
    if reader is None:
        import winreg
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH)
        except OSError:
            return out

        def reader(_path, name):
            return winreg.QueryValueEx(key, name)[0]
    try:
        for name in REG_NAMES:
            try:
                out[name] = reader(REG_PATH, name)
            except OSError:
                continue
    finally:
        if key is not None:
            key.Close()
    return out


class _ProxyInfo(ctypes.Structure):  # WINHTTP_PROXY_INFO
    _fields_ = [("dwAccessType", ctypes.c_uint32), ("lpszProxy", ctypes.c_void_p),
                ("lpszProxyBypass", ctypes.c_void_p)]


def read_winhttp(api=None) -> dict:
    """Прокси системных служб: {"access_type", "proxy", "bypass"}. Сбой — OSError."""
    if api is not None:
        winhttp, k32 = api.winhttp, api.kernel32
    else:
        winhttp = ctypes.WinDLL("winhttp", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        winhttp.WinHttpGetDefaultProxyConfiguration.argtypes = [ctypes.POINTER(_ProxyInfo)]
        winhttp.WinHttpGetDefaultProxyConfiguration.restype = ctypes.c_int
        k32.GlobalFree.argtypes = [ctypes.c_void_p]
        k32.GlobalFree.restype = ctypes.c_void_p
    info = _ProxyInfo()
    if not winhttp.WinHttpGetDefaultProxyConfiguration(ctypes.byref(info)):
        raise OSError("WinHttpGetDefaultProxyConfiguration не ответила")
    out = {"access_type": int(info.dwAccessType), "proxy": None, "bypass": None}
    for field, key in (("lpszProxy", "proxy"), ("lpszProxyBypass", "bypass")):
        ptr = getattr(info, field)
        if ptr:
            out[key] = ctypes.wstring_at(ptr)
            k32.GlobalFree(ptr)
    return out


def read_env(environ=None) -> dict:
    """{ИМЯ_ПО_ВЕРХНЕМУ_РЕГИСТРУ: значение} для переменных прокси (регистр имён любой)."""
    out = {}
    for k, v in (os.environ if environ is None else environ).items():
        if str(k).upper() in ENV_NAMES and str(v).strip():
            out[str(k).upper()] = str(v).strip()
    return out


# --- разбор ------------------------------------------------------------------------------------

def strip_creds(text) -> str:
    """Убрать «логин:пароль@» из адреса прокси (и из списка «http=…;https=…»). Остальное — как было."""
    out = []
    for token in re.split(r"([;\s,]+)", str(text or "")):
        if "@" in token:
            m = re.match(r"^(?:[^=@/]*=)?(?:[A-Za-z][\w+.-]*://)?", token)
            head = m.group(0) if m else ""
            token = head + token.rsplit("@", 1)[1]
        out.append(token)
    return "".join(out)[:MAX_SHOWN]


def _flag(value) -> bool:
    try:
        return int(value) == 1
    except (TypeError, ValueError):
        return False


def collect(reg: dict | None = None, winhttp: dict | None = None, env: dict | None = None) -> dict:
    """Всё про прокси без паролей: {"user", "pac", "winhttp", "env", "bypass", "auto_detect"}."""
    reg = read_registry() if reg is None else reg
    if winhttp is None:
        try:
            winhttp = read_winhttp()
        except (OSError, AttributeError):
            winhttp = {}
    env = read_env() if env is None else env
    server = str(reg.get("ProxyServer") or "").strip()
    pac = str(reg.get("AutoConfigURL") or "").strip()
    named = winhttp.get("access_type") == WINHTTP_NAMED_PROXY and winhttp.get("proxy")
    return {
        "user": strip_creds(server) if _flag(reg.get("ProxyEnable")) and server else None,
        "user_bypass": strip_creds(reg.get("ProxyOverride") or "") or None,
        "pac": strip_creds(pac) or None,
        "auto_detect": None if "AutoDetect" not in reg else _flag(reg.get("AutoDetect")),
        "winhttp": strip_creds(winhttp["proxy"]) if named else None,
        "winhttp_bypass": strip_creds(winhttp.get("bypass") or "") or None if named else None,
        "env": {k: strip_creds(v) for k, v in env.items() if k != "NO_PROXY"},
        "env_bypass": strip_creds(env.get("NO_PROXY") or "") or None,
    }


def run(target, opts, ctx, info: dict | None = None) -> dict:
    info = collect() if info is None else info
    findings, rows = [], []
    if info["user"]:
        findings.append(f"в Windows включён прокси {info['user']} — браузеры ходят через него. "
                        "Не ставил сам — мог оставить VPN-клиент")
        rows.append({"where": "Windows (браузеры)", "kind": "прокси", "value": info["user"],
                     "bypass": info["user_bypass"]})
    if info["pac"]:
        findings.append(f"в Windows задан скрипт настройки прокси (PAC): {info['pac']} — он решает, куда ходить")
        rows.append({"where": "Windows (браузеры)", "kind": "скрипт PAC", "value": info["pac"], "bypass": None})
    if info["winhttp"]:
        findings.append(f"прокси для системных служб (WinHTTP): {info['winhttp']}")
        rows.append({"where": "Системные службы", "kind": "прокси WinHTTP", "value": info["winhttp"],
                     "bypass": info["winhttp_bypass"]})
    for name, value in info["env"].items():
        findings.append(f"переменная окружения {name} направляет программы через {value}")
        rows.append({"where": "Переменные окружения", "kind": name, "value": value, "bypass": info["env_bypass"]})
    summary = {"user": info["user"], "pac": info["pac"], "winhttp": info["winhttp"],
               "env": sorted(info["env"]), "auto_detect": info["auto_detect"]}
    if not findings:
        return nettools.result("proxy", target, "ok", "Прокси не включён", summary=summary, rows=rows, ctx=ctx)
    verdict = findings[0][0].upper() + findings[0][1:]
    if len(findings) > 1:
        verdict += f" (и ещё {len(findings) - 1})"
    return nettools.result("proxy", target, "warn", verdict, summary=summary, rows=rows, raw=findings, ctx=ctx)


def text(res: dict) -> list[str]:
    lines = [f"  {r['where']}: {r['kind']} {r['value']}" + (f" (кроме: {r['bypass']})" if r.get("bypass") else "")
             for r in res.get("rows") or []]
    ad = (res.get("summary") or {}).get("auto_detect")
    if ad is not None:
        lines.append("  Автоопределение настроек: " + ("включено" if ad else "выключено"))
    if not lines:
        lines.append("  Ни браузеры, ни службы, ни переменные окружения прокси не используют")
    return lines
