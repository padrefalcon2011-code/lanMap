"""«Мои DNS»: какие DNS-серверы у адаптеров и не подменяет ли файл hosts популярные сайты.

Только чтение: адаптеры (adapters.collect) и файл hosts. Пакеты не шлёт."""
from __future__ import annotations

import ipaddress
import os

from lanmap import nettools
from lanmap.nettools import adapters, pcfmt
from lanmap.util import UserError

HOSTS_LIMIT = 200      # строк hosts в таблице (у блокировщиков рекламы их тысячи)
HOSTS_MAX_BYTES = 8 * 1024 * 1024

# Популярные домены: подмена их в hosts — классика вирусов; совпадение по домену и поддоменам.
POPULAR = (
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "ytimg.com",
    "googlevideo.com", "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net", "telegram.org",
    "t.me", "microsoft.com", "windowsupdate.com", "live.com", "office.com", "office365.com", "microsoftonline.com",
    "apple.com", "icloud.com", "yandex.ru", "yandex.com", "ya.ru", "vk.com", "mail.ru", "ok.ru", "amazon.com",
    "cloudflare.com", "github.com", "githubusercontent.com", "wikipedia.org",
)


def hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT") or r"C:\Windows",
                        "System32", "drivers", "etc", "hosts")


def read_hosts_text(reader=None) -> str:
    """Текст файла hosts; нет файла или нет доступа — пустая строка."""
    if reader is not None:
        return reader()
    try:
        with open(hosts_path(), "rb") as f:
            return f.read(HOSTS_MAX_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return ""


def parse_hosts(text: str) -> list[dict]:
    """Строки без комментариев → [{"ip", "names"}]."""
    out = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        ip = parts[0].split("%")[0]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        out.append({"ip": ip, "names": [n.lower().rstrip(".") for n in parts[1:]]})
    return out


def is_popular(name: str) -> bool:
    name = name.lower().rstrip(".")
    return any(name == d or name.endswith("." + d) for d in POPULAR)


def is_blocking(ip: str) -> bool:
    """0.0.0.0, 127.x, ::, ::1 — так сайт «блокируют», а не подменяют."""
    return pcfmt.is_loopback(ip) or pcfmt.is_unspecified(ip)


def check_hosts(entries: list[dict]) -> dict:
    """→ {"redirects": [(домен, ip)], "blocks": [домен], "trivial": число обычных строк про localhost}."""
    redirects, blocks, trivial = [], [], 0
    for e in entries:
        blocking = is_blocking(e["ip"])
        for name in e["names"]:
            if is_popular(name):
                if blocking:
                    blocks.append(name)
                else:
                    redirects.append((name, e["ip"]))
        if blocking and all(n in ("localhost", "localhost.localdomain", "ip6-localhost", "broadcasthost")
                                       for n in e["names"]):
            trivial += 1
    return {"redirects": redirects, "blocks": blocks, "trivial": trivial}


def dns_brief(rows: list[dict]) -> str:
    servers = []
    for r in rows:
        if r["up"]:
            for ip in r["dns"]:
                if ip not in servers:
                    servers.append(ip)
    return "DNS: " + (pcfmt.short_list(servers) if servers else "не заданы")


def run(target, opts, ctx, rows=None, hosts_reader=None) -> dict:
    if rows is None:
        try:
            rows = adapters.collect()
        except (OSError, AttributeError) as exc:
            raise UserError(f"Не удалось прочитать сетевые адаптеры: {exc}") from None
    entries = parse_hosts(read_hosts_text(hosts_reader))
    found = check_hosts(entries)
    out_rows = [{"kind": "adapter", "name": r["name"], "up": r["up"], "dns": r["dns"], "dns_suffix": r["dns_suffix"]}
                for r in rows if r["up"] or r["dns"]]
    for e in entries[:HOSTS_LIMIT]:
        out_rows.append({"kind": "hosts", "ip": e["ip"], "names": e["names"]})
    summary = {"hosts_entries": len(entries), "hosts_shown": min(len(entries), HOSTS_LIMIT),
               "redirected": sorted({n for n, _ in found["redirects"]}), "blocked": sorted(set(found["blocks"]))}
    extra = len(entries) - found["trivial"]
    if found["redirects"]:
        names = summary["redirected"]
        level = "bad"
        verdict = (f"hosts перенаправляет {names[0]} на другой адрес — так делают вирусы"
                   if len(names) == 1 else
                   f"hosts перенаправляет {names[0]} и ещё {len(names) - 1} на другие адреса — так делают вирусы")
    elif found["blocks"]:
        names = summary["blocked"]
        level = "warn"
        verdict = f"hosts блокирует {pcfmt.short_list(names, 2)}"
    else:
        level = "ok"
        hosts_note = "hosts чистый" if extra <= 0 else \
            f"в hosts {pcfmt.count(extra, 'запись', 'записи', 'записей')}, популярные сайты не тронуты"
        verdict = f"{dns_brief(rows)}, {hosts_note}"
    return nettools.result("mydns", target, level, verdict, summary=summary, rows=out_rows, ctx=ctx)


def text(res: dict) -> list[str]:
    lines = []
    for r in res.get("rows") or []:
        if r["kind"] == "adapter":
            state = "" if r["up"] else " (отключён)"
            lines.append(f"  {r['name']}{state}: " + (", ".join(r["dns"]) if r["dns"] else "DNS не заданы") +
                         (f"; суффикс {r['dns_suffix']}" if r.get("dns_suffix") else ""))
    hosts = [r for r in res.get("rows") or [] if r["kind"] == "hosts"]
    total = (res.get("summary") or {}).get("hosts_entries", len(hosts))
    if hosts:
        lines.append(f"  hosts: {total} {pcfmt.plural(total, 'запись', 'записи', 'записей')}")
        for r in hosts[:30]:
            lines.append(f"    {r['ip']}  {' '.join(r['names'])}")
        if total > 30:
            lines.append(f"    …и ещё {total - 30}")
    else:
        lines.append("  hosts: записей нет")
    return lines
