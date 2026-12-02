"""«Обновить адрес (DHCP)»: ipconfig /renew <адаптер> — заново получить адрес у роутера (Р6, с подтверждением).

Цель — имя адаптера (как в «tool adapters») или его GUID; без цели — основной адаптер (тот, через который идёт
маршрут в интернет). Отказ: VPN-адаптер (его адрес выдаёт VPN-клиент, справочник vpn_adapters.json), отключённый,
с адресом вручную, неизвестное имя. В команду попадает имя из списка Windows, а не ввод (winexec.argv).
Только IPv4 (/renew). Пакеты шлёт сам ipconfig — DHCP в своей подсети; этот модуль сети не трогает.
"""
from __future__ import annotations

from datetime import datetime

from lanmap import nettools
from lanmap.collectors import vpn_local
from lanmap.nettools import adapters, winexec
from lanmap.util import UserError

TIMEOUT = 90
EXPLAIN = ("Компьютер заново попросит адрес у роутера (DHCP) для адаптера «{name}». Связь на нём пропадёт на "
           "несколько секунд: загрузки, звонки и VPN могут переподключиться. Адрес, скорее всего, останется тем же")


def _vpn(row: dict, rules: dict):
    return vpn_local.classify({"description": row.get("description"), "alias": row.get("name"),
                               "if_type": row.get("if_type")}, rules)


def _guid(text: str | None) -> str:
    return (text or "").strip().strip("{}").upper()


def renewable(rows: list[dict], rules: dict) -> list[dict]:
    """Адаптеры, которым можно обновить адрес: включены, DHCP, не VPN."""
    return [r for r in rows if r.get("up") and r["dhcp"]["enabled"] and not _vpn(r, rules)]


def pick(target: str | None, rows: list[dict], rules: dict, primary_index: int | None) -> dict:
    """Адаптер по имени, GUID или основной (primary_index — интерфейс маршрута в интернет). Иначе UserError."""
    names = ", ".join(f"«{r['name']}»" for r in renewable(rows, rules)) or "нет ни одного"
    if target:
        want = target.casefold()
        row = next((r for r in rows if (r.get("name") or "").casefold() == want), None) or \
            next((r for r in rows if r.get("guid") and _guid(r["guid"]) == _guid(target)), None)
        if row is None:
            raise UserError(f"Нет адаптера «{target}». Обновить адрес можно у: {names}")
    else:
        row = next((r for r in rows if r.get("up") and r.get("if_index") == primary_index), None)
        if row is None:
            raise UserError(f"Не нашёл основной адаптер — укажи имя. Обновить адрес можно у: {names}")
    found = _vpn(row, rules)
    if found:
        kind = "" if found[0] == "unknown" else f" ({found[0]})"
        raise UserError(f"«{row['name']}» — похоже, VPN-адаптер{kind}: его адрес выдаёт VPN-клиент, а не роутер. "
                        "Переподключи VPN в его программе или обнови адрес основного адаптера")
    if not row.get("up"):
        raise UserError(f"Адаптер «{row['name']}» отключён — сначала подключи кабель или Wi-Fi")
    if not row["dhcp"]["enabled"]:
        raise UserError(f"У «{row['name']}» адрес задан вручную — получать у роутера нечего")
    return row


def _v4(row: dict | None) -> list[str]:
    return [a.split("/")[0] for a in (row or {}).get("ipv4") or []]


def _lease(text: str | None) -> str | None:
    try:
        return datetime.fromisoformat(text).strftime("%d.%m %H:%M") if text else None
    except ValueError:
        return None


def run(target, opts, ctx, collect=None, runner=None, rules=None, route=None) -> dict:
    collect = collect or adapters.collect
    try:
        rows = collect()
    except (OSError, AttributeError) as exc:
        raise UserError(f"Не удалось прочитать сетевые адаптеры: {exc}") from None
    rules = rules if rules is not None else vpn_local.load_rules()
    if route is None and not target:
        route = adapters.default_route()
    row = pick(target, rows, rules, (route or {}).get("if_index"))
    name = row["name"]
    cmd = winexec.argv("renew", name)
    nettools.confirm(opts, EXPLAIN.format(name=name))

    before = _v4(row)
    lease_before = row["dhcp"].get("lease_until")
    ctx.progress(line=f"Прошу адрес у роутера для «{name}»…")
    timeout = max(5.0, min(TIMEOUT, ctx.deadline - ctx.clock()))
    code, out = winexec.execute(cmd, timeout, runner)
    message = winexec.last_line(out)
    try:
        key = ("guid", row["guid"]) if row.get("guid") else ("if_index", row.get("if_index"))
        after_row = next((r for r in collect() if r.get(key[0]) == key[1]), None)
    except (OSError, AttributeError):
        after_row = None
    after = _v4(after_row)
    lease_after = ((after_row or {}).get("dhcp") or {}).get("lease_until")
    lease = _lease(lease_after)
    good = [a for a in after if not a.startswith("169.254.")]
    # ipconfig отвечает кодом 0 и тогда, когда ничего не обновил: успех — только если сдвинулась аренда или адрес
    renewed = bool(lease_after and lease_after != lease_before) or (bool(good) and set(good) != set(before))

    if code is not None and winexec.needs_admin(out):
        level = "bad"
        verdict = "Обновить адрес не удалось: нужны права администратора (запусти LanMap от имени администратора)"
        log_text = f"Не удалось обновить адрес «{name}»: нет прав"
    elif code == 0 and good and not renewed:
        level = "warn"
        verdict = f"Windows не подтвердила обновление: адрес прежний ({good[0]}), срок аренды не сдвинулся"
        log_text = f"Адрес «{name}» не обновился"
    elif code == 0 and good:
        level = "ok"
        same = set(good) & set(before)
        verdict = (f"Адрес обновлён, остался прежним: {good[0]}" if same else
                   f"Новый адрес {good[0]}" + (f" (был {before[0]})" if before else ""))
        if lease:
            verdict += f", аренда до {lease}"
        log_text = f"Обновлён адрес «{name}»: " + (f"{before[0]} → {good[0]}" if before else good[0])
    else:
        level = "bad"
        if code is None:
            verdict = f"Роутер не выдал адрес за {int(timeout)} с — проверь кабель, Wi-Fi и роутер"
        elif after and not good:
            verdict = "Роутер не выдал адрес: Windows взяла временный 169.254.x.x — сети нет"
        else:
            verdict = "Обновить адрес не удалось — роутер (DHCP) не ответил или отказал"
        log_text = f"Не удалось обновить адрес «{name}»"
    ctx.log(name, log_text, level=level, cause=None if level == "ok" else (message or verdict),
            fields={"before": before, "after": after, "code": code, "renewed": renewed})
    summary = {"adapter": name, "before": before, "after": after, "lease_until": lease, "code": code,
               "message": None if level == "ok" else message}
    return nettools.result("renew", target, level, verdict, summary=summary,
                           raw={"explain": EXPLAIN.format(name=name)}, ctx=ctx)


def text(res: dict) -> list[str]:
    s = res.get("summary") or {}
    lines = [f"  адаптер: {s.get('adapter')}",
             "  было: " + (", ".join(s.get("before") or []) or "—"),
             "  стало: " + (", ".join(s.get("after") or []) or "—")]
    if s.get("message"):
        lines.append(f"  Windows: {s['message']}")
    return lines
