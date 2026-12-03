"""Командная строка: python -m lanmap <команда>."""
from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from pathlib import Path

from lanmap import __version__, netinfo, oui, registry
from lanmap.util import UserError, data_dir, norm_mac, read_json


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _pick_network(index: int | None, allow_large: bool) -> netinfo.LocalNet:
    from lanmap import ops
    try:
        return ops.pick_network(index, allow_large)
    except ops.OpError as exc:
        raise SystemExit(str(exc))


def _snapshot_arg(value: str | None, complete: bool = False) -> Path:
    from lanmap.scan import latest_snapshot, snapshots_dir
    if value:
        path = Path(value)
        if not path.exists():
            path = snapshots_dir() / value
        if not (path / "meta.json").exists():
            raise SystemExit(f"Не найден срез: {value}")
        return path
    latest = latest_snapshot(complete)
    if not latest:
        raise SystemExit("Срезов ещё нет. Сначала: python -m lanmap scan")
    return latest


def _resolve_mac(target: str) -> str:
    mac = norm_mac(target.partition("#")[0])
    if mac and "." not in target:
        return f"{mac}#{target.partition('#')[2]}" if "#" in target else mac
    from lanmap.scan import latest_snapshot
    snap = latest_snapshot(complete=True)
    model = read_json(snap / "devices.json", {}) if snap else {}
    for dev in model.get("devices", []):
        if target in dev["ips"] and dev.get("mac"):
            return dev["key"]
    raise SystemExit(f"Не нашёл MAC для «{target}». Укажи MAC (AA:BB:CC:DD:EE:FF) или IP из последнего среза.")


def cmd_interfaces(args) -> int:
    for n in netinfo.list_networks():
        mark = "✓" if n.default_choice else " "
        why = "" if n.default_choice else "  — " + "; ".join(n.reasons_skipped)
        print(f"{mark} [{n.if_index:>3}] {n.alias}: {n.network} (мой IP {n.local_ip}, шлюз {n.gateway or '—'}){why}")
    print(f"\nПрава администратора: {'да' if netinfo.is_admin() else 'нет'}")
    return 0


def cmd_scan(args) -> int:
    from lanmap.build import build
    from lanmap.scan import run_scan
    net = _pick_network(args.interface, args.allow_large)
    if not netinfo.is_admin():
        print("Внимание: запуск без прав администратора — часть будущих проверок будет пропущена.")
    snap = run_scan(net)
    return _finish_build(build, snap, args.open)


def _finish_build(build, snap: Path, open_report: bool, baseline: Path | None = None) -> int:
    from lanmap import changes
    from lanmap.build import output_dir
    model = build(snap, baseline)
    devs = model["devices"]
    sure = sum(1 for d in devs if d["identity"]["confidence"] >= 3)
    report = output_dir(snap) / "report.html"
    if report.parent.resolve() != snap.resolve():
        print(f"Срез вне каталога данных: он только читается, отчёт — в {report.parent}")
    diff = model.get("changes")
    if diff:
        print(diff["error"] if diff.get("error") else changes.summary(diff))
    print(f"Устройств: {len(devs)}, опознаны уверенно: {sure}. Отчёт: {report}")
    if open_report:
        webbrowser.open(report.as_uri())
    return 0


def cmd_build(args) -> int:
    from lanmap.build import build
    baseline = _snapshot_arg(args.compare) if args.compare else None
    return _finish_build(build, _snapshot_arg(args.snapshot), args.open, baseline)


def cmd_oui(args) -> int:
    if args.action == "update":
        from lanmap import ops
        if not args.source:
            print(f"Скачиваю весь публичный реестр IEEE ({oui.IEEE_URL}). Твои MAC никуда не отправляются.")
        try:
            count = ops.oui_update(args.source)["count"]
        except ops.OpError as exc:
            raise SystemExit(str(exc))
        print(f"База производителей обновлена: {oui.oui_path()} ({count} записей)")
    else:
        print(f"{oui.oui_path()}: {'есть' if oui.available() else 'нет'}")
    return 0


def cmd_import_codex(args) -> int:
    data = registry.load()
    added, skipped = registry.import_codex(data, Path(args.path))
    registry.save(data)
    print(f"Черновиков добавлено: {added}, пропущено: {skipped}. Файл: {registry.registry_path()}")
    print("Это предложения, а не факты: проверь и подтверди (python -m lanmap confirm <MAC|IP>).")
    return 0


def cmd_sign(args) -> int:
    from lanmap import ops
    mac = _resolve_mac(args.target)
    fields = {k: getattr(args, k) for k in registry.EDITABLE if getattr(args, k, None) is not None}
    try:
        _, entry = ops.sign(mac, fields, args.also_mac)
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    print(f"Подписано: {mac} → {entry.get('name', '(без названия)')}. Пересобери отчёт: python -m lanmap build")
    return 0


def cmd_confirm(args) -> int:
    data = registry.load()
    for target in args.targets:
        mac = _resolve_mac(target)
        if mac not in data["devices"]:
            print(f"{mac}: в реестре нет записи — используй sign")
            continue
        registry.sign(data, mac, {})
        print(f"Подтверждено: {mac} → {data['devices'][mac].get('name')}")
    registry.save(data)
    return 0


def cmd_finding(args) -> int:
    from lanmap import security
    snap = _snapshot_arg(None, complete=True)
    model = read_json(snap / "devices.json", {}) or {}
    sec = model.get("security")
    if sec is None:
        raise SystemExit("В последнем срезе ещё нет проверок. Пересобери: python -m lanmap build")
    if args.action == "list":
        if not sec["findings"]:
            print("Находок нет.")
        for f in sec["findings"]:
            status = security.EFFECTIVE_NAMES.get(f["status"], f["status"])
            print(f'П{f["priority"]}  {f["id"]:<20} {", ".join(f["ips"]) or f["key"]:<16} {status:<18} {f["detail"]}')
        for cid, why in sec.get("skipped", {}).items():
            print(f"не проверялось: {cid} — {why}")
        print("\nОтметить: python -m lanmap finding set <ПРОВЕРКА> <IP|MAC|all> <статус> [--reason «почему»]")
        print("Перепроверить по сети: python -m lanmap finding recheck <ПРОВЕРКА> <IP|MAC|all>")
        print("Статусы: " + ", ".join(f"{k} ({v})" for k, v in security.STATUSES.items()))
        return 0

    if args.action == "recheck":
        if not args.check or not args.target:
            raise SystemExit("Нужно: finding recheck <ПРОВЕРКА> <IP|MAC|all>")
        from lanmap import ops
        try:
            results = ops.recheck(args.check, args.target)
            ops.rebuild()
        except ops.OpError as exc:
            raise SystemExit(str(exc))
        for r in results:
            f = r["finding"]
            print(f'{f["id"]} · {f["title"]}: {security.RECHECK_NAMES[r["result"]]} — {r["detail"]}')
        print(f"Отчёт пересобран: {snap / 'report.html'}")
        return 0

    if not args.check or not args.target or not args.status:
        raise SystemExit("Нужно: finding set <ПРОВЕРКА> <IP|MAC|all> <статус>")
    from lanmap import ops
    try:
        targets = ops.set_finding(args.check, args.target, args.status, args.reason)
        ops.rebuild()
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    for f in targets:
        print(f'{f["id"]} · {f["title"]}: {security.STATUSES[args.status]}')
    print(f"Отчёт пересобран: {snap / 'report.html'}")
    return 0


def cmd_check(args) -> int:
    from lanmap import checklist
    snap = _snapshot_arg(None, complete=True)
    if args.action == "list":
        model = read_json(snap / "devices.json", {}) or {}
        cl = model.get("checklist")
        if cl is None:
            raise SystemExit("В последнем срезе ещё нет чек-листа. Пересобери: python -m lanmap build")
        names = {"ok": "выполнен", "fail": "не выполнен", "owner": "отмечаешь ты", "unknown": "нечем проверить"}
        print(f'Порядок в сети: {cl["score"]} из {cl["total"]}')
        for c in cl["criteria"]:
            frac = f' {c["done"]}/{c["total"]}' if c.get("total") else ""
            print(f'{c["id"]}  {names[c["status"]]:<16}{frac:<7} {c["title"]} — {c["why"]}')
        print("\nОтметить (E6, E8): python -m lanmap check set E8 done [--note «что сделал»]; снять — open")
        return 0
    if not args.code or not args.status:
        raise SystemExit("Нужно: check set <E6|E8> <done|open> [--note «…»]")
    from lanmap import ops
    try:
        ops.set_check(args.code, args.status, args.note)
        ops.rebuild()
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    print(f'{args.code.upper()}: {checklist.MARK_STATUSES[args.status]}')
    print(f"Отчёт пересобран: {snap / 'report.html'}")
    return 0


def cmd_serve(args) -> int:
    from lanmap import instance
    with instance.single() as first:
        if not first:  # LanMap для этой папки данных уже работает: открыть его, а не второй экземпляр
            info = instance.find_running(wait=30)
            if info is None:
                print("LanMap уже запущен, но не отвечает. Открой его из значка в трее или подожди минуту.")
                return 1
            if args.no_open:
                print("LanMap уже работает.")
            elif instance.attention(info):  # вкладка уже открыта — зовём её, а не плодим новую
                print("LanMap уже открыт во вкладке браузера — её заголовок мигает: «● LanMap уже здесь».")
            else:
                webbrowser.open(instance.url(info))
                print("LanMap уже работает — открыл его в браузере.")
            return 0
        return _serve(args)


def _serve(args) -> int:
    from lanmap import instance, server
    from lanmap.scan import latest_snapshot
    quiet = args.tray or sys.stdout is None  # режим трея (pythonw): консоли нет, вывод — в лог
    if quiet:
        log = instance.log_to_file()
        print(f"Запуск LanMap {__version__} в трее, лог: {log}")
    snap = latest_snapshot(complete=True)
    if snap:
        print("Пересобираю отчёт последнего среза текущими правилами…")
        ops_build(snap)
    httpd = server.make_server(args.port)
    httpd.quiet = quiet
    url = server.url_for(httpd)
    # в лог — адрес без ключа: файл лога не закрыт от других пользователей, как run.json
    print(f"LanMap: {url if not quiet else url.split('?')[0]}")
    print(f"Данные: {data_dir()}")
    if not quiet:
        print("Ссылка с ключом доступа действует, пока открыто это окно. Остановить — Ctrl+C.")
    if not netinfo.is_admin():
        print("Внимание: без прав администратора срез из интерфейса пропустит часть проверок.")
    if instance.publish(httpd.server_address[1], httpd.state.token) is None:
        print("Не удалось записать run.json с закрытыми правами: повторный запуск не найдёт этот LanMap.")
    try:
        if args.tray:
            httpd.state.start_tray(httpd, icon_wait=60)
        if not args.no_open:
            webbrowser.open(url)
        httpd.serve_forever()
        print("Выключено из интерфейса.")
    except KeyboardInterrupt:
        print("Остановлено.")
    except (UserError, OSError) as exc:
        print(f"LanMap не запустился: {exc}", file=sys.stderr)
        return 1
    finally:
        instance.withdraw()
        httpd.server_close()
    return 0


def cmd_schedule(args) -> int:
    """A2: срез по расписанию — показать или задать (off / daily ЧЧ:ММ / weekly ДЕНЬ ЧЧ:ММ)."""
    from lanmap import ops, schedule
    changes: dict = {}
    if args.mode:
        changes["mode"] = args.mode
    if args.time:
        changes["time"] = args.time
    if args.day is not None:
        changes["weekday"] = args.day - 1
    view = ops.schedule_set(changes) if changes else ops.schedule_view()
    if view.get("error"):
        print(f"Ошибка в настройках: {view['error']}")
    print(f"Срез по расписанию: {view['text']}")
    if view["mode"] != "off":
        print("Работает, пока LanMap в трее (serve --tray или автозапуск). Пропущенный срез догоняется при запуске.")
    return 0


def cmd_device(args) -> int:
    """B4: забыть / вернуть устройство в «Не в сети», склеить или разделить MAC."""
    from lanmap import ops
    key = _resolve_mac(args.target)
    try:
        if args.action in ("forget", "unforget"):
            ops.forget(key, args.action == "forget")
            print(("Спрятано из «Не в сети»: " if args.action == "forget" else "Снова показывается: ") + key)
        elif args.action == "merge":
            if not args.macs:
                raise SystemExit("Укажи MAC, которые склеить с устройством")
            res = ops.merge(key, args.macs)
            print(f"Склеено с {res['key']}: {', '.join(res['also_macs'])}")
        else:
            if len(args.macs or []) != 1:
                raise SystemExit("Укажи один MAC, который отделить")
            res = ops.unmerge(key, args.macs[0])
            print(f"Отделено. У {res['key']} склеено: {', '.join(res['also_macs']) or 'ничего'}")
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    print("Пересобери отчёт: python -m lanmap build")
    return 0


def cmd_notify(args) -> int:
    """A3: уведомления только о важном — показать или поменять категории и порог обрыва интернета."""
    from lanmap import ops
    changes: dict = {}
    if args.on or args.off:
        changes["categories"] = {**{k: True for k in args.on or []}, **{k: False for k in args.off or []}}
    if args.minutes is not None:
        changes["internet_minutes"] = args.minutes
    view = ops.notify_set(changes)["view"] if changes else ops.notify_view()
    for c in view["categories"]:
        extra = f' (дольше {view["internet_minutes"]} мин)' if c["key"] == "internet" else ""
        print(f'{"[x]" if c["on"] else "[ ]"} {c["key"]:<9} {c["label"]}{extra}')
    if changes:
        print("Сохранено. Работающий трей возьмёт настройки после перезапуска; из ⚙ — сразу.")
    return 0


def cmd_autostart(args) -> int:
    from lanmap import autostart
    if args.action == "status":
        st = autostart.status()
    else:
        st = autostart.set_enabled(args.action == "on")
    print(f"Автозапуск: {st['text']}")
    if st["state"] == "moved" and st.get("command"):
        print(f"Задача запускает: {st['command']} в {st.get('workdir') or '?'}")
    if st["state"] == "on":
        print("После входа в Windows LanMap сам появится в трее, без окон.")
    return 0


def ops_build(snap: Path) -> None:
    from lanmap.build import build
    try:
        build(snap)
    except Exception as exc:  # старый отчёт всё равно можно показать
        print(f"Не удалось пересобрать: {exc}")


def cmd_router(args) -> int:
    import getpass
    from lanmap import ops
    try:
        if args.action == "probe":
            print("Собираю, как роутер представляется (без пароля, только чтение)…", file=sys.stderr)
            print(ops.router_probe(), flush=True)
            print("Скопируй текст выше в заявку: https://github.com/padrefalcon2011-code/lanMap/issues/new/choose",
                  file=sys.stderr)
            return 0
        host = args.host or ops.gateway()
        if args.action == "forget":
            print("Удалено." if ops.router_forget(host) else "Сохранённого входа не было.")
            return 0
        status = ops.router_status(host)
        if not status["kind"]:
            raise SystemExit(f"Для роутера {host} пока нет модуля. Паспорт для заявки: python -m lanmap router probe")
        product = status["product"]
        if args.action == "login":
            print(f"Роутер {product} ({host}). Лучше отдельный пользователь с правами «Веб-конфигуратор» "
                  "и «Запретить сохранять настройки системы».")
            user = input("Логин: ").strip()
            password = getpass.getpass("Пароль (не отображается): ")
            saved = ops.router_login(user, password, host)
            print("Вход проверен, пароль сохранён в диспетчере учётных данных Windows "
                  f"(запись {saved['target']}). Проверь доступ: python -m lanmap router test")
            return 0
        check = ops.router_check(host)  # test: какие чтения доступны, без вывода личных данных
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    print(f"Роутер {product} ({host}), вход выполнен. Что доступно для чтения:")
    for r in check["rows"]:
        print(f"  {'✓' if r['ok'] else '✗'} {r['name']:15} {r['path']:25} {r['info']}")
    print(vpn_lines(check["vpn"], check["vpn_kinds"]))
    return 0


def vpn_lines(tunnels: list[dict], kinds: list[str]) -> str:
    """VPN роутера списком: вид, роль, включён ли, канал, рукопожатие. Без адресов и ключей."""
    if not kinds:
        return "VPN: модуль роутера VPN не читает — нечем проверить."
    if not tunnels:
        return f"VPN: туннелей нет (проверены виды: {', '.join(kinds)})."
    role = {"client": "клиент", "server": "сервер", None: "роль ?"}
    out = [f"VPN роутера: {len(tunnels)}"]
    for t in tunnels:
        if not t["enabled"]:
            state = "○ выключен"
        elif t["link"]:
            state = "● поднят"
        elif t["link"] is False:
            state = "✗ включён, канал не поднят"
        else:
            state = "? канал неизвестен"
        kind = t["kind"] + (" (AmneziaWG)" if t.get("amnezia") else "")
        out.append(f"  {state:28} {t['id']:12} {kind:24} {role.get(t['role'], t['role'])}"
                   + (f" · «{t['label']}»" if t["label"] else ""))
        for p in t["peers"]:
            if p["handshake"] == "never":
                hs = "рукопожатия не было"
            elif p["last_handshake_s"] is not None:
                hs = f"рукопожатие {p['last_handshake_s']} с назад"
            else:
                hs = "рукопожатие ?"
            traffic = f", принято {_size(p['rx'])}, отправлено {_size(p['tx'])}" if p["rx"] is not None else ""
            out.append(f"      пир {p['fp'] or '?'}: {hs}{traffic}")
    return "\n".join(out)


PC_SOURCES = {"adapters": "адаптеры", "services": "службы WireGuard", "ras": "VPN Windows", "wg": "рукопожатия"}


def pc_vpn_lines(pc: dict) -> str:
    """VPN этого ПК списком: состояние, вид, откуда видно, рукопожатия. Без адресов и ключей."""
    checked = ", ".join(PC_SOURCES.get(c, c) for c in pc.get("checked") or []) or "ничего"
    out = [f"VPN этого ПК: {len(pc['tunnels'])} (проверено: {checked})"]
    for t in pc["tunnels"]:
        if t["enabled"] is False:
            state = "○ выключен"
        elif t["link"]:
            state = "● поднят"
        elif t["link"] is False:
            state = "✗ включён, канал не поднят" if t["enabled"] else "○ не подключён"
        else:
            state = "? канал неизвестен"
        kind = t["kind"] if t["confidence"] == "known" else "возможно, VPN"
        extra = " · весь трафик" if t.get("default_route") else ""
        out.append(f"  {state:28} {kind:14}" + (f" «{t['label']}»" if t.get("label") else "") + extra)
        for p in t.get("peers") or []:
            if p.get("handshake") == "never":
                hs = "рукопожатия не было"
            elif p.get("last_handshake_s") is not None:
                hs = f"рукопожатие {p['last_handshake_s']} с назад"
            else:
                hs = "рукопожатие ?"
            traffic = f", принято {_size(p['rx'])}, отправлено {_size(p['tx'])}" if p.get("rx") is not None else ""
            out.append(f"      пир {p.get('fp') or '?'}: {hs}{traffic}")
        if t.get("rx") is not None and not t.get("peers") and t.get("link"):
            out.append(f"      принято {_size(t['rx'])}, отправлено {_size(t['tx'])}")
        for note in t.get("notes") or []:
            out.append(f"      {note}")
    for source, text in (pc.get("errors") or {}).items():
        out.append(f"  ! {PC_SOURCES.get(source, source)}: {text}")
    return "\n".join(out)


VPN_STATES = {"up": ("●", "работает"), "degraded": ("◐", "с перебоями"), "down": ("✗", "не работает"),
              "idle": ("◌", "без трафика"), "off": ("○", "выключен"), "unknown": ("?", "нечем проверить")}
NET_STATES = {"ok": "есть", "fail": "нет", "unknown": "нечем проверить"}


def vpn_status_lines(report: dict) -> str:
    """`vpn status`: состояние и причина по каждому туннелю. Без адресов и ключей."""
    from lanmap import vpn
    net = report.get("internet") or {}
    head = [f"Интернет: {NET_STATES.get(net.get('internet'), '?')}"]
    if report.get("router"):
        head.append("роутер: " + ("на связи" if report["router"]["state"] == "up" else "недоступен"))
    elif report.get("router_error"):
        head.append(f"роутер: {report['router_error']}")
    out = [" · ".join(head)]
    tunnels = report.get("tunnels") or []
    watched = [t for t in tunnels if t["watch"]]
    if not tunnels:
        out.append("VPN: туннелей не видно (ни на этом ПК, ни в роутере).")
        return "\n".join(out)
    live = [t for t in watched if t["state"] != "off"]
    extra = [f"выключено {len(watched) - len(live)}"] if len(live) < len(watched) else []
    extra += [f"не отслеживается {len(tunnels) - len(watched)}"] if len(watched) < len(tunnels) else []
    out.append(f"VPN: работают {sum(t['state'] in ('up', 'degraded') for t in live)} из {len(live)}"
               + (f" · {', '.join(extra)}" if extra else ""))
    hint = False
    for t in tunnels:
        icon, word = VPN_STATES.get(t["state"], ("?", t["state"]))
        if not t["watch"]:
            icon, word = "·", f"не отслеж., {word}"
        kind = t["kind"] or "вручную"
        role = " · сервер" if t.get("role") == "server" else ""
        label = f" «{t['label']}»" if t.get("label") else ""
        out.append(f"  {icon} {word:16} {vpn.WHERE.get(t['where'], t['where']):8} {kind:10}{label}{role}")
        why = t.get("diagnosis") or t.get("cause")
        if why and t["state"] not in ("up", "off"):
            out.append(f"      {why}")
        if t.get("target_rtt_ms") is not None:
            out.append(f"      цель отвечает: {t['target_rtt_ms']:.0f} мс")
        hint = hint or (t["watch"] and t["state"] in ("idle", "up") and not t.get("target_set")
                        and t.get("role") != "server")
        for note in t.get("notes") or []:
            if note != why:
                out.append(f"      · {note}")
        if t.get("carries_internet"):
            out.append("      · через него идёт интернет этого ПК")
        out += vpn_users_lines(t)
    for source, text in (report.get("pc_errors") or {}).items():
        out.append(f"  ! {PC_SOURCES.get(source, source)}: {text}")
    if hint:
        out.append("Совет: задай цель за VPN (адрес, который отвечает только через туннель) в data/vpn.json — "
                   "тогда «работает» значит, что данные правда ходят.")
    return "\n".join(out)


def vpn_users_lines(t: dict) -> list[str]:
    """Кто ходит через туннель роутера (vpn.tunnel_users): политики и имена (● — в сети), остальные — числом."""
    from lanmap.report_vpn import rest_text
    u = t.get("users")
    if not isinstance(u, dict) or t.get("state") == "off":
        return []
    users = u.get("users") or []
    rest = rest_text(u.get("rest"))
    if not users and not rest:
        return ["      · через него никто не ходит: ни политика, ни маршрут роутера не ведут в туннель"]
    out = []
    if users:
        pols = [p["name"] for p in u.get("policies") or []]
        head = f"      · ходят: {len(users)}, в сети {sum(1 for x in users if x.get('active'))}"
        out.append(head + (f" (политика «{'», «'.join(pols)}»)" if pols else ""))
        out.append("        " + ", ".join(("●" if x.get("active") else "○") + " " + (x.get("name") or x.get("mac") or "?")
                                          + (" (часть адресов)" if x.get("mode") == "part" else "") for x in users))
    if rest:
        out.append(f"      · {rest[0].lower()}{rest[1:]}")
    return out


def _yes_no(text: str) -> bool:
    low = text.strip().lower()
    if low in ("yes", "y", "да", "true", "1", "on"):
        return True
    if low in ("no", "n", "нет", "false", "0", "off"):
        return False
    raise UserError(f"Ожидалось yes или no, а не {text[:20]!r}")


def _endpoint_arg(text: str, what: str) -> dict:
    from lanmap import vpn
    ep = vpn.split_endpoint(text)
    if ep is None:
        raise UserError(f"{what}: нужен адрес или адрес:порт")
    return ep


def _cfg_line(cfg: dict) -> str:
    t = cfg.get("target")
    target = "не задана"
    if t:
        target = t["host"] + (f":{t['port']}" if t.get("port") else " (ping)")
    parts = [f"имя: {cfg.get('label') or '—'}", f"цель: {target}",
             f"следить: {'да' if cfg.get('watch', True) else 'нет'}",
             f"должен быть всегда: {'да' if cfg.get('must_be_up') else 'нет'}",
             f"уведомлять: {'да' if cfg.get('notify', True) else 'нет'}",
             f"чувствительность: {cfg.get('sensitivity', 'normal')}"]
    return "\n".join("  " + p for p in parts)


def _vt_mode() -> bool:
    """Включает ANSI-последовательности в консоли Windows; True, если stdout — терминал с их поддержкой."""
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not k.GetConsoleMode(h, ctypes.byref(mode)):
                return False
            return bool(k.SetConsoleMode(h, mode.value | 0x0004))
        except Exception:
            return False
    return True


def vpn_history_lines(tid: str, days: int, journal=None, now: float | None = None) -> str:
    """`vpn history`: доступность за период и последние события туннеля из журнала присмотра."""
    import time
    from lanmap import journal as journal_mod
    from lanmap import vpn
    from lanmap.report_vpn import _pct
    now = time.time() if now is None else now
    journal = journal or journal_mod.Journal(data_dir())
    since = now - days * 86400
    rows = [r for r in journal.stats(vpn.JOB, since, now) if r.get("subject") == tid]
    events = [e for e in journal.read(since, now, job=vpn.JOB) if e.get("subject") == tid and e.get("text")]
    if not rows and not events:
        return "Присмотр за этим туннелем ещё не копил данных."
    out = [f"Туннель {tid}, за {days} дн."]
    day = [r for r in rows if r["hour"] >= journal_mod.hour_of(now - 86400)]
    for name, part in (("за 24 ч", day), (f"за {days} дн.", rows)):
        av = journal_mod.availability(part)
        out.append(f"  работал {name}: {_pct(av['ratio'])}" if av["ratio"] is not None
                   else f"  работал {name}: не наблюдали")
    if events:
        out.append("Последние события:")
        for e in events[-10:][::-1]:
            out.append(f"  {time.strftime('%d.%m %H:%M', time.localtime(e['at']))}  {e['text']}")
    return "\n".join(out)


def _vpn_watch(args) -> int:
    """`vpn watch`: один живой движок, опрос раз в --every секунд (не меньше 10), Ctrl+C — выход."""
    import time
    from lanmap import ops, vpn
    every = max(10, args.every)
    prober = vpn.Prober()
    engine = vpn.Engine(prober=prober, book=vpn.ServerBook(vpn.state_path()))
    router = None
    try:
        net = ops.pick_network(allow_large=True)
        gw = args.host or net.gateway
        router = vpn.RouterSource(gw, net.mac) if gw else None
    except UserError:
        pass
    tty = _vt_mode()
    try:
        while True:
            try:
                text = vpn_status_lines(engine.observe(vpn.gather(args.host, router=router, prober=prober)))
            except UserError as exc:
                text = f"Опрос не удался: {exc}"
            except Exception as exc:
                text = f"Опрос не удался ({type(exc).__name__})"
            stamp = time.strftime("%H:%M:%S")
            if tty:
                print(f"\x1b[2J\x1b[HLanMap · VPN · {stamp} · раз в {every} с · Ctrl+C — выход\n{text}", flush=True)
            else:
                print(f"--- {stamp}\n{text}", flush=True)
            time.sleep(every)
    except KeyboardInterrupt:
        return 0


def cmd_vpn(args) -> int:
    """VPN: list — что есть, status / watch — работает ли, set / add / remove — настройки, history — история."""
    from lanmap import ops, vpn
    action = args.action
    if action == "status":
        try:
            report = vpn.status(args.host)
        except Exception as exc:
            print(str(exc) if isinstance(exc, UserError) else f"Опрос VPN не удался ({type(exc).__name__})",
                  file=sys.stderr)
            return vpn.EXIT_UNKNOWN
        code = vpn.exit_code(report)
        if args.json:
            data = vpn.raw(report)
            # users — MAC и имена клиентов роутера: личное, во внешний мониторинг не отдаём
            data["tunnels"] = [{k: v for k, v in t.items() if k != "users"} for t in data["tunnels"]]
            print(json.dumps({**data, "exit": code}, ensure_ascii=False, indent=2))
        else:
            print(vpn_status_lines(report))
        return code
    if action == "watch":
        return _vpn_watch(args)
    if action == "set":
        if not args.id:
            raise UserError("Укажи id туннеля (смотри `vpn status --json`)")
        if args.target is not None and args.no_target:
            raise UserError("--target и --no-target вместе нельзя")
        fields = vpn.current_fields(args.id)
        if args.label is not None:
            fields["label"] = args.label
        if args.target is not None:
            fields["target"] = _endpoint_arg(args.target, "Цель за VPN")
        if args.no_target:
            fields.pop("target", None)
        for key in ("watch", "must_be_up", "notify"):
            if getattr(args, key) is not None:
                fields[key] = _yes_no(getattr(args, key))
        if args.sensitivity is not None:
            fields["sensitivity"] = args.sensitivity
        print(f"Туннель {args.id} сохранён:\n" + _cfg_line(ops.vpn_set(args.id, fields)))
        return 0
    if action == "add":
        if not args.name or not args.target:
            raise UserError("Для add нужны --name и --target")
        fields = {"label": args.name, "target": _endpoint_arg(args.target, "Цель за VPN")}
        if args.server:
            fields["server"] = _endpoint_arg(args.server, "Сервер VPN")
        print(f"Добавлен ручной туннель {ops.vpn_add(fields)}. Проверить: python -m lanmap vpn status")
        return 0
    if action == "remove":
        if not args.id or not args.id.startswith("manual:"):
            raise UserError("Удалять можно только ручные туннели: remove manual:<n>")
        ops.vpn_remove(args.id)
        print(f"Туннель {args.id} удалён.")
        return 0
    if action == "history":
        if not args.id:
            raise UserError("Укажи id туннеля")
        if not 1 <= args.days <= 31:
            raise UserError("--days: от 1 до 31")
        print(vpn_history_lines(args.id, args.days))
        return 0
    result = ops.vpn_list(args.host)
    print(pc_vpn_lines(result["pc"]))
    router = result["router"]
    if router["error"]:
        print(f"VPN роутера: нечем проверить — {router['error']}. Вход: python -m lanmap router login")
    else:
        print(vpn_lines(router["tunnels"], router["kinds"]))
    return 0


def _size(n) -> str:
    if not isinstance(n, (int, float)):
        return "?"
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024


def cmd_camera(args) -> int:
    import getpass
    from lanmap import ops
    try:
        if args.action == "forget":
            print("Удалено." if ops.camera_forget(args.target) else "Сохранённого пароля не было.")
            return 0
        if args.action == "login":
            st = ops.camera_status(args.target)
            print(f"Камера {st['key']}. Пароль проверю настоящим кадром и сохраню в диспетчере учётных данных Windows. "
                  "Лучше отдельный пользователь камеры только для просмотра.")
            user = input("Логин: ").strip()
            password = getpass.getpass("Пароль (не отображается): ")
            saved, image = ops.camera_login(args.target, user, password)
            print(f"Кадр получен ({len(image) // 1024} КБ), пароль сохранён (запись {saved['target']}).")
        else:
            image = ops.camera_snapshot(args.target)
        if args.out:
            Path(args.out).write_bytes(image)
            print(f"Кадр сохранён: {args.out}")
        elif args.action == "snapshot":
            print(f"Кадр получен ({len(image) // 1024} КБ). Чтобы сохранить его, добавь --out кадр.jpg")
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    return 0


def cmd_launch(args) -> int:
    from lanmap import launch, ops
    try:
        print(ops.launch(args.target, args.action, ack=args.ack)["message"])
    except ops.OpError as exc:
        url = getattr(exc, "url", None)
        text = f"{launch.TELNET_WARNING}\nЕсли всё равно нужно: добавь --ack" if getattr(exc, "need_ack", False) else str(exc)
        raise SystemExit(text + (f"\nАдрес потока: {url}" if url else ""))
    return 0


def cmd_link(args) -> int:
    """Минутный тест связи: ping до устройства и до роутера раз в секунду."""
    from lanmap import linktest, ops

    def tick(p):
        if p["done"] % 10 == 0 or p["done"] == p["total"]:
            print(f'  {p["done"]} с из {p["total"]}: ' + linktest.line("устройство", p["target"])
                  + ("; " + linktest.line("роутер", p["gw"]) if p.get("gw") else ""), flush=True)
    try:
        print(f"Тест связи с {args.ip}: {args.seconds} с, ping раз в секунду (и до роутера для сравнения)")
        r = ops.link_test(args.ip, args.seconds, on_tick=tick)
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    print(linktest.line("До устройства", r["target"]))
    if r["gw"]:
        print(linktest.line("До роутера   ", r["gw"]))
    print({"good": "✓", "warn": "!", "crit": "✗"}[r["level"]], r["text"])
    return 0


def cmd_internet(args) -> int:
    """Есть ли интернет прямо сейчас: шлюз и якоря из data/watch.json (один опрос, как у присмотра)."""
    from lanmap import internet
    if getattr(args, "outages", False):   # журналу обрывов настройки не нужны
        return _internet_outages(args)
    settings = internet.load_settings()
    wan = internet.WanSource()
    obs = internet.check_once(settings["anchors"], wan=wan, dns_name=settings["dns_name"])
    words = {"ok": "✓", "fail": "✗", "unknown": "?"}
    gw = "отвечает" if obs.gateway == "ok" else ("молчит" if obs.gateway == "fail" else "нет сети")
    if obs.gateway == "ok" and obs.gateway_rtt is not None:
        gw += f", {obs.gateway_rtt:.0f} мс"
    print(f"{words[obs.gateway]} Роутер: {gw}")
    for a in obs.anchors:
        state = a["skipped"] or (f"{a['rtt_ms']} мс" if a["rtt_ms"] is not None else "нет ответа")
        print(f"    якорь {a['ip']}: {state}")
    seen = {"ok": "видит провайдера", "fail": "не видит провайдера",
            "unknown": "нечем проверить" + (f" ({wan.why})" if wan.why else "")}[obs.wan]
    print(f"{words[obs.wan]} Роутер ↔ провайдер: {seen}")
    inet = {"ok": "есть", "fail": "нет", "unknown": "нечем проверить"}[obs.internet]
    print(f"{words[obs.internet]} Интернет: {inet}" + (f" — {obs.cause}" if obs.cause else ""))
    dns = {"ok": "отвечает", "fail": "не отвечает", "unknown": "не проверялся"}[obs.dns]
    print(f"{words[obs.dns]} DNS этого ПК: {dns}")
    if not settings["enabled"]:
        print("Присмотр за интернетом выключен в data/watch.json (internet.enabled)")
    return 0 if obs.internet == "ok" else 1




def _internet_outages(args) -> int:
    """Журнал обрывов за N дней и (--provider) текст для провайдера."""
    from lanmap import internet
    from lanmap.journal import Journal
    days = 7 if args.days is None else args.days
    if not 1 <= days <= 400:
        raise SystemExit("--days: от 1 до 400")
    journal = Journal()
    if args.provider:
        print(internet.provider_text(journal, days))
        return 0
    rows = internet.outages(journal, days)
    if not rows:
        print(f"Обрывов за {days} дн. не было (или присмотр не работал)")
    for o in rows:
        print("  " + internet.outage_line(o))
    av = internet.availability(journal, days)
    if av["ratio"] is not None:
        print(f"Интернет был {internet.pct(av['ratio'])} времени наблюдения за {days} дн.")
    return 0


def cmd_tool(args) -> int:
    """Сетевой инструмент: вывод одной строкой и подробности; --json — результат целиком. Ctrl+C — «Стоп»."""
    import threading
    from lanmap import nettools
    opts = {k: getattr(args, k) for k in nettools.OPTS if getattr(args, k) not in (None, False)}
    stop = threading.Event()

    def tick(p):
        if not args.json and p.get("line"):
            print("  " + p["line"], flush=True)

    box: dict = {}

    def work():
        ctx = nettools.Context(on_progress=tick, stop=stop)
        try:
            box["result"] = nettools.run(args.name, args.target, opts, ctx)
        except nettools.NeedConfirm as exc:
            box["confirm"] = str(exc)
        except UserError as exc:
            box["error"] = str(exc)
        except Exception as exc:  # noqa: BLE001 — показать текстом, а не трассировкой из потока
            box["error"] = f"Ошибка LanMap: {exc or exc.__class__.__name__}"

    for _ in range(2):  # второй заход — только после подтверждения действия на этом ПК (Р6)
        box.clear()
        worker = threading.Thread(target=work, name="lanmap-tool", daemon=True)
        worker.start()
        while worker.is_alive():
            try:
                worker.join(0.2)
            except KeyboardInterrupt:
                stop.set()
                if not args.json:
                    print("  Стоп — собираю то, что успели…", flush=True)
        if "confirm" not in box:
            break
        if args.json or not sys.stdin.isatty():
            raise SystemExit(box["confirm"] + ". Чтобы выполнить, добавь --yes")
        print(box["confirm"] + ".")
        try:
            answer = input("Выполнить? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer not in ("y", "yes", "д", "да"):
            print("Отменено — ничего не менял")
            return 1
        opts["confirm"] = True
    if "error" in box:
        raise SystemExit(box["error"])
    res = box["result"]
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        print("\n".join(nettools.text(res)))
    return {"ok": 0, "warn": 1, "bad": 2}[res["level"]]


def cmd_ai(args) -> int:
    from lanmap import ops
    try:
        if args.action == "prompt":
            print(ops.ai_prompt(args.target, args.names, args.raw))
            return 0
        answer = Path(args.answer).read_text("utf-8") if args.answer else sys.stdin.read()
        if args.action == "check":
            r = ops.ai_check(args.target, answer)
            print(f"{r['type_label'] or '—'}: {r['vendor'] or '—'} {r['model'] or ''} ({r['confidence_label']})")
            print(r["explanation"])
            for c in r["checks"]:
                print(f"  • {c}")
            if r["rule"]:
                others = ", ".join(r["rule_others"]) or "больше ни к одному"
                print(f"Правило подходит к этому устройству и ещё: {others}")
            elif r["rule_error"]:
                print(f"Правило не годится: {r['rule_error']}")
            return 0
        done = ops.ai_apply(args.target, answer, to_registry=not args.no_registry, save_rule=not args.no_rule)
        ops.rebuild()
        print("Записано:" + (" реестр" if done["registry"] else "") + (f" правило {done['rule']}" if done["rule"] else ""))
    except ops.OpError as exc:
        raise SystemExit(str(exc))
    return 0


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    parser = argparse.ArgumentParser(prog="lanmap", description="Срез и опознание устройств локальной сети. Только чтение.")
    parser.add_argument("--version", action="version", version=f"LanMap {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("interfaces", help="показать сети компьютера и какая будет сканироваться")
    p.set_defaults(func=cmd_interfaces)

    p = sub.add_parser("scan", help="сделать новый срез сети и отчёт")
    p.add_argument("--interface", type=int, help="номер интерфейса (из команды interfaces)")
    p.add_argument("--allow-large", action="store_true", help="разрешить сеть больше /22")
    p.add_argument("--open", action="store_true", help="открыть отчёт в браузере")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("build", help="пересобрать опознание и отчёт по сохранённому срезу (без сканирования)")
    p.add_argument("snapshot", nargs="?", help="папка среза (по умолчанию последний)")
    p.add_argument("--compare", metavar="СРЕЗ", help="с каким срезом сравнивать (по умолчанию — предыдущий)")
    p.add_argument("--open", action="store_true")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("oui", help="база производителей по MAC (IEEE)")
    p.add_argument("action", choices=["update", "status"])
    p.add_argument("--from", dest="source", help="взять из локального файла oui.txt вместо скачивания")
    p.set_defaults(func=cmd_oui)

    p = sub.add_parser("import-codex", help="черновики реестра из папки среза Codex")
    p.add_argument("path")
    p.set_defaults(func=cmd_import_codex)

    p = sub.add_parser("sign", help="подписать устройство в реестре (подтверждено владельцем)")
    p.add_argument("target", help="MAC или IP из последнего среза")
    for key in registry.EDITABLE:
        p.add_argument(f"--{key}")
    p.add_argument("--also-mac", action="append", help="другой MAC этого же устройства (склейка)")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("confirm", help="подтвердить черновики реестра как есть")
    p.add_argument("targets", nargs="+", help="MAC или IP")
    p.set_defaults(func=cmd_confirm)

    p = sub.add_parser("finding", help="находки безопасности: список и отметки (в работе, исправлена, принята…)")
    p.add_argument("action", choices=["list", "set", "recheck"])
    p.add_argument("check", nargs="?", help="идентификатор проверки, например TELNET_OPEN")
    p.add_argument("target", nargs="?", help="IP или MAC устройства из последнего среза, или all")
    p.add_argument("status", nargs="?", help="open, in_progress, fixed, accepted, na")
    p.add_argument("--reason", help="почему (для «принята осознанно» и «не применимо»)")
    p.set_defaults(func=cmd_finding)

    p = sub.add_parser("check", help="чек-лист E1–E9: список и отметки владельца (прошивки, резервные копии)")
    p.add_argument("action", choices=["list", "set"])
    p.add_argument("code", nargs="?", help="критерий: E6 или E8")
    p.add_argument("status", nargs="?", help="done или open")
    p.add_argument("--note", help="что сделано (например, «восстановил файл из копии 18.11»)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("serve", help="локальный веб-интерфейс: отчёт с кнопками (срез, подписать, отметить)")
    p.add_argument("--port", type=int, default=7480, help="порт (по умолчанию 7480; если занят — любой свободный)")
    p.add_argument("--no-open", action="store_true", help="не открывать браузер")
    p.add_argument("--tray", action="store_true",
                   help="сразу в трей с присмотром; вывод — в data/logs/lanmap.log (для автозапуска через pythonw)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("device", help="чистый список: забыть / вернуть устройство, склеить / разделить MAC")
    p.add_argument("action", choices=["forget", "unforget", "merge", "unmerge"])
    p.add_argument("target", help="IP, MAC или ключ устройства")
    p.add_argument("macs", nargs="*", help="MAC для merge / unmerge")
    p.set_defaults(func=cmd_device)

    p = sub.add_parser("schedule", help="срез по расписанию, пока LanMap в трее: выключено / каждый день / раз в неделю")
    p.add_argument("mode", nargs="?", choices=["off", "daily", "weekly"])
    p.add_argument("--time", metavar="ЧЧ:ММ", help="время среза, например 03:00")
    p.add_argument("--day", type=int, choices=range(1, 8), metavar="1-7", help="день недели для weekly: 1 — понедельник … 7 — воскресенье")
    p.set_defaults(func=cmd_schedule)

    from lanmap.importance import CATEGORIES, MINUTE_CHOICES
    p = sub.add_parser("notify", help="уведомления трея только о важном: категории и порог обрыва интернета")
    p.add_argument("--on", action="append", choices=list(CATEGORIES), metavar="КАТЕГОРИЯ",
                   help="включить категорию: " + ", ".join(CATEGORIES))
    p.add_argument("--off", action="append", choices=list(CATEGORIES), metavar="КАТЕГОРИЯ", help="выключить категорию")
    p.add_argument("--minutes", type=int, choices=MINUTE_CHOICES, help="уведомлять об обрыве интернета дольше N минут")
    p.set_defaults(func=cmd_notify)

    p = sub.add_parser("autostart", help="запуск вместе с Windows: задача Планировщика при входе, сразу в трей")
    p.add_argument("action", choices=["on", "off", "status"])
    p.set_defaults(func=cmd_autostart)

    p = sub.add_parser("router", help="вход в роутер (только чтение) и проверка доступа")
    p.add_argument("action", choices=["login", "test", "forget", "probe"],
                   help="probe — обезличенный «паспорт» роутера для заявки на модуль")
    p.add_argument("--host", help="адрес роутера (по умолчанию шлюз)")
    p.set_defaults(func=cmd_router)

    p = sub.add_parser("camera", help="стоп-кадр с камеры по ONVIF (пароль вводит владелец)")
    p.add_argument("action", choices=["login", "snapshot", "forget"])
    p.add_argument("target", help="ключ, MAC или IP камеры из последнего среза")
    p.add_argument("--out", help="куда сохранить кадр (JPEG); без него кадр только проверяется")
    p.set_defaults(func=cmd_camera)

    p = sub.add_parser("launch", help="открыть программу для устройства: SSH, общие папки, RDP, видео, Telnet, разбудить")
    p.add_argument("target", help="ключ, MAC или IP устройства из последнего среза")
    p.add_argument("action", choices=["ssh", "smb", "rdp", "vlc", "telnet", "wol"])
    p.add_argument("--ack", action="store_true", help="для Telnet: понимаю, что пароль пойдёт открытым текстом")
    p.set_defaults(func=cmd_launch)

    p = sub.add_parser("link", help="минутный тест связи: ping до устройства и до роутера, медиана и потери")
    p.add_argument("ip")
    p.add_argument("--seconds", type=int, default=60)
    p.set_defaults(func=cmd_link)

    p = sub.add_parser("vpn", help="VPN: list, status [--json] (коды выхода 0–3), watch, set, add, remove, history")
    p.add_argument("action", choices=["list", "status", "watch", "set", "add", "remove", "history"])
    p.add_argument("id", nargs="?", help="set / remove / history: id туннеля (router:…, pc:…, manual:<n>)")
    p.add_argument("--host", help="адрес роутера (по умолчанию — шлюз)")
    p.add_argument("--json", action="store_true", help="status: JSON без адресов и ключей, поле exit — код выхода")
    p.add_argument("--every", type=int, default=30, help="watch: раз в сколько секунд (от 10, по умолчанию 30)")
    p.add_argument("--days", type=int, default=7, help="history: за сколько дней (1–31)")
    p.add_argument("--label", help="set: своё имя туннеля")
    p.add_argument("--target", help="set / add: цель за VPN, хост или хост:порт")
    p.add_argument("--no-target", action="store_true", help="set: убрать цель")
    p.add_argument("--watch", metavar="yes|no", help="set: следить за туннелем")
    p.add_argument("--must-be-up", dest="must_be_up", metavar="yes|no", help="set: должен работать всегда")
    p.add_argument("--notify", metavar="yes|no", help="set: уведомлять о сбоях")
    p.add_argument("--sensitivity", help="set: чувствительность (см. vpn.SENSITIVITY)")
    p.add_argument("--name", help="add: имя нового ручного туннеля")
    p.add_argument("--server", help="add: адрес сервера VPN (хост или хост:порт), по желанию")
    p.set_defaults(func=cmd_vpn)

    p = sub.add_parser("internet", help="есть ли интернет прямо сейчас: ping роутера и якорей из data/watch.json")
    p.add_argument("--outages", action="store_true", help="журнал обрывов: когда, сколько и на каком участке")
    p.add_argument("--days", type=int, help="за сколько дней (по умолчанию 7)")
    p.add_argument("--provider", action="store_true", help="с --outages: текст для провайдера (без адресов сети)")
    p.set_defaults(func=cmd_internet)

    from lanmap.nettools import TOOLS
    p = sub.add_parser("tool", help="сетевые инструменты: " + ", ".join(TOOLS) + " (коды выхода: 0 ok, 1 warn, 2 bad)",
                       formatter_class=argparse.RawDescriptionHelpFormatter,
                       description="\n".join(f"  {k:9} {v[2]}" for k, v in TOOLS.items()))
    p.add_argument("name", choices=list(TOOLS))
    p.add_argument("target", nargs="?", help="имя узла или IP (для ping, trace, port, mtu, dns; у time — по желанию); у site — адрес сайта; "
                                             "у renew — имя адаптера (без него — основной)")
    p.add_argument("--json", action="store_true", help="результат целиком в JSON")
    p.add_argument("--count", type=int, help="ping: сколько пакетов (по умолчанию 10)")
    p.add_argument("--seconds", type=int, help="ping / trace --continuous: сколько секунд (до 600)")
    p.add_argument("--size", type=int, help="ping: размер данных в байтах (0–1472)")
    p.add_argument("--df", action="store_true", help="ping: не фрагментировать")
    p.add_argument("--port", type=int, help="port: номер порта 1–65535")
    p.add_argument("--type", help="dns: A, AAAA, CNAME, MX, TXT, NS, SOA, PTR или all")
    p.add_argument("--probes", type=int, help="trace: проб на шаг (1–3)")
    p.add_argument("--hops", type=int, help="trace: сколько шагов (до 30)")
    p.add_argument("--continuous", action="store_true", help="trace: непрерывно, потери на каждом шаге (как MTR)")
    p.add_argument("--names", action="store_true", help="trace: имена шагов (обратный DNS)")
    p.add_argument("--internet", action="store_true", help="conns: только соединения в интернет")
    p.add_argument("--yes", dest="confirm", action="store_true",
                   help="renew: выполнить без вопроса (связь на адаптере пропадёт на несколько секунд)")
    p.set_defaults(func=cmd_tool)

    p = sub.add_parser("ai", help="«Разобрать с ИИ»: промт для твоего ИИ и приём его ответа (в реестр и правила)")
    p.add_argument("action", choices=["prompt", "check", "apply"])
    p.add_argument("target", help="ключ, MAC или IP устройства из последнего среза")
    p.add_argument("--names", action="store_true", help="добавить в промт имя, которое устройство сообщает сети")
    p.add_argument("--raw", action="store_true",
                   help="добавить сырые строки устройства: заголовки страниц, баннеры (в них бывает имя или адрес)")
    p.add_argument("--answer", help="файл с ответом ИИ (без него — читается из стандартного ввода)")
    p.add_argument("--no-registry", action="store_true", help="не записывать тип и модель в реестр")
    p.add_argument("--no-rule", action="store_true", help="не сохранять правило")
    p.set_defaults(func=cmd_ai)

    args = parser.parse_args(argv)
    if os.name != "nt":
        print("Пока поддерживается только Windows.", file=sys.stderr)
    try:
        return args.func(args)
    except UserError as exc:  # испорченный файл в data/ и т. п.: понятный текст вместо трассировки
        raise SystemExit(str(exc))
