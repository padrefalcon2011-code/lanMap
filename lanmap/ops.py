"""Действия владельца над последним срезом: подписать устройство, отметить находку или критерий чек-листа.

Общие для командной строки и локального веб-интерфейса. Пишут только в data/ (реестр, findings.json,
checklist.json, oui.txt) и пересобирают отчёт; сеть и устройства не трогают. Вход в роутер — только
проверка логина и чтение, пароль уходит в диспетчер учётных данных Windows.
"""
from __future__ import annotations

from pathlib import Path

from lanmap import netinfo, registry
from lanmap.util import UserError, norm_mac, now_iso, read_json, read_state

# Понятная человеку ошибка действия: командная строка печатает её, сервер отдаёт кодом 400.
# Это util.UserError: под ту же обработку попадает и util.BadJSON (испорченный файл в data/).
OpError = UserError


class NeedLogin(OpError):
    """Нужен (другой) логин и пароль: страница покажет форму входа."""


def pick_network(index: int | None = None, allow_large: bool = False) -> netinfo.LocalNet:
    nets = netinfo.list_networks()
    if index is not None:
        chosen = [n for n in nets if n.if_index == index and n.up]
    else:
        chosen = [n for n in nets if n.default_choice]
    if not chosen:
        raise OpError("Не нашёл подходящую сеть. Посмотри список: python -m lanmap interfaces")
    if len(chosen) > 1:
        lines = "\n".join(f"  --interface {n.if_index}  {n.alias}: {n.network}" for n in chosen)
        raise OpError(f"Подходящих сетей несколько, выбери одну:\n{lines}")
    net = chosen[0]
    hosts = netinfo.host_count(net.network)
    if hosts > netinfo.MAX_HOSTS_DEFAULT and not allow_large:
        raise OpError(f"Сеть {net.network} большая ({hosts} адресов). Если точно нужно — добавь --allow-large")
    return net


def latest() -> tuple[Path, dict]:
    """Последний срез и его модель (devices.json)."""
    from lanmap.scan import latest_snapshot
    snap = latest_snapshot(complete=True)
    if not snap:
        raise OpError("Готовых срезов ещё нет. Сначала: python -m lanmap scan")
    return snap, read_json(snap / "devices.json", {}) or {}


def rebuild() -> dict:
    from lanmap.build import build
    return build(latest()[0])


def sign(key: str, fields: dict, also_macs: list[str] | None = None) -> tuple[str, dict]:
    """Подпись устройства (ключ — MAC или MAC#серийник). Пустая строка в поле — стереть поле."""
    bad = [k for k in fields if k not in registry.EDITABLE]
    if bad:
        raise OpError(f"Неизвестные поля реестра: {', '.join(bad)}")
    data = registry.load()
    ips = None
    if "#" in key:  # MAC-двойник: запомнить адрес, по нему подпись найдётся, когда ключ сменится
        try:
            model = latest()[1]
        except OpError:
            model = {}
        ips = next((d["ips"] for d in model.get("devices", []) if d["key"] == key), None)
    try:
        entry = registry.sign(data, key, {k: v for k, v in fields.items() if v != ""}, ips=ips)
    except ValueError as exc:
        raise OpError(str(exc)) from exc
    for k, v in fields.items():
        if v == "":
            entry.pop(k, None)
    if also_macs:
        extra = [m for m in (norm_mac(x) for x in also_macs) if m]
        entry["also_macs"] = sorted(set(entry.get("also_macs", [])) | set(extra))
    registry.save(data)
    return key, entry


def set_finding(check: str, target: str, status: str, reason: str | None = None) -> list[dict]:
    """Отметка находки последнего среза. target — IP, ключ, MAC устройства или all.

    Адреса и сработавшая по каскаду отметка берутся из модели среза, а не от вызывающего."""
    from lanmap import security
    check = check.upper()
    if check not in security.BY_ID:
        raise OpError(f"Нет такой проверки: {check}. Есть: {', '.join(security.BY_ID)}")
    if status not in security.STATUSES:
        raise OpError(f"Нет такого статуса: {status}. Есть: {', '.join(security.STATUSES)}")
    _snap, model = latest()
    targets = _findings(model, check, target)
    if status == "accepted" and not (reason or "").strip() and any(f.get("priority") == 1 for f in targets):
        raise OpError("Срочную находку можно оставить только с причиной: напиши, почему оставляешь")
    for f in targets:
        security.set_status(check, f["key"], status, reason or None, ips=f.get("ips"), replace=f.get("status_uid"))
    return targets


def _findings(model: dict, check: str, target: str) -> list[dict]:
    """Находки проверки в модели среза по IP, ключу, MAC устройства или all."""
    sec = model.get("security")
    if sec is None:
        raise OpError("В последнем срезе ещё нет проверок. Пересобери: python -m lanmap build")
    mac = norm_mac(target.partition("#")[0])
    targets = [f for f in sec["findings"] if f["id"] == check and (
        target == "all" or target in f["ips"] or f["key"] == target
        or (mac and "#" not in target and f["key"].partition("#")[0] == mac))]
    if not targets:
        raise OpError(f"В последнем срезе нет находки {check} для «{target}». Список: python -m lanmap finding list")
    return targets


def recheck(check: str, target: str, probes=None) -> list[dict]:
    """Перепроверить находку последнего среза по сети (только чтение, только своя подсеть) и запомнить итог.

    → [{"finding": находка, "result": present|gone|unknown, "detail"}]. Отчёт вызывающий пересобирает сам."""
    from lanmap import recheck as rc
    from lanmap import security
    from lanmap.collectors import ScanContext
    check = check.upper()
    if check not in security.BY_ID:
        raise OpError(f"Нет такой проверки: {check}. Есть: {', '.join(security.BY_ID)}")
    snap, model = latest()
    targets = _findings(model, check, target)
    net = pick_network()
    ctx = ScanContext(local_ip=net.local_ip, network=net.network, gateway=net.gateway, if_index=net.if_index,
                      local_mac=net.mac)
    probes = probes or rc.Probes(ctx)
    since = (model.get("meta") or {}).get("started")
    out = []
    for f in targets:
        res = rc.run(check, f, model, snap, ctx, probes)
        saved = security.record_recheck(check, f["key"], res["result"], res["detail"], ips=f.get("ips"),
                                        replace=f.get("status_uid"), silent=bool(res.get("silent")), since=since)
        # Итог — записанный: серия молчаний могла превратить unknown в gone
        out.append({"finding": f, "result": saved["checked"]["result"], "detail": saved["checked"]["detail"]})
    return out


def set_check(code: str, status: str, note: str | None = None) -> dict:
    from lanmap import checklist
    try:
        return checklist.set_mark(code, status, note or None)
    except ValueError as exc:
        raise OpError(str(exc)) from exc


def gateway() -> str:
    net = pick_network(allow_large=True)
    if not net.gateway:
        raise OpError("Не найден шлюз (роутер) в выбранной сети")
    return net.gateway


def oui_status() -> dict:
    from lanmap import oui
    return {"available": oui.available(), "count": oui.count()}


def oui_update(source: str | None = None) -> dict:
    """Скачать весь публичный реестр IEEE (MAC-адреса никуда не уходят) и пересобрать отчёт."""
    from lanmap import oui
    try:
        _, count = oui.update(source)
    except (OSError, ValueError) as exc:
        raise OpError(f"Не удалось обновить базу производителей: {exc}") from exc
    try:
        rebuild()
    except OpError:  # срезов ещё нет — пересобирать нечего
        pass
    return {"count": count}


def _router_module(host: str):
    from lanmap import routers
    found = routers.detect(host)
    if not found:
        return None, None
    return routers.MODULES[found[0]], found


def router_status(host: str | None = None) -> dict:
    """Что за роутер и настроен ли вход. Без пароля: роутер только спрашивают, как он представляется."""
    from lanmap import credentials
    host = host or gateway()
    module, found = _router_module(host)
    if not module:
        return {"host": host, "kind": None, "product": None, "login": None}
    saved = credentials.load(module.credential_target(host))
    return {"host": host, "kind": found[0], "product": found[1], "login": saved[0] if saved else None}


def router_test(host: str) -> list[dict]:
    """Какие чтения роутера доступны: имя, путь, ок или ошибка, размер. Без личных данных."""
    return router_check(host)["rows"]


def vpn_view(raw: dict | None, live: bool = False, journal=None) -> dict:
    """Раздел «VPN» по сырому итогу движка (raw/vpn.json или свежая проверка) с текущими настройками:
    {"html" — содержимое #vpn, "kpi" — [класс, содержимое] плитки сводки или None, "badge" — счётчик панели}.
    Подробности роутера (клиенты сервера, подсказки цели) — из модели последнего среза, если она есть."""
    from lanmap import report_vpn, vpn
    try:
        model = dict(latest()[1])
    except OpError:
        model = {}
    try:
        settings = vpn.load_settings()
    except UserError as exc:
        settings = {"tunnels": {}, "manual": [], "error": str(exc)}
    from lanmap.build import vpn_history
    model.update(vpn=raw or {"tunnels": []}, vpn_settings=settings)
    model["vpn_history"] = vpn_history(model["vpn"], journal)
    return {"html": report_vpn.body(model, live=live), "kpi": report_vpn.kpi(model),
            "badge": report_vpn.nav_badge(model), "at": (raw or {}).get("at")}


CHECK_WAIT = 60.0


def vpn_check(monitor=None) -> dict:
    """«Проверить сейчас» → раздел для страницы. Присмотр за VPN включён — запускается его задание вне очереди
    (второй движок слал бы те же пробы и упирался в сторож Р1); иначе — один проход, как `vpn status`."""
    import time
    from lanmap import vpn, vpn_watch
    watch = vpn_watch.current(monitor)
    if watch is not None and not monitor.paused():
        before = watch.done
        monitor.kick(vpn_watch.JOB)
        deadline = time.monotonic() + CHECK_WAIT
        while watch.done == before and time.monotonic() < deadline:
            time.sleep(0.2)
        raw = watch.raw()
        if raw is not None:
            return vpn_view(raw, live=True, journal=monitor.journal)
    return vpn_view(vpn.raw(vpn.status()), live=True)


def vpn_state(monitor) -> dict:
    """Живое состояние для страницы (раз в 5 с): {"running": присмотр за VPN включён, …vpn_view} без опроса сети."""
    from lanmap import vpn_watch
    watch = vpn_watch.current(monitor)
    raw = watch.raw() if watch is not None else None
    if raw is None:
        return {"running": watch is not None and not monitor.paused()}
    return {"running": not monitor.paused(), **vpn_view(raw, live=True, journal=monitor.journal)}


def vpn_set(tid: str, fields: dict) -> dict:
    """«Настроить» туннель (data/vpn.json). Цель и сервер проверяет сторож Р1 (vpn.ui_endpoint)."""
    from lanmap import vpn
    return vpn.set_tunnel(tid, fields)


def vpn_add(fields: dict) -> str:
    from lanmap import vpn
    return vpn.add_manual(fields)


def vpn_remove(tid: str) -> None:
    from lanmap import vpn
    vpn.remove_manual(tid)


def vpn_list(host: str | None = None) -> dict:
    """Туннели этого ПК и роутера одним списком (V2): {"pc": vpn_local.collect, "router": {tunnels, kinds, error}}.
    Роутер читается одним лёгким опросом (vpn_poll), только если вход в него сохранён."""
    from lanmap import internet, routers
    from lanmap.collectors import vpn_local
    try:
        anchor = internet.load_settings()["anchors"][0]
    except UserError:
        anchor = internet.DEFAULT_ANCHORS[0]
    pc = vpn_local.collect(anchor)
    router = {"tunnels": [], "kinds": [], "error": None}
    try:
        host = host or gateway()
        poll, why = routers.vpn_poll(host)
        if poll is None:
            router["error"] = why
        else:
            router["tunnels"] = poll()
            found = routers.detect(host)
            router["kinds"] = list(getattr(routers.MODULES[found[0]], "VPN_KINDS", ())) if found else []
    except Exception as exc:  # роутер недоступен — туннели ПК всё равно показываем
        router["error"] = str(exc) if isinstance(exc, UserError) else f"роутер не ответил ({type(exc).__name__})"
    return {"pc": pc, "router": router}


def router_check(host: str) -> dict:
    """router test целиком: {"rows": доступные чтения, "vpn": туннели роутера в общем формате, "vpn_kinds"}."""
    from lanmap import routers
    module, found = _router_module(host)
    if not module:
        raise OpError("Для этого роутера пока нет модуля")
    result = module.collect(host)
    result["kind"] = found[0]
    rows = _router_rows(module, result)
    if "vpn_conf" in result["errors"]:
        rows.append({"name": "vpn_conf", "path": "interface/<имя>/wireguard", "ok": False,
                     "info": result["errors"]["vpn_conf"]})
    norm = routers.normalize(result) or {}
    return {"rows": rows, "vpn": norm.get("vpn") or [], "vpn_kinds": norm.get("vpn_kinds") or []}


def _router_rows(module, result: dict) -> list[dict]:
    if "login" in result["errors"]:
        raise OpError(f"Вход: {result['errors']['login']}")
    rows = []
    for name, path in getattr(module, "READS", {}).items():
        if name in result["errors"]:
            rows.append({"name": name, "path": path, "ok": False, "info": result["errors"][name]})
            continue
        value = result["data"].get(name)
        if isinstance(value, dict):
            info = f"ключей: {len(value)}"
        elif isinstance(value, list):
            info = f"записей: {len(value)}"
        else:
            info = repr(value)[:60]
        rows.append({"name": name, "path": path, "ok": True, "info": info})
    return rows


def router_login(username: str, password: str, host: str | None = None) -> dict:
    """Проверить вход и сохранить его в диспетчере учётных данных Windows. Пароль не попадает ни в файлы,
    ни в ответ, ни в текст ошибки."""
    from lanmap import credentials
    host = host or gateway()
    module, found = _router_module(host)
    if not module:
        raise OpError("Для этого роутера пока нет модуля. Собери паспорт роутера и отправь заявку.")
    if not username or not password:
        raise OpError("Нужны логин и пароль")
    try:
        module.check_login(host, username, password)
    except Exception as exc:
        raise OpError(f"Не получилось войти: {exc}") from None
    credentials.save(module.credential_target(host), username, password,
                     comment=f"LanMap: роутер {found[1]} {host}")
    return {"host": host, "kind": found[0], "product": found[1], "login": username,
            "target": "LanMap:" + module.credential_target(host)}


def router_forget(host: str | None = None) -> bool:
    from lanmap import credentials
    host = host or gateway()
    module, _ = _router_module(host)
    target = module.credential_target(host) if module else f"router:{host}"
    return credentials.delete(target)


def router_probe() -> str:
    """Обезличенный паспорт роутера для заявки на модуль (markdown). Без пароля, только чтение."""
    from lanmap.routers import probe
    return probe.to_markdown(probe.probe(pick_network(allow_large=True)))


# --- камеры: стоп-кадр по ONVIF ---------------------------------------------------------------

def camera_target(key: str) -> str:
    return f"camera:{key}"


def _camera_device(target: str) -> dict:
    """Устройство последнего среза по ключу, MAC или IP, если оно отвечает по ONVIF."""
    _snap, model = latest()
    mac = norm_mac(target.partition("#")[0])
    devs = model.get("devices") or []
    dev = (next((d for d in devs if d["key"] == target), None)
           or next((d for d in devs if target in (d.get("ips") or [])), None)
           or (next((d for d in devs if d["key"].partition("#")[0] == mac), None) if mac and "#" not in target else None))
    if not dev:
        raise OpError(f"В последнем срезе нет устройства «{target}»")
    facts = dev.get("facts") or {}
    if not facts.get("onvif") and not facts.get("onvif_urls"):
        raise OpError("Устройство не отвечало по ONVIF — стоп-кадр взять неоткуда")
    return dev


def _camera_address(dev: dict, probes=None) -> tuple:
    """(ScanContext, проверенный IP, адрес службы ONVIF). Пароль уходит только туда, где ARP-ответ даёт MAC
    этой камеры: заводской адрес Xiongmai держат сразу несколько камер. У MAC-двойников (ключ MAC#серийник)
    сверяется и серийный номер из анонимного ONVIF."""
    from lanmap import recheck as rc
    from lanmap.collectors import ScanContext
    net = pick_network()
    ctx = ScanContext(local_ip=net.local_ip, network=net.network, gateway=net.gateway, if_index=net.if_index,
                      local_mac=net.mac)
    probes = probes or rc.Probes(ctx)
    mac, _, serial = dev["key"].partition("#")
    urls = (dev.get("facts") or {}).get("onvif_urls") or {}
    ports = (dev.get("facts") or {}).get("ports") or []
    other = False
    for ip in dev.get("ips") or []:
        if not ctx.in_scope(ip):
            continue
        url = urls.get(ip) or (f"http://{ip}:8899/onvif/device_service" if 8899 in ports
                               else f"http://{ip}/onvif/device_service")
        now = (probes.mac(ip) or "").upper()
        if now != mac.upper():
            other = other or bool(now)
            continue
        if serial and ((probes.onvif(url).get("fields") or {}).get("SerialNumber") or "") != serial:
            other = True
            continue
        return ctx, ip, url
    if other:
        raise OpError("По адресу камеры сейчас отвечает другое устройство — пароль не отправлен. Сделай новый срез")
    raise OpError("Камера не ответила — включена ли она? Пароль не отправлен")


def _camera_snap(dev: dict, user: str, password: str, probes=None, poster=None, fetcher=None) -> bytes:
    from lanmap.collectors import onvif
    ctx, ip, url = _camera_address(dev, probes)
    try:
        return onvif.Camera(ctx, ip, url, user, password, poster, fetcher).snapshot()
    except onvif.AuthError as exc:
        raise NeedLogin(f"Камера: {exc}") from None
    except onvif.OnvifError as exc:
        raise OpError(f"Камера: {exc}") from None


def camera_status(target: str) -> dict:
    from lanmap import credentials
    dev = _camera_device(target)
    saved = credentials.load(camera_target(dev["key"]))
    return {"key": dev["key"], "login": saved[0] if saved else None}


def camera_login(target: str, username: str, password: str, **net) -> tuple[dict, bytes]:
    """Проверить логин и пароль камеры настоящим кадром и сохранить в диспетчере учётных данных Windows.
    Пароль не попадает ни в файлы, ни в ответ, ни в текст ошибки. Кадр — только в памяти."""
    from lanmap import credentials
    if not username or not password:
        raise OpError("Нужны логин и пароль камеры")
    dev = _camera_device(target)
    image = _camera_snap(dev, username, password, **net)
    credentials.save(camera_target(dev["key"]), username, password, comment=f"LanMap: камера {dev.get('title') or ''}".strip())
    return {"key": dev["key"], "login": username, "target": "LanMap:" + camera_target(dev["key"])}, image


def camera_snapshot(target: str, **net) -> bytes:
    """JPEG-кадр с сохранённым паролем владельца. Нет пароля — OpError с просьбой войти."""
    from lanmap import credentials
    dev = _camera_device(target)
    saved = credentials.load(camera_target(dev["key"]))
    if not saved:
        raise NeedLogin("Пароль камеры не сохранён: python -m lanmap camera login " + dev["key"])
    return _camera_snap(dev, *saved, **net)


def camera_forget(target: str) -> bool:
    from lanmap import credentials
    return credentials.delete(camera_target(_camera_device(target)["key"]))


# --- запуск программ из карточки (lanmap/launch.py) -------------------------------------------------

def device(target: str) -> dict:
    """Устройство последнего среза по ключу (MAC или MAC#серийник) или IP."""
    _snap, model = latest()
    devs = model.get("devices") or []
    dev = (next((d for d in devs if d["key"] == target), None)
           or next((d for d in devs if target in (d.get("ips") or [])), None))
    if not dev:
        raise OpError(f"В последнем срезе нет устройства «{target}»")
    return dev


def _stream_url(dev: dict, ip: str, port: int) -> tuple[str, str]:
    """Адрес RTSP для VLC: путь потока спрашиваем у камеры по ONVIF (GetStreamUri) — только по адресу,
    проверенному по ARP, и с паролем владельца, если он сохранён. Логин и пароль из ответа вырезаются.
    Не вышло — адрес без пути."""
    plain = f"rtsp://{ip}:{port}/"
    facts = dev.get("facts") or {}
    if not facts.get("onvif") and not facts.get("onvif_urls"):
        return plain, "Путь потока зависит от модели камеры"
    from lanmap import credentials
    from lanmap.collectors import onvif
    try:
        ctx, verified, url = _camera_address(dev)
        saved = credentials.load(camera_target(dev["key"]))
        cam = onvif.Camera(ctx, verified, url, *(saved or ("", "")))
        stream, had_creds = cam.stream_uri(auth=bool(saved))
    except (OpError, onvif.OnvifError, OSError):
        return plain, "Путь потока камера не назвала — возможно, VLC не покажет видео"
    note = ("Камера ждёт логин и пароль прямо в адресе потока — LanMap их туда не вписывает (их видно в списке "
            "процессов). Если видео нет, впиши их в VLC сам") if had_creds else "VLC спросит логин и пароль камеры, если нужно"
    return stream, note


def launch(target: str, action: str, ack: bool = False, **deps) -> dict:
    """Запустить программу для устройства из белого списка. Возвращает {"message": …}; при ошибке — OpError,
    у VLC без плеера — с полем url (адрес потока для копирования). deps — подмены для тестов:
    ctx, tools, stream, popen, send."""
    from lanmap import launch as lm
    from lanmap.collectors import ScanContext
    dev = device(target)
    ctx = deps.get("ctx")
    if ctx is None:
        n = pick_network(allow_large=True)
        ctx = ScanContext(local_ip=n.local_ip, network=n.network, gateway=n.gateway, if_index=n.if_index,
                          local_mac=n.mac)
    try:
        plan = lm.plan(dev, action, ctx=ctx, tools=deps.get("tools") or lm.Tools.find(), ack=ack,
                       stream=deps.get("stream", _stream_url))
        return {"message": lm.execute(plan, deps.get("popen"), deps.get("send"))}
    except lm.LaunchError as exc:
        err = OpError(str(exc))
        err.url = getattr(exc, "url", None)
        err.need_ack = action == "telnet" and not ack
        raise err from None


# --- «Разобрать с ИИ»: промт для ИИ владельца и приём ответа (lanmap/aiparse.py) --------------------

def link_target(ip: str) -> str | None:
    """Проверить адрес для теста связи (IPv4 своей подсети, не этот компьютер) → адрес роутера для второй серии."""
    import ipaddress
    from lanmap.collectors import ScanContext
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise OpError("Нужен IPv4-адрес") from None
    net = pick_network()
    ctx = ScanContext(local_ip=net.local_ip, network=net.network, gateway=net.gateway, if_index=net.if_index,
                      local_mac=net.mac)
    if not ctx.in_scope(ip) or ip == ctx.local_ip:
        raise OpError("Адрес не из локальной подсети этого компьютера")
    return ctx.gateway if ctx.gateway and ctx.in_scope(ctx.gateway) else None


def link_test(ip: str, seconds: int = 60, on_tick=None, echo=None) -> dict:
    """Минутный тест связи до устройства и до роутера (lanmap.linktest). Только ICMP, только своя подсеть."""
    from lanmap import linktest
    if not 5 <= seconds <= 600:
        raise OpError("Длительность — от 5 до 600 секунд")
    return linktest.run(ip, link_target(ip), seconds, echo=echo, on_tick=on_tick)


def ip_check(ip: str, tries: int = 5, arp=None) -> dict:
    """«Спорный адрес»: спросить IP по ARP несколько раз (только чтение, только своя подсеть) → какие MAC ответили.

    Два устройства с одним адресом отвечают наперегонки, поэтому одного запроса мало."""
    import ipaddress
    import time
    from lanmap.collectors import ScanContext, discovery
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise OpError("Нужен IPv4-адрес") from None
    net = pick_network()
    ctx = ScanContext(local_ip=net.local_ip, network=net.network, gateway=net.gateway, if_index=net.if_index,
                      local_mac=net.mac)
    if not ctx.in_scope(ip) or ip == ctx.local_ip:
        raise OpError("Адрес не из локальной подсети этого компьютера")
    arp = arp or (lambda: discovery._send_arp((ip, ctx.local_ip)).get("mac"))
    seen: dict[str, int] = {}
    for i in range(tries):
        mac = arp()
        if mac:
            seen[mac.upper()] = seen.get(mac.upper(), 0) + 1
        if i < tries - 1:
            time.sleep(0.3)
    return {"ip": ip, "tries": tries, "macs": [{"mac": m, "count": n} for m, n in sorted(seen.items())]}


def ai_prompt(target: str, with_names: bool = False, with_raw: bool = False) -> str:
    from lanmap import aiparse
    return aiparse.prompt(device(target), with_names, with_raw)


def ai_check(target: str, answer: str) -> dict:
    """Проверить ответ ИИ и показать, что будет записано. Ничего не пишет."""
    from lanmap import aiparse
    dev = device(target)
    try:
        return aiparse.review(aiparse.parse(answer), dev, latest()[1].get("devices") or [])
    except aiparse.AIError as exc:
        raise OpError(str(exc)) from None


def ai_apply(target: str, answer: str, to_registry: bool = True, save_rule: bool = True) -> dict:
    """Подтверждение владельца: тип, производитель и модель — в реестр; правило — в data/fingerprints/ai.json.
    Ответ проверяется заново: тому, что разобрала страница, не доверяем. Ключ устройства — от владельца,
    не из ответа. Отчёт пересобирает вызывающий (ops.rebuild)."""
    from lanmap import aiparse, identify
    from lanmap.util import data_dir, write_json
    out = ai_check(target, answer)
    dev = device(target)
    done: dict = {"key": dev["key"], "registry": None, "rule": None}
    if to_registry and out["can_sign"]:
        fields = aiparse.registry_fields(out)
        if fields:
            done["registry"] = sign(dev["key"], fields)[1]
    if save_rule and out.get("rule"):
        path = data_dir() / "fingerprints" / "ai.json"
        doc, rid = aiparse.add_rule(read_state(path, {}) or {}, out["rule"])
        write_json(path, doc)
        identify.load_rules.cache_clear()  # иначе сервер не увидит нового правила до перезапуска
        done["rule"] = rid
    if not done["registry"] and not done["rule"]:
        raise OpError("Нечего записывать: отметь реестр или правило")
    return done


# --- уведомления только о важном (A3) -----------------------------------------------------------------

def notify_view(settings: dict | None = None) -> dict:
    """Настройки уведомлений для ⚙ и командной строки: категории с подписями, порог обрыва интернета."""
    from lanmap import importance
    s = settings or importance.load()
    return {"categories": [{"key": k, "label": label, "on": s["categories"][k]}
                           for k, (label, _) in importance.CATEGORIES.items()],
            "internet_minutes": s["internet_minutes"], "choices": list(importance.MINUTE_CHOICES)}


def notify_set(changes: dict) -> dict:
    """Сохранить настройки уведомлений (data/notify.json); вернуть вид и настройки для диспетчера."""
    from lanmap import importance
    s = importance.save(changes)
    return {"view": notify_view(s), "dispatcher": importance.dispatcher_settings(s)}


# --- срез по расписанию (A2) -----------------------------------------------------------------------

def schedule_view(settings: dict | None = None, task=None) -> dict:
    """Расписание срезов для ⚙ и командной строки; task — задание присмотра (есть, когда LanMap в трее)."""
    from lanmap import schedule
    error = None
    if settings is None:
        try:
            settings = schedule.load()
        except UserError as exc:
            settings, error = dict(schedule.DEFAULT), str(exc)
    out = {**settings, "text": schedule.describe(settings), "modes": schedule.MODES,
           "weekdays": list(schedule.WEEKDAYS), "watching": task is not None}
    if error:
        out["error"] = error
    if task is not None and task.last.get("text"):
        out["last"] = task.last["text"]
    return out


def schedule_set(changes: dict, task=None) -> dict:
    from lanmap import schedule
    return schedule_view(schedule.save(changes), task)


# --- чистый список устройств (B4) ------------------------------------------------------------------

def forget(key: str, hidden: bool = True) -> dict:
    """«Забыть»: спрятать устройство из «Не в сети» (обратимо — hidden=False). Отметка в реестре; если устройство
    снова в сети, оно видно как обычно."""
    if not isinstance(key, str) or not key or len(key) > 80:
        raise OpError("Нужен ключ устройства")
    data = registry.load()
    entry = registry.entry_for(data, key)
    if hidden:
        entry = entry if entry is not None else data["devices"].setdefault(key, {})
        entry["hidden"] = True
        entry["hidden_at"] = now_iso()
    elif entry is not None:
        entry.pop("hidden", None)
        entry.pop("hidden_at", None)
    registry.save(data)
    return {"key": key, "hidden": hidden}


def _main_key(data: dict, mac: str) -> str:
    return registry.aliases(data).get(mac, mac)


def merge(key: str, others: list) -> dict:
    """«Склеить»: другие MAC — это то же устройство (телефон сменил случайный MAC, ноутбук с двумя адаптерами).
    Вторичный MAC, у которого были свои склейки, отдаёт их основному: цепочек не бывает."""
    main = norm_mac(key.partition("#")[0]) if isinstance(key, str) else None
    if not main or "#" in key:
        raise OpError("Склеить можно устройство с MAC-адресом (у MAC-двойников — нельзя)")
    if not isinstance(others, list) or not others or len(others) > 50:
        raise OpError("Нужен список MAC для склейки")
    data = registry.load()
    main = _main_key(data, main)
    extra = []
    for x in others:
        m = norm_mac(x) if isinstance(x, str) else None
        if not m:
            raise OpError(f"Не MAC-адрес: {str(x)[:40]!r}")
        if m != main and m not in extra:
            extra.append(m)
    if not extra:
        raise OpError("Нечего склеивать: это тот же MAC")
    entry = data["devices"].setdefault(main, {})
    merged = set(entry.get("also_macs", []))
    for m in extra:
        merged.add(m)
        other = data["devices"].get(m)
        if other and other.get("also_macs"):   # был основным — его склейки переходят сюда
            merged |= {norm_mac(a) for a in other.pop("also_macs") if norm_mac(a)}
        for k, e in data["devices"].items():   # был вторичным у другого устройства — забираем
            if k != main and m in (e.get("also_macs") or []):
                e["also_macs"] = [a for a in e["also_macs"] if a != m]
    merged.discard(main)
    entry["also_macs"] = sorted(merged)
    registry.save(data)
    return {"key": main, "also_macs": entry["also_macs"]}


def unmerge(key: str, mac: str) -> dict:
    """«Отделить»: MAC снова отдельное устройство."""
    data = registry.load()
    main = norm_mac(str(key).partition("#")[0])
    m = norm_mac(mac) if isinstance(mac, str) else None
    entry = data["devices"].get(main or "")
    if not entry or not m or m not in (entry.get("also_macs") or []):
        raise OpError("Этот MAC не склеен с устройством")
    entry["also_macs"] = [a for a in entry["also_macs"] if a != m]
    if not entry["also_macs"]:
        entry.pop("also_macs")
    registry.save(data)
    return {"key": main, "also_macs": entry.get("also_macs", [])}
