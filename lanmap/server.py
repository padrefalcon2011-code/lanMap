"""Локальный веб-интерфейс: отчёт последнего среза с кнопками вместо команд.

Слушает только петлевой адрес этого компьютера. Вход — по одноразовому токену из ссылки, которую печатает
`python -m lanmap serve`: токен меняется при каждом запуске, браузер запоминает его в cookie этого порта.
Кнопки пишут только в data/ (реестр, отметки находок и чек-листа) и запускают срез; на устройствах сети
ничего не меняется.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from lanmap import ops

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 7480  # вне диапазонов, которые Windows часто резервирует под Hyper-V (8000–9500)
MAX_BODY = 64 * 1024
BODY_TIMEOUT = 20  # секунд на любое чтение из сокета: тело запроса, которое не доходит, не держит поток вечно
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")  # алфавит secrets.token_urlsafe


def token_ok(given, token: str) -> bool:
    """Токен из ссылки, cookie или заголовка. Сначала вид (только ASCII нужной длины), потом сравнение за
    постоянное время: compare_digest на строке не из ASCII бросает исключение, а не отказывает."""
    return isinstance(given, str) and bool(_TOKEN_RE.fullmatch(given)) and hmac.compare_digest(
        given.encode("ascii"), token.encode("ascii"))


class Watcher:
    """«Найти устройство»: фоновый опрос раз в INTERVAL секунд, пока страница спрашивает состояние.
    Закрыли вкладку — через IDLE_STOP секунд опрос останавливается сам."""

    INTERVAL = 2.0
    IDLE_STOP = 20.0

    def __init__(self, setup=None):
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.last_poll = time.monotonic()
        self.status, self.error, self.router_note = "starting", None, None
        self.presence = None
        self._setup = setup or _live_setup
        threading.Thread(target=self._run, daemon=True, name="lanmap-watch").start()

    def touch(self) -> None:
        self.last_poll = time.monotonic()

    @property
    def alive(self) -> bool:
        return self.status in ("starting", "running") and not self.stop.is_set()

    def state(self) -> dict:
        with self.lock:
            out = {"status": self.status, "error": self.error, "router": self.router_note, "now": time.time(),
                   "interval": self.INTERVAL}
            if self.presence:
                out.update(self.presence.state())
            return out

    def _run(self) -> None:
        live = None
        try:
            live = self._setup()
            with self.lock:
                self.presence, self.router_note, self.status = live["presence"], live.get("router_note"), "running"
            name_new = live.get("name_new") or (lambda ip, mac: "Новое устройство")
            cycle, clients = 0, None
            while not self.stop.is_set() and time.monotonic() - self.last_poll < self.IDLE_STOP:
                t0 = time.monotonic()
                ping = live["sweep"](live["targets"](cycle))
                if live.get("router"):
                    try:
                        clients = live["router"]()
                        note = None
                    except Exception as exc:  # один сбой роутера не должен «гасить» все телефоны: берём прошлый список
                        note = f"роутер не ответил: {exc}"
                    with self.lock:
                        self.router_note = note
                with self.lock:
                    self.presence.update(ping, clients, time.time(), name_new)
                cycle += 1
                self.stop.wait(max(0.2, self.INTERVAL - (time.monotonic() - t0)))
        except BaseException as exc:  # показать в интерфейсе, а не уронить поток молча
            with self.lock:
                self.error = str(exc) or exc.__class__.__name__
        finally:
            with self.lock:
                self.status = "stopped"
            if live and live.get("close"):
                live["close"]()


def _live_setup() -> dict:
    """Настоящий опрос: своя подсеть, устройства последнего среза, роутер — если подключён."""
    from lanmap import oui, routers
    from lanmap.collectors import ScanContext, discovery, live
    net = ops.pick_network()
    ctx = ScanContext(local_ip=net.local_ip, network=net.network, gateway=net.gateway, if_index=net.if_index,
                      local_mac=net.mac)
    try:
        devices = ops.latest()[1].get("devices", [])
    except ops.OpError:
        devices = []
    poll, note = routers.presence(ctx.gateway) if ctx.gateway else (None, "шлюз не найден")
    prober = live.Prober(ctx)
    hosts = [ip for ip in ctx.hosts() if ip != ctx.local_ip]
    presence = live.Presence(devices, ctx.local_ip,
                             mac_of=lambda ip: discovery._send_arp((ip, ctx.local_ip)).get("mac"))

    def targets(cycle: int) -> list[str]:
        # /24 — вся подсеть каждый цикл; большая сеть — знакомые адреса, а вся подсеть раз в 10 циклов
        if len(hosts) <= 256 or cycle % 10 == 0:
            return hosts
        return presence.known_ips()

    def name_new(ip, mac) -> str:
        vendor = oui.short_vendor(oui.lookup(mac)) if mac else None
        return f"Новое: {vendor}" if vendor else "Новое устройство"

    return {"presence": presence, "sweep": lambda ips: prober.sweep(ips, set(presence.by_ip)), "targets": targets, "router": poll,
            "router_note": None if poll else note, "name_new": name_new, "close": prober.close}


class Job:
    """Фоновое действие с ходом для страницы (скачать базу IEEE, собрать паспорт роутера): одно за раз."""

    def __init__(self):
        self.lock = threading.Lock()
        self.data = {"running": False, "error": None, "result": None}

    def status(self) -> dict:
        with self.lock:
            return dict(self.data)

    def start(self, fn) -> bool:
        with self.lock:
            if self.data["running"]:
                return False
            self.data = {"running": True, "error": None, "result": None, "started": time.time()}
        threading.Thread(target=self._run, args=(fn,), daemon=True, name="lanmap-job").start()
        return True

    def update(self, **kw) -> None:
        """Ход долгого действия — страница видит его при опросе (тест связи)."""
        with self.lock:
            self.data.update(kw)

    def _run(self, fn) -> None:
        try:
            out = {"result": fn()}
        except ops.OpError as exc:
            out = {"error": str(exc)}
        except BaseException as exc:  # показать в интерфейсе, а не уронить поток молча
            out = {"error": f"Ошибка LanMap: {str(exc) or exc.__class__.__name__}"}
        with self.lock:
            self.data.update(out, running=False)


class ToolRun:
    """Запуск сетевого инструмента со страницы «Инструменты» (T5): ход строками, «Стоп», итог. Один за раз.

    Ввод проверяется до запуска (nettools.prepare) — ошибка сразу 400; действие, которому нужно подтверждение
    (renew), заканчивается полем confirm с пояснением: страница спрашивает и запускает снова с opts.confirm.
    Результат живёт только в памяти (Р6)."""
    LINES = 200

    def __init__(self, runner=None):
        self.lock = threading.Lock()
        self.stop: threading.Event | None = None
        self.seq = 0
        self.data: dict = {"running": False, "n": 0}
        self.runner = runner      # подмена nettools.run в тестах

    def status(self) -> dict:
        with self.lock:
            out = dict(self.data)
            out["lines"] = list(out.get("lines") or [])
            return out

    def start(self, name: str, target, opts) -> bool:
        from lanmap import nettools
        target, opts = nettools.prepare(name, target, opts)   # UserError — сразу, не из фона
        with self.lock:
            if self.data.get("running"):
                return False
            self.seq += 1
            self.stop = threading.Event()
            self.data = {"running": True, "n": self.seq, "tool": name, "target": target, "lines": [],
                         "progress": None, "result": None, "text": None, "error": None, "confirm": None,
                         "started": time.time()}
            stop = self.stop
        threading.Thread(target=self._run, args=(name, target, opts, stop), daemon=True, name="lanmap-tool").start()
        return True

    def cancel(self) -> bool:
        with self.lock:
            if not self.data.get("running") or self.stop is None:
                return False
            self.stop.set()
            return True

    def _tick(self, p: dict) -> None:
        with self.lock:
            line = p.get("line")
            if line:
                lines = self.data.setdefault("lines", [])
                lines.append(str(line)[:300])
                del lines[:-self.LINES]
            self.data["progress"] = {k: v for k, v in p.items() if k != "line" and isinstance(v, (int, float, str))}

    def _run(self, name, target, opts, stop) -> None:
        from lanmap import nettools
        out: dict = {}
        try:
            ctx = nettools.Context(on_progress=self._tick, stop=stop)
            res = (self.runner or nettools.run)(name, target, opts, ctx)
            res = json.loads(json.dumps(res, ensure_ascii=False, default=str))   # байты и множества — строкой
            lines = nettools.text(res)
            from lanmap.nettools import aiprompt
            from lanmap.tools_page import title
            out = {"result": res, "text": lines,
                   "ai": {"plain": aiprompt.prompt(res, lines, title(name)),
                          "names": aiprompt.prompt(res, lines, title(name), names=True)}}
        except nettools.NeedConfirm as exc:
            out = {"confirm": str(exc)}
        except ops.OpError as exc:
            out = {"error": str(exc)}
        except BaseException as exc:  # показать на странице, а не уронить поток молча
            out = {"error": f"Ошибка LanMap: {str(exc) or exc.__class__.__name__}"}
        with self.lock:
            self.data.update(out, running=False)


class Presence:
    """Открытые вкладки LanMap (второй запуск не открывает лишнюю, а зовёт открытую).

    Вкладка держит долгий запрос /api/here: сервер отвечает на него через HOLD секунд или сразу, когда кто-то
    позвал (attention). Ответ сетевого запроса фоновую вкладку не ждёт, в отличие от таймеров. Позвать —
    счётчик calls + ожидание до ACK секунд, что хоть одна вкладка переспросила с новым номером: вкладка,
    закрытая без «пока» (/api/bye), не ответит, и тогда второй запуск откроет новую."""
    HOLD = 25.0
    ACK = 3.0
    ID = re.compile(r"[a-z0-9]{6,40}")

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.cond = threading.Condition()
        self.calls = 0
        self.acked = 0
        self.waiting: dict[str, int] = {}
        self.last_exit = float("-inf")  # вкладка только что получила ответ и вот-вот переспросит

    def wait(self, pid: str, n: int | None, hold: float | None = None) -> dict:
        """Долгий запрос вкладки. n — номер последнего зова, который она видела (None — первый запрос)."""
        hold = self.HOLD if hold is None else hold
        with self.cond:
            if n is None:
                return {"n": self.calls, "attention": False}
            if n >= self.calls:
                self.acked = max(self.acked, min(n, self.calls))
                self.cond.notify_all()
            if n < self.calls:  # зов был, пока вкладка переспрашивала
                return {"n": self.calls, "attention": True}
            self.waiting[pid] = self.waiting.get(pid, 0) + 1
            try:
                end = self.clock() + hold
                while self.calls <= n:
                    left = end - self.clock()
                    if left <= 0:
                        break
                    self.cond.wait(min(left, 1.0))
            finally:
                if pid in self.waiting:
                    self.last_exit = self.clock()
                left_over = self.waiting.get(pid, 1) - 1
                if left_over > 0:
                    self.waiting[pid] = left_over
                else:
                    self.waiting.pop(pid, None)
            return {"n": self.calls, "attention": self.calls > n}

    def bye(self, pid: str) -> None:
        with self.cond:
            self.waiting.pop(pid, None)
            if not self.waiting:
                self.last_exit = float("-inf")

    def attention(self, ack: float | None = None) -> bool:
        """Позвать открытые вкладки. True — хоть одна откликнулась (новая вкладка не нужна)."""
        ack = self.ACK if ack is None else ack
        with self.cond:
            if not self.waiting and self.clock() - self.last_exit > self.ACK:
                return False
            self.calls += 1
            target = self.calls
            self.cond.notify_all()
            end = self.clock() + ack
            while self.acked < target:
                left = end - self.clock()
                if left <= 0:
                    return False
                self.cond.wait(min(left, 0.2))
            return True


class State:
    """Состояние сервера: токен, замок на запись в data/, ход среза, «Найти устройство»."""

    def __init__(self, token: str, live_setup=None):
        self.token = token
        self.live_setup = live_setup
        self.watcher: Watcher | None = None
        self.monitor = None
        self.tray = None
        self.tray_lock = threading.Lock()
        self.watch_lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.scan_lock = threading.Lock()
        self.scan = {"running": False, "stages": [], "error": None, "snapshot": None}
        self.stopping = False
        self.jobs = {"oui": Job(), "probe": Job(), "link": Job(), "vpn": Job()}
        self.tool = ToolRun()
        self.presence = Presence()

    def scan_status(self) -> dict:
        with self.scan_lock:
            s = dict(self.scan)
            s["stages"] = list(s["stages"])
            return s

    def start_scan(self) -> bool:
        with self.scan_lock:
            if self.scan["running"] or self.stopping:
                return False
            self.scan = {"running": True, "stages": [], "error": None, "snapshot": None, "started": time.time()}
        threading.Thread(target=self._scan, daemon=True, name="lanmap-scan").start()
        return True

    def prepare_shutdown(self) -> bool:
        with self.scan_lock:
            if self.scan["running"]:
                return False
            self.stopping = True
        self.stop_watch()
        return True

    def start_tray(self, httpd, icon_wait: float = 0.0) -> None:
        if os.name != "nt":
            raise ops.OpError("Значок LanMap в трее доступен в Windows")
        from lanmap.tray import Tray
        with self.tray_lock:
            with self.scan_lock:
                if self.stopping:
                    raise ops.OpError("LanMap завершает работу")
            if self.tray is None or self.tray.stopped.is_set():
                self.tray = Tray(httpd, icon_wait)
                self.tray.start()
            tray = self.tray
        tray.wait_ready()

    def close_tray(self) -> None:
        with self.tray_lock:
            if self.tray is not None:
                self.tray.close()

    def start_watch(self) -> Watcher:
        with self.watch_lock:
            if self.watcher is None or not self.watcher.alive:
                self.watcher = Watcher(self.live_setup)
            self.watcher.touch()
            return self.watcher

    def watch_state(self) -> dict:
        with self.watch_lock:
            w = self.watcher
        if w is None:
            return {"status": "stopped"}
        w.touch()
        return w.state()

    def stop_watch(self) -> None:
        with self.watch_lock:
            if self.watcher:
                self.watcher.stop.set()

    def oui_update(self) -> dict:
        with self.write_lock:
            return ops.oui_update()

    def _important(self, model: dict, name: str) -> None:
        _important_events(self, model, name)

    def _step(self, text: str) -> None:
        with self.scan_lock:
            self.scan["stages"].append(text)

    def _scan(self) -> None:
        from lanmap.build import build
        from lanmap.scan import run_scan
        try:
            net = ops.pick_network()
            snap = run_scan(net, on_step=self._step)
            self._step("Опознание и отчёт")
            with self.write_lock:
                model = build(snap)
            result = {"snapshot": snap.name}
            self._important(model, snap.name)
        except BaseException as exc:  # срез в фоне: любую ошибку показать в интерфейсе, а не уронить поток молча
            result = {"error": str(exc) or exc.__class__.__name__}
        with self.scan_lock:
            self.scan.update(result, running=False)


def _important_events(state: "State", model: dict, name: str) -> None:
    """A3: важное из нового среза — в журнал присмотра и уведомления (только когда присмотр работает)."""
    if state.monitor is None:
        return
    from lanmap import importance
    try:
        importance.announce(state.monitor, importance.scan_events(model), name)
    except Exception:  # разбор важного не должен портить итог среза
        pass


def _with_presence(html: str, token: str) -> str:
    """Токен для скриптов страницы (window.LANMAP) и отметка «вкладка открыта» (PRESENCE_JS)."""
    from lanmap.report_assets import PRESENCE_JS
    boot = f"<script>window.LANMAP={json.dumps({'token': token})};</script>"
    html = html.replace("<head>", "<head>" + boot, 1) if "<head>" in html else boot + html
    script = f"<script>{PRESENCE_JS}</script>"
    return html.replace("</body>", script + "</body>", 1) if "</body>" in html else html + script


def _report_path() -> Path | None:
    """Отчёт последнего собранного среза — того же, в который пишут кнопки (ops.latest)."""
    from lanmap.scan import latest_snapshot
    snap = latest_snapshot(complete=True)
    return snap / "report.html" if snap and (snap / "report.html").exists() else None


class Handler(BaseHTTPRequestHandler):
    server_version = "LanMap"
    state: State  # задаётся в make_server
    timeout = BODY_TIMEOUT  # StreamRequestHandler ставит его сокету: зависшее чтение кончается TimeoutError

    # --- проверки ---------------------------------------------------------------------------

    def _host_ok(self) -> bool:
        """Защита от DNS-rebinding: чужой сайт, подменивший свой адрес на петлевой, придёт с чужим Host."""
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (f"{LOOPBACK}:{port}", f"localhost:{port}")

    def _cookie_name(self) -> str:
        return f"lanmap_{self.server.server_address[1]}"

    def _cookie_ok(self) -> bool:
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:
            return False
        morsel = jar.get(self._cookie_name())
        return bool(morsel) and token_ok(morsel.value, self.state.token)

    def _header_ok(self) -> bool:
        """Запросы API несут токен в своём заголовке: чужая страница так не может без разрешения CORS."""
        return token_ok(self.headers.get("X-LanMap-Token", ""), self.state.token)

    # --- ответы -----------------------------------------------------------------------------

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, data: dict) -> None:
        self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _text(self, code: int, text: str) -> None:
        self._send(code, text.encode("utf-8"), "text/plain; charset=utf-8")

    def _autostart(self, on: bool | None) -> None:
        """Галочка «Запускать вместе с Windows»: состояние задачи Планировщика или её создание / удаление."""
        if os.name != "nt":
            return self._json(200, {"state": "unavailable", "text": "только в Windows"})
        from lanmap import autostart
        try:
            if on is None:
                st = autostart.status()
            else:
                with self.state.write_lock:
                    st = autostart.set_enabled(on)
        except ops.OpError as exc:
            return self._json(400, {"error": str(exc)})
        except OSError as exc:
            return self._json(500, {"error": str(exc)})
        return self._json(200, {k: st.get(k) for k in ("state", "text")})

    def log_request(self, code="-", size="-") -> None:
        # в режиме трея лог — файл: обычные запросы (страница спрашивает раз в несколько секунд) не пишем
        if getattr(self.server, "quiet", False) and (str(code)[:1] in "123" or str(code) == "404"):
            return
        if str(code) == "200" and urlsplit(getattr(self, "path", "")).path in ("/api/here", "/api/bye"):
            return  # отметки открытых вкладок — каждые 25 с, в консоли они только шумят
        super().log_request(code, size)

    def log_message(self, fmt: str, *args) -> None:
        # Стандартный журнал печатает строку запроса целиком — вместе с токеном из ссылки. Печатаем без неё.
        if args and isinstance(args[0], str) and " " in args[0]:
            parts = args[0].split(" ")
            args = (f"{parts[0]} {urlsplit(parts[1]).path}",) + args[1:]
        super().log_message(fmt, *args)

    # --- маршруты ---------------------------------------------------------------------------

    def do_OPTIONS(self) -> None:  # предзапрос CORS: не разрешаем никому
        self._text(403, "forbidden")

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._text(403, "Неверный адрес. Открой ссылку, которую напечатал python -m lanmap serve.")
        url = urlsplit(self.path)
        monitor = self.state.monitor
        if url.path in ("/", "/tools") or (url.path == "/monitor" and monitor is not None):
            query = parse_qs(url.query)
            given = query.get("t", [""])[0]
            event = query.get("e", [""])[0] if url.path == "/monitor" else ""
            if re.fullmatch(r"[0-9]{1,18}", event):
                event = int(event)
            else:
                event = event if re.fullmatch(r"[0-9a-f]{6,24}", event) else None
            if given:
                if not token_ok(given, self.state.token):
                    return self._text(403, "Ссылка устарела: открой новую из окна python -m lanmap serve.")
                cookie = f"{self._cookie_name()}={self.state.token}; Path=/; HttpOnly; SameSite=Strict"
                location = url.path + (f"?e={event}" if event is not None else "")
                if url.path == "/tools":   # инструмент и адрес из ссылки плитки — без токена
                    keep = [(k, query[k][0][:300]) for k in ("tool", "target") if query.get(k)]
                    location = "/tools" + ("?" + urlencode(keep) if keep else "")
                return self._send(303, b"", "text/plain", {"Location": location, "Set-Cookie": cookie})
            if not self._cookie_ok():
                return self._text(403, "Нет доступа. Открой ссылку, которую напечатал python -m lanmap serve.")
            if url.path == "/tools":
                from lanmap.tools_page import render as render_tools
                query = parse_qs(url.query)
                html = _with_presence(render_tools(self.state.token, query.get("tool", [""])[0],
                                                   query.get("target", [""])[0], journal=monitor is not None),
                                      self.state.token)
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            if url.path == "/monitor":
                from lanmap.monitor_page import render
                try:
                    journal_events = monitor.journal.read(limit=250)
                except OSError:
                    journal_events = []
                try:
                    from lanmap import internet
                    log = internet.outage_log(monitor.journal, monitor) if internet.current(monitor) else None
                except OSError:
                    log = None
                html = _with_presence(render(monitor.status(), self.state.token, event, journal_events, log),
                                      self.state.token)
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return self._page()
        if url.path.startswith("/api/"):
            if not self._header_ok():
                return self._json(403, {"error": "нет доступа"})
            if url.path == "/api/ping":  # второй запуск проверяет, что по этому порту — LanMap с этим ключом
                return self._json(200, {"lanmap": True})
            if url.path == "/api/here":  # открытая вкладка: долгий запрос, ответ — когда позвали или через HOLD
                query = parse_qs(url.query)
                pid = query.get("id", [""])[0]
                n = query.get("n", [""])[0]
                if not Presence.ID.fullmatch(pid) or (n and not re.fullmatch(r"[0-9]{1,9}", n)):
                    return self._json(400, {"error": "неверный запрос"})
                return self._json(200, self.state.presence.wait(pid, int(n) if n else None))
            if url.path == "/api/autostart":
                return self._autostart(None)
            if url.path == "/api/notify":
                return self._json(200, ops.notify_view())
            if url.path == "/api/schedule":
                return self._json(200, ops.schedule_view(task=getattr(self.state.tray, "schedule", None)))
            if url.path == "/api/scan":
                return self._json(200, self.state.scan_status())
            if url.path == "/api/watch":
                return self._json(200, self.state.watch_state())
            if url.path == "/api/oui":
                return self._json(200, {**ops.oui_status(), **self.state.jobs["oui"].status()})
            if url.path == "/api/probe":
                return self._json(200, self.state.jobs["probe"].status())
            if url.path == "/api/link":
                return self._json(200, self.state.jobs["link"].status())
            if url.path == "/api/vpn/check":
                return self._json(200, self.state.jobs["vpn"].status())
            if url.path == "/api/tool":
                return self._json(200, self.state.tool.status())
            if url.path == "/api/vpn/state":  # живое обновление карточек: только память присмотра, сеть не трогает
                try:
                    return self._json(200, ops.vpn_state(self.state.monitor))
                except ops.OpError as exc:
                    return self._json(400, {"error": str(exc)})
            if url.path == "/api/router":
                try:
                    return self._json(200, ops.router_status())
                except ops.OpError as exc:
                    return self._json(400, {"error": str(exc)})
            return self._json(404, {"error": "не найдено"})
        self._text(404, "не найдено")

    def _page(self) -> None:
        path = _report_path()
        if path:
            html = path.read_text("utf-8")
        else:
            from lanmap.report import empty_page
            html = empty_page()
        if "<!-- nav-journal -->" in html:   # «Инструменты» — пункт боковой панели, только в веб-интерфейсе
            tools = ('<a class="nav" id="nav-tools" href="/tools" title="Сетевые инструменты" aria-label="Инструменты">'
                     '<svg class="i" aria-hidden="true"><use href="#i-wrench"/></svg><span>Инструменты</span></a>')
            html = html.replace("<!-- nav-journal -->", tools + "<!-- nav-journal -->", 1)
        if os.name == "nt" and "<!-- tray-controls -->" in html:
            from lanmap.report_assets import TRAY_JS
            tray_controls = '<button class="iconbtn" id="tray" type="button">Свернуть в трей</button>'
            tray_controls += '<span id="tray-status" class="scanst" role="status"></span>'
            html = html.replace("<!-- tray-controls -->", tray_controls, 1)
            if self.state.monitor is not None:
                # журнал присмотра — пункт боковой панели; на первой странице панели нет — рядом с кнопкой трея
                journal = ('<a class="nav" id="tray-journal" href="/monitor" title="Журнал присмотра" '
                           'aria-label="Журнал присмотра"><svg class="i" aria-hidden="true"><use href="#i-journal"/></svg>'
                           '<span>Журнал присмотра</span></a>')
                if "<!-- nav-journal -->" in html:
                    html = html.replace("<!-- nav-journal -->", journal, 1)
                else:
                    html = html.replace('<span id="tray-status"', journal + '<span id="tray-status"', 1)
            html = html.replace("</body>", f"<script>{TRAY_JS}</script></body>", 1)
        html = _with_presence(html, self.state.token)
        self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self) -> None:
        if not self._host_ok() or not self._header_ok():
            return self._json(403, {"error": "нет доступа"})
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._json(415, {"error": "нужен JSON"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = -1
        if not 0 <= size <= MAX_BODY:
            return self._json(413, {"error": "слишком большой запрос"})
        try:
            raw = self.rfile.read(size)
        except TimeoutError:
            self.close_connection = True
            return self._json(408, {"error": "запрос не дошёл целиком"})
        if len(raw) != size:
            self.close_connection = True
            return self._json(400, {"error": "запрос не дошёл целиком"})
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            return self._json(400, {"error": "испорченный JSON"})
        if not isinstance(body, dict):
            return self._json(400, {"error": "нужен объект JSON"})
        route = urlsplit(self.path).path
        if route == "/api/bye":  # вкладка закрывается: больше её не звать
            pid = body.get("id")
            if isinstance(pid, str) and Presence.ID.fullmatch(pid):
                self.state.presence.bye(pid)
            return self._json(200, {"ok": True})
        if route == "/api/attention":  # второй запуск: позвать открытую вкладку вместо новой
            return self._json(200, {"page": self.state.presence.attention()})
        if route == "/api/shutdown":
            if not self.state.prepare_shutdown():
                return self._json(409, {"error": "Идёт срез — выключить можно, когда он закончится"})
            self._json(200, {"ok": True})
            # Остановить сервер из его же обработчика можно только из другого потока
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return None
        if route == "/api/tray":
            try:
                self.state.start_tray(self.server)
            except ops.OpError as exc:
                return self._json(409, {"error": str(exc)})
            except OSError as exc:
                return self._json(500, {"error": str(exc)})
            return self._json(200, {"ok": True})
        if route == "/api/schedule":
            try:
                with self.state.write_lock:
                    return self._json(200, ops.schedule_set(body, getattr(self.state.tray, "schedule", None)))
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
        if route == "/api/notify":
            try:
                with self.state.write_lock:
                    res = ops.notify_set(body)
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
            tray = self.state.tray
            if tray is not None and getattr(tray, "dispatcher", None) is not None:
                tray.dispatcher.configure(res["dispatcher"])
            return self._json(200, res["view"])
        if route == "/api/autostart":
            if not isinstance(body.get("on"), bool):
                return self._json(400, {"error": "нужно поле on: true или false"})
            return self._autostart(body["on"])
        monitor = self.state.monitor
        if route == "/api/monitor" and monitor is not None:
            try:
                monitor.settings(body)
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
            except OSError as exc:
                return self._json(500, {"error": str(exc)})
            return self._json(200, {"ok": True})
        if route == "/api/scan":
            started = self.state.start_scan()
            return self._json(202 if started else 409, self.state.scan_status())
        if route == "/api/watch":
            if body.get("stop"):
                self.state.stop_watch()
                return self._json(200, {"status": "stopping"})
            return self._json(202, self.state.start_watch().state())
        if route in ("/api/oui", "/api/probe"):
            if self.state.scan_status()["running"]:
                return self._json(409, {"error": "Идёт срез — подожди, пока он закончится"})
            job = self.state.jobs[route[5:]]
            started = job.start(self.state.oui_update if route == "/api/oui" else ops.router_probe)
            return self._json(202 if started else 409, job.status())
        if route == "/api/router/login":
            return self._router_login(body)
        if route == "/api/router/forget":
            try:
                removed = ops.router_forget()
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
            except OSError as exc:
                return self._json(500, {"error": f"Ошибка LanMap: {exc}"})
            self.state.stop_watch()  # «Найти устройство» перезапустится уже без роутера
            if self.state.monitor is not None:
                self.state.monitor.refresh_router()
            return self._json(200, {"ok": True, "removed": removed})
        if route.startswith("/api/camera/"):
            return self._camera(route[len("/api/camera/"):], body)
        if route == "/api/launch":
            return self._launch(body)
        if route == "/api/ai/check":
            return self._ai_check(body)
        if route == "/api/link":  # минутный тест связи: только ICMP, отчёт не пересобирает
            job = self.state.jobs["link"]
            try:
                ip = self._str(body, "ip")
                ops.link_target(ip)  # проверка адреса заранее: ошибка — сразу, а не в фоне
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
            started = job.start(lambda: ops.link_test(ip, on_tick=lambda p: job.update(progress=p)))
            if started:
                job.update(ip=ip)
            return self._json(202 if started else 409, job.status())
        if route == "/api/tool":  # сетевой инструмент (T5): проверка ввода сразу, работа — в фоне
            name = body.get("name")
            from lanmap.nettools import TOOLS
            if not isinstance(name, str) or name not in TOOLS:
                return self._json(400, {"error": "Нет такого инструмента"})
            try:
                started = self.state.tool.start(name, body.get("target"), body.get("opts"))
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
            if not started:
                return self._json(409, {"error": "Уже работает другой инструмент — дождись или нажми «Стоп»"})
            return self._json(202, self.state.tool.status())
        if route == "/api/tool/stop":
            return self._json(200, {"ok": self.state.tool.cancel()})
        if route == "/api/vpn/check":  # один проход движка VPN: чтение роутера и ПК, пробы целей через сторож Р1
            if self.state.scan_status()["running"]:
                return self._json(409, {"error": "Идёт срез — VPN проверится в нём же"})
            job = self.state.jobs["vpn"]
            monitor = self.state.monitor
            started = job.start(lambda: ops.vpn_check(monitor))
            return self._json(202 if started else 409, job.status())
        if route == "/api/ipcheck":  # только читает сеть, отчёт не пересобирает
            try:
                return self._json(200, {"ok": True, **ops.ip_check(self._str(body, "ip"))})
            except ops.OpError as exc:
                return self._json(400, {"error": str(exc)})
            except Exception as exc:
                return self._json(500, {"error": f"Ошибка LanMap ({exc.__class__.__name__})"})
        action = {"/api/sign": self._sign, "/api/finding": self._finding, "/api/check": self._check,
                  "/api/recheck": self._recheck, "/api/ai/apply": self._ai_apply,
                  "/api/vpn/settings": self._vpn_settings, "/api/vpn/add": self._vpn_add,
                  "/api/vpn/remove": self._vpn_remove, "/api/forget": self._forget,
                  "/api/merge": self._merge, "/api/unmerge": self._unmerge}.get(route)
        if not action:
            return self._json(404, {"error": "не найдено"})
        if self.state.scan_status()["running"]:
            return self._json(409, {"error": "Идёт срез — отметку можно сделать, когда он закончится"})
        try:
            with self.state.write_lock:
                result = action(body)
                ops.rebuild()
        except ops.OpError as exc:
            return self._json(400, {"error": str(exc)})
        except Exception as exc:  # иначе соединение просто рвётся, и страница решит, что сервер закрыт
            return self._json(500, {"error": f"Ошибка LanMap: {exc}"})
        self._json(200, {"ok": True, **result})

    def _router_login(self, body: dict) -> None:
        """Пароль из формы проверяется входом в роутер и уходит в диспетчер учётных данных Windows. Он не
        пишется в журнал (тела запросов не журналируются), не возвращается и не попадает в текст ошибки."""
        user, password = body.get("user"), body.get("password")
        if not isinstance(user, str) or not isinstance(password, str) or not user.strip() or not password                 or len(user) > 200 or len(password) > 500:
            return self._json(400, {"error": "Нужны логин и пароль"})
        try:
            saved = ops.router_login(user.strip(), password)
        except ops.OpError as exc:
            return self._json(400, {"error": str(exc)})
        except Exception as exc:  # текст ошибки не показываем: мало ли что в нём окажется
            return self._json(500, {"error": f"Ошибка LanMap при входе в роутер ({exc.__class__.__name__})"})
        self.state.stop_watch()  # «Найти устройство» перезапустится уже с роутером
        if self.state.monitor is not None:
            self.state.monitor.refresh_router()
        try:
            reads = ops.router_test(saved["host"])
        except Exception:
            reads = []
        return self._json(200, {"ok": True, **saved, "reads": reads})

    def _camera(self, what: str, body: dict) -> None:
        """Стоп-кадр: только чтение, без пересборки отчёта. Кадр живёт только в ответе (base64 в JSON), на диск
        не пишется. Пароль из формы — как у роутера: в диспетчер учётных данных, не в ответ и не в ошибку."""
        import base64
        try:
            key = self._str(body, "key")
            if what == "snapshot":
                image = ops.camera_snapshot(key)
                return self._json(200, {"ok": True, "image": base64.b64encode(image).decode()})
            if what == "login":
                user, password = body.get("user"), body.get("password")
                if not isinstance(user, str) or not isinstance(password, str) or not user.strip() or not password                         or len(user) > 200 or len(password) > 500:
                    return self._json(400, {"error": "Нужны логин и пароль"})
                saved, image = ops.camera_login(key, user.strip(), password)
                return self._json(200, {"ok": True, "login": saved["login"], "image": base64.b64encode(image).decode()})
            if what == "forget":
                return self._json(200, {"ok": True, "removed": ops.camera_forget(key)})
        except ops.OpError as exc:
            return self._json(400, {"error": str(exc), "need_login": isinstance(exc, ops.NeedLogin)})
        except Exception as exc:  # текст ошибки не показываем: в нём мог оказаться адрес кадра
            return self._json(500, {"error": f"Ошибка LanMap при работе с камерой ({exc.__class__.__name__})"})
        return self._json(404, {"error": "не найдено"})

    def _launch(self, body: dict) -> None:
        """Запуск программы из карточки (lanmap/launch.py). Со страницы — только ключ устройства и имя действия;
        адрес, порт и команду сервер берёт из последнего среза. Отчёт не пересобирается."""
        from lanmap import launch
        try:
            key, action = self._str(body, "key"), self._str(body, "action")
            if action not in launch.ACTIONS:
                return self._json(400, {"error": "Неизвестное действие"})
            result = ops.launch(key, action, ack=body.get("ack") is True)
        except ops.OpError as exc:
            return self._json(400, {"error": str(exc), "url": getattr(exc, "url", None),
                                    "need_ack": bool(getattr(exc, "need_ack", False))})
        except Exception as exc:  # текст ошибки не показываем: в нём мог оказаться адрес потока
            return self._json(500, {"error": f"Ошибка LanMap при запуске ({exc.__class__.__name__})"})
        return self._json(200, {"ok": True, **result})

    def _ai_check(self, body: dict) -> None:
        """«Разобрать с ИИ»: проверить вставленный ответ ИИ и показать, что будет записано. Ничего не пишет."""
        try:
            answer = body.get("answer")
            if not isinstance(answer, str):
                raise ops.OpError("Нет ответа ИИ")
            return self._json(200, {"ok": True, **ops.ai_check(self._str(body, "key"), answer)})
        except ops.OpError as exc:
            return self._json(400, {"error": str(exc)})
        except Exception as exc:
            return self._json(500, {"error": f"Ошибка LanMap ({exc.__class__.__name__})"})

    def _ai_apply(self, body: dict) -> dict:
        """Подтверждение владельца: ответ проверяется заново, ключ — со страницы, не из ответа."""
        answer = body.get("answer")
        if not isinstance(answer, str):
            raise ops.OpError("Нет ответа ИИ")
        done = ops.ai_apply(self._str(body, "key"), answer, to_registry=body.get("registry") is True,
                            save_rule=body.get("rule") is True)
        return {"key": done["key"], "rule": done["rule"], "registry": bool(done["registry"])}

    @staticmethod
    def _str(body: dict, name: str, required: bool = True) -> str | None:
        value = body.get(name)
        if value is None and not required:
            return None
        if not isinstance(value, str) or (required and not value.strip()) or len(value) > 500:
            raise ops.OpError(f"Поле {name}: нужна строка до 500 символов")
        return value.strip()

    def _sign(self, body: dict) -> dict:
        fields = body.get("fields")
        if not isinstance(fields, dict) or not fields:
            raise ops.OpError("Нет полей для подписи")
        clean = {k: self._str(fields, k) if fields[k] != "" else "" for k in fields}
        key, entry = ops.sign(self._str(body, "key"), clean)
        w = self.state.watcher
        if w and w.presence:
            with w.lock:
                w.presence.rename(key, entry.get("name"))
        return {"key": key, "name": entry.get("name")}

    def _forget(self, body: dict) -> dict:
        hidden = body.get("hidden", True)
        if not isinstance(hidden, bool):
            raise ops.OpError("hidden — true или false")
        return ops.forget(self._str(body, "key"), hidden)

    def _merge(self, body: dict) -> dict:
        macs = body.get("macs")
        if not isinstance(macs, list) or not all(isinstance(m, str) for m in macs):
            raise ops.OpError("Нужен список MAC для склейки")
        return ops.merge(self._str(body, "key"), macs)

    def _unmerge(self, body: dict) -> dict:
        return ops.unmerge(self._str(body, "key"), self._str(body, "mac"))

    def _finding(self, body: dict) -> dict:
        found = ops.set_finding(self._str(body, "check"), self._str(body, "key"), self._str(body, "status"),
                                self._str(body, "reason", required=False))
        return {"count": len(found)}

    def _recheck(self, body: dict) -> dict:
        """Перепроверка находки по сети (только чтение, своя подсеть): несколько секунд."""
        done = ops.recheck(self._str(body, "check"), self._str(body, "key"))
        return {"results": [{"result": r["result"], "detail": r["detail"]} for r in done]}

    def _vpn_fields(self, body: dict) -> dict:
        fields = body.get("fields")
        if not isinstance(fields, dict):
            raise ops.OpError("Нет настроек туннеля")
        return fields

    def _vpn_settings(self, body: dict) -> dict:
        """«Настроить» туннель: data/vpn.json, отчёт пересобирается (имя, цель — сразу на странице)."""
        tid = self._str(body, "id")
        ops.vpn_set(tid, self._vpn_fields(body))
        return {"id": tid}

    def _vpn_add(self, body: dict) -> dict:
        return {"id": ops.vpn_add(self._vpn_fields(body))}

    def _vpn_remove(self, body: dict) -> dict:
        ops.vpn_remove(self._str(body, "id"))
        return {}

    def _check(self, body: dict) -> dict:
        entry = ops.set_check(self._str(body, "code"), self._str(body, "status"), self._str(body, "note", required=False))
        return {"status": entry["status"]}


class Server(ThreadingHTTPServer):
    # В Windows SO_REUSEADDR позволяет занять порт, который уже слушает другая программа, — не нужно
    allow_reuse_address = False
    daemon_threads = True
    quiet = False  # режим трея: в лог только ошибки запросов
    state: State

    def server_close(self) -> None:
        state = getattr(self, "state", None)
        if state is not None:
            state.close_tray()
        super().server_close()


def make_server(port: int = DEFAULT_PORT, token: str | None = None, live_setup=None) -> Server:
    """Сервер на петлевом адресе. Если порт занят — любой свободный. live_setup — подмена опроса в тестах."""
    state = State(token or secrets.token_urlsafe(24), live_setup)
    handler = type("LanMapHandler", (Handler,), {"state": state})
    try:
        httpd = Server((LOOPBACK, port), handler)
    except OSError:
        httpd = Server((LOOPBACK, 0), handler)
    httpd.state = state
    return httpd


def url_for(httpd: Server, path: str = "/", event: int | str | None = None) -> str:
    params = {"t": httpd.state.token}
    if event is not None:
        params["e"] = str(event)
    return f"http://{LOOPBACK}:{httpd.server_address[1]}{path}?{urlencode(params)}"
