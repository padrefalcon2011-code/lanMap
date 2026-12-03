"""site: почему не открывается сайт — по шагам DNS → соединение → шифрование → ответ сайта.

Итог одной строкой (на каком шаге и почему) и что попробовать. Пакеты — только через probe с причиной "tool":
DNS-запросы, как у «Узнать адрес» (nettools/dns.py), и probe.web_get на 443 и 80 к адресу сайта — TLS с именем
сайта (SNI) и один GET, читаются только заголовки. Переходы (Location) — только по тому же имени (другой путь,
http → https), не больше MAX_REDIRECTS; на другое имя LanMap не ходит, а показывает, куда сайт переводит:
переход на чужой домен — признак страницы-заглушки. Формулировки нейтральные, технические.
"""
from __future__ import annotations

import re
from urllib.parse import quote, urljoin, urlsplit

from lanmap import nettools, probe
from lanmap.nettools import dns, pcfmt, settings, wincert
from lanmap.util import UserError

TIMEOUT = 5.0
MAX_REDIRECTS = 4
STEPS = {"dns": "DNS", "tcp": "Соединение", "tls": "Шифрование", "http": "Ответ сайта"}
SAFE_PATH = "/?&=%:@!$'()*+,;~-._"

# коды ошибок проверки сертификата OpenSSL (X509_V_ERR_*)
CERT_NOT_YET_VALID, CERT_EXPIRED = 9, 10
CERT_UNTRUSTED = {18, 19, 20, 21, 2, 27}
CERT_HOSTNAME = 62

HINTS = {
    "typo": "Проверь, нет ли опечатки в адресе",
    "net": "Проверь, есть ли интернет вообще: lanmap internet",
    "dns": "Смени DNS этого ПК или роутера (например, на публичный) или открой сайт через VPN",
    "vpn": "Проверь через VPN: если там открывается — путь к сайту режет провайдер или сеть",
    "wait": "Похоже, проблема на стороне сайта — подожди и попробуй позже",
    "clock": "Проверь часы этого ПК: lanmap tool time",
    "browser": "Открой в браузере: некоторые сайты пускают только браузеры",
    "antivirus": "Если сертификат выдал антивирус или прокси — это он проверяет HTTPS; иначе не вводи на сайте пароли",
    "local": "Имя ведёт на этот компьютер: посмотри файл hosts и блокировщик рекламы",
}


# --- ввод ------------------------------------------------------------------------------------------

def parse(text) -> tuple[str, str]:
    """Ввод владельца → (имя или IP, путь). Можно «example.com», «example.com/путь», «https://example.com/путь».
    Логин в адресе и порт не принимаются: проверяются 443 (https) и 80 (http)."""
    if not isinstance(text, str) or not text.strip():
        raise UserError("Нужен адрес сайта: example.com")
    value = text.strip()
    if len(value) > 1000 or any(ord(c) < 32 for c in value):
        raise UserError("Слишком длинный или непонятный адрес")
    m = re.match(r"([a-zA-Z][a-zA-Z0-9+.-]*)://", value)
    if m:
        if m.group(1).lower() not in ("http", "https"):
            raise UserError("Нужен адрес сайта: http:// или https://")
        value = value[m.end():]
    netloc, rest = re.match(r"([^/?#]*)(.*)", value).groups()
    rest = rest.split("#", 1)[0]
    if "@" in netloc:
        raise UserError("Логин в адресе не нужен — только имя сайта")
    if re.search(r":\d*$", netloc) and not netloc.endswith("]") and netloc.count(":") == 1:
        raise UserError("Порт не нужен: проверяются 443 (https) и 80 (http)")
    name = netloc.strip("[]")
    if any(ord(c) > 127 for c in name):
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            raise UserError("Имя сайта записано неверно") from None
    name = nettools.host(name)
    path = quote(rest or "/", safe=SAFE_PATH)
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > probe.WEB_MAX_PATH:
        raise UserError(f"Путь на сайте длиннее {probe.WEB_MAX_PATH} знаков")
    return name, path


def normalize(text) -> str:
    """Ввод → «имя» или «имя/путь» (так цель показывается и передаётся дальше)."""
    name, path = parse(text)
    return name if path == "/" else name + path


# --- шаг 1: DNS ------------------------------------------------------------------------------------

def _usable(ip: str) -> bool:
    try:
        return probe.parse_target(ip).version == 4
    except probe.Denied:
        return False


def check_dns(name: str, ctx) -> dict:
    """Как имя видят Windows (как браузер), DNS этого ПК, роутер и публичный DNS.
    → {"level", "text", "ip", "ip_from", "hint", "rows", "fatal"}; fatal — адреса нет, дальше идти некуда."""
    rows = []
    try:
        system = [a for a in probe.resolve(name, 3.0) if ":" not in a]
        sys_err = None if system else "нет IPv4-адреса"
    except UserError as exc:
        system, sys_err = [], str(exc)
    rows.append({"source": "Windows", "server": None, "answers": system, "rcode": sys_err or "ответ есть"})
    per_source = []
    for src in dns.sources(settings.load()):
        ctx.progress(line=f"DNS: {dns.label_of(src)} ({src['ip']})…")
        r = dns.ask(src["ip"], name, "A", ctx)
        per_source.append({"src": src, "ok": r["ok"], "rcode": r["rcode"], "values": set(r.get("addrs") or [])})
        rows.append({"source": dns.label_of(src), "server": src["ip"], "answers": r.get("addrs") or [],
                     "rcode": dns.rcode_text(r["rcode"])})
        if ctx.should_stop():
            break
    direct_level, direct_text, _ = dns.judge(per_source, True)
    real = [a for s in per_source if s["ok"] for a in sorted(s["values"]) if not pcfmt.is_service(a) and _usable(a)]
    real = list(dict.fromkeys(real))
    nx_all = bool(per_source) and all(s["ok"] and s["rcode"] == dns.NXDOMAIN for s in per_source)
    out = {"rows": rows, "ip": None, "ip_from": None, "hint": [], "fatal": False}
    if system and any(pcfmt.is_loopback(a) or a.startswith("0.") for a in system):
        out.update(level="bad", text=f"имя ведёт на этот компьютер ({system[0]}) — сайт заблокирован на этом ПК",
                   hint=["local", "dns"])
        if real:
            out.update(ip=real[0], ip_from="публичный DNS")
        else:
            out["fatal"] = True
        return out
    if system:
        bogus = all(pcfmt.is_service(a) for a in system)
        if bogus and real and not set(system) & set(real):
            out.update(level="bad", text=f"DNS этого ПК отдаёт служебный адрес {system[0]} вместо настоящего — "
                                         "похоже на блокировку или подмену", ip=real[0], ip_from="публичный DNS",
                       hint=["dns"])
            return out
        ip = next((a for a in system if _usable(a)), None)
        if ip is None:
            out.update(level="bad", text=f"имя ведёт на служебный адрес {system[0]}", fatal=True, hint=["dns"])
            return out
        out.update(ip=ip, ip_from="Windows", level="ok", text="имя находится: " + pcfmt.short_list(system))
        if direct_level == "bad":   # Windows находит, но один из DNS подменяет — сказать, но не считать причиной
            out.update(level="warn", text=out["text"] + "; но " + direct_text[0].lower() + direct_text[1:])
        return out
    if real:
        out.update(level="bad", text="Windows не находит имя, а другие DNS находят — DNS этого ПК не работает "
                                     "или блокирует сайт", ip=real[0], ip_from="другой DNS", hint=["dns"])
        return out
    out["fatal"] = True
    if nx_all:
        out.update(level="bad", text="такого имени нет ни у одного DNS — опечатка или домен не работает",
                   hint=["typo"])
    elif not any(s["ok"] for s in per_source):
        out.update(level="bad", text="DNS не отвечает — нет интернета или DNS не работает", hint=["net", "dns"])
    else:
        out.update(level="bad", text="имя не находится: " + direct_text[0].lower() + direct_text[1:],
                   hint=["typo", "dns"])
    return out


# --- шаги 2–4: соединение, шифрование, ответ -------------------------------------------------------

def web(ip: str, port: int, name: str, path: str, ctx, verify: bool = True) -> dict | None:
    """Один probe.web_get с очередью сторожа; None — остановлено."""
    if not ctx.turn(ip, port):
        return None
    ctx.progress(line=f"{'https' if port == 443 else 'http'}://{name}{path} …")
    try:
        return probe.web_get(ip, port, name, "tool", path, TIMEOUT, verify=verify, guard=ctx.guard)
    except probe.Denied as exc:
        return {"stage": "tcp", "ok": False, "why": "denied", "error": str(exc), "tcp_ms": None, "tls": None,
                "http": None}


def follow(first: dict, ip: str, name: str, path: str, port: int, ctx, verify: bool = True,
           known: dict | None = None) -> dict:
    """Пройти переходы по тому же имени. → {"final": последний ответ, "chain": [пути], "away": имя или None,
    "same_site": bool, "loop": bool}. known — уже сделанные запросы {(порт, путь): ответ}: их не повторяем.
    verify=False — сертификат уже проверен (Windows) или известно, что OpenSSL его не примет."""
    res, chain, seen = first, [], {(port, path)}
    scheme = "https" if port == 443 else "http"
    for _ in range(MAX_REDIRECTS + 1):
        http = (res or {}).get("http") or {}
        status, loc = http.get("status"), http.get("location")
        if not res or not res.get("ok") or not (300 <= status < 400) or not loc:
            return {"final": res, "chain": chain, "away": None, "same_site": True, "loop": False}
        nxt = urlsplit(urljoin(f"{scheme}://{name}{path}", loc))
        host = (nxt.hostname or "").rstrip(".").lower()
        if nxt.scheme not in ("http", "https") or host != name or nxt.port not in (None, 80, 443):
            base = name[4:] if name.startswith("www.") else name
            same = bool(host) and (host == base or host.endswith("." + base) or name.endswith("." + host))
            return {"final": res, "chain": chain, "away": host or loc[:100], "same_site": same, "loop": False}
        scheme = nxt.scheme
        port = 443 if scheme == "https" else 80
        path = quote((nxt.path or "/") + (f"?{nxt.query}" if nxt.query else ""), safe=SAFE_PATH)[:probe.WEB_MAX_PATH]
        if (port, path) in seen or len(chain) >= MAX_REDIRECTS:
            return {"final": res, "chain": chain, "away": None, "same_site": True, "loop": True}
        seen.add((port, path))
        chain.append(f"{scheme}://{name}{path}")
        res = (known or {}).get((port, path)) or web(ip, port, name, path, ctx, verify=verify or port != 443)
        if res is None:
            return {"final": None, "chain": chain, "away": None, "same_site": True, "loop": False}
    return {"final": res, "chain": chain, "away": None, "same_site": True, "loop": True}


def cert_info(res: dict | None) -> dict | None:
    """Сертификат из ответа: {"subject", "issuer", "not_after", "san", "days"} — из getpeercert или из DER."""
    tls = (res or {}).get("tls") or {}
    if tls.get("cert"):
        c = tls["cert"]
        flat = lambda seq: {k: v for rdn in seq or () for (k, v) in rdn}  # noqa: E731
        info = {"subject": flat(c.get("subject")), "issuer": flat(c.get("issuer")), "not_after": c.get("notAfter"),
                "san": [v for _k, v in c.get("subjectAltName", ())]}
    elif tls.get("der"):
        from lanmap.collectors.tcp import decode_cert
        info = decode_cert(tls["der"])
        info.pop("sha256", None)
        info.pop("temp_left", None)
    else:
        return None
    from lanmap.devices import cert_days
    info["days"] = cert_days(info.get("not_after"), None)
    return info


def _who(cert: dict | None) -> str:
    if not cert:
        return "неизвестно кем"
    iss = cert.get("issuer") or {}
    return iss.get("organizationName") or iss.get("commonName") or "неизвестно кем"


def _names(cert: dict | None) -> str:
    if not cert:
        return "?"
    names = cert.get("san") or [(cert.get("subject") or {}).get("commonName")]
    return pcfmt.short_list([n for n in names if n], 2) or "?"


TCP_TEXT = {"refused": "отказ (порт закрыт)", "timeout": "тишина", "unreachable": "нет пути", "error": "ошибка",
            "denied": "сторож не пустил"}


def _tcp_text(port: int, res: dict | None) -> str:
    label = "443 (https)" if port == 443 else "80 (http)"
    if res is None:
        return f"{label}: не проверен"
    if res.get("tcp_ms") is not None:
        return f"{label}: соединение за {res['tcp_ms']:g} мс"
    return f"{label}: {TCP_TEXT.get(res.get('why'), res.get('why') or 'ошибка')}"


def judge_tls(res: dict, cert: dict | None) -> tuple[str, str, list[str]]:
    """Шифрование на 443 → (уровень, текст, подсказки)."""
    tls = res.get("tls") or {}
    why = res.get("why")
    if res.get("stage") != "tls" and tls.get("verified"):
        text = f"{tls.get('version') or 'TLS'}, сертификат в порядке (выдан: {_who(cert)})"
        days = (cert or {}).get("days")
        from lanmap.devices import CERT_SOON
        if days is not None and days < CERT_SOON:
            return "warn", text + f", но истекает через {days} дн.", []
        return "ok", text, []
    if why in ("reset", "timeout"):
        return "bad", ("соединение обрывается на шифровании — так обычно выглядит блокировка по имени сайта"
                       if why == "reset" else "на шифровании тишина — так бывает при блокировке по имени сайта"), \
            ["vpn"]
    if why == "cert":
        code, days = tls.get("code"), (cert or {}).get("days")
        if code == CERT_EXPIRED and days is not None and days >= 0:
            return "bad", "сертификат считается истёкшим, хотя срок не вышел — похоже, неверные часы ПК", ["clock"]
        if code == CERT_EXPIRED:
            ago = f" {-days} дн. назад" if days is not None else ""
            return "bad", f"сертификат сайта истёк{ago} — это ошибка сайта, браузер предупредит", ["wait", "clock"]
        if code == CERT_NOT_YET_VALID:
            return "bad", "сертификат ещё не начал действовать — похоже, неверные часы ПК", ["clock"]
        if code == CERT_HOSTNAME:
            return "bad", (f"сертификат выдан на другое имя ({_names(cert)}) — подмена (страница-заглушка) "
                           "или ошибка настройки сайта"), ["vpn"]
        if code in CERT_UNTRUSTED:
            return "warn", f"сертификат не подтверждён известным центром (выдан: {_who(cert)})", ["antivirus"]
        return "bad", f"сертификат не прошёл проверку: {tls.get('error') or 'причина неизвестна'}", ["vpn"]
    if why == "handshake":
        return "bad", f"шифрование не договорилось: {tls.get('error') or 'ошибка'}", ["vpn", "wait"]
    if why == "denied":
        return "bad", res.get("error") or "сторож не пустил", []
    return "bad", "шифрование не удалось", ["vpn"]


def judge_http(fol: dict, scheme: str) -> tuple[str, str, list[str]]:
    """Ответ сайта (после переходов по тому же имени) → (уровень, текст, подсказки)."""
    res = fol["final"]
    via = f" (через {len(fol['chain'])} перех.)" if fol["chain"] else ""
    if res is None:
        return "warn", "остановлено", []
    if not res.get("ok"):
        why = res.get("why")
        if res.get("stage") == "tcp":
            return "bad", f"после перехода соединение не прошло: {TCP_TEXT.get(why, why)}", ["vpn", "wait"]
        if res.get("stage") == "tls":
            return "bad", "сайт переводит на https, а шифрование там не прошло", ["vpn"]
        if why == "reset":
            return "bad", "соединение обрывается после запроса — так обычно выглядит блокировка", ["vpn"]
        if why == "timeout":
            return "bad", "сайт принял соединение, но молчит в ответ на запрос", ["wait", "vpn"]
        if why == "garbage":
            return "bad", "сайт ответил не по протоколу HTTP", ["vpn", "wait"]
        return "bad", "соединение оборвалось на запросе", ["vpn", "wait"]
    http = res["http"]
    code = http["status"]
    ms = f" за {http['ms']:g} мс" if http.get("ms") is not None else ""
    if fol["away"]:
        if fol["same_site"]:
            return "ok", f"сайт отвечает и переводит на {fol['away']}{via}", []
        return "warn", (f"сайт переводит на чужой адрес {fol['away']} — так выглядит страница-заглушка "
                        "(блокировка, вход в Wi-Fi) или сайт переехал"), ["vpn", "browser"]
    if fol["loop"]:
        return "warn", "сайт гоняет по кругу переходов", ["browser", "wait"]
    if 300 <= code < 400:
        return "warn", f"переход без адреса (код {code})", ["browser"]
    if 200 <= code < 300:
        return "ok", f"ответ {code}{ms}{via}" + ("" if scheme == "https" else ", без шифрования"), []
    if code == 401:
        return "ok", f"сайт работает и просит войти (401){via}", []
    if code == 403:
        return "warn", f"сайт отвечает, но не пускает (403){via} — защита от роботов или ограничение по стране", \
            ["browser", "vpn"]
    if code in (404, 410):
        return "warn", f"сайт работает, но такой страницы нет ({code}){via}", ["typo"]
    if code == 429:
        return "warn", "сайт просит подождать: слишком много запросов (429)", ["wait"]
    if code == 451:
        return "bad", "доступ закрыт по юридическим причинам (451)", ["vpn"]
    if 400 <= code < 500:
        return "warn", f"сайт отвечает ошибкой {code}{via}", ["browser"]
    return "bad", f"сайт отвечает ошибкой сервера {code}{via} — сломан сам сайт", ["wait"]


# --- инструмент ------------------------------------------------------------------------------------

def run(target, opts, ctx) -> dict:
    name, path = parse(target)
    is_ip = pcfmt.parse_ip(name) is not None
    rows: list[dict] = []
    summary = {"host": name, "path": path, "ip": None, "ip_from": None, "step": None, "hint": [], "cert": None,
               "redirect": None}
    hints: list[str] = []

    def step(key, level, text):
        rows.append({"step": STEPS[key], "level": level, "text": text})

    def done(level, verdict, failed):
        summary["step"] = failed
        summary["hint"] = [HINTS[h] for h in dict.fromkeys(hints)]
        return nettools.result("site", target, level, verdict, summary=summary, rows=rows, ctx=ctx)

    # 1. DNS
    ctx.progress(line="DNS…", done=0, total=4)
    dns_res = None
    if is_ip:
        if pcfmt.parse_ip(name).version != 4:
            raise UserError("Пока только IPv4-адреса")
        ip, ip_from = name, "введён"
        step("dns", "ok", "адрес введён числом — DNS не нужен")
    else:
        dns_res = check_dns(name, ctx)
        ip, ip_from = dns_res["ip"], dns_res["ip_from"]
        step("dns", dns_res["level"], dns_res["text"])
        hints += dns_res["hint"]
        summary["dns"] = dns_res["rows"]
        if dns_res["fatal"]:
            return done("bad", "DNS: " + dns_res["text"], "dns")
    summary.update(ip=ip, ip_from=ip_from)
    if ctx.should_stop():
        return done("warn", "остановлено после DNS", None)

    # 2. соединение и 3. шифрование
    ctx.progress(line="соединение…", done=1, total=4)
    https = web(ip, 443, name, path, ctx)
    original = https_view = https
    if https and https.get("why") == "cert":
        https_view = web(ip, 443, name, path, ctx, verify=False) or https
        if https_view.get("stage") in ("tcp", "tls"):   # второй заход не дошёл до сертификата — берём первый
            https_view = https
        if https_view is not https and https_view.get("tls"):
            https_view["tls"].update(verified=False, code=https["tls"].get("code"), error=https["tls"].get("error"))
            if https_view.get("stage") != "tcp":
                https_view["why"] = "cert"
            if https["tls"].get("code") in CERT_UNTRUSTED:   # OpenSSL не знает корень — спросить Windows, как браузер
                win = wincert.verify_chain(https_view["tls"].get("chain") or [], name)
                summary["windows_check"] = win
                if win and win["ok"]:
                    https_view["tls"].update(verified=True, code=None, error=None)
                    https_view["why"] = None
                    https = https_view
                elif win and win["code"] is not None:
                    https["tls"].update(code=win["code"], error=win["error"])
    http = web(ip, 80, name, path, ctx) if not ctx.should_stop() else None
    summary["raw"] = {"https": _clean(https), "https_unverified": _clean(https_view) if https_view is not https
                      else None, "http": _clean(http)}
    tcp443 = bool(https and https.get("tcp_ms") is not None)
    tcp80 = bool(http and http.get("tcp_ms") is not None)
    tcp_level = "ok" if tcp443 else ("warn" if tcp80 else "bad")
    step("tcp", tcp_level, _tcp_text(443, https) + "; " + _tcp_text(80, http))
    dns_bad = bool(dns_res and dns_res["level"] == "bad")

    def with_dns(verdict):
        """DNS сломан, а сайт проверяли по адресу от другого DNS: сказать и то и другое."""
        return f"DNS: {dns_res['text']}; по адресу от другого DNS: {verdict}" if dns_bad else verdict

    if https is None and http is None:
        return done("warn", "остановлено до проверки соединения", None)
    if not tcp443 and not tcp80:
        whys = {(https or {}).get("why"), (http or {}).get("why")}
        if whys <= {"refused"}:
            hints.append("wait")
            return done("bad", with_dns("сервер отвечает отказом на 443 и 80 — веб-сервер по этому адресу "
                                        "не работает"), "tcp")
        if "denied" in whys:
            return done("bad", (https or http).get("error") or "сторож не пустил", "tcp")
        hints += ["vpn", "wait"]
        return done("bad", with_dns("сайт не принимает соединения (тишина) — сайт лежит или путь к нему режут"), "tcp")

    cert = None
    if tcp443:
        cert = cert_info(https_view if https_view and https_view.get("tls") else https)
        summary["cert"] = cert
        tls_level, tls_text, tls_hints = judge_tls(https, cert)
        step("tls", tls_level, tls_text)
        hints += tls_hints
    else:
        tls_level = None
        step("tls", "warn", "не проверялось: порт 443 не отвечает")

    # 4. ответ сайта: по https, если там есть ответ (сертификат мог и не пройти), иначе по http
    https_done = bool(https_view and https_view.get("ok"))
    http_done = bool(http and http.get("ok"))
    if https_done:
        main, scheme, port = https_view, "https", 443
    elif http_done:
        main, scheme, port = http, "http", 80
    elif tcp443 and https_view and https_view.get("stage") == "http":   # шифрование прошло, запрос — нет
        main, scheme, port = https_view, "https", 443
    elif tcp80:
        main, scheme, port = http, "http", 80
    else:
        main = None
    https_silent = bool(main is http and tcp443 and tls_level != "bad" and https_view
                        and https_view.get("stage") == "http")
    if main is not None:
        ctx.progress(line="ответ сайта…", done=3, total=4)
        known = {(443, path): https_view, (80, path): http}
        fol = follow(main, ip, name, path, port, ctx, verify=https_view is original, known=known)
        summary["redirect"] = {"chain": fol["chain"], "away": fol["away"], "same_site": fol["same_site"]}
        http_level, http_text, http_hints = judge_http(fol, scheme)
        step("http", http_level, http_text)
    else:
        fol = None
        http_level, http_text, http_hints = None, None, []
        step("http", "warn", "не проверялось: шифрование не прошло, а порт 80 не отвечает")
    to_https = bool(fol and main is http and any(u.startswith("https://") for u in fol["chain"]))

    # итог: первый плохой шаг по порядку
    if dns_bad:
        hints += http_hints
        works = http_level in ("ok", "warn") and tls_level in (None, "ok", "warn")
        return done("bad", with_dns("сайт отвечает" if works else (tls_text if tls_level == "bad" else
                                                                     http_text or "сайт не отвечает")), "dns")
    if tls_level == "bad":
        if http_level == "ok" and main is http:
            hints.append("vpn")
            return done("bad", f"по https: {tls_text}; без шифрования (http) сайт отвечает", "tls")
        if to_https:
            return done("bad", f"сайт переводит на https, а там {tls_text}", "tls")
        return done("bad", tls_text, "tls")
    if not tcp443:
        hints += http_hints
        if to_https:
            hints += ["vpn", "wait"]
            return done("bad", "сайт переводит на https, а порт 443 не отвечает", "tcp")
        if http_level == "ok":
            return done("warn", "сайт работает только без шифрования (http): порт 443 не отвечает", "tcp")
        return done(http_level or "bad", http_text or "сайт не отвечает", "http")
    if https_silent and http_level == "ok":
        hints += ["wait", "vpn"]
        return done("warn", f"по https сайт не отвечает на запрос, без шифрования (http) отвечает: {http_text}",
                    "http")
    hints += http_hints
    if http_level == "bad":
        return done("bad", http_text, "http")
    if tls_level == "warn" and http_level == "ok":
        return done("warn", f"сайт отвечает, но {tls_text[0].lower() + tls_text[1:]}", "tls")
    if http_level == "warn":
        return done("warn", http_text, "http")
    if dns_res and dns_res["level"] == "warn":
        return done("warn", f"сайт открывается ({http_text}), но {dns_res['text'].split('; но ', 1)[-1]}", "dns")
    return done("ok", f"сайт открывается: {http_text}", None)


def _clean(res: dict | None) -> dict | None:
    """Ответ web_get без DER и полного сертификата — для raw (сертификат — в summary.cert)."""
    if not res:
        return res
    out = dict(res)
    if out.get("tls"):
        out["tls"] = {k: v for k, v in out["tls"].items() if k not in ("der", "cert", "chain")}
    return out


ICON = {"ok": "✓", "warn": "!", "bad": "✗"}


def text(res: dict) -> list[str]:
    s = res.get("summary") or {}
    lines = []
    if s.get("ip"):
        src = f", адрес от: {s['ip_from']}" if s.get("ip_from") not in (None, "Windows", "введён") else ""
        lines.append(f"  сайт: {s['host']}{s['path'] if s.get('path') != '/' else ''} → {s['ip']}{src}")
    for r in res.get("rows") or []:
        lines.append(f"  {ICON[r['level']]} {r['step']}: {r['text']}")
    red = s.get("redirect") or {}
    for url in red.get("chain") or []:
        lines.append(f"    → {url}")
    if s.get("hint"):
        lines.append("  Что попробовать:")
        lines += [f"    • {h}" for h in s["hint"]]
    return lines
