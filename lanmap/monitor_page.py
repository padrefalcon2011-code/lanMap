"""Журнал присмотра в том же защищённом локальном веб-интерфейсе."""
from datetime import datetime
from html import escape
import json

from lanmap import notify, probe
from lanmap.report_assets import ICONS, PREFS_HEAD_JS, PREFS_JS, THEME_CSS, prefs_html
from lanmap.monitor import SOURCES, TITLES


def _when(value):
    return datetime.fromtimestamp(value).strftime("%d.%m.%Y %H:%M")


def _card(event: dict, expanded: bool) -> str:
    kind = event["kind"]
    title = TITLES[kind]
    at = _when(event["at"])
    if kind == "gap":
        end = f'до {_when(event["end"])}' if "end" in event else "наблюдение пока не возобновилось"
        return f'<p class="gap"><strong>{title}</strong> · {at} · {end}</p>'
    name = escape(event["name"] or event["mac"])
    details = [("MAC", event["mac"]), ("IP на момент события", event["ip"]),
               ("Подсеть наблюдения", event["network"]), ("Сегмент роутера", event["segment"]),
               ("Подтверждение", SOURCES[event["source"]])]
    if event["seen"] is not None:
        details.append(("Предыдущее наблюдение", _when(event["seen"])))
    rows = "".join(f"<dt>{label}</dt><dd>{escape(value)}</dd>" for label, value in details if value)
    return (f'<details id="event-{event["id"]}"{" open" if expanded else ""}>'
            f'<summary><b>{title}</b> · {name} <time>{at}</time></summary><dl>{rows}</dl></details>')


STATES = {"up": "работает", "degraded": "с перебоями", "down": "не работает", "idle": "без трафика",
          "off": "выключен", "unknown": "нечем проверить"}


def _lasted(seconds) -> str | None:
    if not isinstance(seconds, (int, float)) or seconds < 0:
        return None
    minutes = int(seconds // 60)
    if minutes < 1:
        return "меньше минуты"
    hours, minutes = divmod(minutes, 60)
    if not hours:
        return f"{minutes} мин"
    return f"{hours} ч {minutes} мин" if minutes else f"{hours} ч"


def _journal_card(event: dict, expanded: bool) -> str:
    at = _when(event["at"])
    if event["kind"] == "warmup":
        text = escape(str(event.get("text") or "Перерыв в наблюдении"))
        return f'<p class="gap"><strong>{text}</strong> · {at}</p>'
    title = escape(notify.title_of(event))
    subject = event.get("subject")
    changed = None
    if event.get("state") or event.get("prev"):
        now = STATES.get(event.get("state"), event.get("state") or "—")
        was = STATES.get(event.get("prev"), event.get("prev") or "—")
        changed = f"{was} → {now}"
    fields = event.get("fields") or {}
    details = [("Что наблюдали", notify.job_name(event.get("job"))), ("Объект", subject), ("Состояние", changed),
               ("Причина", event.get("cause")), ("Прежнее состояние длилось", _lasted(fields.get("lasted")))]
    rows = "".join(f"<dt>{label}</dt><dd>{escape(str(value))}</dd>" for label, value in details if value)
    return (f'<details id="event-{escape(str(event["id"]))}"{" open" if expanded else ""}>'
            f'<summary><b>{title}</b> <time>{at}</time></summary><dl>{rows}</dl></details>')


CHECK_ICONS = {"up": "✅", "degraded": "⚠️", "down": "❌", "idle": "💤", "off": "⏸", "unknown": "❔"}
INTERNET_WORDS = {"up": "есть", "degraded": "с перебоями", "down": "нет", "unknown": "нечем проверить"}
GATEWAY_WORDS = {"up": "на связи", "degraded": "с перебоями", "down": "нет связи", "unknown": "нечем проверить"}
WAN_WORDS = {"up": "видит провайдера", "degraded": "с перебоями", "down": "не видит провайдера",
             "unknown": "нечем проверить"}
DNS_WORDS = {"up": "отвечает", "degraded": "с перебоями", "down": "не отвечает", "unknown": "нечем проверить"}


def _internet(check: dict | None, targets: list | None) -> str:
    """Плашки «Интернет» и «Роутер» и список адресов, которые LanMap проверяет снаружи (правило Р1)."""
    if not check:
        return ""
    if not check.get("enabled", True):
        return '<p class="checks"><span class="pill">🌐 Интернет: проверка выключена</span></p>'
    inet, gw = check.get("internet", "unknown"), check.get("gateway", "unknown")
    rtt = check.get("rtt_ms")
    inet_text = INTERNET_WORDS.get(inet, inet) + (f" · {rtt:.0f} мс" if inet == "up" and rtt is not None else "")
    pills = (f'<span class="pill {escape(inet)}">{CHECK_ICONS.get(inet, "❔")} 🌐 Интернет: {escape(inet_text)}</span>'
             f'<span class="pill {escape(gw)}">{CHECK_ICONS.get(gw, "❔")} 📶 Роутер: '
             f'{escape(GATEWAY_WORDS.get(gw, gw))}</span>')
    wan, dns = check.get("wan", "unknown"), check.get("dns", "unknown")
    wan_tip = f' title="{escape(check["wan_why"])}"' if wan == "unknown" and check.get("wan_why") else ""
    pills += (f'<span class="pill {escape(wan)}"{wan_tip}>{CHECK_ICONS.get(wan, "❔")} 🏢 Провайдер: '
              f'{escape(WAN_WORDS.get(wan, wan))}</span>'
              f'<span class="pill {escape(dns)}">{CHECK_ICONS.get(dns, "❔")} 🔤 DNS: {escape(DNS_WORDS.get(dns, dns))}</span>')
    why = check.get("problem") or (check.get("cause") if inet != "up" else None)
    if check.get("at") is None and not check.get("problem"):
        why = "Ожидаю первый опрос"
    line = f'<p class="checks">{pills}</p>' + (f'<p class="why">{escape(why)}</p>' if why else "")
    outside = sorted({t["ip"] for t in targets or []})
    if outside:
        line += ('<p class="why">Снаружи проверяются (только ping, правило Р1): '
                 f'{escape(", ".join(outside))}. Якоря интернета — в data/watch.json.</p>')
    return line


SEGMENT_ICONS = {"pc": "📶", "wan": "🏢", "upstream": "🌐", "dns": "🔤", "unknown": "🌐"}


def _outages(log: dict | None) -> str:
    """Журнал обрывов (C1): доступность за сутки и неделю, обрывы за неделю с участком, «Текст для провайдера»."""
    if not log:
        return ""
    from lanmap import internet
    day, week = log.get("day") or {}, log.get("week") or {}
    avail = (f'<span class="pill">📈 сутки: {escape(internet.pct(day.get("ratio")))}</span>'
             f'<span class="pill">📅 неделя: {escape(internet.pct(week.get("ratio")))}</span>')
    rows = log.get("outages") or []
    items = "".join(
        f'<li class="{"open" if o["end"] is None else ""}"><span aria-hidden="true">{SEGMENT_ICONS.get(o["segment"], "🌐")}'
        f'</span> {escape(internet.outage_line(o))}</li>' for o in rows[:30])
    body = f'<ul class="outs">{items}</ul>' if items else '<p class="why">Обрывов за неделю не было.</p>'
    tools = (f'<a href="/tools?tool=trace&amp;target={escape(log["anchor"])}">🧭 Путь до интернета</a>'
             if log.get("anchor") else '<a href="/tools?tool=site">🌐 Почему не открывается сайт</a>')
    return (f'<h2>Обрывы интернета</h2><p class="checks">{avail}</p>{body}'
            f'<div class="bar"><button type="button" id="provider">📋 Текст для провайдера</button>{tools}'
            f'<span id="provider-st" role="status"></span></div>'
            f'<textarea id="provider-text" hidden readonly>{escape(log.get("provider") or "")}</textarea>')


VPN_LEVEL = {"ok": "up", "warn": "degraded", "down": "down"}


def _vpn(check: dict | None) -> str:
    """Плашка «VPN: 2 из 3 работают» (присмотр за VPN, V4). Без адресов."""
    if not check or not check.get("live"):
        return ""
    state = VPN_LEVEL.get(check.get("level"), "unknown")
    text = f"VPN: {check['ok']} из {check['live']} работают"
    why = ("не работает: " + ", ".join(check["down"])) if check.get("down") else check.get("problem")
    return (f'<p class="checks"><span class="pill {escape(state)}">{CHECK_ICONS.get(state, "❔")} 🔒 '
            f'{escape(text)}</span></p>' + (f'<p class="why">{escape(why)}</p>' if why else ""))


def render(state: dict, token: str, selected: int | str | None = None, journal_events: list | None = None,
           outage_log: dict | None = None) -> str:
    old = [item for item in state["events"]]
    merged = sorted(old + list(journal_events or []), key=lambda item: item["at"])
    events = list(reversed(merged))
    event = next((item for item in events if str(item["id"]) == str(selected)
                  and item["kind"] not in ("gap", "warmup")), None)
    notice = ""
    if event:
        events.remove(event)
        events.insert(0, event)
    elif selected is not None:
        notice = '<p>Запись уже вышла из журнала. Доступны последние события.</p>'
    cards = "".join((_journal_card if "job" in item else _card)(item, item is event) for item in events)
    if not cards:
        cards = '<p>Здесь появятся новые и вернувшиеся устройства.</p>'
    if state["paused"]:
        status = "Присмотр на паузе"
    else:
        status = state["problem"] or SOURCES.get(state["source"], "Ожидаю первый опрос")
    if state["last_poll"] is not None:
        status += f' · последний успешный опрос {_when(state["last_poll"])}'
    button = "Продолжить" if state["paused"] else "Пауза"
    checks = _internet((state.get("checks") or {}).get("internet"), probe.GUARD.targets())
    checks += _vpn((state.get("checks") or {}).get("vpn"))
    outs = _outages(outage_log)
    return f'''<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Присмотр за сетью · LanMap</title><script>{PREFS_HEAD_JS}</script><style>{THEME_CSS}
body{{margin:0;background:var(--bg);color:var(--fg);font:1rem/1.5 system-ui,"Segoe UI",sans-serif}}
.page{{max-width:48rem;margin:2rem auto;padding:0 1rem}}
nav{{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap}} nav .spacer{{flex:1}} a{{color:var(--accent)}}
h1{{line-height:1.15}} .bar{{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center}} form{{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}}
button,input{{font:inherit;color:inherit}} input{{width:5ch;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.2rem .4rem}}
.bar button{{background:var(--card);border:1px solid var(--line);border-radius:var(--radius-s);padding:.3rem .8rem;cursor:pointer}}
.bar button:hover{{border-color:var(--accent);color:var(--accent)}}
details,.gap{{border-block-start:1px solid var(--line);margin:0;padding:.75rem 0}}
summary{{cursor:pointer}} time{{color:var(--muted);white-space:nowrap}} dl{{margin:.75rem 0 .25rem 1.1rem}}
dt{{font-weight:600}} dd{{margin:0 0 .4rem;overflow-wrap:anywhere;color:var(--muted)}}
.checks{{display:flex;flex-wrap:wrap;gap:.5rem}} .pill{{border:1px solid var(--line);background:var(--card);border-radius:1rem;padding:.2rem .8rem;font-weight:600}}
.pill.up{{border-color:var(--good);background:var(--good-soft)}} .pill.down{{border-color:var(--crit);background:var(--crit-soft)}}
.pill.degraded{{border-color:var(--warn);background:var(--warn-soft)}}
.why{{color:var(--muted);margin:.25rem 0}}
.outs{{list-style:none;padding:0;margin:.5rem 0;display:grid;gap:.3rem}} .outs li.open{{color:var(--crit);font-weight:600}}
.bar a{{text-decoration:none}}
</style></head><body>{ICONS}<div class="page"><nav><a href="/">Отчёт LanMap</a><span class="spacer"></span>{prefs_html()}</nav><h1>Присмотр за сетью</h1>
<p>{escape(status)}</p>{checks}<div class="bar"><button type="button" id="toggle">{button}</button>
<form id="settings"><label for="days">Сообщать о возвращении через</label>
<input id="days" type="number" min="1" max="365" value="{state['return_days']}" required> дней
<button>Сохранить</button></form></div><p id="message" role="status"></p>
{outs}<h2>Журнал</h2>{notice}{cards}</div>
<script>{PREFS_JS}
const message = document.getElementById('message');
async function save(fields) {{
  try {{
    const response = await fetch('/api/monitor', {{method:'POST', headers:{{'Content-Type':'application/json',
      'X-LanMap-Token':{json.dumps(token)}}}, body:JSON.stringify(fields)}});
    if (!response.ok) throw new Error((await response.json()).error);
    location.reload();
  }} catch (error) {{ message.textContent = error.message || 'Не удалось сохранить настройку'; }}
}}
const prov = document.getElementById('provider');
if (prov) prov.onclick = async () => {{
  const st = document.getElementById('provider-st'), text = document.getElementById('provider-text').value;
  try {{ await navigator.clipboard.writeText(text); st.textContent = 'Скопировано — вставь в письмо или чат провайдера'; }}
  catch (e) {{ const t = document.getElementById('provider-text'); t.hidden = false; t.select(); st.textContent = 'Выдели и скопируй'; }}
}};
document.getElementById('toggle').onclick = () => save({{paused:{json.dumps(not state['paused'])}}});
document.getElementById('settings').onsubmit = event => {{
  event.preventDefault();
  save({{return_days:document.getElementById('days').valueAsNumber}});
}};
</script></body></html>'''
