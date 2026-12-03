"""Оформление отчёта: набор иконок (встроенный SVG), стили и скрипт. Без внешних файлов и шрифтов.

Строки сырые (r\"\"\"…\"\"\"): в JS и CSS не должно появиться случайных управляющих символов.
Числа в путях SVG — всегда через пробел и с ведущим нулём (тест-сторож ищет IP-адреса в пакете).
"""

from lanmap.report_icons import DEVICE_ICONS

# Служебные иконки 24×24, линия currentColor. Иконки типов устройств (i-<тип>, 32×32, двухтоновые) —
# в report_icons.py, подставляются в тот же набор.
ICONS = r"""<svg xmlns="http://www.w3.org/2000/svg" style="display:none">
<defs>
{DEVICE_ICONS}
<symbol id="i-devices" viewBox="0 0 24 24"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5 6.5 17M12 11.5 17.5 17"/></symbol>
<symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/></symbol>
<symbol id="i-arrow" viewBox="0 0 24 24"><path d="M4 12h16M14 6l6 6-6 6"/></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
<symbol id="i-minus" viewBox="0 0 24 24"><path d="M5 12h14"/></symbol>
<symbol id="i-delta" viewBox="0 0 24 24"><path d="M12 4 3 20h18z"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></symbol>
<symbol id="i-chevron" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/></symbol>
<symbol id="i-grid" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3.5 6h0.01M3.5 12h0.01M3.5 18h0.01"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></symbol>
<symbol id="i-open" viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></symbol>
<symbol id="i-alert" viewBox="0 0 24 24"><path d="M12 3 2 21h20z"/><path d="M12 10v5M12 18h0.01"/></symbol>
<symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5h0.01"/></symbol>
<symbol id="i-user" viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></symbol>
<symbol id="i-shuffle" viewBox="0 0 24 24"><path d="M16 3h5v5M4 20 21 3M21 16v5h-5M15 15l6 6M4 4l5 5"/></symbol>
<symbol id="i-link" viewBox="0 0 24 24"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></symbol>
<symbol id="i-pencil" viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16z"/></symbol>
<symbol id="i-chip" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></symbol>
<symbol id="i-barcode" viewBox="0 0 24 24"><path d="M4 5v14M7 5v14M11 5v14M14 5v14M18 5v14M20 5v14"/></symbol>
<symbol id="i-wifi3" viewBox="0 0 24 24"><path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h0.01"/></symbol>
<symbol id="i-wifi2" viewBox="0 0 24 24"><path d="M2 9a15 15 0 0 1 20 0" opacity="0.25"/><path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h0.01"/></symbol>
<symbol id="i-wifi1" viewBox="0 0 24 24"><path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0" opacity="0.25"/><path d="M8.5 16a5 5 0 0 1 7 0M12 19.5h0.01"/></symbol>
<symbol id="i-cable" viewBox="0 0 24 24"><path d="M12 22v-4M9 8V3M15 8V3M6 8h12v4a6 6 0 0 1-12 0z"/></symbol>
<symbol id="i-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5 19 19M5 19l1.5-1.5M17.5 6.5 19 5"/></symbol>
<symbol id="i-auto" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor"/></symbol>
<symbol id="i-journal" viewBox="0 0 24 24"><path d="M6 3h10l3 3v15H6z"/><path d="M9 10h7M9 14h7M9 18h4"/></symbol>
<symbol id="i-moon" viewBox="0 0 24 24"><path d="M20 15A8 8 0 1 1 9 4a6 6 0 0 0 11 11z"/></symbol>
<symbol id="i-expand" viewBox="0 0 24 24"><path d="M7 9l5-5 5 5M7 15l5 5 5-5"/></symbol>
<symbol id="i-question" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.4 2.3c-0.6 0.3-0.9 0.9-0.9 1.5V14M12 17.5h0.01"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-0.7 8-4.5 8-9V6z"/><path d="M12 8v5M12 16h0.01"/></symbol>
<symbol id="i-key" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3M14 9l2 2"/></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></symbol>
<symbol id="i-home" viewBox="0 0 24 24"><path d="M3 11 12 4l9 7"/><path d="M5 10v10h14V10M10 20v-6h4v6"/></symbol>
<symbol id="i-folder" viewBox="0 0 24 24"><path d="M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/></symbol>
<symbol id="i-eye" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></symbol>
<symbol id="i-wrench" viewBox="0 0 24 24"><path d="M14.5 6.5a4 4 0 0 0 5 5L21 13l-8 8-3-3 0.5-1.5a4 4 0 0 0-5-5L4 13 3 10l8-8 3 3z"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.34-5.66"/><path d="M20 4v5h-5"/></symbol>
<symbol id="i-undo" viewBox="0 0 24 24"><path d="M9 14 4 9l5-5"/><path d="M4 9h11a5 5 0 0 1 0 10h-3"/></symbol>
<symbol id="i-cash" viewBox="0 0 24 24"><rect x="2.5" y="6" width="19" height="12" rx="2"/><circle cx="12" cy="12" r="2.5"/><path d="M6 9.5v0.01M18 14.5v0.01"/></symbol>
<symbol id="i-bot" viewBox="0 0 24 24"><rect x="5" y="8" width="14" height="11" rx="3"/><path d="M12 8V4.5M12 4.5h0.01M9.5 13v1M14.5 13v1M2.5 12.5v3M21.5 12.5v3"/></symbol>
<symbol id="i-power" viewBox="0 0 24 24"><path d="M12 3v8"/><path d="M6.6 6.6a8 8 0 1 0 10.8 0"/></symbol>
<symbol id="i-gear" viewBox="0 0 24 24"><path d="M4 6h9M19 6h1M4 12h3M13 12h7M4 18h11"/><circle cx="16" cy="6" r="2.5"/><circle cx="10" cy="12" r="2.5"/><circle cx="18" cy="18" r="2.5"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></symbol>
</defs></svg>""".replace("{DEVICE_ICONS}", DEVICE_ICONS)

# Дизайн-система (D1): цвета, радиусы и тени — CSS-переменные; тёмная тема переопределяет только цвета.
# Пары «текст / фон» проходят контраст WCAG AA (tests/test_theme.py). На заливках состояний и акцента текст —
# --on-fill: белый в светлой теме, тёмный в тёмной (светлые заливки тёмной темы с белым текстом не читаются).
LIGHT = {
    "bg": "#f4f6fb", "card": "#ffffff", "fg": "#1b2333", "muted": "#566074", "faint": "#8a94a6", "line": "#e3e7ef",
    "chip": "#eef1f6", "accent": "#3a58d6", "accent-soft": "#e8ecfd", "add": "#3a58d6", "add-soft": "#e8ecfd",
    "good": "#15773f", "good-soft": "#e3f6ea", "warn": "#b7791f", "warn-text": "#7a5000", "warn-soft": "#fdf3dc",
    "crit": "#bf2f2f", "crit-soft": "#fde8e8", "serious": "#a8430f", "off": "#6b7488", "off-soft": "#eef0f4",
    "on-fill": "#ffffff",
}
DARK = {
    "bg": "#0f1420", "card": "#171e2d", "fg": "#e6eaf2", "muted": "#9aa4b8", "faint": "#6b7590", "line": "#273047",
    "chip": "#222a3a", "accent": "#7d93ff", "accent-soft": "#222c4d", "add": "#7d93ff", "add-soft": "#222c4d",
    "good": "#3ecf7f", "good-soft": "#14301f", "warn": "#e8b14e", "warn-text": "#e8b14e", "warn-soft": "#352a12",
    "crit": "#ff7272", "crit-soft": "#3a1b1e", "serious": "#f0956c", "off": "#8792a8", "off-soft": "#222a3a",
    "on-fill": "#0f1420",
}
SHAPE = {"radius": "14px", "radius-s": "10px", "shadow": "0 1px 2px rgba(20,30,60,.06),0 4px 16px rgba(20,30,60,.06)",
         "shadow-pop": "0 8px 24px rgba(20,30,60,.18)"}
DARK_SHAPE = {"shadow": "0 1px 2px rgba(0,0,0,.4),0 4px 16px rgba(0,0,0,.3)", "shadow-pop": "0 8px 24px rgba(0,0,0,.5)"}
FONT_STEPS = (87, 100, 112, 125, 137, 150)


def _vars(*maps) -> str:
    return ";".join(f"--{k}:{v}" for m in maps for k, v in m.items())


THEME_CSS = (
    ":root{color-scheme:light;" + _vars(LIGHT, SHAPE) + "}\n"
    '@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;'
    + _vars(DARK, DARK_SHAPE) + "}}\n"
    ':root[data-theme="dark"]{color-scheme:dark;' + _vars(DARK, DARK_SHAPE) + "}\n"
    "html{font-size:100%}\n"
    "@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important;"
    "scroll-behavior:auto!important}}\n"
    # переключатели темы и шрифта: свои классы, чтобы работали и на /monitor без стилей отчёта
    ".prefs{display:inline-flex;gap:6px;align-items:center}"
    ".pgrp{display:inline-flex;border:1px solid var(--line);border-radius:8px;background:var(--card)}"
    ".pgrp button{border:0;background:transparent;height:30px;min-width:32px;padding:0 7px;display:inline-grid;"
    "place-items:center;cursor:pointer;color:var(--muted);font:inherit;font-weight:700;font-size:.8125rem}"
    ".pgrp button:first-child{border-radius:7px 0 0 7px}.pgrp button:last-child{border-radius:0 7px 7px 0}"
    ".pgrp button+button{border-left:1px solid var(--line)}"
    ".pgrp button:hover{color:var(--accent)}.pgrp button:disabled{opacity:.4;cursor:default}"
    ".pgrp button[aria-pressed=true]{background:var(--accent);color:var(--on-fill)}"
    ".pgrp svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}"
    ".pmode button{padding:0 10px;font-weight:600}"
    # B1: подпись из словаря — оба варианта в разметке, виден один; техника прячется в простом режиме
    ".glw>.gs{display:none}html[data-mode=simple] .glw>.gs{display:inline}html[data-mode=simple] .glw>.gd{display:none}"
    "html[data-mode=simple] .tech,html[data-mode=simple] .ip,html[data-mode=simple] .pc.port{display:none!important}"
    "abbr.term{text-decoration:underline dotted;text-underline-offset:3px;cursor:help}"
    "\n"
)

# В <head>: тема и шрифт до первой отрисовки, без мигания. localStorage — только через try:
# в некоторых режимах браузер его запрещает, и без try скрипт падал целиком.
PREFS_HEAD_JS = r"""(function(){var d=document.documentElement,g=function(k){try{return localStorage.getItem('lanmap.'+k)}catch(e){return null}};
var t=g('theme');if(t==='light'||t==='dark')d.dataset.theme=t;if(g('mode')==='simple')d.dataset.mode='simple';var f=+g('font');if(f>=87&&f<=150)d.style.fontSize=f+'%';})();"""

# Переключатели [data-theme-set] (light / auto / dark) и [data-font] (-1 / 1); ключи lanmap.theme, lanmap.font.
PREFS_JS = r"""
// Закрытие окна кликом по фону: и нажатие, и отпускание — за рамкой окна. Иначе выделение текста в поле,
// отпущенное за краем, браузер считает кликом по <dialog> и окно закрывается.
function lmBackdrop(dlg){let down=false;
 const out=e=>{const r=dlg.getBoundingClientRect();
  return e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom;};
 dlg.addEventListener('pointerdown',e=>{down=e.target===dlg&&out(e);});
 dlg.addEventListener('click',e=>{if(down&&e.target===dlg&&out(e))dlg.close();down=false;});}
(function(){
const STEPS=[87,100,112,125,137,150],d=document.documentElement;
const get=k=>{try{return localStorage.getItem('lanmap.'+k)}catch(e){return null}},
 put=(k,v)=>{try{localStorage.setItem('lanmap.'+k,v)}catch(e){}};
function theme(v,save){if(v!=='light'&&v!=='dark')v='auto';
 if(v==='auto')delete d.dataset.theme;else d.dataset.theme=v;if(save)put('theme',v);
 document.querySelectorAll('[data-theme-set]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.themeSet===v));}
let font=STEPS.indexOf(+get('font'));if(font<0)font=1;
function size(i,save){font=Math.max(0,Math.min(STEPS.length-1,i));d.style.fontSize=STEPS[font]+'%';if(save)put('font',STEPS[font]);
 document.querySelectorAll('[data-font]').forEach(b=>{b.disabled=b.dataset.font<0?font===0:font===STEPS.length-1;
  b.title=(b.dataset.font<0?'Мельче':'Крупнее')+' · сейчас '+STEPS[font]+' %';});}
document.querySelectorAll('[data-theme-set]').forEach(b=>b.addEventListener('click',()=>theme(b.dataset.themeSet,true)));
// B1: «Просто / Подробно» — подписи из словаря (lanmap/glossary.py) и техника (.tech) переключаются через CSS
function mode(v,save){if(v!=='simple')v='detail';if(v==='simple')d.dataset.mode='simple';else delete d.dataset.mode;
 if(save)put('mode',v);document.querySelectorAll('[data-mode-set]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.modeSet===v));}
document.querySelectorAll('[data-mode-set]').forEach(b=>b.addEventListener('click',()=>mode(b.dataset.modeSet,true)));
mode(get('mode'),false);
document.querySelectorAll('[data-font]').forEach(b=>b.addEventListener('click',()=>size(font+(+b.dataset.font),true)));
theme(get('theme'),false);size(font,false);
})();
"""


def prefs_html(mode: bool = False) -> str:
    """Кнопки A− / A+ и тема «светлая / как в системе / тёмная». Значки — из ICONS (нужен на странице).
    mode — ещё «Просто / Подробно» (B1, отчёт)."""
    def ico(name):
        return f'<svg aria-hidden="true"><use href="#i-{name}"/></svg>'
    simple = ('<span class="pgrp pmode" role="group" aria-label="Подписи">'
              '<button type="button" data-mode-set="simple" title="Простые слова, без адресов и портов">Просто</button>'
              '<button type="button" data-mode-set="detail" title="Все подробности: адреса, порты, коды">Подробно</button>'
              '</span>') if mode else ""
    return ('<span class="prefs">' + simple +
            '<span class="pgrp" role="group" aria-label="Размер шрифта">'
            '<button type="button" data-font="-1" aria-label="Мельче">A−</button>'
            '<button type="button" data-font="1" aria-label="Крупнее">A+</button></span>'
            '<span class="pgrp" role="group" aria-label="Тема">'
            f'<button type="button" data-theme-set="light" title="Светлая" aria-label="Светлая тема">{ico("sun")}</button>'
            f'<button type="button" data-theme-set="auto" title="Как в системе" aria-label="Тема как в системе">{ico("auto")}</button>'
            f'<button type="button" data-theme-set="dark" title="Тёмная" aria-label="Тёмная тема">{ico("moon")}</button>'
            '</span></span>')


CSS = THEME_CSS + r"""
*{box-sizing:border-box}
body{margin:0;overflow-x:clip;background:var(--bg);color:var(--fg);font:.875rem/1.4 system-ui,"Segoe UI",sans-serif}
svg.i{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
svg.i.s{width:18px;height:18px}svg.i.l{width:30px;height:30px}
svg.i .d{fill:currentColor;opacity:.2;stroke:none}
button{font:inherit;color:inherit}
.wrap{max-width:1400px;margin:auto;padding:16px 20px}
.mono{font-family:ui-monospace,Consolas,monospace}
.muted{color:var(--muted)}
/* каркас (D2): боковая панель с разделами и основная область; на планшете панель — за кнопкой */
.app{display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}
.app.slim{grid-template-columns:68px minmax(0,1fr)}
.sidebar{position:sticky;top:0;height:100vh;overflow-y:auto;z-index:20;display:flex;flex-direction:column;gap:2px;
 padding:16px 10px;background:var(--card);border-right:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.1rem;padding:2px 8px 16px}
.brand .logo{width:32px;height:32px;border-radius:var(--radius-s);background:var(--accent);color:var(--on-fill);display:grid;place-items:center;flex:none}
.navs{display:flex;flex-direction:column;gap:2px}
.nav{position:relative;display:flex;align-items:center;gap:12px;width:100%;padding:9px 12px;border:0;border-radius:var(--radius-s);
 background:none;color:var(--muted);text-align:left;text-decoration:none;font-weight:500;cursor:pointer}
.nav:hover{background:var(--accent-soft);color:var(--fg)}
.nav:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
.nav.on{background:var(--accent);color:var(--on-fill)}
.nav>span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.nav .nb{margin-left:auto;font-style:normal;font-size:.75rem;font-weight:700;min-width:22px;text-align:center;padding:1px 7px;
 border-radius:99px;background:var(--crit);color:var(--on-fill)}
.nav .nb.warn{background:var(--warn);color:#2b2100}.nav .nb.add{background:var(--accent)}
.nav.on .nb{background:var(--on-fill);color:var(--accent)}
.navmini{margin-top:auto}.navmini .chev{transform:rotate(90deg);transition:transform .15s}
.app.slim .navmini .chev{transform:rotate(-90deg)}
.app.slim .sidebar{padding:16px 8px}
.app.slim .nav{justify-content:center;padding:10px 0}
.app.slim .nav>span,.app.slim .brand>span:not(.logo){display:none}
.app.slim .brand{justify-content:center;padding:2px 0 16px}
.app.slim .nav .nb{position:absolute;top:3px;right:6px;min-width:0;width:10px;height:10px;padding:0;font-size:0;box-shadow:0 0 0 2px var(--card)}
.content{min-width:0}
section.sec{display:none}section.sec.on{display:block}
section.sec>details.panel:first-child{margin-top:12px}
.iconbtn.navbtn{display:none}
.scrim{position:fixed;inset:0;z-index:19;background:rgba(0,0,0,.4)}.scrim[hidden]{display:none}
@media (max-width:1024px){.app,.app.slim{grid-template-columns:minmax(0,1fr)}
 .sidebar{position:fixed;left:0;top:0;bottom:0;height:auto;width:250px;transform:translateX(-105%);transition:transform .2s;box-shadow:var(--shadow-pop)}
 body.navopen .sidebar{transform:none}.iconbtn.navbtn{display:inline-flex}.navmini{display:none}
 .app.slim .nav{justify-content:flex-start;padding:9px 12px}.app.slim .nav>span,.app.slim .brand>span:not(.logo){display:inline}
 .app.slim .nav .nb{position:static;width:auto;height:auto;min-width:22px;padding:1px 7px;font-size:.75rem;box-shadow:none}}
/* шапка */
.top{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.top h1{margin:0;font-size:1.25rem;display:flex;align-items:center;gap:8px}
.top .when{color:var(--muted);font-size:.8125rem}
.age{display:inline-flex;align-items:center;gap:5px;border:0;border-radius:999px;padding:3px 10px;font:inherit;
 font-size:.75rem;font-weight:600;background:var(--warn-soft);color:var(--warn-text);cursor:pointer}
.age[hidden]{display:none}.age:hover{outline:1px solid var(--warn)}
.stale{display:flex;align-items:center;gap:7px;flex-wrap:wrap;color:var(--muted)}
.stale select{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:7px;padding:2px 6px}
.top .spacer{flex:1}
.iconbtn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--line);background:var(--card);
border-radius:8px;height:32px;min-width:32px;padding:0 8px;cursor:pointer;color:var(--fg)}
.iconbtn:hover{border-color:var(--accent);color:var(--accent)}
.iconbtn.on{background:var(--accent);border-color:var(--accent);color:var(--on-fill)}
/* «О срезе»: строка под заголовком, подробности по нажатию */
details.about{margin-top:6px}
details.about>summary{list-style:none;display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;cursor:pointer;color:var(--muted);font-size:.8125rem}
details.about>summary::-webkit-details-marker{display:none}
details.about[open]>summary{color:var(--fg)}
.abody{margin-top:8px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:10px 12px;font-size:.8125rem;display:grid;gap:8px}
.agrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:6px 18px}
.agrid>div{display:flex;align-items:center;gap:7px;min-width:0}.agrid span{color:var(--muted)}
.agrid b{font-weight:500;overflow-wrap:anywhere}.agrid svg.i{color:var(--muted)}
.agrid .ring{width:22px!important;height:22px!important}
.awarn{display:flex;align-items:center;gap:8px;flex-wrap:wrap;background:var(--warn-soft);color:var(--warn-text);border-radius:9px;padding:6px 10px}
.abody p{margin:0}.ptitle{font-weight:600;margin-top:4px}
.agrid.pass .good svg.i{color:var(--good)}.agrid.pass .warn svg.i{color:var(--warn)}
.agrid.pass .crit svg.i{color:var(--crit)}.agrid.pass .skip svg.i{color:var(--faint)}
.agrid.pass .warn b{color:var(--warn-text)}.agrid.pass .crit b{color:var(--crit)}
/* сводка: главная находка крупно, показатели — кнопки к разделам и фильтрам */
.sum{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px;margin:12px 0}
.alert{grid-column:span 2;display:flex;align-items:center;gap:12px;text-align:left;cursor:pointer;color:var(--fg);
background:var(--crit-soft);border:1px solid var(--crit);border-left-width:6px;border-radius:var(--radius);padding:10px 14px;min-width:0}
.alert:hover{box-shadow:0 0 0 2px var(--crit)}
.alert .aico{width:46px;height:46px;border-radius:var(--radius);display:grid;place-items:center;flex:none;background:var(--crit);color:var(--on-fill)}
.alert .aico svg.i{width:28px;height:28px}
.alert .atext{display:flex;flex-direction:column;min-width:0;flex:1}
.alert .atag{font-size:.75rem;font-weight:700;color:var(--crit);text-transform:uppercase;letter-spacing:.03em}
.alert b{font-size:1rem;line-height:1.25}.alert .amore{font-size:.7812rem;color:var(--muted)}
.alert.p2,.alert.p3{background:var(--warn-soft);border-color:var(--warn)}.alert.p2 .aico,.alert.p3 .aico{background:var(--warn)}
.alert.p2 .atag,.alert.p3 .atag{color:var(--warn-text)}
.alert.ok{background:var(--card);border-color:var(--good)}.alert.ok .aico{background:var(--good)}
@media (max-width:560px){.alert{grid-column:1/-1}}
.kpi{display:flex;align-items:center;gap:10px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:10px 12px;
box-shadow:var(--shadow);text-align:left;cursor:default}
button.kpi{cursor:pointer}button.kpi:hover{border-color:var(--accent)}
.kpi .ico{width:46px;height:46px;border-radius:var(--radius);background:var(--chip);display:grid;place-items:center;flex:none}
.kpi .ico svg.i{width:28px;height:28px}
.ring{width:46px!important;height:46px!important}
.kpi b{display:block;font-size:1.375rem;line-height:1.1}.kpi span.l{color:var(--muted);font-size:.75rem}
.kpi.crit{border-color:var(--crit)}.kpi.crit .ico{background:var(--crit-soft);color:var(--crit)}
.kpi.add .ico{background:var(--add-soft);color:var(--add)}
.kpi.good .ico{background:color-mix(in srgb,var(--good) 15%,var(--card));color:var(--good)}
.kpi .sub{display:block;color:var(--muted);font-size:.7188rem}.kpi b small{font-size:.8125rem;color:var(--muted);font-weight:500}
.kpi .ico .dot{width:16px;height:16px}
/* фильтры: быстрые кнопками, остальное — во всплывающем «Ещё» */
.bar .spacer{flex:1}
details.more{position:static}
details.more>summary{list-style:none}details.more>summary::-webkit-details-marker{display:none}
.mbadge{min-width:18px;height:18px;border-radius:9px;background:var(--accent);color:var(--on-fill);font-size:.6875rem;font-weight:700;display:inline-grid;place-items:center;padding:0 5px}
.mbadge[hidden]{display:none}
.pop{position:absolute;z-index:25;top:calc(100% + 4px);left:0;width:min(460px,100%);background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:12px;box-shadow:var(--shadow-pop);display:grid;gap:8px}
.pop h4{margin:0;font-size:.75rem;color:var(--muted);font-weight:600}
.pop .gfilters{grid-template-columns:repeat(auto-fill,minmax(62px,1fr));gap:8px;margin:0}
.pop .gf{border-radius:var(--radius)}.pop .gf .badge{top:3px;right:3px;min-width:20px;height:20px;line-height:20px;font-size:.6875rem;padding:0 5px;border-radius:var(--radius-s)}
.pop .lv{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.panels{margin-top:16px}
.ring{width:38px;height:38px;flex:none}.ring circle{fill:none;stroke-width:4}
.ring .bg{stroke:var(--chip)}.ring .fg{stroke:var(--accent);stroke-linecap:round;transform:rotate(-90deg);transform-origin:50% 50%}
.dot{display:inline-block;width:11px;height:11px;border-radius:50%;background:var(--good);flex:none}
.dot.off{background:transparent;border:2px solid var(--faint)}
/* панели */
details.panel{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);margin:10px 0;box-shadow:var(--shadow)}
details.panel>summary{list-style:none;display:flex;align-items:center;gap:10px;padding:10px 14px;cursor:pointer;flex-wrap:wrap}
details.panel>summary::-webkit-details-marker{display:none}
details.panel>summary h2{margin:0;font-size:.9375rem;display:flex;align-items:center;gap:8px}
details.panel>summary .chev{margin-left:auto;transition:transform .15s}
details[open]>summary .chev{transform:rotate(180deg)}
details.panel.crit{border-color:var(--crit)}details.panel.crit>summary h2{color:var(--crit)}
.panel-body{padding:0 14px 12px}
.counters{display:flex;gap:6px;flex-wrap:wrap}
.cnt{display:inline-flex;align-items:center;gap:4px;font-size:.75rem;font-weight:600;padding:2px 8px;border-radius:999px;background:var(--chip)}
.cnt.add{background:var(--add-soft);color:var(--add)}.cnt.del{color:var(--muted)}.cnt.crit{background:var(--crit-soft);color:var(--crit)}
.cnt.zero{opacity:.45}
.note{display:flex;gap:6px;align-items:flex-start;color:var(--muted);font-size:.75rem;margin:4px 0}
.cgroup{margin-top:8px}.cgroup h3{margin:0 0 4px;font-size:.75rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.03em}
.clead{margin:4px 0 2px;font-size:.875rem;color:var(--muted)}.clead b{font-size:1rem}.clead b.add{color:var(--accent)}.clead b.good{color:var(--good)}
main:not(.showhid) .tile[data-hidden]{display:none}.showhid{margin:6px 0 2px}
details.longago{margin-top:10px}details.longago>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:6px;color:var(--muted);font-weight:600}
details.longago>summary::-webkit-details-marker{display:none}details.longago>summary .chev{transform:rotate(-90deg);transition:transform .15s}details.longago[open]>summary .chev{transform:none}
.mergef{margin-top:8px;display:grid;gap:4px}.mergef .mc{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.mergef p{margin:2px 0}
.cminor{margin-top:10px;border-top:1px dashed var(--line);padding-top:6px}.cminor>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:6px;color:var(--muted);font-weight:600}
.cminor>summary::-webkit-details-marker{display:none}.cminor>summary .chev{transform:rotate(-90deg);transition:transform .15s}.cminor[open]>summary .chev{transform:none}
.crow{display:flex;align-items:center;gap:8px;padding:5px 6px;border-radius:8px;flex-wrap:wrap}
.crow:hover{background:var(--chip)}
.crow .who{display:inline-flex;align-items:center;gap:6px;min-width:0;border:0;background:none;padding:0;cursor:pointer;font-weight:600}
.crow .who:hover{color:var(--accent)}.crow.gone .who{text-decoration:line-through;color:var(--muted);cursor:default}
.crow .ip{color:var(--muted);font-size:.75rem}
.pc{display:inline-flex;align-items:center;gap:3px;font-size:.8125rem;padding:2px 8px;border-radius:7px;background:var(--chip);
font-family:ui-monospace,Consolas,monospace;white-space:nowrap}
.pc.add{background:var(--add-soft);color:var(--add);font-weight:600}
.pc.del{color:var(--muted)}.pc.del s{text-decoration-thickness:2px}
.pc.crit{background:var(--crit-soft);color:var(--crit);font-weight:600}
.pc.warn{background:var(--warn-soft);color:var(--warn)}
.pc .to{color:var(--fg);font-weight:600}
.pc.trans{gap:4px}
/* пробросы */
.door{display:flex;align-items:center;gap:8px;padding:6px 8px;border-radius:8px;flex-wrap:wrap}
.door:hover{background:var(--crit-soft)}
.door .src{display:inline-flex;align-items:center;gap:6px;color:var(--crit);font-weight:600}
.door .arr{color:var(--crit)}
.door .desc{color:var(--muted);font-size:.75rem}
.door .who{display:inline-flex;align-items:center;gap:6px;border:0;background:none;padding:0;cursor:pointer;font-weight:600}
.door .who:hover{color:var(--accent)}
/* панель фильтров */
.bar{position:sticky;top:0;z-index:10;background:var(--bg);padding:8px 0;display:flex;gap:6px;flex-wrap:wrap;align-items:center;
border-bottom:1px solid var(--line)}
.search{flex:1 1 220px;display:flex;align-items:center;gap:6px;background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:0 10px;height:32px;color:var(--muted)}
.search input{border:0;outline:0;background:transparent;color:var(--fg);flex:1;font:inherit;min-width:0}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;background:var(--card)}
.seg button{border:0;background:transparent;height:30px;padding:0 9px;display:inline-flex;align-items:center;gap:5px;cursor:pointer;color:var(--muted)}
.seg button:first-child{border-radius:7px 0 0 7px}.seg button:last-child{border-radius:0 7px 7px 0}
.seg button+button{border-left:1px solid var(--line)}
.seg button.on{background:var(--accent);color:var(--on-fill)}
/* фильтр групп: крупные значки, счётчик в уголке, подпись — в подсказке */
.gfilters{display:grid;grid-template-columns:repeat(auto-fill,minmax(118px,1fr));gap:14px;margin:16px 0 6px}
.gf{position:relative;aspect-ratio:1;border-radius:22px;border:2px solid transparent;cursor:pointer;padding:0;
display:grid;place-items:center;color:var(--g);
background:linear-gradient(150deg,color-mix(in srgb,var(--g) 10%,var(--card)),color-mix(in srgb,var(--g) 24%,var(--card)));
box-shadow:0 2px 6px color-mix(in srgb,var(--g) 18%,transparent);transition:transform .15s,box-shadow .15s}
.gf svg.i{width:62%;height:62%;stroke-width:1.6}
.gf svg.i .d{opacity:.28}
.gf:hover{transform:translateY(-3px);box-shadow:0 10px 22px color-mix(in srgb,var(--g) 30%,transparent)}
.gf:focus-visible{outline:3px solid var(--g);outline-offset:2px}
.gf .badge{position:absolute;top:8px;right:8px;min-width:30px;height:30px;padding:0 8px;border-radius:15px;background:var(--g);
color:#fff;font-size:.9375rem;font-weight:700;line-height:30px;text-align:center}
.gf.on{background:var(--g);color:#fff;border-color:var(--g);box-shadow:0 10px 24px color-mix(in srgb,var(--g) 40%,transparent)}
.gf.on svg.i .d{opacity:.35}
.gf.on .badge{background:#fff;color:var(--g)}
.gfilters.picked .gf:not(.on){opacity:.45;filter:saturate(.6)}
.gfilters.picked .gf:not(.on):hover{opacity:1;filter:none}
/* плавающая подсказка: наведение и фокус с клавиатуры */
[data-tip]{position:relative}
[data-tip]::after{content:attr(data-tip);position:absolute;left:50%;top:calc(100% + 8px);transform:translate(-50%,-3px);
background:var(--fg);color:var(--bg);font:500 .75rem/1.3 system-ui,"Segoe UI",sans-serif;white-space:nowrap;padding:5px 9px;
border-radius:7px;pointer-events:none;opacity:0;transition:opacity .12s,transform .12s;z-index:40;box-shadow:0 4px 14px rgba(0,0,0,.18)}
[data-tip]:hover::after,[data-tip]:focus-visible::after{opacity:1;transform:translate(-50%,0)}
.tip-l[data-tip]::after{left:auto;right:0;transform:translate(0,-3px)}
.tip-l[data-tip]:hover::after,.tip-l[data-tip]:focus-visible::after{transform:translate(0,0)}
/* группы и плитки */
details.group{margin:14px 0}
details.group>summary{list-style:none;display:flex;align-items:center;gap:8px;cursor:pointer;padding:4px 0;font-size:.9375rem;font-weight:600}
details.group>summary::-webkit-details-marker{display:none}
details.group>summary .n{color:var(--muted);font-weight:500}
details.group>summary .chev{color:var(--muted);transition:transform .15s}
details.group:not([open])>summary .chev{transform:rotate(-90deg)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:10px;align-items:start;margin-top:6px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);min-width:0}
.tile.changed{border-color:var(--add)}.tile.risky{border-color:var(--crit)}
.tile.open{grid-column:1/-1}
.thead{display:grid;grid-template-columns:auto 1fr auto;grid-template-areas:"icon main side" "marks marks marks";gap:6px 10px;
width:100%;text-align:left;background:none;border:0;padding:12px;cursor:pointer;align-items:center}
.ticon{grid-area:icon;position:relative;width:54px;height:54px;border-radius:var(--radius);display:grid;place-items:center;color:var(--g,var(--fg));
background:linear-gradient(150deg,color-mix(in srgb,var(--g,#888) 10%,var(--card)),color-mix(in srgb,var(--g,#888) 22%,var(--card)))}
.ticon svg.i .d{opacity:.28}
.gico{display:inline-grid;place-items:center;width:34px;height:34px;border-radius:var(--radius-s);color:var(--g);
background:color-mix(in srgb,var(--g) 16%,var(--card))}
.ticon svg.i{width:32px;height:32px}
.ticon .dot{width:12px;height:12px}
.ticon .dot{position:absolute;right:-2px;bottom:-2px;box-shadow:0 0 0 2px var(--card)}
.tile.off .ticon{opacity:.55}
.tmain{grid-area:main;min-width:0;display:flex;flex-direction:column}
.tmain b{font-size:.9375rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tmain .sub{color:var(--muted);font-size:.75rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tmain .ip{font-size:.75rem;color:var(--muted)}
.tside{grid-area:side;display:flex;flex-direction:column;align-items:flex-end;gap:6px;color:var(--muted)}
.meter{display:inline-flex;gap:3px}.meter i{width:8px;height:15px;border-radius:2px;background:var(--line)}
.meter i.f{background:var(--accent)}
.tmarks{grid-area:marks;display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.flag{display:inline-flex;align-items:center;color:var(--muted)}
.flag.warn{color:var(--warn)}.flag.acc{color:var(--accent)}.flag.crit{color:var(--crit)}
.hist{flex-wrap:wrap}.hist .dots{display:inline-flex;gap:2px;margin-left:4px}
.hist .dots i{width:7px;height:7px;border-radius:50%;border:1px solid var(--faint)}
.hist .dots i.h1{background:var(--good);border-color:var(--good)}.hist .dots i.h0{background:var(--faint)}
.linkres{margin-top:8px;padding:8px 10px;border-radius:9px;background:var(--chip);font-size:.8125rem;display:grid;gap:3px}
.linkres[hidden]{display:none}.linkres .lv1{font-weight:600;display:flex;align-items:center;gap:6px}
.linkres.good .lv1{color:var(--good)}.linkres.warn{background:var(--warn-soft)}.linkres.warn .lv1{color:var(--warn-text)}
.linkres.crit{background:var(--crit-soft)}.linkres.crit .lv1{color:var(--crit)}
.certw{display:inline-flex;align-items:center;gap:2px;margin-left:5px;color:var(--warn);font-weight:600}.certw.crit{color:var(--crit)}
.tdetail{padding:0 12px 12px;border-top:1px solid var(--line)}
.tdetail[hidden]{display:none}
.dgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin-top:10px}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:3px 10px;font-size:.8125rem;align-content:start}
.facts span{color:var(--muted)}.facts b{font-weight:500;word-break:break-word}
.ports{display:flex;flex-wrap:wrap;gap:4px;align-content:start}
.acts{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.act{display:inline-flex;align-items:center;gap:5px;font-size:.75rem;border:1px solid var(--line);background:var(--card);color:var(--fg);
border-radius:8px;padding:4px 9px;text-decoration:none;cursor:pointer}
.act:hover{border-color:var(--accent);color:var(--accent)}.act.danger{color:var(--crit)}
.why{margin-top:10px}.why>summary{cursor:pointer;color:var(--accent);font-size:.8125rem}
.why ul{margin:6px 0;padding-left:18px;font-size:.8125rem}.why li{margin:2px 0}
.why .src{color:var(--muted);font-size:.75rem}.why h4{margin:8px 0 2px;font-size:.75rem;color:var(--muted)}
.tag{font-size:.6875rem;background:var(--chip);border-radius:4px;padding:0 5px}
.conflict{color:var(--crit)}
.chgline{display:flex;flex-wrap:wrap;gap:4px;margin-top:10px;align-items:center}
/* безопасность: приоритет — цветом, иконкой и словом */
.p1{--p:var(--crit);--pt:var(--crit)}.p2{--p:#ec835a;--pt:var(--serious)}.p3{--p:#fab219;--pt:var(--warn-text)}
.cnt.p1,.cnt.p2,.cnt.p3,.pc.p1,.pc.p2,.pc.p3{background:color-mix(in srgb,var(--p) 16%,var(--card));color:var(--pt);font-weight:600}
.scard{display:flex;flex-direction:column;gap:12px;padding:12px 14px;border:1px solid var(--line);
border-left:6px solid var(--p);border-radius:var(--radius);margin:10px 0}
.scard.quiet{opacity:.6}
.fico{width:46px;height:46px;border-radius:var(--radius);display:grid;place-items:center;color:var(--p);flex:none;
background:linear-gradient(150deg,color-mix(in srgb,var(--p) 10%,var(--card)),color-mix(in srgb,var(--p) 26%,var(--card)))}
.fico svg.i{width:28px;height:28px}.fico svg.i .d{opacity:.28}
.fhead{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.fhead h3{margin:0;font-size:1rem;flex:1 1 240px}
/* инфографика: схема «кто → куда» */
.scheme{display:flex;align-items:flex-start;gap:4px;padding:4px 0}
.sn{display:flex;flex-direction:column;align-items:center;text-align:center;gap:4px;width:150px;flex:none;--c:var(--fg);--cb:var(--chip)}
.sn.crit{--c:var(--crit);--cb:var(--crit-soft)}.sn.warn{--c:var(--warn-text);--cb:var(--warn-soft)}
.sn.dev{--c:var(--g);--cb:color-mix(in srgb,var(--g) 16%,var(--card));width:190px}
.snc{width:60px;height:60px;border-radius:50%;display:grid;place-items:center;background:var(--cb);color:var(--c)}
.snc svg.i{width:34px;height:34px}
.sn b{font-size:.875rem;line-height:1.25;word-break:break-word}.sn small{font-size:.75rem;color:var(--muted)}
.sl{flex:1 1 60px;min-width:60px;display:flex;flex-direction:column;align-items:center;gap:0;padding-top:12px;color:var(--muted)}
.sl small{font-size:.75rem;text-align:center;line-height:1.2}.sl svg.i{width:34px;height:28px}
.sl.l svg.i{transform:scaleX(-1)}.sl.crit{color:var(--crit)}.sl.warn{color:var(--warn-text)}
.lbl2{font-size:.75rem;color:var(--muted);display:inline-flex;align-items:center;gap:5px;margin-right:4px}
.threat{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.tch{display:inline-flex;align-items:center;gap:7px;padding:7px 12px;border-radius:var(--radius-s);background:var(--chip);font-size:.8125rem}
.tch svg.i{color:var(--pt)}.tarr{color:var(--faint);display:inline-flex}
.todo{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:8px}
.todo li{display:flex;align-items:center;gap:10px;padding:9px 12px;border:1px solid var(--line);border-radius:var(--radius-s);font-size:.8438rem}
.todo li svg.i{color:var(--accent);width:24px;height:24px}
.nm{width:26px;height:26px;border-radius:50%;background:var(--accent-soft);color:var(--accent);display:grid;place-items:center;
font-size:.8125rem;font-weight:700;flex:none}
.fobjs{display:flex;flex-direction:column;gap:4px}
.drow{border:1px solid var(--line);border-radius:var(--radius-s)}.drow.quiet{opacity:.6}
.drow>summary{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 10px;cursor:pointer;list-style:none}
.drow>summary::-webkit-details-marker{display:none}
.drow .chev{color:var(--accent);transform:rotate(-90deg);transition:transform .15s}.drow[open] .chev{transform:none}
.drow .who{display:inline-flex;align-items:center;gap:6px;font-weight:600}
.drow .det{color:var(--muted);font-size:.75rem}.drow .goto{margin-left:auto;padding:3px 6px}
.dbody{padding:2px 14px 10px 36px}
.dbody ol{margin:6px 0;padding-left:20px;font-size:.8125rem;line-height:1.5}.dbody li{margin:3px 0}
.dbody li.vfy{list-style:none;margin-left:-20px;color:var(--muted)}
.dbody>button[data-advice]{margin:2px 0 8px}
.skipnote{flex-wrap:wrap;align-items:center}.abody>button[data-advice]{justify-self:start}
.vend{display:inline-flex;align-items:center;gap:5px;font-size:.75rem;color:var(--good);font-weight:600;margin-right:12px}
.vend.gen{color:var(--muted);font-weight:400}
.fnote{display:flex;align-items:center;gap:6px;font-size:.75rem;color:var(--muted)}
.more>summary{cursor:pointer;color:var(--accent);font-size:.8125rem;display:inline-flex;align-items:center;gap:6px;list-style:none}
.more>summary::-webkit-details-marker{display:none}
.prio{display:inline-flex;align-items:center;gap:4px;font-size:.75rem;font-weight:700;padding:3px 10px;border-radius:999px;
background:var(--p);color:#fff;white-space:nowrap}
.p3 .prio,.prio.p3{color:#2b2100}.p2 .prio{color:#2b1200}
.facets{display:inline-flex;gap:6px;align-items:center}
.facet{display:inline-grid;place-items:center;width:38px;height:38px;border-radius:11px;background:var(--chip);color:var(--fg)}
.facet.net{background:var(--crit-soft);color:var(--crit)}
.facet+.facet.stake{margin-left:0}.facets .sep{width:1px;height:26px;background:var(--line);margin:0 2px}
.frisk{margin:8px 0 0;font-size:.8438rem;line-height:1.5;max-width:95ch}
.conf{font-size:.6875rem;padding:1px 7px;border-radius:999px;background:var(--chip);color:var(--muted);white-space:nowrap}
.conf.likely{background:var(--warn-soft);color:var(--warn-text)}.conf.verify{border:1px dashed var(--faint)}
.st{display:inline-flex;align-items:center;gap:4px;font-size:.75rem;font-weight:600;padding:2px 8px;border-radius:999px;background:var(--chip)}
.st.crit{background:var(--crit-soft);color:var(--crit)}.st.warn{background:var(--warn-soft);color:var(--warn-text)}
.score .kept{color:var(--warn-text);font-weight:600}.alert.kept .amore{color:var(--warn-text)}.st.good{color:var(--good)}
.hgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin:8px 0}
.hbox{background:var(--chip);border-radius:var(--radius-s);padding:8px 10px;font-size:.7812rem;line-height:1.45}
.hbox b{display:flex;align-items:center;gap:6px;margin-bottom:3px;font-size:.75rem}
.cli{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:.75rem;color:var(--muted)}
.cli code{font-family:ui-monospace,Consolas,monospace;background:var(--chip);padding:2px 6px;border-radius:6px;color:var(--fg)}
.scard.compact{gap:8px}
.scard.compact>.frisk{margin:0;color:var(--muted)}
.scard.compact .fobjs{gap:0;border:1px solid var(--line);border-radius:var(--radius-s)}
.scard.compact .drow{border:0;border-radius:0}
.scard.compact .drow+.drow{border-top:1px solid var(--line)}
.scard.compact .drow.quiet{opacity:1}
.scard.compact .dbody{display:grid;justify-items:start;gap:6px}
.scard.compact .fstep,.scard.compact .vfy{margin:0;font-size:.8125rem;line-height:1.5;max-width:95ch}
.scard.compact .vfy{color:var(--muted);margin-bottom:6px}
.scard.compact .fdata{display:flex;flex-wrap:wrap;align-items:center;gap:5px 8px}
.scard.compact .cli code{overflow-wrap:anywhere}
.sline{display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:.8125rem;margin-top:6px}
.sline a{color:inherit}
.ok-big{display:flex;align-items:center;gap:10px;color:var(--good);font-weight:600;padding:6px 0}
/* вид «список» */
main.list .grid{grid-template-columns:1fr;gap:4px}
main.list .tile.open{grid-column:auto}
main.list .thead{grid-template-columns:auto minmax(180px,1.4fr) minmax(0,2fr) auto;grid-template-areas:"icon main marks side";padding:6px 10px}
main.list .ticon{width:40px;height:40px;border-radius:11px}main.list .ticon svg.i{width:26px;height:26px}
main.list .tside{flex-direction:row;align-items:center}
/* легенда */
.legend{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:6px 14px;font-size:.8125rem}
.legend div{display:flex;align-items:center;gap:8px}
footer{color:var(--muted);text-align:center;padding:20px;font-size:.75rem}
.hidden{display:none!important}
.flash{animation:flash 1.4s ease}
@keyframes flash{0%,40%{box-shadow:0 0 0 3px var(--accent)}100%{box-shadow:var(--shadow)}}
.score{font-size:.875rem;color:var(--muted)}.score b{font-size:1.375rem;color:var(--fg);margin-right:2px}
.sbar{flex:0 1 160px;min-width:80px;height:8px;border-radius:4px;background:var(--chip);overflow:hidden}
.sbar i,.mini i{display:block;height:100%;background:var(--good);border-radius:inherit}
.erows{display:flex;flex-direction:column;gap:6px}
.erow{border:1px solid var(--line);border-radius:var(--radius-s)}
.erow>summary{display:flex;align-items:center;gap:10px;padding:6px 10px;cursor:pointer;list-style:none}
.erow>summary::-webkit-details-marker{display:none}
.erow .chev{color:var(--accent);transform:rotate(-90deg);transition:transform .15s;margin-left:6px}.erow[open] .chev{transform:none}
.est{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;flex:none;background:var(--chip);color:var(--faint)}
.est svg.i{width:18px;height:18px}.est.sm{width:22px;height:22px}.est.sm svg.i{width:13px;height:13px}
.est.ok{background:color-mix(in srgb,var(--good) 18%,var(--card));color:var(--good)}
.est.no{background:var(--crit-soft);color:var(--crit)}.est.own{background:var(--warn-soft);color:var(--warn-text)}
.ecode{font-size:.75rem;color:var(--muted);width:22px;flex:none}.eico{color:var(--muted);display:inline-flex}
.etitle{flex:1 1 auto;min-width:0;font-weight:600}.erow.ok .etitle{color:var(--muted)}
.mini{width:70px;height:6px;border-radius:3px;background:var(--chip);overflow:hidden;flex:none}
.frac{font-size:.75rem;color:var(--muted);min-width:34px;text-align:right}
.ebody{display:flex;flex-wrap:wrap;gap:6px;align-items:center;padding:2px 12px 10px 74px}
.ebody a.pc{text-decoration:none;font-family:inherit}.ebody>div{flex-basis:100%}
.edevs{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center}
.edevs .who{display:inline-flex;align-items:center;gap:6px;border:0;background:none;padding:0;cursor:pointer;font:inherit;font-weight:600;color:inherit}
.edevs button.who:hover{color:var(--accent)}
.enote{display:flex;gap:6px;align-items:flex-start;font-size:.75rem;color:var(--muted)}
@media (max-width:560px){.ebody{padding-left:12px}.mini{display:none}.gfilters{grid-template-columns:repeat(3,1fr);gap:10px}.gf .badge{top:5px;right:5px;min-width:24px;
height:24px;line-height:24px;font-size:.8125rem}.wrap{padding:12px}
.scheme{flex-direction:column;align-items:stretch}.sn,.sn.dev{width:auto;flex-direction:row;text-align:left;gap:10px}
.sn small{margin-left:auto}.snc{width:44px;height:44px}.snc svg.i{width:26px;height:26px}
.sl{flex-direction:row;padding:0 0 0 10px;gap:8px;min-height:34px}.sl svg.i{width:26px;transform:rotate(90deg)}
.sl.l svg.i{transform:rotate(-90deg)}.dbody{padding-left:14px}.tarr{display:none}.kpis{grid-template-columns:1fr 1fr}.grid{grid-template-columns:1fr}
main.list .thead{grid-template-columns:auto 1fr auto;grid-template-areas:"icon main side" "marks marks marks"}}
/* веб-интерфейс (python -m lanmap serve): кнопки вместо команд; в статическом отчёте скрыты */
.tools-c{padding:12px 16px}.tools-c h3{margin:.9rem 0 .4rem;font-size:.9375rem}.tools-l{list-style:none;margin:0;padding:0;display:grid;gap:.35rem}
.tools-l li{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}.tools-l .tl-i{font-size:1.4rem;width:1.8rem;text-align:center}
.tools-l b{min-width:12rem}.tools-l code{background:var(--chip);border-radius:6px;padding:.1rem .45rem;font-size:.8125rem}
.live-only{display:none!important}.live .live-only{display:inline-flex!important}.live .static-only{display:none!important}
.lv{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-top:8px}
.sbtn{display:inline-flex;align-items:center;gap:6px;font:inherit;font-size:.8125rem;font-weight:600;padding:7px 11px;border-radius:var(--radius-s);
 border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
.sbtn:hover{border-color:var(--accent);color:var(--accent)}
.sbtn.on{background:var(--accent);border-color:var(--accent);color:var(--on-fill)}
.sbtn.on.good{background:var(--good);border-color:var(--good)}.sbtn.on.crit{background:var(--crit);border-color:var(--crit)}
.sbtn.save{background:var(--accent);border-color:var(--accent);color:var(--on-fill)}
.lv input{font:inherit;font-size:.8125rem;padding:7px 10px;border-radius:var(--radius-s);border:1px solid var(--line);background:var(--card);
 color:var(--fg);min-width:0;flex:1 1 170px}
.lv input:focus{outline:2px solid var(--accent);outline-offset:-1px}
.scard.compact .lv{margin-top:0}
.scard.compact .rc{background:var(--accent-soft);border-color:var(--accent)}
.finding-status{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.finding-status [hidden]{display:none}
.finding-status select{font:inherit;font-size:.8125rem;padding:7px 10px;border-radius:var(--radius-s);border:1px solid var(--line);
 background:var(--card);color:var(--fg);max-width:100%}
.signf input{flex:1 1 150px}
.snapf{margin-top:8px}.snapf img{display:block;max-width:100%;max-height:60vh;border-radius:var(--radius-s);border:1px solid var(--line)}
.snapf form.lv input{flex:1 1 140px}.snapf .msg{font-size:.8125rem;margin:6px 0 0}.snapf .msg.err{color:var(--crit)}
.act.sign{border-color:var(--accent);color:var(--accent);font-weight:600}
.busy{opacity:.6;pointer-events:none}
.scanbtn.busy svg{animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.scanst{font-size:.75rem;color:var(--muted);max-width:42ch;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scanst.crit{color:var(--crit)}
.toast{position:fixed;left:50%;bottom:20px;transform:translate(-50%,20px);background:var(--crit);color:#fff;padding:10px 16px;
 border-radius:var(--radius);opacity:0;pointer-events:none;transition:.2s;z-index:50;max-width:90vw;font-size:.875rem}
.toast.on{opacity:1;transform:translate(-50%,0)}
/* настройка: база производителей, вход в роутер, паспорт роутера */
dialog.setupdlg{border:0;border-radius:16px;padding:0;background:var(--bg);color:var(--fg);width:min(640px,calc(100vw - 32px));
 max-height:calc(100vh - 32px);box-shadow:0 20px 60px rgba(0,0,0,.35)}
dialog.setupdlg::backdrop{background:rgba(0,0,0,.45)}
.setupdlg .dh{display:flex;align-items:center;gap:10px;padding:14px 16px 0}.setupdlg .dh h2{margin:0;font-size:1.125rem;flex:1;
 display:flex;align-items:center;gap:8px}
.setup{display:grid;gap:10px;padding:14px 16px 16px}
.sx{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:12px 14px}
.sxhead{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sxico{display:grid;place-items:center;width:40px;height:40px;border-radius:var(--radius);background:var(--chip);color:var(--muted);flex:none}
.sxico svg.i{width:24px;height:24px}
.sx.ok .sxico{background:color-mix(in srgb,var(--good) 16%,transparent);color:var(--good)}
.sx.warn .sxico{background:var(--warn-soft);color:var(--warn)}
.schl input{flex:none;width:auto}.ntl{display:grid;gap:4px;margin-top:6px}.ntl select{margin-left:4px}.ntl .autosw{margin:0;font-weight:500}
.sxhead b{font-size:.9375rem}.sxst{font-size:.75rem;color:var(--muted)}.sx.ok .sxst{color:var(--good)}.sx.warn .sxst{color:var(--warn-text)}
.sxn{display:grid;place-items:center;width:22px;height:22px;border-radius:50%;background:var(--accent);color:var(--on-fill);font-size:.75rem;font-weight:700}
.sx p{margin:8px 0 0;font-size:.8125rem;color:var(--muted)}
.sx .err{color:var(--crit)}
.sxlogin[hidden]{display:none}.sxlogin p{margin-top:6px}
.sx form.lv input{flex:1 1 140px}
.sx textarea{width:100%;min-height:150px;margin-top:8px;font:.75rem/1.4 ui-monospace,Consolas,monospace;padding:8px;border-radius:var(--radius-s);
 border:1px solid var(--line);background:var(--bg);color:var(--fg);resize:vertical}
.autosw{display:flex;align-items:center;gap:8px;margin:8px 0 2px;font-weight:600;cursor:pointer}
.autosw input{width:1.125rem;height:1.125rem;margin:0;accent-color:var(--accent)}
.shname{display:block;margin-top:8px;font-size:.8125rem;cursor:pointer}.shname input{margin:0 6px 0 0;vertical-align:-2px}
.shname .muted{font-size:.75rem}
.aires ul{margin:4px 0 0;padding-left:20px;font-size:.8125rem}.airule{white-space:pre-wrap;word-break:break-all;font:.6875rem/1.4 ui-monospace,Consolas,monospace;background:var(--card,transparent);border:1px solid var(--line);border-radius:8px;padding:6px;margin:6px 0 0}
.reads{display:flex;flex-wrap:wrap;gap:4px;margin-top:8px}.reads span{display:inline-flex;align-items:center;gap:3px;font-size:.75rem;
 padding:2px 8px;border-radius:999px;background:var(--chip)}.reads span.no{color:var(--crit)}
.sbtn.busy svg{animation:spin 1s linear infinite}
a.sbtn{text-decoration:none}
.pillbtn{margin-top:8px}
.first{max-width:680px;margin:6vh auto;padding:0 16px}.first h1{display:flex;align-items:center;gap:10px;font-size:1.375rem}
.first .go{margin:4px 16px 0}.first .sbtn.save{font-size:.9375rem;padding:10px 18px}
/* «Найти устройство» */
.findbtn,.askbtn{border-color:var(--accent);color:var(--accent);font-weight:600}
.quitbtn:hover{border-color:var(--crit);color:var(--crit)}
.bye{position:fixed;inset:0;z-index:60;background:var(--bg);display:grid;place-items:center;text-align:center;padding:16px}
.bye svg.i{width:64px;height:64px;color:var(--muted)}
.bye b{display:block;font-size:1.375rem;margin:12px 0 6px}
.finder{position:fixed;inset:0;z-index:40;background:var(--bg);overflow:auto;padding:16px}
.finder[hidden]{display:none}
.finder .fin{max-width:1200px;margin:0 auto}
.fhead{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.fhead .spacer{flex:1}
.fhead h2{display:flex;align-items:center;gap:10px;margin:0;font-size:1.375rem}
.fhead h2 svg.i{width:28px;height:28px;color:var(--accent)}
.fpulse{display:inline-flex;align-items:center;gap:6px;font-size:.8125rem;color:var(--muted)}
.fpulse i{width:10px;height:10px;border-radius:50%;background:var(--good);animation:pulse 2s infinite}
.fpulse.off i{background:var(--faint);animation:none}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(12,163,12,.5)}70%{box-shadow:0 0 0 10px rgba(12,163,12,0)}100%{box-shadow:0 0 0 0 rgba(12,163,12,0)}}
.fhint{display:flex;align-items:center;gap:12px;margin:14px 0;padding:12px 16px;border-radius:var(--radius);background:var(--accent-soft);
 font-size:.9375rem;line-height:1.4}
.fhint svg.i{width:34px;height:34px;color:var(--accent)}
.fnote{display:flex;align-items:center;gap:6px;font-size:.7812rem;color:var(--warn);margin:-6px 0 10px}
.fnote[hidden]{display:none}
.fevents{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;min-height:30px}
.fev{display:inline-flex;align-items:center;gap:6px;font-size:.8125rem;padding:5px 10px;border-radius:999px;background:var(--card);
 border:1px solid var(--line)}
.fev time{color:var(--muted);font-variant-numeric:tabular-nums}
.fev.gone{border-color:var(--crit);color:var(--crit)}.fev.back,.fev.new{border-color:var(--good);color:var(--good)}
.fev b{color:var(--fg);font-weight:600}
.fsign{margin-bottom:12px;padding:10px 12px;border:2px solid var(--accent);border-radius:var(--radius);background:var(--card)}
.fsign[hidden]{display:none}
.fsign .lv{margin-top:6px}
.fgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:8px}
.ft{display:flex;align-items:center;gap:10px;padding:10px;border-radius:var(--radius);background:var(--card);border:2px solid var(--line);
 transition:opacity .3s,border-color .3s}
.ft .ticon{flex:none;width:44px;height:44px}
.ft .ticon svg.i{width:30px;height:30px}
.ft .fmain{min-width:0;flex:1}
.ft .fmain b{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;line-height:1.25}
.ft .fips{display:flex;gap:8px;flex-wrap:wrap;font-size:.75rem;color:var(--muted);font-family:ui-monospace,Consolas,monospace}
.ft .fips span{display:inline-flex;align-items:center;gap:4px}
.ft .fips i{width:8px;height:8px;border-radius:50%;background:var(--good)}.ft .fips i.off{background:var(--faint)}
.ft.off{opacity:.45}
.ft.gone{border-color:var(--crit);opacity:1}.ft.back,.ft.new{border-color:var(--good)}
.ft .fbadge{flex:none;display:inline-flex;align-items:center;gap:4px;font-size:.75rem;font-weight:700;padding:3px 8px;border-radius:999px}
.ft.gone .fbadge{background:var(--crit-soft);color:var(--crit)}
.ft.back .fbadge,.ft.new .fbadge{background:var(--chip);color:var(--good)}
.ft .act{flex:none}
.ft.fixed{opacity:.6}
/* карта сети: вид по умолчанию, когда есть данные роутера */
#mapv,.dhead,.tone{display:none}
body.v-map #mapv{display:block}
body.v-map main details.group,body.v-map #expand{display:none}
.mapbox{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:14px;margin-top:6px;
background-image:radial-gradient(var(--line) 1px,transparent 1px);background-size:18px 18px}
.trunk{display:flex;flex-direction:column;align-items:center}
.inet{display:flex;flex-direction:column;align-items:center;gap:6px}
.cloud{display:inline-flex;align-items:center;gap:8px;padding:5px 14px;border-radius:99px;background:var(--chip);border:1px solid var(--line);font-weight:600}
.mdoor{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--crit);background:var(--crit-soft);color:var(--crit);
border-radius:99px;padding:2px 10px;font-size:.7812rem;font-weight:600;cursor:pointer}
.wire{width:2px;height:20px;background:var(--line)}
.wire.hot{background:repeating-linear-gradient(var(--crit) 0 5px,transparent 5px 9px)}
.nodes{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:6px;align-items:start;padding:4px 0 2px}
.nodes.gw{display:flex;justify-content:center;padding:0}.nodes.gw .tile{width:min(100%,300px)}
.segs{display:grid;grid-template-columns:minmax(0,2.4fr) minmax(240px,1fr);gap:14px;align-items:start;padding-top:18px;border-top:2px solid var(--line)}
.segs.one{grid-template-columns:1fr}
.side{display:grid;gap:14px;min-width:0}
.segcol{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:10px;min-width:0}
.segcol.guest{border-style:dashed}.segcol.scan{border-style:dotted}
.seghead{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-weight:600;margin:0 2px 6px}
.seghead .n,.branch .n,.offline .n{color:var(--muted);font-weight:500;font-size:.7812rem}
.seghead .hint{flex-basis:100%;font-weight:400;font-size:.75rem;color:var(--muted);margin-top:-4px}
.seginner{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:4px 12px;align-items:start}
.branch{margin:0 0 6px 6px;padding-left:10px;border-left:2px solid var(--line)}
.branch>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:3px 0;font-weight:600;font-size:.8125rem}
.branch>summary::-webkit-details-marker,.offline>summary::-webkit-details-marker{display:none}
.branch>summary .chev{color:var(--muted);transition:transform .15s}
.branch:not([open])>summary .chev{transform:rotate(-90deg)}
.bhint{flex-basis:100%;padding-left:42px;margin-top:-3px;font-size:.75rem;font-weight:500;color:var(--warn-text)}
.offline{margin-top:12px}
.offline>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:8px;font-weight:600;padding:8px 10px;border-radius:var(--radius-s);background:var(--chip)}
.offline>summary .muted{font-weight:400;font-size:.7812rem}
/* компактная плитка на карте: значок, имя, адрес и один признак; подробности — в боковой панели */
body.v-map #mapv .thead{grid-template-areas:"icon main one";gap:4px 9px;padding:6px 8px}
body.v-map #mapv .tside,body.v-map #mapv .tmarks,body.v-map #mapv .thead .sub{display:none}
body.v-map #mapv .tone{display:flex;grid-area:one;gap:3px;align-items:center}
body.v-map #mapv .ticon{width:38px;height:38px;border-radius:var(--radius-s)}
body.v-map #mapv .ticon svg.i{width:24px;height:24px}
body.v-map #mapv .tmain b{font-size:.8438rem}
body.v-map .tile.open{grid-column:auto;outline:3px solid var(--accent);outline-offset:1px}
body.v-map .tile.open .tdetail{position:fixed;z-index:30;top:10px;right:10px;bottom:10px;width:min(460px,calc(100vw - 20px));overflow:auto;
background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 40px rgba(0,0,0,.28);padding:0 14px 14px}
body.v-map .tdetail .dhead{display:flex;align-items:center;gap:10px;position:sticky;top:0;z-index:1;background:var(--card);
margin:0 -14px;padding:12px 14px;border-bottom:1px solid var(--line)}
.dhead .ticon{width:46px;height:46px;flex:none}.dhead .ticon svg.i{width:28px;height:28px}
.dhead .tmain{flex:1}.dhead .tmain b{font-size:1rem}
@media (min-width:1340px){body.v-map.drawer .wrap{padding-right:490px}}
@media (max-width:1024px){body.v-map .tile.open .tdetail{top:auto;left:0;right:0;bottom:0;width:auto;max-height:75vh;border-radius:16px 16px 0 0}}
@media (max-width:700px){.segs{grid-template-columns:1fr;border-top:0;padding-top:6px}.nodes{grid-template-columns:1fr}}
/* VPN (V5): карточки туннелей; классы vt-* — свои, не пересекаются с плитками и картой */
.vt-bar{margin:0 0 12px}.vt-kpis{margin:0 0 10px}
.vt-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.vt-stamp{font-size:.75rem;color:var(--muted)}.vt-tools .spacer{flex:1}
.vt-hint{display:flex;gap:10px;align-items:flex-start;background:var(--accent-soft);color:var(--fg);border-radius:var(--radius);
 padding:10px 14px;margin:0 0 12px;font-size:.875rem}
.vt-hint svg.i{color:var(--accent);flex:none;margin-top:2px}
.vt-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(330px,100%),1fr));gap:12px;align-items:start}
.vt{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--off);border-radius:var(--radius);
 box-shadow:var(--shadow);padding:14px;display:flex;flex-direction:column;gap:10px;min-width:0}
.vt.up{border-left-color:var(--good)}.vt.down{border-left-color:var(--crit)}.vt.degraded{border-left-color:var(--warn)}
.vt.compact{box-shadow:none;padding:10px 12px;gap:8px}
.vt-head{display:flex;gap:12px;align-items:center;min-width:0}
.vt-st{width:44px;height:44px;border-radius:12px;display:grid;place-items:center;flex:none;background:var(--chip);color:var(--muted)}
.vt-st svg.i{width:24px;height:24px}
.vt.compact .vt-st{width:36px;height:36px;border-radius:var(--radius-s)}.vt.compact .vt-st svg.i{width:20px;height:20px}
.vt.up .vt-st{background:var(--good-soft);color:var(--good)}.vt.down .vt-st{background:var(--crit-soft);color:var(--crit)}
.vt.degraded .vt-st{background:var(--warn-soft);color:var(--warn-text)}
.vt-who{min-width:0}
.vt-name{font-weight:650;font-size:1.0625rem;overflow-wrap:anywhere}.vt.compact .vt-name{font-size:.9375rem}
.vt-meta{color:var(--muted);font-size:.8125rem}
.vt-chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.vt-chip{display:inline-flex;align-items:center;gap:4px;font-size:.75rem;padding:2px 9px;border-radius:99px;background:var(--chip);color:var(--muted)}
.vt-chip svg.i{width:14px;height:14px}
.vt-chip.good{background:var(--good-soft);color:var(--good)}.vt-chip.crit{background:var(--crit-soft);color:var(--crit)}
.vt-msg{display:flex;gap:8px;align-items:flex-start;border-radius:var(--radius-s);padding:8px 10px;font-size:.875rem;background:var(--chip);color:var(--fg)}
.vt-msg svg.i{flex:none;margin-top:2px;color:var(--muted)}
.vt-msg.crit{background:var(--crit-soft)}.vt-msg.crit svg.i{color:var(--crit)}
.vt-msg.warn{background:var(--warn-soft)}.vt-msg.warn svg.i{color:var(--warn-text)}
.vt-msg.info{background:var(--accent-soft)}.vt-msg.info svg.i{color:var(--accent)}
.vt-facts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
.vt-fact{background:var(--bg);border-radius:var(--radius-s);padding:7px 10px;min-width:0}
.vt-fact small{display:block;color:var(--muted);font-size:.75rem}
.vt-fact b{display:block;font-size:1rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.vt-strip{display:flex;gap:2px;height:14px}.vt-strip i{flex:1;border-radius:2px;background:var(--chip)}
.vt-strip i.g{background:var(--good)}.vt-strip i.r{background:var(--crit)}.vt-strip i.y{background:var(--warn)}
.vt-sl{display:flex;justify-content:space-between;font-size:.6875rem;color:var(--muted);margin-top:2px}
.vt-ev{list-style:none;margin:0;padding:0;display:grid;gap:3px;font-size:.8125rem}
.vt-ev li{display:flex;gap:8px;min-width:0}.vt-ev time{color:var(--muted);flex:none;font-variant-numeric:tabular-nums}
.vt-ev span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.vt-peers>summary{cursor:pointer;display:flex;align-items:center;gap:6px;font-size:.8125rem;color:var(--accent)}
.vt-peers ul{list-style:none;margin:6px 0 0;padding:0;display:grid;gap:4px;font-size:.8125rem}
.vt-peers li{display:flex;justify-content:space-between;gap:8px;align-items:center}
.vt-users .who{display:inline-flex;align-items:center;gap:6px;min-width:0;border:0;background:none;padding:0;font:inherit;color:inherit;text-align:left}
.vt-users button.who{cursor:pointer}.vt-users button.who:hover{color:var(--accent)}
.vt-users li>span:last-child{display:inline-flex;gap:4px;flex-shrink:0}.vt-users li.muted{display:block;color:var(--muted)}
.vt-acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:auto}
.vt.busy .vt-st svg.i,.sbtn.busy svg.i{animation:spin 1s linear infinite}
.vt-more{margin-top:14px}
.vt-more>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:8px;font-weight:600;padding:8px 10px;
 border-radius:var(--radius-s);background:var(--chip);margin-bottom:10px}
.vt-more>summary::-webkit-details-marker{display:none}
.vt-more>summary .n{color:var(--muted);font-weight:500}
.vt-more>summary .chev{transition:transform .15s}.vt-more:not([open])>summary .chev{transform:rotate(-90deg)}
/* окно «Настроить туннель» */
.vtf{display:grid;gap:10px}
.vtf label.f{display:grid;gap:4px;font-size:.8125rem;color:var(--muted)}
.vtf input[type=text],.vtf select{font:inherit;font-size:.875rem;padding:8px 10px;border-radius:var(--radius-s);border:1px solid var(--line);
 background:var(--card);color:var(--fg);min-width:0}
.vtf .row{display:grid;grid-template-columns:1fr 110px;gap:8px}
.vtf .tg{display:flex;gap:10px;align-items:flex-start;font-size:.875rem;color:var(--fg)}
.vtf .tg input{margin-top:3px;width:18px;height:18px;accent-color:var(--accent)}
.vtf .tg small{display:block;color:var(--muted);font-size:.75rem}
.vtf .cands{display:flex;gap:6px;flex-wrap:wrap;align-items:center;font-size:.75rem;color:var(--muted)}
.vtf .err{color:var(--crit);font-size:.8125rem;min-height:1em}.vtf .spacer{flex:1}
"""

JS = r"""
(function(){
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
const store={get(k){try{return localStorage.getItem('lanmap.'+k)}catch(e){return null}},
             set(k,v){try{localStorage.setItem('lanmap.'+k,v)}catch(e){}}};
const main=$('main');
const st={group:'',status:'',changed:false,low:false,q:'',quick:''};

const smooth=()=>matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth';

// разделы (D2): раздел — в адресе после #. Показ — прямо из клика + history.pushState;
// hashchange и popstate — только для «Назад» и «Вперёд»
const app=$('#app'),secEls=$$('section.sec'),SECS=secEls.map(x=>x.dataset.sec);let curSec='';
const secOf=el=>{const x=el&&el.closest&&el.closest('section.sec');return x?x.dataset.sec:null;};
function showSec(id){if(!SECS.includes(id))id=SECS[0];curSec=id;
 secEls.forEach(x=>x.classList.toggle('on',x.dataset.sec===id));
 $$('.nav[data-go]').forEach(b=>{const on=b.dataset.go===id;b.classList.toggle('on',on);
  if(on)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');});
 const b=$(`.nav[data-go="${id}"]`),h=$('#sectitle');if(b&&h)h.textContent=b.dataset.title;
 // у разделов-панелей сама панель и есть раздел: открыть её
 if(id!=='network')$$(`section.sec[data-sec="${id}"]>details.panel`).forEach(d=>d.open=true);
 navOpen(false);}
function push(id){if(id===curSec)return;try{history.pushState(null,'','#'+id)}catch(e){}}
function go(id){push(id);showSec(id);window.scrollTo(0,0);}
// показать элемент в его разделе: переключить раздел, раскрыть свёрнутые <details> вокруг
function reveal(el){const id=secOf(el);if(id&&id!==curSec){push(id);showSec(id);}
 for(let x=el.parentElement;x;x=x.parentElement)if(x.tagName==='DETAILS')x.open=true;}
function flashTo(el,block){el.scrollIntoView({behavior:smooth(),block:block||'start'});el.classList.remove('flash');void el.offsetWidth;el.classList.add('flash');}
function fromHash(){let h='';try{h=decodeURIComponent(location.hash.slice(1))}catch(e){}
 if(SECS.includes(h)){showSec(h);return;}
 const el=h&&document.getElementById(h);if(el&&secOf(el)){showSec(secOf(el));reveal(el);setTimeout(()=>flashTo(el),0);}
 else showSec(SECS[0]);}
// панель: свернуть до значков (ПК), выдвинуть по кнопке (планшет)
function navOpen(on){document.body.classList.toggle('navopen',on);const s=$('#scrim'),b=$('#navbtn');
 if(s)s.hidden=!on;if(b)b.setAttribute('aria-expanded',on);}
$$('.nav[data-go]').forEach(b=>b.addEventListener('click',e=>{e.preventDefault();go(b.dataset.go);}));
document.addEventListener('click',e=>{const a=e.target.closest&&e.target.closest('a[href^="#"]');
 if(!a||a.dataset.go||a.dataset.goto!==undefined)return;const el=document.getElementById(a.getAttribute('href').slice(1));
 if(!el||!secOf(el))return;e.preventDefault();reveal(el);flashTo(el);});
addEventListener('popstate',fromHash);addEventListener('hashchange',fromHash);
if(app){if(store.get('nav')==='mini')app.classList.add('slim');
 $('#navmini').addEventListener('click',()=>{const m=app.classList.toggle('slim');store.set('nav',m?'mini':'full');});
 $('#navbtn').addEventListener('click',()=>navOpen(!document.body.classList.contains('navopen')));
 $('#scrim').addEventListener('click',()=>navOpen(false));
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&document.body.classList.contains('navopen')){navOpen(false);$('#navbtn').focus();}});}
fromHash();

// вид: карта / плитки / список. Плитка в отчёте одна: при смене вида она переезжает между картой и группами,
// поэтому обработчики кнопок и поиск плитки по id работают в любом виде
const tiles=$$('.tile'),hasMap=main.dataset.map==='1';let viewNow='';
function place(v){if(v==='map'){const ss=$$('.nodes[data-slot]',main);tiles.forEach(t=>{const s=ss.find(x=>x.dataset.slot===t.dataset.slot);if(s)s.appendChild(t);});}
 else{const gs=$$('details.group',main);tiles.forEach(t=>{const g=gs.find(x=>x.dataset.g===t.dataset.group);if(g)$(t.dataset.sub?'.grid.'+t.dataset.sub:'.grid',g).appendChild(t);});}}
// B4: «забытые» устройства спрятаны, пока не нажали «показать скрытые» (работает и в файле отчёта)
$$('[data-showhid]').forEach(b=>b.addEventListener('click',()=>{const on=main.classList.toggle('showhid');
 $$('[data-showhid] span').forEach(s=>s.textContent=s.textContent.replace(on?'показать':'спрятать',on?'спрятать':'показать'));}));
function setView(v){if(v==='map'&&!hasMap)v='tiles';
 if(!viewNow||(viewNow==='map')!==(v==='map')){$$('.tile.open').forEach(t=>openTile(t,false));place(v);}
 document.body.classList.toggle('v-map',v==='map');main.classList.toggle('list',v==='list');
 $$('[data-view]').forEach(b=>b.classList.toggle('on',b.dataset.view===v));
 // новый ключ: у прежних отчётов сохранено «плитки», а карта теперь — вид по умолчанию
 const first=!viewNow;viewNow=v;if(!first){store.set('view2',v);apply();}}
$$('[data-view]').forEach(b=>b.addEventListener('click',()=>setView(b.dataset.view)));
setView(store.get('view2')||(hasMap?'map':'tiles'));

// разворот плитки; на карте подробности — боковая панель (на узком экране — снизу), открыта одна
function openTile(t,open){const d=$('.tdetail',t),h=$('.thead',t);
 open=open===undefined?d.hidden:open;
 if(open&&viewNow==='map')$$('.tile.open').forEach(x=>{if(x!==t)openTile(x,false);});
 d.hidden=!open;t.classList.toggle('open',open);h.setAttribute('aria-expanded',open);
 document.body.classList.toggle('drawer',!!$('.tile.open'));}
$$('.tile').forEach(t=>$('.thead',t).addEventListener('click',()=>openTile(t)));
$$('.dclose').forEach(b=>b.addEventListener('click',e=>{e.stopPropagation();const t=b.closest('.tile');openTile(t,false);$('.thead',t).focus();}));
document.addEventListener('keydown',e=>{if(e.key!=='Escape'||viewNow!=='map'||document.querySelector('dialog[open]'))return;
 const f=$('#finder');if(f&&!f.hidden)return;if(e.target.closest&&e.target.closest('.signf,.snapf'))return;
 const t=$('.tile.open');if(t){openTile(t,false);$('.thead',t).focus();}});
$('#expand').addEventListener('click',()=>{const vis=$$('.tile:not(.hidden)');const anyClosed=vis.some(t=>$('.tdetail',t).hidden);
 vis.forEach(t=>openTile(t,anyClosed));$$('details.group').forEach(g=>{if(anyClosed&&g.querySelector('.tile:not(.hidden)'))g.open=true});});

// переход к устройству из панели изменений и пробросов
$$('[data-goto]').forEach(b=>b.addEventListener('click',e=>{e.preventDefault();
 const t=document.getElementById('d-'+b.dataset.goto);if(!t)return;
 st.group='';st.status='';st.changed=false;st.low=false;st.q='';st.quick='';$('#q').value='';sync();
 reveal(t);openTile(t,true);flashTo(t,'center');}));

// фильтры
function apply(){const q=st.q.trim().toLowerCase();
 $$('.tile').forEach(t=>{const d=t.dataset;
  const ok=(!st.group||d.group===st.group)&&(!st.status||d.status===st.status)&&(!st.changed||d.changed==='1')
   &&(!st.low||+d.conf<3)&&(!q||d.search.includes(q))&&(!st.quick||(st.quick==='new'?d.new==='1':d.find==='1'));t.classList.toggle('hidden',!ok);});
 $$('details.group').forEach(g=>{const n=$$('.tile:not(.hidden)',g).length;g.classList.toggle('hidden',!n);
  $('.n',g).textContent=n;if(q&&n)g.open=true;});
 // карта: пустые ветки и сегменты прячутся, счётчики — по видимым
 $$('#mapv .branch,#mapv .segcol,#mapv .offline').forEach(c=>{const n=$$('.tile:not(.hidden)',c).length;c.classList.toggle('hidden',!n);
  const s=$(':scope>summary>.n,:scope>.seghead>.n',c);if(s)s.textContent=n;if((q||st.status==='off')&&n&&c.tagName==='DETAILS')c.open=true;});
 $$('.tile.open.hidden').forEach(t=>openTile(t,false));
 $('#empty').classList.toggle('hidden',!!$('.tile:not(.hidden)'));}
function sync(){$$('.gf').forEach(b=>b.classList.toggle('on',b.dataset.group===st.group));
 $('.gfilters').classList.toggle('picked',!!st.group);
 $$('button[data-status]').forEach(b=>b.classList.toggle('on',b.dataset.status===st.status));
 const c=$('#f-changed');if(c)c.classList.toggle('on',st.changed);$('#f-low').classList.toggle('on',st.low);
 $$('[data-quick]').forEach(b=>b.classList.toggle('on',b.dataset.quick===st.quick));
 // на «Ещё» — сколько скрытых фильтров включено, чтобы фильтр не забылся
 const n=(st.group?1:0)+(st.status?1:0)+(st.changed?1:0)+(st.low?1:0),mb=$('.mbadge');if(mb){mb.hidden=!n;mb.textContent=n;}
 apply();}
$$('[data-quick]').forEach(b=>b.addEventListener('click',()=>{st.quick=b.dataset.quick;sync();}));
$$('.gf').forEach(b=>b.addEventListener('click',()=>{st.group=st.group===b.dataset.group?'':b.dataset.group;sync();}));
$$('button[data-status]').forEach(b=>b.addEventListener('click',()=>{st.status=b.dataset.status;sync();}));
const fc=$('#f-changed');if(fc)fc.addEventListener('click',()=>{st.changed=!st.changed;sync();});
$('#f-low').addEventListener('click',()=>{st.low=!st.low;sync();});
$('#q').addEventListener('input',e=>{st.q=e.target.value;apply();});
$$('[data-kpi]').forEach(b=>b.addEventListener('click',()=>{const k=b.dataset.kpi;
 if(k==='online'){st.status='on';sync();go('network');}
 else if(k==='new'){st.quick='new';sync();go('network');}
 else if(k==='all'){st.group='';st.status='';st.changed=false;st.low=false;st.quick='';sync();go('network');}
 else{const p=document.getElementById(k);if(!p)return;
  // главная находка: раздел «Безопасность» и её карточка; остальные — к разделу целиком
  const t=(b.dataset.sec&&document.getElementById('sec-'+b.dataset.sec))||p;
  if(t===p&&secOf(p))go(secOf(p));else{reveal(t);flashTo(t);}}}));

// копирование
$$('[data-copy]').forEach(b=>b.addEventListener('click',async e=>{e.stopPropagation();const v=b.dataset.copy;
 try{await navigator.clipboard.writeText(v)}catch(err){const a=document.createElement('textarea');a.value=v;document.body.appendChild(a);
 a.select();document.execCommand('copy');a.remove()}const l=$('.lbl',b),old=l.textContent;l.textContent='✓';setTimeout(()=>l.textContent=old,1100);}));

// «Помочь опознать»: обезличенный текст собран при сборке отчёта (lanmap/share.py), работает и без сервера
const NEW_ISSUE='https://github.com/padrefalcon2011-code/lanMap/issues/new';
let shdlg=null;
// улики по галочкам — как share.evidence: основной текст, сырые строки устройства, имя
const evid=(d,cb,cr)=>d.text+(cr&&cr.checked&&d.raw?'\n'+d.raw:'')+(cb&&cb.checked&&d.names?'\n'+d.names:'');
function shareOpen(d,title){
 const sico=n=>`<svg class="i s" aria-hidden="true"><use href="#i-${n}"/></svg>`;
 const sesc=t=>String(t??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
 if(!shdlg){shdlg=document.createElement('dialog');shdlg.className='setupdlg';document.body.appendChild(shdlg);
  lmBackdrop(shdlg);}
 shdlg.innerHTML=`<div class="dh"><h2>${sico('question')}Помочь опознать</h2><button class="iconbtn" data-close title="Закрыть">${sico('x')}</button></div>
 <div class="setup"><section class="sx"><div class="sxhead"><b>${sesc(title)}</b><span class="sxst">${sesc(d.lanmap)}</span></div>
  <p>Знаешь, что это за устройство? Отправь заявку: LanMap научится его узнавать — у тебя и у других.
   IP, MAC, подписи, имена сетей и серийные номера сюда не попадают. Проверь текст перед отправкой.</p>
  ${d.raw?`<label class="shname"><input type="checkbox" data-raw> Добавить сырые строки устройства
   <span class="muted">— заголовки страниц и баннеры: хорошая улика, но в них бывает имя или адрес</span></label>`:''}
  ${d.names?`<label class="shname"><input type="checkbox" data-names> Добавить имя, которое устройство сообщает сети
   <span class="muted">— часто это лучшая улика, но в нём бывает имя человека</span></label>`:''}
  <textarea data-text></textarea>
  <div class="lv"><button class="sbtn" data-shcopy>${sico('copy')}<span>Копировать</span></button>
   <a class="sbtn" data-issue target="_blank" rel="noopener noreferrer">${sico('open')}<span>Открыть заявку на GitHub</span></a></div>
  <p class="shhint muted"></p></section></div>`;
 const ta=$('[data-text]',shdlg),cb=$('[data-names]',shdlg),cr=$('[data-raw]',shdlg),a=$('[data-issue]',shdlg),hint=$('.shhint',shdlg);
 const build=()=>{ta.value=evid(d,cb,cr);link();};
 const link=()=>{const q=new URLSearchParams({template:'device-identification.yml',lanmap:d.lanmap,evidence:ta.value});
  const url=NEW_ISSUE+'?'+q.toString(),long=url.length>7500;
  a.href=long?NEW_ISSUE+'?'+new URLSearchParams({template:'device-identification.yml',lanmap:d.lanmap}):url;
  hint.textContent=long?'Текст длинный для ссылки: скопируй его и вставь в поле «Улики» в заявке.'
   :'Заявка откроется с уже заполненными уликами. Останется написать, что это на самом деле.';};
 build();ta.addEventListener('input',link);[cb,cr].forEach(x=>x&&x.addEventListener('change',build));
 $('[data-close]',shdlg).addEventListener('click',()=>shdlg.close());
 $('[data-shcopy]',shdlg).addEventListener('click',async ev=>{const l=$('span',ev.currentTarget);
  try{await navigator.clipboard.writeText(ta.value);}catch(e){ta.select();document.execCommand('copy');}
  l.textContent='✓ скопировано';setTimeout(()=>l.textContent='Копировать',1500);});
 shdlg.showModal();}
$$('[data-share]').forEach(b=>b.addEventListener('click',e=>{e.stopPropagation();const t=b.closest('.tile');
 const n=t&&$('.tmain b',t);shareOpen(JSON.parse(b.dataset.share),n?n.textContent:'');}));

// «Разобрать с ИИ» (lanmap/aiparse.py): промт = общий шаблон страницы + улики из «Помочь опознать» той же плитки.
// Никуда не отправляется: владелец копирует его в свой ИИ. В веб-интерфейсе ответ ИИ можно вставить обратно.
function aiOpen(b){
 const sico=n=>`<svg class="i s" aria-hidden="true"><use href="#i-${n}"/></svg>`;
 const sesc=t=>String(t??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
 const t=b.closest('.tile'),sb=t&&$('[data-share]',t),n=t&&$('.tmain b',t);if(!sb)return;
 const d=JSON.parse(sb.dataset.share),tpl=JSON.parse($('#aiprompt').textContent).prompt,key=b.dataset.ai,L=window.LANMAP;
 if(!shdlg){shdlg=document.createElement('dialog');shdlg.className='setupdlg';document.body.appendChild(shdlg);
  lmBackdrop(shdlg);}
 shdlg.innerHTML=`<div class="dh"><h2>${sico('bot')}Разобрать с ИИ</h2><button class="iconbtn" data-close title="Закрыть">${sico('x')}</button></div>
 <div class="setup"><section class="sx"><div class="sxhead"><b>${sesc(n?n.textContent:'')}</b><span class="sxst">${sesc(d.lanmap)}</span></div>
  <p><b>1. Скопируй промт в свой ИИ</b> — хватит обычного чата: ChatGPT, Claude, GigaChat, DeepSeek. Агенту с доступом
   к компьютеру лучше не давать: в уликах строки, которые прислали устройства сети. IP, MAC, подписей и имён в тексте нет — проверь перед отправкой.</p>
  ${d.raw?`<label class="shname"><input type="checkbox" data-raw> Добавить сырые строки устройства
   <span class="muted">— заголовки страниц и баннеры: хорошая улика, но в них бывает имя или адрес</span></label>`:''}
  ${d.names?`<label class="shname"><input type="checkbox" data-names> Добавить имя, которое устройство сообщает сети
   <span class="muted">— часто это лучшая улика, но в нём бывает имя человека</span></label>`:''}
  <textarea data-text></textarea>
  <div class="lv"><button class="sbtn" data-shcopy>${sico('copy')}<span>Копировать промт</span></button></div>
  ${L?`<p><b>2. Вставь ответ ИИ</b> — LanMap проверит его и покажет, что запишет. Без твоего «Принять» ничего не пишется.</p>
  <textarea data-answer placeholder="ответ ИИ целиком, с блоком json"></textarea>
  <div class="lv"><button class="sbtn" data-aicheck>${sico('check')}<span>Проверить ответ</span></button></div>
  <div class="aires"></div>`:`<p class="muted">Ответ ИИ можно вставить обратно в веб-интерфейсе (python -m lanmap serve): тип и модель уйдут в реестр, правило — в базу опознания.</p>`}
 </section></div>`;
 const ta=$('[data-text]',shdlg),cb=$('[data-names]',shdlg),cr=$('[data-raw]',shdlg);
 // замена функцией: «$&» в уликах — не шаблон; «===» → «==», как aiparse.fence_safe: ограду улик не закрыть
 const build=()=>{ta.value=tpl.replace('{evidence}',()=>evid(d,cb,cr).replace(/={3,}/g,'=='));};
 build();[cb,cr].forEach(x=>x&&x.addEventListener('change',build));
 $('[data-close]',shdlg).addEventListener('click',()=>shdlg.close());
 $('[data-shcopy]',shdlg).addEventListener('click',async ev=>{const l=$('span',ev.currentTarget);
  try{await navigator.clipboard.writeText(ta.value);}catch(e){ta.select();document.execCommand('copy');}
  l.textContent='✓ скопировано — вставь в ИИ';setTimeout(()=>l.textContent='Копировать промт',2500);});
 if(L){
  const ans=$('[data-answer]',shdlg),res=$('.aires',shdlg),chk=$('[data-aicheck]',shdlg);
  const post=async(path,body)=>{let r;
   try{r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-LanMap-Token':L.token},body:JSON.stringify(body)});}
   catch(e){throw new Error('Сервер LanMap не отвечает: окно serve закрыто?');}
   const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('ошибка '+r.status));return j;};
  chk.addEventListener('click',async()=>{chk.classList.add('busy');
   try{const j=await post('/api/ai/check',{key,answer:ans.value});
    const what=[j.vendor,j.model].filter(Boolean).join(' ');
    const rule=j.rule?`<p><b>Правило</b> (${sesc(j.rule.why)}): ${j.rule_others.length
      ?`<span class="err">подходит ещё к ${j.rule_others.length}: ${sesc(j.rule_others.slice(0,8).join(', '))}${j.rule_others.length>8?'…':''}</span> — проверь, что это такие же устройства`
      :'подходит только к этому устройству'}.</p><pre class="airule">${sesc(JSON.stringify(j.rule.if_any?{if:j.rule.if,if_any:j.rule.if_any,if_not:j.rule.if_not,then:j.rule.then}:{if:j.rule.if,if_not:j.rule.if_not,then:j.rule.then}))}</pre>`
     :j.rule_error?`<p class="err">Правило не годится: ${sesc(j.rule_error)}</p>`:'';
    res.innerHTML=`<p><b>${sesc(j.type_label||'тип не назван')}</b>${what?' · '+sesc(what):''} · уверенность ИИ: ${sesc(j.confidence_label)}</p>
     <p>${sesc(j.explanation)}</p>${j.checks.length?'<p><b>Что ещё проверить:</b></p><ul>'+j.checks.map(c=>`<li>${sesc(c)}</li>`).join('')+'</ul>':''}${rule}
     ${j.can_sign?`<label class="shname"><input type="checkbox" data-reg checked> Записать тип и модель в реестр — как подпись владельца</label>
      ${Object.entries(j.replaces).map(([k,[was,now]])=>`<p class="err">${sesc({type:'тип',vendor:'производитель',model:'модель'}[k])} в реестре сейчас «${sesc(was)}» — станет «${sesc(now)}»</p>`).join('')}`
      :'<p class="muted">MAC неизвестен — в реестр не записать, только правило.</p>'}
     ${j.rule?'<label class="shname"><input type="checkbox" data-rule checked> Сохранить правило — дальше LanMap узнает такие устройства сам</label>':''}
     <div class="lv"><button class="sbtn save" data-apply>${sico('check')}<span>Принять</span></button></div>`;
    $('[data-apply]',res).addEventListener('click',async ev=>{const btn=ev.currentTarget;btn.classList.add('busy');
     try{await post('/api/ai/apply',{key,answer:ans.value,registry:!!($('[data-reg]',res)||{}).checked,rule:!!($('[data-rule]',res)||{}).checked});
      try{sessionStorage.setItem('lanmap.back',JSON.stringify({y:scrollY,id:b.dataset.id}))}catch(e){}location.reload();}
     catch(e){btn.classList.remove('busy');res.insertAdjacentHTML('beforeend',`<p class="err">${sesc(e.message)}</p>`);}});}
   catch(e){res.innerHTML=`<p class="err">${sesc(e.message)}</p>`;}
   finally{chk.classList.remove('busy');}});}
 shdlg.showModal();}
$$('[data-ai]').forEach(b=>b.addEventListener('click',e=>{e.stopPropagation();aiOpen(b);}));

// всплывающие заметки: закрывать по клику мимо
document.addEventListener('click',e=>{$$('details.more[open]').forEach(d=>{if(!d.contains(e.target))d.open=false;});});
sync();

// «Пора обновить срез»: возраст считается при открытии отчёта, порог владельца — в «О срезе» (хранится в браузере)
(function(){const b=$('#age'),sel=$('#stale');if(!b)return;
 const t=Date.parse(b.dataset.started);
 const limit=()=>{const v=store.get('stale');return v===null?+(sel?sel.value:7):+v;};
 if(sel&&store.get('stale')!==null)sel.value=store.get('stale');
 function show(){const days=Math.floor((Date.now()-t)/864e5),lim=limit();
  const stale=!isNaN(days)&&lim>0&&days>=lim;b.hidden=!stale;if(!stale)return;
  b.querySelector('.n').textContent=days;
  b.title=`Срез сделан ${days} дн. назад — сеть могла измениться. `+(window.LANMAP?'Нажми, чтобы сделать новый срез.'
   :'Новый срез: python -m lanmap scan')+' Порог — в «О срезе».';}
 if(sel)sel.addEventListener('change',()=>{store.set('stale',sel.value);show();});
 b.addEventListener('click',()=>{const s=$('#scan');if(window.LANMAP&&s)s.click();else{const a=$('details.about');
  if(a){reveal(a);a.open=true;a.scrollIntoView({block:'nearest'});}}});
 show();})();

// веб-интерфейс (python -m lanmap serve): кнопки вместо команд. Без сервера (файл отчёта) ничего не делает.
const L=window.LANMAP;
if(L){
 document.body.classList.add('live');
 const ico=n=>`<svg class="i s" aria-hidden="true"><use href="#i-${n}"/></svg>`;
 const esc=t=>String(t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
 function toast(msg){let t=$('#toast');if(!t){t=document.createElement('div');t.id='toast';t.className='toast';
  t.setAttribute('role','alert');document.body.appendChild(t);}
  t.textContent=msg;t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('on'),6000);}
 async function api(path,body,el){if(el)el.classList.add('busy');
  try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-LanMap-Token':L.token},
   body:JSON.stringify(body)});const j=await r.json().catch(()=>({}));
   if(!r.ok)throw new Error(j.error||('ошибка '+r.status));return j;}
  catch(err){toast(err.message==='Failed to fetch'?'Сервер LanMap не отвечает: окно serve закрыто?':err.message);throw err;}
  finally{if(el)el.classList.remove('busy');}}
 // после записи страница перезагружается с новым отчётом: вернуть прокрутку и раскрыть то, с чем работали
 function back(id){try{sessionStorage.setItem('lanmap.back',JSON.stringify({y:scrollY,id}))}catch(e){}location.reload();}

 // находка: статус, причина и перепроверка
 const FS=[['open','alert','открыта','crit'],['in_progress','wrench','в работе',''],['fixed','check','исправлена','good'],
  ['accepted','eye','оставляю','' ],['na','minus','не применимо','']];
 $$('[data-finding]').forEach(c=>{const d=JSON.parse(c.dataset.finding);
  const compact=!!c.closest('.scard.compact');
  const recheck=d.recheck?`<button type="button" class="sbtn rc" title="Проверить по сети ещё раз только эту находку">${ico('refresh')}перепроверить</button>`:'';
  c.className='lv';
  if(compact){
   const options=FS.map(([k,,t])=>`<option value="${k}">${esc(t)}</option>`).join('');
   c.innerHTML=recheck+`<form class="finding-status">
    <select aria-label="Изменить статус находки"><option value="" selected disabled>Изменить статус</option>${options}</select>
    <input type="text" maxlength="300" aria-label="Причина, по которой оставляешь службы" placeholder="почему оставляешь" value="${esc(d.reason)}" hidden>
    <button type="submit" class="sbtn" hidden>сохранить</button></form>`;
  }else{
   c.innerHTML=FS.map(([k,i,t,cls])=>`<button class="sbtn ${cls}${d.status===k?' on':''}" data-st="${k}" title="${esc(t)}">${ico(i)}${esc(t)}</button>`).join('')
    +`<input type="text" maxlength="300" placeholder="почему (для «оставляю»)" value="${esc(d.reason)}">`+recheck;
  }
  const inp=$('input',c),rc=$('.rc',c);
  if(rc)rc.addEventListener('click',async()=>{
   if(c.classList.contains('busy'))return;
   rc.lastChild.textContent='проверяю…';
   try{await api('/api/recheck',{check:d.check,key:d.key},c);back(c.dataset.id);}
   catch(e){rc.lastChild.textContent='перепроверить';}});
  const saveStatus=async status=>{
   if(!status||c.classList.contains('busy'))return;
   try{await api('/api/finding',{check:d.check,key:d.key,status,reason:inp.value},c);back(c.dataset.id);}catch(e){}
  };
  if(compact){
   const form=$('.finding-status',c),select=$('select',form),save=$('button',form);
   select.addEventListener('change',()=>{
    save.hidden=!select.value;
    inp.hidden=select.value!=='accepted';
   });
   form.addEventListener('submit',e=>{e.preventDefault();saveStatus(select.value);});
  }else{
   $$('[data-st]',c).forEach(b=>b.addEventListener('click',()=>saveStatus(b.dataset.st)));
  }
 });

 // «Тест связи»: минуту ping до устройства и до роутера; ход — опросом /api/link
 const linkRow=(n,s)=>s?`<div>${esc(n)}: <b>${s.median==null?'—':s.median+' мс'}</b> медиана · потеряно <b>${s.lost}</b> из ${s.sent}</div>`:'';
 $$('[data-link]').forEach(b=>b.addEventListener('click',async ev=>{ev.stopPropagation();
  const box=b.closest('.tdetail').querySelector('.linkres');box.hidden=false;box.className='linkres';
  box.innerHTML=`${ico('wifi3')} Запускаю тест связи…`;
  try{await api('/api/link',{ip:b.dataset.link},b);}catch(e){box.textContent=e.message;return;}
  b.disabled=true;
  const tick=async()=>{let j;try{j=await (await fetch('/api/link',{headers:{'X-LanMap-Token':L.token}})).json();}
    catch(e){box.textContent='Сервер LanMap не отвечает';b.disabled=false;return;}
   const p=j.progress;
   if(j.running){box.innerHTML=`<div>${ico('wifi3')} Идёт тест: <b>${p?p.done:0}</b> с из ${p?p.total:60}</div>`
     +(p?linkRow('до устройства',p.target)+linkRow('до роутера',p.gw):'');setTimeout(tick,1000);return;}
   b.disabled=false;
   if(j.error){box.textContent=j.error;return;}
   const r=j.result;box.className='linkres '+r.level;
   box.innerHTML=`<div class="lv1">${ico(r.level==='good'?'check':'alert')} ${esc(r.text)}</div>`
    +linkRow('до устройства',r.target)+linkRow('до роутера',r.gw);};
  setTimeout(tick,1000);}));

 // «Спорный адрес»: пять ARP-запросов — ответят ли разные MAC
 $$('[data-ipcheck]').forEach(b=>b.addEventListener('click',async ev=>{ev.stopPropagation();
  try{const j=await api('/api/ipcheck',{ip:b.dataset.ipcheck},b);
   const m=j.macs.map(x=>`${x.mac} — ${x.count} из ${j.tries}`).join('; ');
   toast(!j.macs.length?`${j.ip}: по ARP никто не ответил`:j.macs.length>1?`${j.ip}: отвечают разные устройства (${m}) — адрес действительно спорный`
    :`${j.ip}: сейчас отвечает одно устройство (${m})`);}catch(e){}}));

 // E6, E8: сделано / не сделано + заметка
 $$('[data-mark]').forEach(c=>{const d=JSON.parse(c.dataset.mark);
  c.className='lv';
  c.innerHTML=`<button class="sbtn good${d.done?' on':''}" data-st="done">${ico('check')}сделано</button>`
   +`<button class="sbtn${d.done?'':' on'}" data-st="open">${ico('x')}не сделано</button>`
   +`<input type="text" maxlength="300" placeholder="что сделал" value="${esc(d.note)}">`;
  const inp=$('input',c);
  $$('[data-st]',c).forEach(b=>b.addEventListener('click',async()=>{
   try{await api('/api/check',{code:d.code,status:b.dataset.st,note:inp.value},c);back(c.dataset.id);}catch(e){}}));});

 // подписать устройство: название, место, чьё
 $$('[data-sign]').forEach(b=>b.addEventListener('click',ev=>{ev.stopPropagation();
  const acts=b.closest('.acts');let f=acts.nextElementSibling;
  if(f&&f.classList.contains('signf')){f.remove();return;}
  const d=JSON.parse(b.dataset.sign);f=document.createElement('div');f.className='lv signf';
  f.innerHTML=`<input name="name" maxlength="120" placeholder="название: камера над калиткой" value="${esc(d.name)}">`
   +`<input name="place" maxlength="120" placeholder="где стоит" value="${esc(d.place)}">`
   +`<input name="owner" maxlength="120" placeholder="чьё" value="${esc(d.owner)}">`
   +`<button class="sbtn save">${ico('check')}сохранить</button><button class="sbtn" data-x>${ico('x')}</button>`;
  acts.after(f);const first=$('input',f);first.focus();first.select();
  const save=async()=>{const fields={};$$('input',f).forEach(i=>fields[i.name]=i.value.trim());
   if(!fields.name){toast('Нужно название');first.focus();return;}
   try{await api('/api/sign',{key:d.key,fields},f);back(b.dataset.id);}catch(e){}};
  $('.save',f).addEventListener('click',save);$('[data-x]',f).addEventListener('click',()=>f.remove());
  f.addEventListener('keydown',e=>{if(e.key==='Enter')save();if(e.key==='Escape')f.remove();});}));

 // B4: «Забыть» / «Вернуть» и «Склеить»: отметка в реестре, отчёт пересобирается
 $$('[data-forget]').forEach(b=>b.addEventListener('click',async ev=>{ev.stopPropagation();const d=JSON.parse(b.dataset.forget);
  try{await api('/api/forget',d,b);back();}catch(e){}}));
 $$('[data-merge]').forEach(b=>b.addEventListener('click',ev=>{ev.stopPropagation();
  const acts=b.closest('.acts');let f=acts.nextElementSibling;
  if(f&&f.classList.contains('mergef')){f.remove();return;}
  const d=JSON.parse(b.dataset.merge);f=document.createElement('div');f.className='mergef';
  const when=x=>x.alive?'в сети':(x.last?'видели '+x.last.split('-').reverse().join('.'):'');
  f.innerHTML=(d.candidates.length?`<p class="muted">Это одно устройство с «${esc(d.title)}»? Отметь — станет одной плиткой с общей историей.</p>`
    +d.candidates.map(x=>`<label class="mc"><input type="checkbox" value="${esc(x.mac)}"><b>${esc(x.title)}</b>`
    +`<span class="mono muted">${esc(x.mac)}</span><span class="muted">${esc(x.why)}${when(x)?' · '+esc(when(x)):''}</span></label>`).join('')
    +`<div class="lv"><button class="sbtn save" data-do>${ico('link')}склеить выбранные</button><button class="sbtn" data-x>${ico('x')}</button></div>`:'')
   +(d.merged.length?`<p class="muted">Уже склеено:</p>`+d.merged.map(m=>`<div class="mc"><span class="mono">${esc(m)}</span>`
    +`<button class="sbtn" data-un="${esc(m)}">${ico('undo')}отделить</button></div>`).join(''):'');
  acts.after(f);
  const go=$('[data-do]',f);if(go)go.addEventListener('click',async()=>{const macs=$$('input:checked',f).map(i=>i.value);
   if(!macs.length){toast('Отметь, что склеить');return;}
   try{await api('/api/merge',{key:d.key,macs},f);back(b.dataset.id);}catch(e){}});
  $$('[data-un]',f).forEach(u=>u.addEventListener('click',async()=>{
   try{await api('/api/unmerge',{key:d.key,mac:u.dataset.un},f);back(b.dataset.id);}catch(e){}}));
  const x=$('[data-x]',f);if(x)x.addEventListener('click',()=>f.remove());}));

 // стоп-кадр камеры по ONVIF: кадр только в памяти страницы; пароль — в диспетчер учётных данных Windows
 async function snapCall(what,body){let r;
  try{r=await fetch('/api/camera/'+what,{method:'POST',headers:{'Content-Type':'application/json','X-LanMap-Token':L.token},
   body:JSON.stringify(body)});}catch(e){throw new Error('Сервер LanMap не отвечает: окно serve закрыто?');}
  const j=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(new Error(j.error||('ошибка '+r.status)),{need:!!j.need_login});return j;}
 $$('[data-snap]').forEach(b=>b.addEventListener('click',ev=>{ev.stopPropagation();
  const acts=b.closest('.acts');let f=acts.parentNode.querySelector('.snapf');
  if(f){f.remove();return;}
  const key=b.dataset.snap;f=document.createElement('div');f.className='snapf';acts.after(f);
  const msg=(t,err)=>`<p class="msg${err?' err':' muted'}">${esc(t)}</p>`;
  const show=j=>{f.innerHTML=`<img alt="стоп-кадр камеры" src="data:image/jpeg;base64,${j.image}">`
    +`<div class="lv"><button class="sbtn" data-again>${ico('refresh')}ещё кадр</button>`
    +`<button class="sbtn" data-forget>${ico('x')}забыть пароль</button></div>`;
   $('[data-again]',f).addEventListener('click',take);
   $('[data-forget]',f).addEventListener('click',async()=>{if(!confirm('Забыть пароль этой камеры?'))return;
    try{await snapCall('forget',{key});f.remove();toast('Пароль камеры удалён');}catch(e){toast(e.message);}});};
  const login=text=>{f.innerHTML=`<form class="lv" autocomplete="on"><input name="user" autocomplete="username" placeholder="логин камеры" maxlength="200" required>`
    +`<input name="password" type="password" autocomplete="current-password" placeholder="пароль" maxlength="500" required>`
    +`<button class="sbtn save" type="submit">${ico('camera')}<span>Кадр</span></button></form>`
    +msg(text||'Пароль хранится в диспетчере учётных данных Windows. Лучше отдельный пользователь камеры только для просмотра.',!!text)
    +`<button class="act" type="button" data-advice-kind="camera">${ico('bot')}Помощь ИИ со входом</button>`;
   const form=$('form',f);form.user.focus();
   form.addEventListener('submit',async e=>{e.preventDefault();const btn=$('button',form),pw=form.password;btn.classList.add('busy');
    try{const j=await snapCall('login',{key,user:form.user.value.trim(),password:pw.value});pw.value='';show(j);}
    catch(err){pw.value='';btn.classList.remove('busy');$('.msg',f).outerHTML=msg(err.message,true);pw.focus();}});};
  async function take(){const img=$('img',f);if(img)img.style.opacity=.5;else f.innerHTML=msg('беру кадр…');
   try{show(await snapCall('snapshot',{key}));}
   catch(e){if(e.need)login(/не сохранён/.test(e.message)?'':e.message);else f.innerHTML=msg(e.message,true);}}
  take();}));

 // запуск программ из карточки (lanmap/launch.py): уходят только ключ устройства и имя действия, команду строит сервер
 async function launchCall(body){let r;
  try{r=await fetch('/api/launch',{method:'POST',headers:{'Content-Type':'application/json','X-LanMap-Token':L.token},
   body:JSON.stringify(body)});}catch(e){throw new Error('Сервер LanMap не отвечает: окно serve закрыто?');}
  const j=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(new Error(j.error||('ошибка '+r.status)),{url:j.url,ack:!!j.need_ack});
  return j;}
 $$('[data-launch]').forEach(b=>b.addEventListener('click',async ev=>{ev.stopPropagation();
  const d=JSON.parse(b.dataset.launch);b.classList.add('busy');
  try{let j;
   try{j=await launchCall(d);}
   catch(e){if(!e.ack)throw e;  // Telnet: сначала предупреждение, запуск — только после согласия
    if(!confirm(e.message+'\n\nВсё равно открыть Telnet?'))return;
    j=await launchCall({...d,ack:true});}
   toast(j.message);}
  catch(e){if(e.url){try{await navigator.clipboard.writeText(e.url)}catch(_){}}toast(e.message);}
  finally{b.classList.remove('busy');}}));

 // новый срез: запуск и ход
 const sb=$('#scan'),ss=$('#scanst');let scanning=false;
 async function poll(){let j;
  try{const r=await fetch('/api/scan',{headers:{'X-LanMap-Token':L.token}});j=await r.json();}
  catch(e){ss.hidden=false;ss.className='scanst crit';ss.textContent='сервер не отвечает';sb.classList.remove('busy');return;}
  if(j.running){scanning=true;sb.classList.add('busy');ss.hidden=false;ss.className='scanst';
   ss.textContent=j.stages.length?j.stages[j.stages.length-1]:'начинаю…';ss.title=ss.textContent;setTimeout(poll,1500);return;}
  sb.classList.remove('busy');
  if(j.error){ss.hidden=false;ss.className='scanst crit';ss.textContent='срез не удался: '+j.error;ss.title=j.error;}
  else if(scanning&&j.snapshot){try{sessionStorage.removeItem('lanmap.back')}catch(e){}scrollTo(0,0);location.reload();}}
 if(sb)sb.addEventListener('click',async()=>{try{await api('/api/scan',{},sb);}catch(e){}scanning=true;poll();});
 poll();

 // «Найти устройство»: живой список — выключил устройство, и видно, какая плитка погасла
 const fb=$('#find');let fbox=null,ftimer=null,fdata=null;const RECENT=180;
 const FKIND={gone:['x','погасло'],back:['check','появилось'],new:['plus','новое']};
 const fmt=t=>new Date(t*1000).toLocaleTimeString('ru-RU');
 function tileOf(key){return document.getElementById('d-'+key);}
 function fTitle(d){const t=tileOf(d.key);const b=t&&t.querySelector('.tmain b');return b?b.textContent:d.title;}
 function fIcon(d){const t=tileOf(d.key);const i=t&&t.querySelector('.ticon');
  if(i){const c=i.cloneNode(true);const dot=c.querySelector('.dot');if(dot)dot.remove();return c.outerHTML;}
  return `<span class="ticon">${ico('question')}</span>`;}
 function fOpen(){if(!fbox){fbox=document.createElement('div');fbox.className='finder';fbox.id='finder';
   fbox.innerHTML=`<div class="fin"><div class="fhead"><h2>${ico('search')}Найти устройство</h2>
    <span class="fpulse off"><i></i><span>запускаю…</span></span><span class="spacer"></span>
    <button class="iconbtn" data-close title="Закрыть">${ico('x')}</button></div>
    <div class="fhint">${ico('power')}<span>Выключи устройство или Wi-Fi на телефоне — его плитка <b>погаснет</b> и всплывёт наверх.
     Включи обратно — <b>загорится</b>. Так видно, какое оно, и его можно сразу подписать или ${ico('question')} помочь опознать.</span></div>
    <div class="fnote" hidden>${ico('info')}<span></span></div>
    <div class="fsign" hidden></div><div class="fevents"></div><div class="fgrid"></div></div>`;
   document.body.appendChild(fbox);$('[data-close]',fbox).addEventListener('click',fClose);
   document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!fbox.hidden&&$('.fsign',fbox).hidden
    &&!document.querySelector('dialog[open]'))fClose();});}
  fbox.hidden=false;document.body.style.overflow='hidden';try{sessionStorage.setItem('lanmap.finder','1')}catch(e){}
  api('/api/watch',{}).then(()=>fPoll()).catch(()=>{});}
 function fClose(){fbox.hidden=true;document.body.style.overflow='';clearTimeout(ftimer);
  try{sessionStorage.removeItem('lanmap.finder')}catch(e){}
  fetch('/api/watch',{method:'POST',headers:{'Content-Type':'application/json','X-LanMap-Token':L.token},body:'{"stop":true}'});}
 async function fPoll(){clearTimeout(ftimer);if(!fbox||fbox.hidden)return;
  try{const r=await fetch('/api/watch',{headers:{'X-LanMap-Token':L.token}});fdata=await r.json();fRender();}
  catch(e){const p=$('.fpulse',fbox);p.className='fpulse off';$('span',p).textContent='сервер не отвечает';}
  if(fdata&&fdata.status==='stopped'&&!fdata.error){api('/api/watch',{}).catch(()=>{});}
  ftimer=setTimeout(fPoll,1000);}
 function fRender(){const d=fdata,p=$('.fpulse',fbox);
  const on=d.status==='running';p.className='fpulse'+(on?'':' off');
  $('span',p).textContent=d.error?('ошибка: '+d.error):on?`опрос каждые ${d.interval} с`:'запускаю…';
  const note=$('.fnote',fbox);note.hidden=!d.router;if(d.router)$('span',note).textContent=
   d.router.startsWith('роутер не ответил')?d.router:`Без роутера (${d.router}): спящий телефон может казаться выключенным.`;
  if(!d.devices)return;
  const now=d.now,devs=d.devices.map((x,i)=>({...x,i,recent:x.changed_at&&now-x.changed_at<RECENT}));
  devs.sort((a,b)=>(b.recent?b.changed_at:0)-(a.recent?a.changed_at:0)||(a.fixed-b.fixed)||(b.alive-a.alive)||(a.i-b.i));
  $('.fevents',fbox).innerHTML=(d.events||[]).slice(0,8).map(e=>{const [i,t]=FKIND[e.kind];
   return `<span class="fev ${e.kind}">${ico(i)}<time>${fmt(e.t)}</time>${t}: <b>${esc(fTitle(e))}</b></span>`;}).join('')
   ||`<span class="fev"><time>${fmt(now)}</time>пока без изменений</span>`;
  $('.fgrid',fbox).innerHTML=devs.map(x=>{const cls=['ft',x.alive?'':'off',x.recent?x.change:'',x.fixed?'fixed':''].join(' ');
   const ips=Object.entries(x.ips).map(([ip,a])=>`<span><i class="${a?'':'off'}"></i>${esc(ip)}</span>`).join('');
   const badge=x.recent?`<span class="fbadge">${ico(FKIND[x.change][0])}${FKIND[x.change][1]}</span>`:'';
   const sign=x.mac&&(x.recent||x.new)?`<button class="act sign" data-fsign="${esc(x.key)}" title="Подписать">${ico('pencil')}</button>`:'';
   const help=(x.recent||x.new)&&fShare(x)?`<button class="act" data-fshare="${esc(x.key)}" title="Помочь опознать: обезличенный рассказ для заявки на GitHub">${ico('question')}</button>`:'';
   return `<div class="${cls}">${fIcon(x)}<div class="fmain"><b>${esc(fTitle(x))}</b><div class="fips">${ips}</div></div>${badge}${help}${sign}</div>`;}).join('');
  $$('[data-fsign]',fbox).forEach(b=>b.addEventListener('click',()=>fSign(devs.find(x=>x.key===b.dataset.fsign))));
  $$('[data-fshare]',fbox).forEach(b=>b.addEventListener('click',()=>{const x=devs.find(v=>v.key===b.dataset.fshare);
   shareOpen(fShare(x),fTitle(x));}));}
 // данные «Помочь опознать»: у устройства из среза — из его плитки, у нового — что собрал сервер (OUI и роутер)
 function fShare(x){const t=tileOf(x.key);const b=t&&t.querySelector('[data-share]');return b?JSON.parse(b.dataset.share):x.share||null;}
 function fSign(x){const box=$('.fsign',fbox);const t=tileOf(x.key);const pre=t&&t.querySelector('[data-sign]');
  const d=pre?JSON.parse(pre.dataset.sign):{key:x.key,name:'',place:'',owner:''};
  box.innerHTML=`<b>${ico('pencil')} ${esc(fTitle(x))}</b><div class="lv signf">
   <input name="name" maxlength="120" placeholder="название: камера над калиткой" value="${esc(d.name)}">
   <input name="place" maxlength="120" placeholder="где стоит" value="${esc(d.place)}">
   <input name="owner" maxlength="120" placeholder="чьё" value="${esc(d.owner)}">
   <button class="sbtn save">${ico('check')}сохранить</button><button class="sbtn" data-x>${ico('x')}</button></div>`;
  box.hidden=false;const first=$('input',box);first.focus();first.select();
  const save=async()=>{const fields={};$$('input',box).forEach(i=>fields[i.name]=i.value.trim());
   if(!fields.name){toast('Нужно название');first.focus();return;}
   try{await api('/api/sign',{key:x.key,fields},box);back(null);}catch(e){}};
  $('.save',box).addEventListener('click',save);$('[data-x]',box).addEventListener('click',()=>{box.hidden=true;});
  box.onkeydown=e=>{if(e.key==='Enter')save();if(e.key==='Escape'){box.hidden=true;e.stopPropagation();}};}
 if(fb)fb.addEventListener('click',fOpen);
 try{if(sessionStorage.getItem('lanmap.finder'))fOpen();}catch(e){}

 // настройка: шестерёнка в шапке и кнопки в плашках «нет базы IEEE», «роутер недоступен»
 const sg=$('#setup');if(sg&&window.lanmapSetup)sg.addEventListener('click',()=>window.lanmapSetup.open());
 $$('[data-setup]').forEach(b=>b.addEventListener('click',e=>{e.preventDefault();window.lanmapSetup&&window.lanmapSetup.open();}));

 // выключить: сервер останавливается, вкладка закрывается (если браузер разрешит — иначе подсказка)
 const qb=$('#quit');
 if(qb)qb.addEventListener('click',async()=>{if(!confirm('Выключить LanMap?'))return;
  try{await api('/api/shutdown',{},qb);}catch(e){return;}
  clearTimeout(ftimer);fbox=null;try{sessionStorage.removeItem('lanmap.finder')}catch(e){}
  const bye=document.createElement('div');bye.className='bye';
  bye.innerHTML=`<div>${ico('power')}<b>LanMap выключен</b><span class="muted">Эту вкладку можно закрыть. Запустить снова — LanMap.bat</span></div>`;
  document.body.appendChild(bye);setTimeout(()=>window.close(),300);});

 // VPN (V5): «Проверить сейчас» — один проход движка в фоне (/api/vpn/check), раздел приходит готовым HTML
 // (ops.vpn_check → report_vpn.body), поэтому кнопки внутри #vpn — через делегирование. «Настроить» и «Добавить
 // вручную» — окно → data/vpn.json → отчёт пересобран → перезагрузка, затем сразу проверка
 const vbox=$('#vpn');
 if(vbox){
  const vst=(t,bad)=>{const s=$('#vpnst');if(s){s.className='scanst'+(bad?' crit':'');s.textContent=t||'';s.title=t||'';}};
  let vHtml='',vChecking=false;
  const vBusy=on=>{vChecking=on;$$('[data-vpncheck]',vbox).forEach(b=>{b.classList.toggle('busy',on);b.disabled=on;});};
  // раскрытые списки (клиенты сервера, «выключенные») переживают обновление раздела
  function vApply(r){if(!r||!r.html||r.html===vHtml)return;vHtml=r.html;
   const open=$$('details[open]',vbox).map(d=>{const a=d.closest('article');return (a?a.id:'')+'|'+d.className;});
   const focus=document.activeElement&&vbox.contains(document.activeElement)?document.activeElement.dataset.vpncheck:null;
   vbox.innerHTML=r.html;
   $$('details',vbox).forEach(d=>{const a=d.closest('article');if(open.includes((a?a.id:'')+'|'+d.className))d.open=true;});
   if(focus!=null){const b=$(`[data-vpncheck="${CSS.escape(focus)}"]`,vbox);if(b)b.focus();}
   const k=$('[data-kpi="vpn"]');if(k&&r.kpi){k.className='kpi '+r.kpi[0];k.innerHTML=r.kpi[1];}
   const n=$('.nav[data-go="vpn"]');if(n){const o=$('em.nb',n);if(o)o.outerHTML='';if(r.badge)n.insertAdjacentHTML('beforeend',r.badge);}}
  async function vTick(){let j;
   try{j=await (await fetch('/api/vpn/check',{headers:{'X-LanMap-Token':L.token}})).json();}
   catch(e){vBusy(false);vst('Сервер LanMap не отвечает',true);return;}
   if(j.running){setTimeout(vTick,1000);return;}
   vBusy(false);if(j.error){vst(j.error,true);return;}vApply(j.result);}
  async function vCheck(){vBusy(true);vst('проверяю туннели…');let r,j={};
   try{r=await fetch('/api/vpn/check',{method:'POST',headers:{'Content-Type':'application/json','X-LanMap-Token':L.token},body:'{}'});
    j=await r.json().catch(()=>({}));}
   catch(e){vBusy(false);vst('Сервер LanMap не отвечает',true);return;}
   // 409 «уже идёт» — просто ждём ту проверку
   if(!r.ok&&!(r.status===409&&j.running)){vBusy(false);vst(j.error||('ошибка '+r.status),true);return;}
   setTimeout(vTick,1000);}
  // проверка, сделанная раньше в этом окне сервера, новее среза — показать её
  (async()=>{let again=null;try{again=sessionStorage.getItem('lanmap.vpncheck');sessionStorage.setItem('lanmap.vpncheck','');}catch(e){}
   if(again){go('vpn');vCheck();return;}
   try{const j=await (await fetch('/api/vpn/check',{headers:{'X-LanMap-Token':L.token}})).json();
    if(j.running){vBusy(true);vst('проверяю туннели…');setTimeout(vTick,1000);}
    else if(j.result&&!j.error)vApply(j.result);}catch(e){}})();
  // присмотр включён (трей): состояние из его памяти раз в 5 с, сеть при этом не опрашивается
  async function vLive(){if(document.hidden||vChecking)return;let j;
   try{j=await (await fetch('/api/vpn/state',{headers:{'X-LanMap-Token':L.token}})).json();}catch(e){return;}
   if(j.running&&j.html&&!vChecking)vApply(j);}
  vLive();setInterval(vLive,5000);

  let vdlg=null;
  const NEW={id:'',name:'',label:'',default:'',target:'',port:'',server:'',server_port:'',sensitivity:'normal',
   watch:true,must_be_up:false,notify:true,manual:true,cands:[]};
  function vDialog(src){const add=!src,d=src||NEW;
   if(!vdlg){vdlg=document.createElement('dialog');vdlg.className='setupdlg';vdlg.setAttribute('aria-labelledby','vt-h');
    document.body.appendChild(vdlg);lmBackdrop(vdlg);}
   const opt=(v,t)=>`<option value="${v}"${d.sensitivity===v?' selected':''}>${t}</option>`;
   const tg=(n,t,sub,on)=>`<label class="tg"><input type="checkbox" name="${n}"${on?' checked':''}><span>${t}<small>${sub}</small></span></label>`;
   const inp=(n,v,ph,max,num)=>`<input type="text" name="${n}" maxlength="${max}" value="${esc(v)}" placeholder="${esc(ph)}"${num?' inputmode="numeric"':''} autocomplete="off">`;
   const cands=(d.cands||[]).map(c=>`<button type="button" class="act" data-cand="${esc(c.host)}" title="${esc(c.why)}">${esc(c.host)}</button>`).join('');
   vdlg.innerHTML=`<div class="dh"><h2 id="vt-h">${ico(add?'plus':'gear')}${add?'Добавить туннель вручную':'Настроить: '+esc(d.name)}</h2>
    <button class="iconbtn" type="button" data-close aria-label="Закрыть">${ico('x')}</button></div>
    <form class="setup vtf" novalidate>
     ${add?'<p class="muted">Для роутера без модуля LanMap: LanMap будет проверять цель за VPN и, если задан, сам сервер.</p>':''}
     <label class="f">Своё имя${inp('label',d.label,d.default||'например, Офис',60)}</label>
     <div class="row"><label class="f">Цель за VPN — адрес, который отвечает только через туннель${inp('target',d.target,'например, 192.0.2.10 или intranet.example',253)}</label>
      <label class="f">Порт${inp('port',d.port,'ping',5,1)}</label></div>
     ${cands?`<div class="cands">Подсказка: ${cands}<span>— сама LanMap её не включает</span></div>`:''}
     ${d.manual?`<div class="row"><label class="f">Сервер VPN — по желанию: отвечает ли он${inp('server',d.server,'адрес или имя сервера',253)}</label>
      <label class="f">Порт${inp('server_port',d.server_port,'ping',5,1)}</label></div>`:''}
     <label class="f">Чувствительность<select name="sensitivity">${opt('fast','Быстро — тревога после 2 неудач подряд')}${opt('normal','Обычно — после 3')}${opt('patient','Терпеливо — после 5')}</select></label>
     ${tg('watch','Следить','выключи для чужих и тестовых адаптеров',d.watch)}
     ${tg('must_be_up','Должен работать всегда','выключение тоже считается падением',d.must_be_up)}
     ${tg('notify','Уведомлять','«упал / поднялся» в трее Windows — когда включён присмотр',d.notify)}
     <div class="err" role="alert"></div>
     <div class="lv">${d.manual&&!add?`<button type="button" class="sbtn" data-del>${ico('x')}<span>Удалить туннель</span></button>`:''}
      <span class="spacer"></span><button type="button" class="sbtn" data-close>Отмена</button>
      <button type="submit" class="sbtn save">${ico('check')}<span>Сохранить</span></button></div>
    </form>`;
   const f=$('form',vdlg),err=$('.err',vdlg),v=n=>{const x=f.elements[n];return x?x.value.trim():'';};
   $$('[data-close]',vdlg).forEach(b=>b.addEventListener('click',()=>vdlg.close()));
   $$('[data-cand]',vdlg).forEach(b=>b.addEventListener('click',()=>{f.elements.target.value=b.dataset.cand;f.elements.target.focus();}));
   const done=()=>{try{sessionStorage.setItem('lanmap.vpncheck','1')}catch(e){}vdlg.close();
    try{history.replaceState(null,'','#vpn')}catch(e){}location.reload();};
   const del=$('[data-del]',vdlg);
   if(del)del.addEventListener('click',async()=>{if(!confirm('Убрать ручной туннель «'+d.name+'» из списка LanMap?'))return;
    try{await api('/api/vpn/remove',{id:d.id},del);done();}catch(e){err.textContent=e.message;}});
   f.addEventListener('submit',async ev=>{ev.preventDefault();err.textContent='';
    const fields={label:v('label'),target:{host:v('target'),port:v('port')},sensitivity:v('sensitivity'),
     watch:f.elements.watch.checked,must_be_up:f.elements.must_be_up.checked,notify:f.elements.notify.checked};
    if(d.manual)fields.server={host:v('server'),port:v('server_port')};
    if(d.manual&&!fields.target.host){err.textContent='Нужна цель за VPN: по ней LanMap и судит';f.elements.target.focus();return;}
    try{await api(add?'/api/vpn/add':'/api/vpn/settings',add?{fields}:{id:d.id,fields},$('.save',vdlg));done();}
    catch(e){err.textContent=e.message;}});
   vdlg.showModal();f.elements.label.focus();}
  document.addEventListener('click',e=>{const b=e.target.closest&&e.target.closest('[data-vpncheck],[data-vpncfg],[data-vpnadd]');
   if(!b)return;
   if(b.dataset.vpncheck!==undefined){if(!b.disabled)vCheck();}
   else if(b.dataset.vpncfg)vDialog(JSON.parse(b.dataset.vpncfg));
   else vDialog(null);});
 }

 // вернуть прокрутку и раскрыть то, с чем работали
 let bk=null;try{bk=JSON.parse(sessionStorage.getItem('lanmap.back')||'null');sessionStorage.removeItem('lanmap.back');}catch(e){}
 if(bk){if(bk.id){const el=$$('[data-id]').find(x=>x.dataset.id===bk.id);
   for(let p=el;p;p=p.parentElement){if(p.tagName==='DETAILS')p.open=true;if(p.classList&&p.classList.contains('tile'))openTile(p,true);}}
  scrollTo(0,bk.y||0);}
}
})();
"""


# Настройка (только в веб-интерфейсе): база производителей, вход в роутер, паспорт роутера для заявки.
# Общая для пустой первой страницы (встроена в неё) и отчёта (окно по шестерёнке). Без сервера не запускается.
TRAY_JS = r"""
(() => {
 const button = document.getElementById('tray');
 const status = document.getElementById('tray-status');
 button.addEventListener('click', async () => {
  button.disabled = true;
  status.textContent = '';
  try {
   const response = await fetch('/api/tray', {method:'POST', body:'{}',
    headers:{'Content-Type':'application/json','X-LanMap-Token':window.LANMAP.token}});
   if (!response.ok) throw new Error((await response.json()).error);
  } catch (error) {
   status.textContent = error.message || 'Не удалось свернуть LanMap в трей';
   button.disabled = false;
   return;
  }
  status.textContent = 'LanMap работает в трее. Эту вкладку можно закрыть.';
  const nav = document.getElementById('sidenav');
  if (!document.getElementById('tray-journal')) {
   const journal = document.createElement('a');
   journal.id = 'tray-journal';
   journal.href = '/monitor';
   journal.className = 'nav';
   journal.title = 'Журнал присмотра';
   journal.setAttribute('aria-label', 'Журнал присмотра');
   journal.innerHTML = '<svg class="i" aria-hidden="true"><use href="#i-journal"/></svg><span>Журнал присмотра</span>';
   if (nav) nav.appendChild(journal); else button.after(journal);
  }
  window.close();
 });
})();
"""

ASK_JS = r"""
// Обезличенные промты: весь отчёт или одно решение. Работает и в файле отчёта.
(function(){
const prompts=JSON.parse(document.getElementById('aiadvice').textContent);
const ico=n=>`<svg class="i s" aria-hidden="true"><use href="#i-${n}"/></svg>`;
let dlg=null;
document.addEventListener('click',e=>{
 const button=e.target.closest('#askai, [data-advice], [data-advice-kind]');if(!button)return;
 const full=button.id==='askai';
 const request=JSON.parse(button.dataset.advice||'null') ?? prompts[button.dataset.adviceKind];
 const data=full?JSON.parse(button.dataset.askai):
  {text:prompts.intro+'\n\n'+request.task+'\n\n=== КОНТЕКСТ LANMAP ===\n'
        +request.context.replace(/={3,}/g,'==')+'\n=== КОНЕЦ КОНТЕКСТА ===\n'};
 if(!dlg){dlg=document.createElement('dialog');dlg.className='setupdlg';
  dlg.setAttribute('aria-labelledby','ask-heading');document.body.appendChild(dlg);
  lmBackdrop(dlg);}
 dlg.innerHTML=`<div class="dh"><h2 id="ask-heading">${ico('bot')}${full?'Спросить ИИ':'Разобрать с ИИ'}</h2>
  <button class="iconbtn" data-close aria-label="Закрыть">${ico('x')}</button></div>
 <div class="setup"><section class="sx">
  <p><b>Скопируй промт и вставь его в чат или агент ИИ.</b> Проверь текст перед отправкой.</p>
  ${data.raw?`<label class="shname"><input type="checkbox" data-raw> Добавить сырые строки
   <span class="muted">— описания UPnP-пробросов от программ на устройствах: бывает имя компьютера или человека</span></label>`:''}
  <textarea readonly aria-label="Промт для ИИ"></textarea>
  <div class="lv"><button class="sbtn save" data-copy-prompt>${ico('copy')}<span>Копировать промт</span></button>
   <span class="muted" role="status"></span></div></section></div>`;
 const ta=dlg.querySelector('textarea'),raw=dlg.querySelector('[data-raw]'),status=dlg.querySelector('[role="status"]');
 const update=()=>{ta.value=data.text+(raw?.checked?'\n'+data.raw:'');status.textContent='';};
 update();raw?.addEventListener('change',update);
 dlg.querySelector('[data-close]').addEventListener('click',()=>dlg.close());
 dlg.querySelector('[data-copy-prompt]').addEventListener('click',async()=>{
  try{await navigator.clipboard.writeText(ta.value);}catch(err){
   ta.select();
   try{if(!document.execCommand('copy'))throw new Error();}catch(e){
    status.textContent='Текст выделен, нажми Ctrl+C';return;}}
  status.textContent='Промт скопирован';});
 dlg.showModal();
});
})();
"""


SETUP_JS = r"""
window.lanmapSetup=(function(){
const L=window.LANMAP;if(!L)return null;
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
const ico=n=>`<svg class="i s" aria-hidden="true"><use href="#i-${n}"/></svg>`;
const esc=t=>String(t??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ISSUE='https://github.com/padrefalcon2011-code/lanMap/issues/new/choose';
async function call(path,body){const o={headers:{'X-LanMap-Token':L.token}};
 if(body!==undefined){o.method='POST';o.headers['Content-Type']='application/json';o.body=JSON.stringify(body);}
 let r;try{r=await fetch(path,o);}catch(e){throw new Error('Сервер LanMap не отвечает: окно LanMap закрыто?');}
 const j=await r.json().catch(()=>({}));if(!r.ok&&!j.running)throw new Error(j.error||('ошибка '+r.status));return j;}
let dirty=false,dlg=null;

function mount(box,numbered){
 const n=i=>numbered?`<span class="sxn">${i}</span>`:'';
 box.classList.add('setup');
 box.innerHTML=`
 <section class="sx" id="st-oui"><div class="sxhead">${n(1)}<span class="sxico">${ico('barcode')}</span><b>База производителей</b>
   <span class="sxst"></span></div>
  <p>По MAC видно, кто сделал устройство. Скачивается весь публичный реестр IEEE (3–6 МБ): твои MAC никуда не уходят.</p>
  <div class="lv"><button class="sbtn" data-oui>${ico('download')}<span>Скачать</span></button><span class="sxmsg"></span></div></section>
 <section class="sx" id="st-router"><div class="sxhead">${n(2)}<span class="sxico">${ico('key')}</span><b>Роутер</b>
   <span class="sxst">ищу…</span></div><div class="sxbody"></div></section>
 <section class="sx" id="st-probe"><div class="sxhead"><span class="sxico">${ico('router')}</span><b>Паспорт роутера</b>
   <span class="sxst"></span></div>
  <p>Для роутера нет модуля? Собери обезличенный паспорт и отправь заявку: модуль добавят. Без пароля, только чтение.</p>
  <div class="lv"><button class="sbtn" data-probe>${ico('search')}<span>Собрать</span></button></div><div class="probeout"></div></section>
 <section class="sx" id="st-auto"><div class="sxhead"><span class="sxico">${ico('power')}</span><b>Автозапуск</b>
   <span class="sxst">проверяю…</span></div>
  <label class="autosw"><input type="checkbox" data-auto disabled> Запускать вместе с Windows</label>
  <p>После входа в Windows LanMap сам появится в трее и будет присматривать за сетью: без окон и вопросов.</p>
  <p class="sxmsg"></p></section>
 <section class="sx" id="st-sched"><div class="sxhead"><span class="sxico">${ico('refresh')}</span><b>Срез по расписанию</b>
   <span class="sxst"></span></div>
  <div class="lv schl"></div>
  <p>Срез идёт сам и тихо, пока LanMap в трее. Пропущенный (ПК был выключен) — догоняется при следующем запуске. При экономии заряда — откладывается.</p>
  <p class="sxmsg"></p></section>
 <section class="sx" id="st-notify"><div class="sxhead"><span class="sxico">${ico('alert')}</span><b>Уведомления</b>
   <span class="sxst"></span></div>
  <p>Только о важном. Остальное — в журнале присмотра.</p><div class="ntl"></div><p class="sxmsg"></p></section>
 <div class="lv"><button class="act" type="button" data-advice-kind="setup">${ico('bot')}Помощь ИИ с настройкой</button></div>`;
 ouiInit(box);routerInit(box);probeInit(box);autoInit(box);schedInit(box);notifyInit(box);}

// --- база производителей -------------------------------------------------------------------
function ouiShow(box,j){const st=$('#st-oui',box),b=$('[data-oui]',st),msg=$('.sxmsg',st);
 st.className='sx '+(j.available?'ok':'warn');
 $('.sxst',st).textContent=j.available?`есть · ${Number(j.count).toLocaleString('ru-RU')} записей`:'нет';
 $('span',b).textContent=j.running?'скачиваю…':(j.available?'Обновить':'Скачать');b.classList.toggle('busy',!!j.running);
 msg.className='sxmsg '+(j.error?'err':'muted');msg.textContent=j.error||'';}
async function ouiPoll(box,watching){let j;try{j=await call('/api/oui');}catch(e){return;}
 ouiShow(box,j);if(j.running){setTimeout(()=>ouiPoll(box,true),1500);return;}
 if(watching&&!j.error)dirty=true;}
function ouiInit(box){$('[data-oui]',box).addEventListener('click',async()=>{
  try{await call('/api/oui',{});}catch(e){const m=$('#st-oui .sxmsg',box);m.className='sxmsg err';m.textContent=e.message;return;}
  ouiPoll(box,true);});
 ouiPoll(box,false);}

// --- роутер: вход только для чтения, пароль уходит в диспетчер учётных данных Windows -------
function routerShow(box,j,extra){const st=$('#st-router',box),body=$('.sxbody',st);
 if(j.error&&!j.host){st.className='sx warn';$('.sxst',st).textContent='';body.innerHTML=`<p class="err">${esc(j.error)}</p>`;return;}
 if(!j.kind){st.className='sx warn';$('.sxst',st).textContent=`${j.host} · модуля нет`;
  body.innerHTML=`<p>LanMap работает на сканировании, без данных роутера. Помоги добавить модуль: собери паспорт ниже.</p>`;return;}
 const has=!!j.login;st.className='sx '+(has?'ok':'warn');
 $('.sxst',st).textContent=`${j.product||j.kind} · ${j.host}`+(has?` · вход: ${j.login}`:' · вход не настроен');
 body.innerHTML=(has?`<div class="lv"><button class="sbtn" data-relogin>${ico('key')}Войти заново</button>
   <button class="sbtn" data-forget>${ico('x')}Забыть пароль</button></div>`:'')
  +`<div class="sxlogin" ${has?'hidden':''}><form class="lv" autocomplete="on"><input name="user" autocomplete="username" placeholder="логин" maxlength="200" required>
   <input name="password" type="password" autocomplete="current-password" placeholder="пароль" maxlength="500" required>
   <button class="sbtn save" type="submit">${ico('check')}<span>Войти</span></button></form>
  <p>Лучше отдельный пользователь роутера с правами «Веб-конфигуратор» и «Запретить сохранять настройки системы».
   Пароль хранится в диспетчере учётных данных Windows, не в папке LanMap.</p></div><p class="sxmsg"></p>`+(extra||'');
 const form=$('form',body),msg=$('.sxmsg',body);
 $('[data-relogin]',body)?.addEventListener('click',()=>{$('.sxlogin',body).hidden=false;$('input',form).focus();});
 $('[data-forget]',body)?.addEventListener('click',async e=>{if(!confirm('Забыть пароль роутера?'))return;
  try{await call('/api/router/forget',{});routerLoad(box);}catch(err){msg.className='sxmsg err';msg.textContent=err.message;}});
 form.addEventListener('submit',async e=>{e.preventDefault();const btn=$('button',form),pw=form.password;
  btn.classList.add('busy');msg.className='sxmsg muted';msg.textContent='вхожу…';
  try{const r=await call('/api/router/login',{user:form.user.value.trim(),password:pw.value});pw.value='';
   const reads=(r.reads||[]).map(x=>`<span class="${x.ok?'':'no'}" title="${esc(x.path+': '+x.info)}">${ico(x.ok?'check':'x')}${esc(x.name)}</span>`).join('');
   routerShow(box,r,`<p class="muted">Вход проверен. Что роутер даёт прочитать:</p><div class="reads">${reads}</div>
    <p class="muted">Данные роутера появятся в следующем срезе.</p>`);}
  catch(err){pw.value='';msg.className='sxmsg err';msg.textContent=err.message;btn.classList.remove('busy');pw.focus();}});}
async function routerLoad(box){try{routerShow(box,await call('/api/router'));}catch(e){routerShow(box,{error:e.message});}}
function routerInit(box){routerLoad(box);}

// --- паспорт роутера для заявки ------------------------------------------------------------
function probeShow(box,j){const st=$('#st-probe',box),b=$('[data-probe]',st),out=$('.probeout',st);
 b.classList.toggle('busy',!!j.running);$('span',b).textContent=j.running?'собираю… (~10 с)':(j.result?'Собрать заново':'Собрать');
 if(j.error){out.innerHTML=`<p class="err">${esc(j.error)}</p>`;return;}
 if(!j.result){out.innerHTML='';return;}
 st.className='sx ok';
 out.innerHTML=`<textarea readonly>${esc(j.result)}</textarea><div class="lv"><button class="sbtn" data-copy>${ico('copy')}<span>Копировать</span></button>
  <a class="sbtn" href="${ISSUE}" target="_blank" rel="noopener noreferrer">${ico('open')}Открыть заявку на GitHub</a></div>
  <p>IP, MAC и серийные номера вырезаны автоматически. Проверь текст перед отправкой.</p>`;
 $('[data-copy]',out).addEventListener('click',async ev=>{const t=$('textarea',out),l=$('span',ev.currentTarget);
  try{await navigator.clipboard.writeText(t.value);}catch(e){t.select();document.execCommand('copy');}
  l.textContent='✓ скопировано';setTimeout(()=>l.textContent='Копировать',1500);});}
async function probePoll(box){let j;try{j=await call('/api/probe');}catch(e){return;}
 probeShow(box,j);if(j.running)setTimeout(()=>probePoll(box),1500);}
function probeInit(box){$('[data-probe]',box).addEventListener('click',async()=>{
  try{await call('/api/probe',{});}catch(e){$('#st-probe .probeout',box).innerHTML=`<p class="err">${esc(e.message)}</p>`;return;}
  probePoll(box);});
 probePoll(box);}

// --- автозапуск: задача Планировщика при входе в Windows (A1) ---------------------------------
function autoShow(box,j,err){const st=$('#st-auto',box),cb=$('[data-auto]',st),msg=$('.sxmsg',st);
 if(j&&j.state==='unavailable'){st.hidden=true;return;}
 cb.disabled=false;cb.checked=!!j&&j.state==='on';
 st.className='sx '+(j&&j.state==='on'?'ok':(j&&j.state==='moved'?'warn':''));
 $('.sxst',st).textContent=j?j.text:'';
 msg.className='sxmsg '+(err?'err':'muted');msg.textContent=err||'';}
function autoInit(box){const cb=$('#st-auto [data-auto]',box);
 call('/api/autostart').then(j=>autoShow(box,j)).catch(e=>autoShow(box,null,e.message));
 cb.addEventListener('change',async()=>{const want=cb.checked;cb.disabled=true;
  $('#st-auto .sxst',box).textContent=want?'включаю…':'выключаю…';
  try{autoShow(box,await call('/api/autostart',{on:want}));}
  catch(e){let j=null;try{j=await call('/api/autostart');}catch(x){}autoShow(box,j,e.message);}});}

// --- уведомления только о важном (A3): категории и порог обрыва интернета ------------------------------
function notifyShow(box,j,err){const st=$('#st-notify',box),list=$('.ntl',st),msg=$('.sxmsg',st);
 msg.className='sxmsg '+(err?'err':'muted');msg.textContent=err||'';if(!j)return;
 const on=j.categories.filter(c=>c.on).length;$('.sxst',st).textContent=`включено ${on} из ${j.categories.length}`;
 const mins=j.choices.map(m=>`<option value="${m}"${m===j.internet_minutes?' selected':''}>${m} мин</option>`).join('');
 list.innerHTML=j.categories.map(c=>`<label class="autosw"><input type="checkbox" data-ncat="${esc(c.key)}"${c.on?' checked':''}> ${esc(c.label)}`
  +(c.key==='internet'?` дольше <select data-nmin>${mins}</select>`:'')+'</label>').join('');
 const send=async ch=>{list.querySelectorAll('input,select').forEach(x=>x.disabled=true);
  try{notifyShow(box,await call('/api/notify',ch));}catch(e){notifyShow(box,j,e.message);}};
 list.querySelectorAll('[data-ncat]').forEach(cb=>cb.addEventListener('change',()=>send({categories:{[cb.dataset.ncat]:cb.checked}})));
 const sel=$('[data-nmin]',list);if(sel)sel.addEventListener('change',()=>send({internet_minutes:+sel.value}));}
// --- срез по расписанию (A2) ------------------------------------------------------------------------
function schedShow(box,j,err){const st=$('#st-sched',box),row=$('.schl',st),msg=$('.sxmsg',st);
 msg.className='sxmsg '+(err||j&&j.error?'err':'muted');
 msg.textContent=err||(j&&j.error)||(j&&j.mode!=='off'&&!j.watching?'Сейчас LanMap не в трее: срез по расписанию пойдёт, когда включишь присмотр.':'')||(j&&j.last)||'';
 if(!j)return;st.className='sx '+(j.mode==='off'?'':'ok');$('.sxst',st).textContent=j.text;
 const opt=(v,t,on)=>`<option value="${esc(v)}"${on?' selected':''}>${esc(t)}</option>`;
 row.innerHTML=`<select data-smode>${Object.entries(j.modes).map(([k,t])=>opt(k,t,k===j.mode)).join('')}</select>`
  +`<select data-sday${j.mode==='weekly'?'':' hidden'}>${j.weekdays.map((t,i)=>opt(i,t,i===j.weekday)).join('')}</select>`
  +`<input type="time" data-stime value="${esc(j.time)}"${j.mode==='off'?' hidden':''}>`;
 const send=async ch=>{row.querySelectorAll('select,input').forEach(x=>x.disabled=true);
  try{schedShow(box,await call('/api/schedule',ch));}catch(e){schedShow(box,j,e.message);}};
 $('[data-smode]',row).addEventListener('change',e=>send({mode:e.target.value}));
 $('[data-sday]',row).addEventListener('change',e=>send({weekday:+e.target.value}));
 $('[data-stime]',row).addEventListener('change',e=>{if(e.target.value)send({time:e.target.value.slice(0,5)});});}
function schedInit(box){call('/api/schedule').then(j=>schedShow(box,j)).catch(e=>schedShow(box,null,e.message));}

function notifyInit(box){call('/api/notify').then(j=>notifyShow(box,j)).catch(e=>notifyShow(box,null,e.message));}

function open(){if(!dlg){dlg=document.createElement('dialog');dlg.className='setupdlg';
  dlg.innerHTML=`<div class="dh"><h2>${ico('gear')}Настройка</h2><button class="iconbtn" data-close title="Закрыть">${ico('x')}</button></div><div></div>`;
  document.body.appendChild(dlg);$('[data-close]',dlg).addEventListener('click',()=>dlg.close());
  lmBackdrop(dlg);
  dlg.addEventListener('close',()=>{if(dirty){dirty=false;try{sessionStorage.setItem('lanmap.back',JSON.stringify({y:scrollY}))}catch(e){}location.reload();}});}
 mount(dlg.lastElementChild,false);dlg.showModal();}
return {mount,open};
})();
"""


# Открытая вкладка отмечается у сервера долгим запросом /api/here (server.Presence). Второй запуск LanMap
# зовёт её вместо новой вкладки: в заголовке «● LanMap уже здесь», пока на вкладку не посмотрят.
# Таймеры фоновой вкладки браузер замедляет до раза в минуту, ответ на сетевой запрос — нет.
# Долгий запрос держит одна вкладка (Web Locks): у браузера на адрес не больше 6 соединений, и десяток
# открытых вкладок занял бы их все. Закрылась она — замок берёт следующая.
PRESENCE_JS = r"""
(()=>{const T=window.LANMAP&&window.LANMAP.token;if(!T||!window.fetch)return;
 const id=(Math.random().toString(36).slice(2)+Date.now().toString(36)).replace(/[^a-z0-9]/g,'').slice(0,40);
 const H={'X-LanMap-Token':T};let n=null,run=false,blink=null,title=null;
 function calm(){if(blink){clearInterval(blink);blink=null;}if(title!==null){document.title=title;title=null;}}
 function ring(){if(title===null)title=document.title;const mark='● LanMap уже здесь';document.title=mark;
  if(blink)return;let on=true,seen=0;const end=Date.now()+600000;
  blink=setInterval(()=>{if(!document.hidden&&document.hasFocus())seen++;
   if(seen>4||Date.now()>end){calm();return;}on=!on;document.title=on?mark:title;},900);}
 async function loop(){run=true;let fails=0;n=null;
  while(run){let j;
   try{const r=await fetch('/api/here?id='+id+(n===null?'':'&n='+n),{headers:H,cache:'no-store'});
    if(!r.ok)break;j=await r.json();fails=0;}
   catch(e){if(++fails>=3)break;await new Promise(ok=>setTimeout(ok,3000));continue;}
   if(j.attention)ring();n=j.n;}
  run=false;}
 function start(){if(run)return;
  try{if(navigator.locks){navigator.locks.request('lanmap-here-'+location.port,()=>loop());return;}}catch(e){}
  loop();}
 addEventListener('pagehide',()=>{if(!run)return;run=false;try{fetch('/api/bye',{method:'POST',keepalive:true,
  headers:Object.assign({'Content-Type':'application/json'},H),body:JSON.stringify({id})});}catch(e){}});
 addEventListener('pageshow',e=>{if(e.persisted)start();});
 start();})();
"""
