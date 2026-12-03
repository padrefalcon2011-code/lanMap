"""Страница «Инструменты» (T5): сетевые инструменты в два щелчка — плитка, адрес, «Запустить».

Работа — на сервере (`/api/tool`: ввод проверяется сразу, запуск — фоновый `server.ToolRun`, ход — опросом
`GET /api/tool`, «Стоп» — `/api/tool/stop`). Недавние адреса — только в памяти страницы. Результаты на диск
не пишутся (Р6). Значки, группы и подписи — здесь; что делает инструмент — `nettools.TOOLS`.
"""
from __future__ import annotations

import json
from html import escape

from lanmap.nettools import TOOLS
from lanmap.report_assets import ICONS, PREFS_HEAD_JS, PREFS_JS, THEME_CSS, prefs_html

# группа → [(инструмент, значок, короткое имя, подсказка в поле ввода)]
GROUPS = [
    ("Связь", [
        ("ping", "📶", "Ping", "example.com или 192.0.2.1"),
        ("trace", "🧭", "Путь до узла", "example.com"),
        ("port", "🚪", "Открыт ли порт", "example.com"),
        ("mtu", "📦", "Размер пакета (MTU)", "example.com"),
    ]),
    ("Имена и сайты", [
        ("site", "🌐", "Не открывается сайт", "example.com или https://example.com/путь"),
        ("dns", "🔤", "Узнать адрес (DNS)", "example.com"),
        ("mydns", "📇", "Мои DNS и hosts", ""),
    ]),
    ("Этот ПК", [
        ("adapters", "🔌", "Адаптеры", ""),
        ("conns", "🔗", "Кто ходит в сеть", ""),
        ("listen", "👂", "Открытые порты ПК", ""),
        ("proxy", "🔀", "Прокси", ""),
        ("time", "🕒", "Точность часов", "сервер времени — по желанию"),
    ]),
    ("Починить", [
        ("flushdns", "🧹", "Сбросить кэш DNS", ""),
        ("renew", "🔄", "Обновить адрес", "имя адаптера — по желанию"),
        ("fixnet", "🛠", "Как починить сеть", ""),
    ]),
]
UI = {name: {"icon": icon, "title": title, "hint": hint, "group": group}
      for group, items in GROUPS for name, icon, title, hint in items}

# настройки запуска на странице: инструмент → [(ключ, вид, подпись, мин, макс, по умолчанию / варианты)]
FIELDS = {
    "ping": [("count", "number", "пакетов", 1, 600, 10), ("size", "number", "байт", 0, 1472, 32),
             ("df", "check", "не дробить", None, None, None)],
    "trace": [("hops", "number", "шагов", 1, 30, 30), ("names", "check", "имена шагов", None, None, None),
              ("continuous", "check", "непрерывно (потери по шагам)", None, None, None),
              ("seconds", "number", "секунд", 10, 600, 60)],
    "port": [("port", "number", "порт", 1, 65535, 443)],
    "dns": [("type", "select", "запись", None, None, ["A и AAAA", "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA",
                                                       "PTR", "all"])],
    "conns": [("internet", "check", "только в интернет", None, None, None)],
}


def title(name: str) -> str:
    return (UI.get(name) or {}).get("title") or name


def _tiles() -> str:
    out = []
    for group, items in GROUPS:
        tiles = "".join(
            f'<button type="button" class="tl" data-tool="{name}" title="{escape(TOOLS[name][2])}">'
            f'<span class="ti" aria-hidden="true">{icon}</span><span class="tn">{escape(t)}</span></button>'
            for name, icon, t, _hint in items if name in TOOLS)
        out.append(f'<section class="grp"><h2>{escape(group)}</h2><div class="tiles">{tiles}</div></section>')
    return "".join(out)


def render(token: str, tool: str = "", target: str = "", journal: bool = True) -> str:
    tool = tool if tool in TOOLS and tool in UI else ""
    target = target[:300] if isinstance(target, str) else ""
    meta = {name: {**UI[name], "need": TOOLS[name][1], "about": TOOLS[name][2], "fields": FIELDS.get(name, [])}
            for name in TOOLS if name in UI}
    boot = json.dumps({"token": token, "tools": meta, "tool": tool, "target": target}, ensure_ascii=False)
    boot = boot.replace("</", "<\\/")
    return f'''<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Инструменты · LanMap</title><script>{PREFS_HEAD_JS}</script><style>{THEME_CSS}{CSS}</style></head>
<body>{ICONS}<div class="page">
<nav><a href="/">← Отчёт LanMap</a>{'<a href="/monitor">Журнал присмотра</a>' if journal else ''}<span class="spacer"></span>{prefs_html()}</nav>
<h1>Инструменты</h1>
<div id="groups">{_tiles()}</div>
<section id="panel" class="panel" hidden>
 <div class="ph"><span class="pi" id="p-icon" aria-hidden="true"></span><div><h2 id="p-title"></h2>
  <p class="about" id="p-about"></p></div><button type="button" class="x" id="p-close" title="Закрыть" aria-label="Закрыть">✕</button></div>
 <form id="form" autocomplete="off">
  <input id="target" name="target" list="recent" spellcheck="false" aria-label="Адрес">
  <datalist id="recent"></datalist>
  <span id="fields" class="fields"></span>
  <button class="run" id="run" type="submit">▶ Запустить</button>
  <button class="stop" id="stop" type="button" hidden>■ Стоп</button>
 </form>
 <p class="err" id="err" role="alert" hidden></p>
 <div class="confirm" id="confirm" hidden><p id="confirm-text"></p>
  <button type="button" class="run" id="confirm-yes">Выполнить</button> <button type="button" id="confirm-no">Отмена</button></div>
 <div id="progress" class="progress" hidden><span class="spin" aria-hidden="true"></span><span id="pline">Работаю…</span>
  <ol id="plines" class="plines"></ol></div>
 <div id="result" hidden>
  <div class="verdict" id="verdict"><span class="vi" id="v-icon" aria-hidden="true"></span><p id="v-text"></p></div>
  <ul class="steps" id="steps"></ul>
  <div class="hints" id="hints" hidden><h3>Что попробовать</h3><ul id="hint-list"></ul></div>
  <details id="more"><summary>Подробности</summary><pre id="details"></pre></details>
  <div class="acts"><button type="button" id="copy">⧉ Скопировать</button>
   <button type="button" id="ai">🤖 Разобрать с ИИ</button><span id="copied" role="status"></span></div>
 </div>
</section>
<dialog id="ai-dlg"><h2>Разобрать с ИИ</h2>
 <p class="about">Скопируй текст и вставь в чат со своим ИИ. Локальные адреса заменены метками, MAC и ключи убраны.</p>
 <label class="chk"><input type="checkbox" id="ai-names"> показать введённое имя узла или сайта</label>
 <textarea id="ai-text" readonly rows="14"></textarea>
 <div class="acts"><button type="button" class="run" id="ai-copy">⧉ Скопировать</button>
  <button type="button" id="ai-close">Закрыть</button><span id="ai-copied" role="status"></span></div>
</dialog>
</div>
<script>window.LANMAP={boot};{PREFS_JS}{JS}</script></body></html>'''


CSS = r"""
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:1rem/1.5 system-ui,"Segoe UI",sans-serif}
.page{max-width:60rem;margin:1.5rem auto;padding:0 1rem 3rem}
nav{display:flex;align-items:center;gap:1rem;flex-wrap:wrap} nav .spacer{flex:1} a{color:var(--accent)}
h1{margin:.75rem 0 .5rem;line-height:1.15} h2{font-size:1rem;margin:1.1rem 0 .5rem;color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(9.5rem,1fr));gap:.6rem}
.tl{display:flex;flex-direction:column;align-items:center;gap:.35rem;padding:.9rem .5rem;border:1px solid var(--line);
 background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);cursor:pointer;font:inherit;color:var(--fg);
 transition:transform .12s,border-color .12s}
.tl:hover,.tl:focus-visible{border-color:var(--accent);transform:translateY(-2px)}
.tl[aria-pressed=true]{border-color:var(--accent);background:var(--accent-soft)}
.ti{font-size:2rem;line-height:1} .tn{font-weight:600;font-size:.9375rem;text-align:center}
.panel{margin-top:1.25rem;padding:1rem 1.1rem;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);
 box-shadow:var(--shadow-pop)}
.ph{display:flex;gap:.8rem;align-items:flex-start} .ph h2{margin:0;color:var(--fg);font-size:1.25rem} .pi{font-size:2.4rem;line-height:1}
.ph .x{margin-left:auto}
.about{margin:.15rem 0 0;color:var(--muted)}
form{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.9rem 0 .3rem}
input,select,button,textarea{font:inherit;color:inherit}
#target{flex:1 1 16rem;min-width:0;padding:.5rem .7rem;border:1px solid var(--line);border-radius:var(--radius-s);background:var(--bg)}
#target:focus{outline:2px solid var(--accent);outline-offset:1px}
.fields{display:inline-flex;flex-wrap:wrap;gap:.5rem .9rem;align-items:center}
.fields label{display:inline-flex;gap:.35rem;align-items:center;color:var(--muted)}
.fields input[type=number]{width:6.5ch;padding:.25rem .4rem;border:1px solid var(--line);border-radius:8px;background:var(--bg)}
.fields select{padding:.25rem .4rem;border:1px solid var(--line);border-radius:8px;background:var(--bg)}
button{background:var(--card);border:1px solid var(--line);border-radius:var(--radius-s);padding:.45rem .9rem;cursor:pointer}
button:hover{border-color:var(--accent);color:var(--accent)}
button.run{background:var(--accent);border-color:var(--accent);color:var(--on-fill);font-weight:700}
button.run:hover{color:var(--on-fill);filter:brightness(1.08)}
button.stop{border-color:var(--crit);color:var(--crit);font-weight:700}
.err{color:var(--crit);font-weight:600;margin:.4rem 0}
.confirm{border:1px solid var(--warn);background:var(--warn-soft);border-radius:var(--radius-s);padding:.6rem .8rem;margin:.6rem 0}
.confirm p{margin:0 0 .5rem}
.progress{margin:.8rem 0;color:var(--muted)} .progress #pline{font-weight:600;color:var(--fg)}
.spin{display:inline-block;width:1rem;height:1rem;margin-right:.5rem;vertical-align:-.15rem;border:2px solid var(--line);
 border-top-color:var(--accent);border-radius:50%;animation:sp 0.8s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
.plines{margin:.4rem 0 0;padding-left:1.2rem;font-size:.875rem;max-height:9rem;overflow:auto}
.verdict{display:flex;gap:.8rem;align-items:center;margin:.9rem 0 .4rem;padding:.8rem 1rem;border-radius:var(--radius);
 border:2px solid var(--line);background:var(--card)}
.verdict p{margin:0;font-size:1.2rem;font-weight:650;line-height:1.3}
.vi{flex:none;width:2.6rem;height:2.6rem;border-radius:50%;display:grid;place-items:center;font-size:1.5rem;font-weight:800;
 color:var(--on-fill)}
.verdict.ok{border-color:var(--good);background:var(--good-soft)} .verdict.ok .vi{background:var(--good)}
.verdict.warn{border-color:var(--warn);background:var(--warn-soft)} .verdict.warn .vi{background:var(--card);color:var(--warn-text);border:2px solid var(--warn)}
.verdict.bad{border-color:var(--crit);background:var(--crit-soft)} .verdict.bad .vi{background:var(--crit)}
.steps{list-style:none;margin:.6rem 0;padding:0;display:grid;gap:.35rem}
.steps li{display:flex;gap:.55rem;align-items:baseline}
.steps b{min-width:7.5rem} .steps li>span:first-child{font-size:1.15rem;font-weight:800;width:1.2rem;text-align:center} .s-ok{color:var(--good)} .s-warn{color:var(--warn-text)} .s-bad{color:var(--crit)}
.hints{border-left:4px solid var(--accent);padding:.2rem .9rem;margin:.6rem 0;background:var(--accent-soft);border-radius:0 var(--radius-s) var(--radius-s) 0}
.hints h3{margin:.3rem 0;font-size:1rem} .hints ul{margin:.2rem 0 .5rem;padding-left:1.2rem}
details{margin:.6rem 0} summary{cursor:pointer;color:var(--accent);font-weight:600}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--chip);border-radius:var(--radius-s);padding:.7rem .8rem;
 font:.8125rem/1.45 ui-monospace,Consolas,monospace;max-height:28rem;overflow:auto}
.acts{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin-top:.6rem}
#copied,#ai-copied{color:var(--good);font-weight:600}
dialog{border:1px solid var(--line);border-radius:var(--radius);background:var(--card);color:var(--fg);max-width:44rem;width:94vw;
 box-shadow:var(--shadow-pop)}
dialog::backdrop{background:rgba(10,15,30,.45)}
dialog textarea{width:100%;margin-top:.6rem;padding:.6rem;border:1px solid var(--line);border-radius:var(--radius-s);
 background:var(--bg);font:.8125rem/1.45 ui-monospace,Consolas,monospace}
.chk{display:inline-flex;gap:.4rem;align-items:center;margin-top:.5rem}
"""

JS = r"""
(function(){
const B=window.LANMAP, T=B.tools, $=id=>document.getElementById(id);
const recent=[]; let tool=null, timer=null, last=null, confirmOpts=null;
async function api(path, body){
  const r=await fetch(path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','X-LanMap-Token':B.token},
    body:body?JSON.stringify(body):undefined});
  let data={}; try{data=await r.json();}catch(e){}
  if(!r.ok&&r.status!==202) throw new Error(data.error||('Ошибка '+r.status));
  return data;
}
function show(el,on){el.hidden=!on;}
function pick(name, target){
  if(!T[name]) return;
  tool=name; const m=T[name];
  document.querySelectorAll('.tl').forEach(b=>b.setAttribute('aria-pressed',b.dataset.tool===name));
  $('p-icon').textContent=m.icon; $('p-title').textContent=m.title; $('p-about').textContent=m.about;
  const t=$('target'); show(t, !!m.need); t.placeholder=m.hint||''; t.required=m.need==='host'||m.need==='url';
  if(target!==undefined) t.value=target;
  const f=$('fields'); f.textContent='';
  for(const [key,kind,label,lo,hi,def] of m.fields){
    const l=document.createElement('label'); let inp;
    if(kind==='check'){inp=document.createElement('input');inp.type='checkbox';l.append(inp,' '+label);}
    else if(kind==='select'){inp=document.createElement('select');
      def.forEach((v,i)=>{const o=document.createElement('option');o.value=i?v:'';o.textContent=v;inp.append(o);});
      l.append(label+' ',inp);}
    else{inp=document.createElement('input');inp.type='number';inp.min=lo;inp.max=hi;inp.value=def;l.append(inp,' '+label);}
    inp.dataset.key=key; inp.dataset.kind=kind; f.append(l);
  }
  show($('panel'),true); show($('err'),false); show($('confirm'),false);
  if(!running()) {show($('result'),false); show($('progress'),false);}
  $('panel').scrollIntoView({block:'nearest',behavior:'smooth'});
  if(m.need) t.focus(); else $('run').focus();
}
function opts(){
  const o={};
  document.querySelectorAll('#fields [data-key]').forEach(i=>{
    if(i.dataset.kind==='check'){ if(i.checked) o[i.dataset.key]=true; }
    else if(i.dataset.kind==='select'){ if(i.value) o[i.dataset.key]=i.value; }
    else if(i.value!==''){ o[i.dataset.key]=Number(i.value); }
  });
  if(tool==='trace' && !o.continuous) delete o.seconds;
  return o;
}
function running(){return !$('stop').hidden;}
function busy(on){show($('stop'),on); $('run').disabled=on; show($('progress'),on);}
async function start(extra){
  show($('err'),false); show($('confirm'),false);
  const target=T[tool].need?$('target').value.trim():null;
  const o=Object.assign(opts(),extra||{});
  try{
    await api('/api/tool',{name:tool,target:target||null,opts:o});
  }catch(e){ $('err').textContent=e.message; show($('err'),true); return; }
  if(target && !recent.includes(target)){ recent.unshift(target); recent.splice(8);
    $('recent').replaceChildren(...recent.map(v=>{const x=document.createElement('option');x.value=v;return x;})); }
  confirmOpts=o; $('plines').textContent=''; $('pline').textContent='Работаю…';
  show($('result'),false); busy(true); poll();
}
async function poll(){
  clearTimeout(timer);
  let s; try{ s=await api('/api/tool'); }catch(e){ timer=setTimeout(poll,1500); return; }
  if(s.lines&&s.lines.length){ $('pline').textContent=s.lines[s.lines.length-1];
    $('plines').replaceChildren(...s.lines.slice(-30).map(v=>{const li=document.createElement('li');li.textContent=v;return li;})); }
  if(s.running){ timer=setTimeout(poll,500); return; }
  busy(false);
  if(s.confirm){ $('confirm-text').textContent=s.confirm+'. Выполнить?'; show($('confirm'),true); return; }
  if(s.error){ $('err').textContent=s.error; show($('err'),true); return; }
  if(s.result) render(s);
}
const ICON={ok:'✓',warn:'!',bad:'✗'};
function render(s){
  last=s; const r=s.result;
  const v=$('verdict'); v.className='verdict '+r.level; $('v-icon').textContent=ICON[r.level]||'?';
  let text=r.verdict; if(r.stopped) text+=r.stopped==='owner'?' (остановлено)':' (вышло время)';
  $('v-text').textContent=text;
  const steps=(r.rows||[]).filter(x=>x&&x.step&&x.level);
  $('steps').replaceChildren(...steps.map(x=>{const li=document.createElement('li');
    const i=document.createElement('span'); i.className='s-'+x.level; i.textContent=ICON[x.level]||'·';
    const b=document.createElement('b'); b.textContent=x.step; const t=document.createElement('span'); t.textContent=x.text;
    li.append(i,b,t); return li;}));
  const hints=(r.summary&&r.summary.hint)||[];
  $('hint-list').replaceChildren(...hints.map(h=>{const li=document.createElement('li');li.textContent=h;return li;}));
  show($('hints'),hints.length>0);
  $('details').textContent=(s.text||[]).join('\n'); $('more').open=!steps.length;
  $('copied').textContent=''; show($('result'),true);
}
async function copy(text, out){
  try{ await navigator.clipboard.writeText(text); out.textContent='Скопировано'; }
  catch(e){ out.textContent='Не вышло — выдели текст и нажми Ctrl+C'; }
}
function aiText(){ const a=last&&last.ai; return a?($('ai-names').checked?a.names:a.plain):''; }
document.querySelectorAll('.tl').forEach(b=>b.addEventListener('click',()=>pick(b.dataset.tool)));
$('p-close').onclick=()=>{ show($('panel'),false); document.querySelectorAll('.tl').forEach(b=>b.setAttribute('aria-pressed',false)); };
$('form').onsubmit=e=>{e.preventDefault(); if(!running()) start();};
$('stop').onclick=()=>api('/api/tool/stop',{}).catch(()=>{});
$('confirm-yes').onclick=()=>{ show($('confirm'),false); start(Object.assign({},confirmOpts,{confirm:true})); };
$('confirm-no').onclick=()=>{ show($('confirm'),false); $('err').textContent='Отменено — ничего не менял'; show($('err'),true); };
$('copy').onclick=()=>last&&copy((last.text||[]).join('\n'),$('copied'));
$('ai').onclick=()=>{ $('ai-text').value=aiText(); $('ai-copied').textContent=''; $('ai-dlg').showModal(); };
$('ai-names').onchange=()=>{ $('ai-text').value=aiText(); };
$('ai-copy').onclick=()=>copy($('ai-text').value,$('ai-copied'));
$('ai-close').onclick=()=>$('ai-dlg').close();
lmBackdrop($('ai-dlg'));
document.addEventListener('keydown',e=>{ if(e.key==='Escape'&&running()&&!$('ai-dlg').open) $('stop').click(); });
if(B.tool) pick(B.tool, B.target);
api('/api/tool').then(s=>{ if(s.running&&s.tool){ pick(s.tool, s.target||''); busy(true); poll(); }
  else if(s.result&&s.tool&&!B.tool){ pick(s.tool, s.target||''); render(s); } }).catch(()=>{});
})();
"""
