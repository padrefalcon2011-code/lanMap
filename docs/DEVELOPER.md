# LanMap для разработчика: карта модулей и контракт среза

Короткая карта, где что лежит и какие файлы друг другу обещают модули. Зачем программа и как она думает — в [концепции](CONCEPT.md). Правила работы и подробности каждой функции — в разделе «Статус» [AGENTS.md](../AGENTS.md); здесь их не повторяем, только показываем дорогу.

## Путь данных

```
scan.run_scan ─► data/snapshots/<время>/raw/*.json + meta.json   (сырые улики, сеть только читается)
                         │
build.build   ─► devices.make_model ─► identify.resolve ─► security / checklist / changes / history
                         │
                         └► devices.json + report.html          (пересобираются сколько угодно, без сети)
```

Сбор и разбор разделены: срез пишется один раз и больше не меняется, а опознание, проверки и отчёт строятся из него заново (`python -m lanmap build`). Поэтому новое правило или проверка видны на старых срезах без сканирования.

## Модули

| Слой | Модуль | Что делает |
|---|---|---|
| Вход | `lanmap/cli.py`, `lanmap/__main__.py` | Командная строка `python -m lanmap <команда>` |
| | `lanmap/tray.py`, `lanmap/tray*.ico`, `tools/make_tray_icons.py` | Значок трея: обычный / `tray-warn.ico` (VPN с перебоями) / `tray-down.ico` (не работает туннель с «уведомлять»), подсказка «VPN: 2 из 3 работают»; цветные значки собирает `make_tray_icons.py` из `tray.ico` |
| | `lanmap/server.py` | Локальный веб-интерфейс (`serve`): токен, проверка `Host`, API для кнопок отчёта; VPN — `/api/vpn/check` (фоновая `Job`: `ops.vpn_check`, результат — готовый HTML раздела), `/api/vpn/settings`, `/api/vpn/add`, `/api/vpn/remove` (запись `data/vpn.json` и пересборка отчёта); `/api/vpn/state` — живое состояние из памяти присмотра (страница спрашивает раз в 5 с, сеть не трогается); при включённом присмотре `/api/vpn/check` запускает его задание вне очереди |
| | `lanmap/tray.py` | Значок Windows, меню и уведомления. Сервер запускает по `POST /api/tray` после нажатия «Свернуть в трей» или сразу в `serve --tray` (`icon_wait` — ждать область уведомлений после входа); пункт меню «Запускать вместе с Windows» — `autostart` |
| | `lanmap/autostart.py` | Автозапуск (A1): задача Планировщика `LanMap` из XML (`task_xml`: вход пользователя + 15 с, `HighestAvailable`, `ExecutionTimeLimit PT0S`, батарея не мешает, `IgnoreNew`, 3 перезапуска через минуту) → `pythonw.exe -m lanmap serve --tray --no-open` из папки программы; `schtasks.exe` из System32 без окна (`CREATE_NO_WINDOW`), вывод — в кодировке OEM; `status()` → on / off / moved («путь изменился»), `set_enabled` — только с правами администратора. `/api/autostart` (GET — состояние, POST `{on}`), `python -m lanmap autostart on|off|status` |
| | `lanmap/instance.py` | Один LanMap на папку данных: мьютекс `Local\LanMap-Serve-<хеш папки>` (`single`), `data/run.json` {pid, port, token, started} с DACL только SYSTEM / администраторы / этот пользователь (`publish`; не удалось закрыть права — файла нет), `find_running` проверяет ключ через `GET /api/ping`; второй `serve` зовёт открытую вкладку (`attention` → `POST /api/attention`, `server.Presence`) и только если её нет — открывает браузер на работающий; выходит. `log_to_file` — `sys.stdout`/`stderr` в `data/logs/lanmap.log` (1 МБ × 3), в режиме трея сервер пишет туда только ошибки запросов (`Server.quiet`), ссылку — без ключа |
| | `lanmap/tools_page.py` | Страница «Инструменты» (T5) `/tools`: плитки по группам `GROUPS` (значок, имя, подсказка ввода), настройки запуска `FIELDS`, предустановка `?tool=&target=` (из плитки устройства — ping, из карточки VPN — trace до цели или сервера, из меню трея); работа — `server.ToolRun` (`POST /api/tool` {name, target, opts}: ввод — `nettools.prepare` сразу, 400; занято — 409; `GET /api/tool` — ход `lines`, итог `result`, строки `text`, промты `ai`; `POST /api/tool/stop`; подтверждение действия — поле `confirm`, страница переспрашивает с `opts.confirm`). Промт «Разобрать с ИИ» — `nettools/aiprompt.py`: локальные адреса → метки Л1…, MAC/UUID/ключи убраны, введённое имя — `<узел>` (показать — галочкой). В файле отчёта — раздел `tools` (`report._tools`, `static-only`): команды для копирования. Пункт «Инструменты» боковой панели вставляет сервер перед `<!-- nav-journal -->` |
| | `lanmap/monitor.py`, `lanmap/monitor_page.py` | Планировщик присмотра (`Monitor.register(Job(имя, интервал, run))`, прогрев после сна и смены сети, `Monitor.feed` — наблюдение → автомат → журнал → уведомление), задание `presence` (опрос устройств, история по подсети и MAC шлюза), журнал `/monitor`, настройки `/api/monitor` |
| | `lanmap/internet.py` | Задание `internet` (0.3), раз в 30 с: объекты `gateway` (ping шлюза, молчит — ARP; ответил якорь — роутер доказан) и `internet` (якоря из `data/watch.json` только через `probe.icmp(ip, "anchor")`, до первого ответа). Роутер отвечает, якоря нет — `fail`; роутер молчит — интернет `unknown`. Быстрые перепроверки по `Step.retry_in` (`retry=True` у сторожа). `internet.attach(monitor)` — в `tray.py`; `current(monitor)` — ответ «есть ли интернет сейчас» для V3; `Monitor.status()["checks"]` — плашки на `/monitor`; `python -m lanmap internet` — один опрос. Журнал обрывов (C1): ещё объекты `wan` (роутер ↔ провайдер: флаги роутера `routers.wan_poll` → Keenetic `show/internet/status` → `keenetic.wan_status` — только `internet`/`gateway`/`dns`/`enabled`, без адресов; `WanSource` подключается лениво, отказ — повтор через `WAN_RETRY`; только в журнал, `QUIET`) и `dns` (запрос A к первому DNS адаптера с маршрутом по умолчанию — `pc_dns_server`, `dns_check`, `probe.udp_exchange` с причиной `config`; только когда интернет есть). Причина обрыва называет участок (`SEGMENTS`, `CAUSE_SEGMENT`); якоря молчат, а роутер видит интернет, — `unknown` (`CAUSE_PING_BLOCKED`). `outages(journal, days)` — обрывы из журнала (down → up, начало = конец − `lasted`), `availability`, `provider_text` (только обрывы за роутером, без адресов), `outage_log` — блок «Обрывы интернета» на `/monitor`; `internet --outages [--days N] [--provider]` |
| | `lanmap/vpn.py` | Движок здоровья VPN (V3): туннели роутера, ПК и ручные — один список (`id` `router:<интерфейс>`, `pc:…`, `manual:<n>`; общий вид — `from_router`/`from_pc`/`from_manual`), настройки `data/vpn.json` (`load_settings`, `config_for`). За опрос — улики U1–U8 (`Evidence`), сырой итог `judge` (правило решения плана) и `diagnose` (таблица диагноза), состояние — автомат `health` (`Engine.observe`; `oneshot` — без серий, для `vpn status`). U4 — `Traffic` (окно `STALL_S`, сбросы счётчиков и `uptime` → «переподключается»), U5 и `degraded` — `TargetStats`, U6 — `ServerBook` (привычка сервера отвечать, `data/vpn_state.json`). Маршрут цели: ПК — `probe.route` (`if_index` туннеля), роутер — `router_route` по таблице политики этого ПК. Кто ходит через туннель роутера — `tunnel_users` (`from_router(t, routes)` → поле `users`: `policies` — политики, ведущие в туннель (`full` — путь по умолчанию, `part` — часть маршрутов, маршрут в подсеть самого туннеля не считается), `users` — их клиенты поимённо {mac, name, active, policy, mode}, `rest` — клиенты без политики числом {mode, routes, count, online}; None — таблиц или клиентов роутер не дал; у сервера VPN не считается). Цели и серверы — только `probe.icmp`/`tcp_connect` (`Prober`, причины owner/config). `gather` — источники по-настоящему, `status()` — `python -m lanmap vpn status`; `raw(report)` — белый список полей для `raw/vpn.json`. Запись из интерфейса (V5): `set_tunnel`, `add_manual`, `remove_manual` — ввод через `ui_endpoint` (сторож Р1: один IP или имя, порт 1–65535), перед записью — та же проверка `parse_settings`, что при чтении |
| | `lanmap/health.py` | Автомат состояний без «дребезга» (Р2): up / degraded / down / idle / off / unknown, чувствительность, быстрые перепроверки, прогрев, «нестабилен» |
| | `lanmap/journal.py` | Журнал событий и почасовые итоги (Р3), доступность, хранение 13 месяцев |
| | `lanmap/notify.py` | Диспетчер уведомлений (Р4): одно на объект за 10 минут, сводка, категории; обрыв интернета ждёт порога `internet_delay` (таймер), «снова работает» — только после объявленного; у событий среза — `anchor` для клика в трее |
| | `lanmap/schedule.py` | Срез по расписанию (A2): `data/schedule.json` {mode off/daily/weekly, time, weekday}; `last_slot`/`due` — догон одного пропущенного момента; `ScheduledScan` — задание присмотра `schedule` (раз в минуту, ждёт прогрева, экономия заряда — `battery_saver`, один момент — одна попытка) → `server.State.start_scan`; `ops.schedule_view`/`schedule_set`, `/api/schedule`, команда `schedule` |
| | `lanmap/importance.py` | Уведомления только о важном (A3): категории и порог — `data/notify.json` (`load`/`save`, `ops.notify_view`/`notify_set`, `/api/notify`, команда `notify`); `scan_events(model)` — важное из `changes` (новое незнакомое, П1/П2, `regressed`, новые двери); `announce` — в журнал (задание `scan`) и в трей |
| | `lanmap/ops.py` | Действия владельца, общие для CLI и сервера: подписать, отметить, перепроверить, войти в роутер |
| Сбор | `lanmap/scan.py` | Порядок этапов среза, паспорт полноты (`Passport`), папка среза |
| | `lanmap/netinfo.py` | Сети компьютера, выбор интерфейса (Windows) |
| | `lanmap/collectors/__init__.py` | `ScanContext` (границы подсети), `url_target` — разбор адресов от устройств |
| | `lanmap/collectors/discovery.py` | ping, ARP, таблица соседей, mDNS, SSDP, WS-Discovery |
| | `lanmap/collectors/tcp.py` | Порты и баннеры (HTTP, TLS, RTSP, SSH…) |
| | `lanmap/collectors/protocols.py` | UPnP-описания, ONVIF без пароля, SMB-согласование, имена |
| | `lanmap/collectors/igd.py` | UPnP IGD: список пробросов у шлюза (только чтение) |
| | `lanmap/collectors/onvif.py` | Стоп-кадр и адрес потока камеры, проверка утечки пароля |
| | `lanmap/collectors/windows.py` | Этот компьютер: то, что по сети не видно (клиент SMB1) |
| | `lanmap/collectors/vpn_local.py` | VPN этого ПК (V2), только чтение, без PowerShell: адаптеры (`GetAdaptersAddresses`, без самих адресов), счётчики (`GetIfEntry2`), службы `WireGuardTunnel$`/`AmneziaWGTunnel$` (`EnumServicesStatusExW`), VPN Windows (`RasEnumEntries`, `RasEnumConnections`, `RasGetConnectionStatistics`; вид — из `rasphone.pbk`, только `VpnStrategy`/`Device`), рукопожатия — `wg.exe show <т> latest-handshakes\|transfer\|endpoints` (никогда `dump`/`showconf`: там приватный ключ), маршрут к якорю — `probe.route`. Чистое сведение — `merge`; `collect(anchor)` → `{tunnels, checked, errors, route}`, туннель — как у роутера (`id` `pc:wg:`/`pc:ras:`/`pc:if:<GUID>`, `kind`, `enabled`, `link`, `peers` с отпечатком ключа) плюс `source`, `confidence` (known/maybe), `default_route`, `notes`. Справочник адаптеров — `lanmap/fingerprints/vpn_adapters.json` (ключи `adapters`, `exclude`, `maybe`, `services`; ключ `rules` там нельзя — его читает `identify`). Вживую не проверены: RAS-статистика, службы WireGuard/AmneziaWG и `wg.exe` |
| | `lanmap/collectors/live.py` | Живой опрос для «Найти устройство» |
| | `lanmap/collectors/dnswire.py` | Разбор DNS-пакетов |
| | `lanmap/probe.py` | Точечные проверки за пределами подсети (правило Р1): `icmp`, `echo` (ICMP с TTL/DF/размером для инструментов, `IcmpSendEcho2`), `tcp_connect` (без данных), `udp_exchange` (DNS 53 и SNTP 123: одна датаграмма, ответ только от того же адреса и порта), `resolve`, `reverse`, `route` (`GetBestRoute2`, пакетов нет). Сторож `GUARD` (`Guard.admit` / `allowed`): один IP, причина из `REASONS`, частота `GAP`/`TOOL_GAP`, `FAST_RETRIES`; `GUARD.targets()` — список для интерфейса. Модули, которые шлют пакеты, перечислены в `NET_MODULES` теста `tests/test_probe.py` |
| | `lanmap/routers/` | Модули роутеров: `__init__.py` — общий формат и `MODULES`, `keenetic.py`, `probe.py` — паспорт роутера для заявки |
| | `lanmap/routers/` — VPN | Контракт `vpn` / `vpn_kinds` (докстринг `routers/__init__.py`, по образцу `forward_kinds`; `VPN_KINDS` модуля, обрезка в `routers.normalize`), живой опрос `routers.vpn_poll` (у Keenetic у функции опроса есть `.routes(mac)` — таблицы `show/ip/route`, `show/ip/policy` (`names` — описания политик), клиенты `hosts` {mac, policy, active, name} и политика ПК из поля `policy` клиента в `show/ip/hotspot`; для проверки маршрута цели в V3 и для «кто ходит через туннель»). Keenetic: туннели из `show/interface` (тип интерфейса → вид, `VPN_TYPES`), у WireGuard — узкая ветка конфигурации `interface/<имя>/wireguard` (`data.vpn_conf`: адрес сервера, keepalive, allow-ips, AmneziaWG — по белому списку `_wg_conf`). Вся конфигурация `GET interface` **не читается**: она отдаёт пароли Wi-Fi. Ответы роутера проходят `keenetic.hide_keys`: `public-key` → `public-key-fp` (`sha256[:12]`), поля с private/psk/secret/password выбрасываются. Проверено на живом роутере только WireGuard (KeeneticOS 5.1); OpenVPN, L2TP, PPTP, SSTP, IKE, сервер WireGuard и VPN-серверы Keenetic — не проверено |
| Разбор | `lanmap/snapshot.py` | Готовность, манифест и «та же сеть» для срезов |
| | `lanmap/devices.py` | Сырые файлы → устройства по MAC |
| | `lanmap/identify.py` | Опознание по правилам `lanmap/fingerprints/rules.json` и `data/fingerprints/*.json` |
| | `lanmap/oui.py` | Производитель по MAC (база IEEE или `manuf` Wireshark) |
| | `lanmap/registry.py` | Подписи владельца (`data/registry.json`); склейка — `aliases` (вторичный MAC → основной; в истории — `history._aliased`) |
| | `lanmap/security.py` | Проверки безопасности (`CHECKS`), статусы находок. VPN (V7): `VPN_PPTP` (роутер — если `pptp` в `vpn_kinds`, ПК — туннели `where: pc` в `raw/vpn.json`), `VPN_L2TP_NO_IPSEC` (только ПК, поле туннеля `prohibit_ipsec` из `RasMan\Parameters`), `VPN_STALE_PEER` (пир включённого сервера роутера, рукопожатие старше `STALE_PEER_DAYS` = 90; `never` не считается — после перезагрузки роутера это норма), `VPN_SERVER_OPEN` (включённый сервер роутера; за CGNAT — `likely`). Имена туннелей и пиров — подписи владельца: они в `detail`, а в «Спросить ИИ» идёт `ai_detail` (только числа). `pc_only` у находки — `device_steps` не добавляет шаги роутера |
| | `lanmap/recheck.py` | Перепроверка одной находки. VPN-находки: роутер перечитывается (`Probes.router`, сверка MAC шлюза), ПК — `Probes.vpn_pc` (`vpn_local.collect`); gone — только если источник прочитан целиком |
| | `lanmap/checklist.py` | Чек-лист E1–E9 |
| | `lanmap/changes.py`, `lanmap/history.py` | Что изменилось с прошлого среза; календарь наблюдений; B3 — у изменения устройства поле `minor`, итоги `important`/`minor` (`changes._classify`: важное — новое устройство, новая находка, новая дверь, прошивка, серийник, новый опасный порт `DANGEROUS_PORTS` не «плавающий» (`floating` по `history.ports`/`alive_old`), смена закреплённого адреса, ухудшение чек-листа) |
| | `lanmap/forwards.py` | Пробросы портов из всех источников. `vpn_doors`: включённый WireGuard-сервер роутера с `listen_port` — дверь вида `vpn` (адрес назначения — шлюз), входит в `merged`; в отчёте — пометка «VPN-сервер» |
| | `lanmap/actions.py`, `lanmap/launch.py`, `lanmap/linktest.py` | Что можно сделать с устройством; запуск программ; тест связи |
| | `lanmap/ports.py` | Список портов и имена служб |
| | `lanmap/nettools/` | Сетевые инструменты (этап 9, T1, T2, T4), `python -m lanmap tool <имя> [цель] [--json]`. `__init__.py`: реестр `TOOLS` (имя → модуль, нужна ли цель), `run(name, target, opts, ctx)`, результат `result()` — `{tool, target, level ok/warn/bad, verdict, summary, rows, raw, stopped, seconds}`, `Context` (ход `progress`, «Стоп» — `stop` Event, срок до `MAX_SECONDS` = 600, `turn(ip, port)` — ждать сторожа Р1), ввод — `host()` (имя или один IP), `option()`/`flag()`, строки для CLI — `text()` (или `text(res)` модуля). Связь: `ping`, `trace` (TTL, непрерывный режим как MTR), `port`, `mtu` (DF, двоичный поиск), общее — `_common.py`. DNS: `dns` (DNS ПК, роутер, публичные из настроек; `dnswire.parse_answer`; при общем молчании — системный резолвер), `mydns` (DNS адаптеров и `hosts`). Сайт (T4): `site` — «почему не открывается сайт»: цель — `site.parse` (имя, путь; `https://` и путь можно, логин и порт — нет; у `TOOLS` вид цели `url`, `nettools.run` зовёт `normalize`), шаги DNS (`check_dns`: Windows + `dns.ask` к DNS ПК, роутеру и публичным; блокировка — служебный адрес у ПК при настоящем у других; сайт проверяется и по адресу от другого DNS) → соединение 443 и 80 → шифрование → ответ (`probe.web_get`); переходы — только по тому же имени (`follow`, до `MAX_REDIRECTS`, уже сделанные запросы не повторяются), на другое имя не ходим — `away`/`same_site`; итог — первый плохой шаг и подсказки `HINTS` (`summary.step`, `summary.hint`). Сертификат, который OpenSSL не связал с корнем (`CERT_UNTRUSTED`), перепроверяется Windows — `wincert.verify_chain` (CryptoAPI `CertGetCertificateChain` + политика SSL, как у браузера; Windows может докачать корень). Этот ПК: `adapters` (полный `GetAdaptersAddresses` поверх структур `vpn_local` и аренда из `GetAdaptersInfo`), `proxy` (реестр, WinHTTP, переменные окружения; логин из адреса вырезается), `sockets` (`conns` и `listen`: `GetExtendedTcpTable`/`UdpTable`, имя программы, профиль сети), `clock` (`time`, SNTP). `settings.py` — `data/tools.json`, `pcfmt.py` — склонения и «служебный» адрес. Действия на этом ПК (T2, Р6; `ACTIONS` — нужно ли подтверждение): `flushdns` (`DnsFlushResolverCache`, запасной путь — `ipconfig /flushdns`), `renew [адаптер]` (цель — имя или GUID адаптера, `adapter_name()`; без цели — основной; VPN-адаптеры по `vpn_local.classify`, отключённые и с ручным адресом — отказ; успех — только если сдвинулась аренда или адрес: ipconfig отвечает 0 и без обновления), без подтверждения — `NeedConfirm` с пояснением, ничего не сделав; `winexec.py` — `ipconfig.exe` из System32, аргументы из белого списка `ARGS`, без shell и окна; строка журнала — `Context.log` (задание `tools`, вид `action`), поле результата `logged`. `fixnet` — только инструкция «Починить сеть Windows» (сброс сети и `netsh` LanMap не запускает). Пакеты — только через `probe` с причиной `tool` (у `site` — `probe.web_get`: только `tool`, порты 80 и 443, один фиксированный GET без кук, читаются только заголовки до `WEB_MAX_HEAD`); результаты на диск не пишутся (Р6) |
| Отчёт | `lanmap/build.py` | Модель среза → `devices.json` и `report.html` |
| | `lanmap/report.py`, `lanmap/report_assets.py`, `lanmap/report_icons.py` | HTML, стили и JS, значки; дизайн-система — `report_assets.LIGHT`/`DARK`/`SHAPE` → `THEME_CSS`, переключатели темы и шрифта `prefs_html()` + `PREFS_HEAD_JS`/`PREFS_JS` (ключи `lanmap.theme`, `lanmap.font`; в отчёте `prefs_html(mode=True)` — ещё «Просто / Подробно», ключ `lanmap.mode`), общие с `/monitor`; каркас — боковая панель и разделы `section.sec[data-sec]`, переходы `reveal`/`go` в `JS` |
| | `lanmap/glossary.py` | Словарь B1: подписи «подробно / просто» (`WORDS`, `FORMS` → `g`, `gn`) и подсказки на терминах (`TERMS` → `term`, `terms`); единственный источник этих слов |
| | `vpn status --json` (V6) | Выход `python -m lanmap vpn status --json`: `vpn.raw(report)` (поля туннеля — `RAW_FIELDS` и `RAW_RENAMED`, `router`, `router_error`, `internet`, `pc_errors`, `at`) без `users` (MAC и имена клиентов) и с полем `exit` — кодом выхода процесса. Код — `vpn.exit_code(report)` по туннелям с `watch` true: есть `down` → 2; иначе `degraded` → 1; иначе `unknown` → 3; иначе 0 (`up`/`idle`/`off`, отслеживаемых нет). Сбой самого опроса: текст в stderr, код 3, JSON не печатается. Остальные подкоманды (`lanmap/cli.py`, `cmd_vpn`): `watch [--every N]` (не реже 10 с; один живой `Engine`, на терминале перерисовка ANSI, иначе блоки со временем), `set <id>` (читает текущую запись `vpn.current_fields` и накладывает переданные ключи — `set_tunnel` пишет запись целиком), `add --name --target [--server]`, `remove manual:<n>`, `history <id> [--days 1–31]` (`cli.vpn_history_lines`: почасовые итоги `data/stats` и события `data/journal`) |
| | `lanmap/vpn_watch.py` | Присмотр за VPN (V4): задание `vpn` (`VpnWatch`, `attach`, раз в 30 с; при сбое — перепроверка через 5 и 15 с по `retry_in` движка), сеть ПК — `internet.NetworkCache`, интернет (U7) — `internet.current`, роутер — `vpn.RouterSource`. Автомат каждого туннеля — через `Monitor.feed` (прогрев, «нестабилен», почасовые итоги `data/stats/vpn-*.jsonl`); `quiet` — у туннеля выключено «уведомлять». Только в журнал: `reconnect` (переподключился), `clients` (клиенты VPN-сервера). `raw()` — последний проход в форме `raw/vpn.json` + `state_since`, `unstable`; `status()` — сводка для `/monitor` и трея (`level` ok / warn / down), `tip()` — подсказка значка |
| | `lanmap/report_vpn.py` | Раздел «VPN» (V5): карточки туннелей (`card`, классы `vt-*`), показатели раздела, плитка сводки `kpi` (`data-kpi="vpn"` → `#vpn`), счётчик панели `nav_badge`; раздел сразу после «Обзора», если есть отслеживаемый туннель (`first`), иначе в конце; нет `raw/vpn.json` — раздела нет. Состояние — из `model["vpn"]` (срез) или свежей проверки, настройки — текущие `model["vpn_settings"]` (`merged` → `vpn.config_for`). «Разобрать с ИИ» — `advice`: вид, роль, где, состояние, причина, пометки, без имён и адресов (Р5). `body(model, live)` — содержимое `#vpn`, его же отдаёт `ops.vpn_check` / `ops.vpn_state`. История (V4) — `history(journal, ids)`: доступность за 24 ч и 7 дней, полоса суток по часам, последние события; в модели — `model["vpn_history"]` (`build.vpn_history`, так что и файл отчёта показывает историю на момент сборки) |
| Обмен | `lanmap/share.py`, `lanmap/anonymize.py` | Обезличенный рассказ об устройстве («Помочь опознать») |
| | `lanmap/askai.py` | Обезличенные промты по всему отчёту и по одному решению (`Advice`, кнопки `data-advice`) |
| | `lanmap/aiparse.py` | Промт для опознания устройства и проверка ответа |
| Общее | `lanmap/util.py` | JSON (`read_json`, `read_state`, `BadJSON`), время, MAC, папка данных |
| | `lanmap/credentials.py` | Пароли в диспетчере учётных данных Windows |
| Сборка | `tools/build_portable.py` | Портативный zip со встраиваемым Python |

## Контракт среза

Папка `data/snapshots/<ГГГГ-ММ-ДД_ЧЧММСС>[_N]/`. Имя занимает сам `mkdir` (`scan.new_snapshot_dir`), порядок — `snapshot.order_key` (`_2` раньше `_10`). Существующая папка не перезаписывается никогда.

**`meta.json`** — пишется в начале среза и ещё раз в конце:

| Поле | Когда | Что |
|---|---|---|
| `lanmap_version`, `started`, `admin`, `hostname`, `interface`, `ports_mode`, `ports_tested` | в начале | Кто, когда и с какими правами снимал; `interface` — подсеть, шлюз, адрес, MAC |
| `finished` | в конце | Срез дошёл до конца. Нет поля — срез прерван |
| `passport` | в конце | Список `{id, status, detail}`: этап из `snapshot.STAGES`, исход `ok` / `partial` / `skipped` / `error` |
| `manifest` | в конце, той же записью, что `finished` | `{"raw/<имя>": {size, sha256}}` — для `snapshot.verify`; в модель не копируется |
| `stages`, `candidates` | в конце | Ход среза по времени; сколько адресов опрошено |

**Завершённый срез** (`snapshot.finished`) = `finished` в `meta.json` и все файлы `snapshot.CORE_RAW` на месте: `ping.json`, `neighbors.json`, `arp.json`, `ports.json`, `probes.json`. Без них срез не годится, поэтому ping, ARP и порты при сбое обрывают срез. Прерванный срез не берётся ни «последним» (`scan.latest_snapshot`), ни базой сравнения (`changes.previous_snapshot`).

**`raw/`** — сырые улики, по файлу на этап:

| Файл | Этап | Нет файла |
|---|---|---|
| `ping.json`, `neighbors.json`, `arp.json`, `ports.json`, `probes.json` | обязательные | срез не завершён |
| `multicast.json`, `wsd.json` | discovery | — |
| `router.json` | router | нет данных роутера |
| `names.json`, `upnp.json`, `smb.json` | names, upnp, smb | меньше улик |
| `upnp_igd.json` | igd | UPnP-пробросы — «нечем проверить» |
| `onvif.json`, `onvif_snapshot.json` | onvif | проверка утечки пароля камеры — «нечем проверить» |
| `windows.json` | windows | клиент SMB1 — «нечем проверить» |
| `tools.json` | настройки сетевых инструментов: `{"public_dns": [IPv4, 1–3], "time_server": имя или IPv4}`; нет файла — `nettools.settings.DEFAULT_PUBLIC_DNS`, сервер времени — из настроек службы времени Windows | владелец (читает `nettools.settings.load` через `read_state`) |
| `vpn.json` | vpn | `at` — время прохода; поля туннеля — `vpn.RAW_FIELDS` и `vpn.RAW_RENAMED` (`rtt_ms` — отклик цели, `echo_ok` — сервер отвечает на ping), без адресов, ключей и отпечатков; `src_label` — подпись источника (роутер, адаптер), `label` — с учётом своего имени; `users` — кто ходит через туннель роутера (`vpn.tunnel_users`: MAC и имена клиентов из роутера — личное, только в `data/`) |

Необязательный этап, который упал, свой файл не пишет (`Passport.guard`): отсутствие файла означает «не знаем», а не «чисто». Новая проверка должна держаться того же правила.

**Производные** — `devices.json` (модель: устройства, проверки, чек-лист, изменения, история) и `report.html` — рядом с `raw/`, если срез лежит в каталоге данных, иначе в `data/external/<имя среза>` (`build.output_dir`). Их можно удалить и собрать заново.

## Каталог данных

`util.data_dir()`: `LANMAP_DATA` → `data/` рядом с программой → `%LOCALAPPDATA%\LanMap\data`. Всё личное — только здесь, в git не попадает.

| Путь | Что | Кто пишет |
|---|---|---|
| `snapshots/` | срезы | `scan` |
| `registry.json` | подписи устройств; склейка MAC `also_macs`, «забыто» `hidden`/`hidden_at` (B4) | `registry.save`, `ops.sign`, `ops.merge`/`unmerge`/`forget` |
| `seen.json` | книга «впервые / последний раз в сети» по ключу устройства (B4: «давно не видели»); даты только расширяются | `history.remember` при `build` своего среза |
| `findings.json` | статусы находок и итоги перепроверок | `security.set_status`, `security.record_recheck` |
| `checklist.json` | отметки E6, E8 | `checklist.set_mark` |
| `monitor.json` | порог возвращения, пауза, последние наблюдения по сетям и до 250 событий журнала (задание `presence`) | `monitor.Monitor` |
| `watch.json` | настройки присмотра: `{"internet": {"enabled", "anchors": [IPv4 интернета, 1–5], "dns_name": имя для проверки DNS (по умолчанию example.com)}}`; нет файла — якоря по умолчанию `internet.DEFAULT_ANCHORS` | владелец (читает `internet.load_settings` через `read_state`) |
| `vpn.json` | настройки VPN владельца: `{"tunnels": {id: {watch, must_be_up, notify, sensitivity, label, target: {host, port}}}, "manual": [{id "manual:<n>", label, target, server, …}]}`; `port` null — ICMP; нет `watch` — следим за знакомыми туннелями | владелец (читает `vpn.load_settings` через `read_state`) |
| `vpn_state.json` | привычка серверов VPN отвечать на пробы (U6): `{"servers": {id: {ok, at, answered}}}` | `vpn.ServerBook` |
| `journal/<ГГГГ-ММ>.jsonl` | события всех заданий присмотра `{id, at, job, subject, kind, state, prev, cause, text, fields}`, только дописываются | `journal.Journal.write` |
| `stats/<задание>-<ГГГГ-ММ>.jsonl` | почасовые итоги `{hour, subject, ok, fail, unknown, rtt_med}` | `journal.Journal.sample` |
| `fingerprints/*.json` | свои правила опознания (`ai.json` — из «Разобрать с ИИ») | владелец, `ops.ai_apply` |
| `oui.txt` | база производителей | `oui` |
| `external/` | отчёты по срезам, принесённым извне | `build` |
| `tmp-cert/` | временный PEM при разборе TLS | `collectors/tcp.py` |
| `run.json` | работающий LanMap: `{pid, port, token, started}`, права — только этот пользователь, администраторы и SYSTEM; удаляется при выходе | `instance.publish` |
| `logs/lanmap.log` | вывод режима трея (`serve --tray`, автозапуск), до 1 МБ и три старых файла | `instance.log_to_file` |

Состояние владельца читается через `util.read_state`: испорченный файл копируется рядом как `<имя>.json.broken-<время>` (не `.json`, чтобы копия в `fingerprints/` не стала правилами) и не перезаписывается.

## Куда добавлять

- **Правило опознания** — `lanmap/fingerprints/rules.json`, тест в `tests/test_core.py`, затем `python -m lanmap build`.
- **Проверку безопасности** — запись в `security.CHECKS`; если её можно перепроверить — ветка в `lanmap/recheck.py`.
- **Модуль роутера** — `lanmap/routers/<марка>.py` по порядку из раздела «GitHub и заявки» [AGENTS.md](../AGENTS.md).
- **Новый сырой файл** — этап в `scan.run_scan` через `Passport.guard`, имя этапа в `snapshot.STAGES`, чтение в `devices.build` или `build.make_model`.

## Тесты

`python -m unittest discover -s tests`. Только стандартная библиотека. Адреса — из RFC 5737, MAC — `00:00:5E:00:53:xx`: тест-сторож ловит частные IP и MAC в пакете, даже в докстрингах. Тесты, которые запускают `scan.run_scan`, подменяют `scan.snapshots_dir`; тестовый срез помечается завершённым через `finish_snapshot()` в `tests/test_core.py`.
