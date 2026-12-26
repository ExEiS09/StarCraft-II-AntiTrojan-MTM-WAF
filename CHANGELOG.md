## v0.47.2 Alpha — Ranked fixed prefix

- Windows v0.47.1 confirmed WFP 12/12; two new 3724 destinations within the same Blizzard-originated /24 were blocked.
- Checked only: a single fixed 24.105.57.0/24 TCP/UDP 3724 exception; ten deny filters. No automatic expansion.
- No Previews, other routes and content checks unchanged. Direct 3724 content is unvalidated; Windows integration pending.

## v0.47.1 Alpha — WFP startup hotfix

- Correct remote-address SDK GUID after 0x80320002.
- Report installation stage, rule index and transaction abort / engine close return codes on failure.
- Network and preview policies unchanged. Windows integration pending.

## v0.46.3 Alpha — Ranked endpoint diagnostics

- 78-minute v0.46.2 session completed; Ranked disconnected on match found.
- Second bounded read-only WFP query for exact SC2 application and remote port 3724, own filter IDs only. Report external destinations and counts, no local addresses or payload.
- No new network permissions; endpoint ownership and protocol purpose remain unverified.

## v0.46.2 Alpha — Session lifetime

- Removed fixed 15-minute helper lifetime; wait for parent exit or stop event instead.
- Preserve verified rollback on unexpected wait failure and report duration and resource budgets.
- All resource and network filtering unchanged. Long Windows testing pending.

## v0.46.1 Alpha — Presentation only

- Mark first functional alpha following user compatibility tests; update mode labels, status messages, report heading and documentation.
- Runtime policy, WFP rules, validators, cache monitor, safety limits and flow unchanged. Security validation remains pending.

## v0.46 — Process lifetime and read-only WFP diagnostics

- Confirm exited PID instead of treating a proven process exit as an unknown executable path; unresolved path still fails closed.
- First stop reason and timestamp; path error stage and PID.
- Optional bounded read-only existing WFP drop-event aggregation after verified rollback, no event-collection or policy changes.
- All resource and preview policies unchanged. Windows integration pending.

## v0.45 — Legacy DDS compatibility

- Emerald City CE v0.44: two previews denied by format profile after other checks; actual format unknown.
- Checked-only additional exact-length, block-aligned, mipless legacy DXT1/3/5 DDS profile; old DDS checks unchanged.
- Per-preview detected format, dimensions, validation codes and numeric DDS fields; no body/ID logging.
- Synthetic size-matched and malformed fixtures; Windows result pending.

## v0.44 — Checked Previews (opt-in, experimental)

- Strict No Previews retained as first/default option; optional checked preview mode for isolated compatibility tests.
- Up to eight strict preview attempts with 4 MiB bound, existing HTTPS/length/hash/IOC/raw AMSI checks, narrow PNG/TGA/DDS profiles; unsupported preview formats fail closed.
- In-session append-only digest/size ledger before send, cache-write rehash and stop on unknown/mismatched/unresolved preview writes. Not a sandbox or independent provenance allowlist.
- Existing non-preview policy, WFP and limits unchanged. New local synthetic tests; Windows integration pending.

## v0.43 — Preview absence experiment

- v0.42: full map archive send followed immediately by preview denial; user error marker 10.172 s later.
- Strict attributed SC2 preview requests receive local empty HTTP 404 with no-store; no CDN request. Other denials remain 403.
- Separate successful local 404 counter and timeline outcome. No new resource permissions or changes to WFP.
- 40/40 policy/send/image/reply checks passed. Windows compatibility unverified.

## v0.42 — Lobby compatibility diagnostics

- v0.41 tester: Sentinel Melee lobby failed after Downloading; 3 preview requests blocked without CDN, 32 complete permitted sends.
- Ordered bounded timeline of the last 128 attributed SC2 proxy requests and optional user error timestamp.
- No URL, resource ID, credentials or body logging; no changes to allowlist, WFP policy or time limits.
- Timeline bounds and rollover tested; Windows integration pending.

## v0.41 — Simplified interface

- Native launcher with explicit Start filtering, Cache audit, Local self-test and Exit buttons.
- Silent successful startup tests; one session window; close SC2 before rollback.
- Single copyable report; no manual menu or history declarations, full-session aggregation instead.
- Session interruption displayed in the main UI, including a critical alert. Network policy, 15-minute helper limit and resource limits unchanged.
- v0.40 tester reported one successful Unranked match with zero CDN fetches. v0.41 Windows UI not yet runtime-tested.

## v0.40 — No Previews, image guard

- v0.39 Windows: match history loaded; 3/3 .s2gs transfers, 57,668 body bytes, no observed preview requests or writes.
- Reject recognized image MIME before reading response bodies; reject recognized image signatures before delivery even with an allowed extension.
- Separate MIME and image-signature rejection counters; no new allowed resource types.
- Windows startup self-test of the production preview refusal branch, with no CDN fetch.
- 31/31 policy and send tests; previous Linux suites passed. New Windows behavior remains untested. Signature checks are not complete format validation.

## v0.39 — No Previews

- New strict preview-denial path: no CDN request or game response body for .s2mv.
- Five narrowly enumerated non-preview types may pass after complete bounded HTTPS fetch, SHA-256, known hash IOC, obvious signatures and raw AMSI. No inner-format validation; not a safe Arcade release.
- Counts existing previews; stop on observed cache preview writes/creation/rename-in.
- Removed live preview pin and single-history pin UI; removed remote preview diagnostic menu.
- 20/20 new tests and all legacy Linux suites pass. Windows integration pending.

## v0.38

- Single-session, explicitly confirmed exact-digest .s2gs compatibility test; first request denied, retry revalidated, at most one complete delivery.
- Raw and decoded AMSI, strict sampled profile and exact pin, no disk persistence or new blanket allowances.
- 26 new native pin/send checks; Windows live result pending.

## v0.37

- Bounded typed-stream walker, no semantics or delivery permissions.
- Standalone audit profiles up to 64 cached .s2gs files and reports only aggregate metadata.
- Integrates the structural result in the optional post-session probe.

## v0.36

- Windows v0.35 identified one blocked .s2gs request in the match-history phase.
- Optional isolated, bounded analysis after game closure; no delivery and no new network permissions.
- Cache census and two experimental zlib offsets; 10/10 Linux checks.

## v0.35

- Separate main-menu and match-history SC2 proxy diagnostics, plus shutdown count.
- Fixed-size metadata-only grouping by host category, method, resource extension and send outcome.
- No new permitted requests or file types. All Linux suites passed; new diagnostic checks 10/10. Windows run pending.

## v0.34

- Windows v0.33: six local cases passed, WFP 4/4 install/rollback, observed .wows blocked; zero game-body delivery.
- Read-only correlation of the first blocked .wows ID with inspected cache metadata and filenames.
- Optional HEAD after SC2 closure and confirmed rollback; no response-body read, no game delivery, no policy expansion.
- Correlation tests 10/10; native Windows diagnostic remains untested.

## v0.33

- AppContainer removed from the executable entry point; historical source kept.
- Local pipeline: six harmless scenarios, shared buffered validator and counted real TCP delivery.
- Live delivery restricted to the previously inspected TGA identifier and exact size; unpinned requests not fetched.
- Counts actual successful send() bytes (header/body) and incomplete delivery, not application consumption.
- Stop on observed established off-policy SC2 TCP, proxy accept failure or partial delivery.
- New tests: 20/20 logic checks; Windows integration not verified.

## v0.32.3

- Таймаут loopback остаётся неподтверждённой сетевой изоляцией.
- Чтение списка исключений AppContainer, контрольные TCP-подключения до/после и проверка очереди.
- Отдельная офлайн-совместимость при выполнении дополнительных условий и согласии пользователя; контроль адаптеров до и во время запуска.
- 76/76 локальных тестов; Windows ещё не проверена.

## v0.32.2

- Подтверждены в v0.32.1 на Windows запуск дочернего процесса и отказ доступа к контрольному файлу.
- Отдельные пробы Winsock и создания сокета; неблокирующий connect и select 3 с с проверкой SO_ERROR.
- Таймаут не считается подтверждением изоляции, ограничения не изменены.
- Локальный тест логики: 63/63. Windows ещё предстоит проверить.

## v0.32.1

- Раздельные AppContainer-пробы: запуск/токен, контрольный файл, loopback.
- Wait, exit code (только при подтверждённом завершении), Win32 и очистка каждой стадии.
- Таймаут и нулевой exit code по-прежнему не допускают запуск SC2.
- Логика допуска: 39/39. Нативный тест Windows не проведён.

## v0.32
Новый отдельный офлайн-режим AppContainer: временный профиль, ноль capabilities, атомарное включение Job Object на Windows 10/11, проверка токена до ResumeThread, безвредный тест чтения и loopback, отдельная попытка прямого запуска SC2 после успеха. Политика сетевого стенда неизменна. 19 новых проверок логики, прежние регрессии прошли на Linux. Windows-интеграция ещё не испытана. README переработан.

## v0.31
Отложенное чтение занятых нересурсных файлов до конца сеанса, строгое поведение для .s2??/.wows, отдельные коды ошибок и синтетический Windows-тест блокировки. Сетевой допуск неизменён. 10 новых тестов очереди; Windows не испытана.

## v0.30
Ограниченная очередь повторных чтений, отдельные причины недоступности, остановка прокси при постоянной ошибке, аудит кеша после выхода, исправление отчёта. 14 новых тестов очереди; Windows не испытана.

## v0.29
Совмещённый монитор кеша с обязательным Windows-самотестом, запуск до аудита, тревоги и остановка прокси; только агрегированные категории хостов/методов. Политика допуска неизменна. Новая Windows-ветка не проверена.

## v0.28
Реальная локальная TCP-выдача контрольных DDS/CDN с проверкой тела; обязательный тест перед сетевым запуском, счётчики расширений и отказов. Допуск форматов и WFP не расширены. 13 новых TCP тестов и все регрессии прошли на Linux; Windows не проверена.

# TheSep Guard v0.12 — объединённый диагностический стенд (НЕ защита)
Один EXE x64. Не требует Python. В обычном режиме безопасный самотест. В тестовом режиме два процесса одного EXE: основной без повышения прав запускает Battle.net с локальной переменной http_proxy и считает запросы; помощник с UAC запускает локальный самотест WFP (IPv4 loopback, два фильтра с обратным чтением), затем ставит два динамических фильтра для точного C:\Program Files (x86)\StarCraft II\Versions\Base98745\SC2_x64.exe TCP/80 IPv4/IPv6. Не запускает игру из elevated процесса. Никаких постоянных правил, драйверов и изменений клиента. Все прокси-запросы отклоняются, загрузок CDN нет.
## Один цикл
1. Отдельный физический тестовый ПК, изолированный от домашней/рабочей сети и без общих дисков, личных данных, основного аккаунта. Defender включён.
2. Закрыть SC2, Battle.net, Agent штатно. Запустить v0.12 двойным кликом, НЕ от администратора. Выбрать Да только в изолированной среде и подтвердить предупреждение. UAC появится для вспомогательного процесса; отмена означает отказ от запуска игры. Нужен один и тот же пользователь с возможностью повышения токена; иной администратор может не иметь доступа к IPC.
3. Guard ждёт готовность WFP до запуска Battle.net, затем пробник работает максимум 15 минут после готовности. Не открывать игротеку, матчи и редактор. Проверить только главное меню. Если фильтр потерян, Guard предупреждает; закрыть клиент.
4. Закрыть игру и лаунчер штатно, нажать OK в Guard. Помощник получает сигнал остановки, завершает динамическую сессию и проверяет отсутствие обоих фильтров отдельной сессией; ожидается код 0. При смерти главного процесса helper также закрывает сессию. При не подтверждённом откате перезагрузить отдельную машину. Отправить снимок итогового окна.
## Границы
Только TCP/80 указанного EXE. HTTPS/UDP/прочие порты, другие EXE и кэш не контролируются. Успешный запуск или нулевые снимки не доказывают безопасность. Снимки TCP являются повторными наблюдениями; запросы и PID атрибутируются эвристически. WFP проверяется при установке, но не является полной границей безопасности; прекращение фильтрации по внешней причине не всегда обнаружимо. Автоматизация UAC, IPC и контроль завершения ещё не проверены на Windows. 93 проверки существующего стенда + 13 проверок WFP readback на Linux. Реальный тест WFP выполняется у пользователя до игры. Подписи EXE нет. Windows 8/10 не подтверждены.

## v0.12.1
Вместо общего отказа при проверке процессов показывает либо имя и PID каждого совпадающего фонового процесса (до 10), либо код ошибки снимка Windows. Кнопка Retry повторяет проверку без перезапуска. Ничего не завершает автоматически и не ослабляет прежний запрет запуска при наличии совпадающих процессов. При неизвестном Agent.exe сначала проверить путь в диспетчере задач; не завершать чужие службы или обновление. Существующие 106 проверок проходят на Linux; новый интерфейс ещё проверяется на Windows.

## v0.13 — диагностика формата CDN
Сохраняет WFP/deny-only из v0.12.1; не ослабляет строгий парсер и не загружает CDN. После обычного отчёта открывается отдельный отчёт метаданных только для наблюдённого SC2 → EU depot. Содержит счётчик по первой причине отказа строгого парсера, для первого запроса — известное расширение, длину hex-основы, количество слешей, признаки query/percent/fragment, версию HTTP, количество заголовков и только заранее перечисленные имена. Никаких исходных URL, хешей, токенов, значений заголовков или контента. Не доказывает принадлежность прямых TCP соединений к CDN. Запросы отклоняются независимо от результата. 106 прежних + 10 новых проверок на Linux. Windows-интеграция этого релиза ещё не проверена. Тест только до меню на изолированном ПК, не открывать игротеку. Прислать оба окна.

## v0.14 — карантинная проба HTTPS
Работа игры, фильтры, proxy deny-only как v0.13. Дополнительно выделяется максимум один кандидат SC2 → EU CDN с точным хостом (регистр хоста допустим), абсолютным GET HTTP/1.1, одним /, 64 lowercase hex и расширением .s2[a-z][a-z]; Host обязателен, допускаются только Host, Connection/Proxy-Connection, Accept, User-Agent, без дубликатов или тела. Кандидат не разрешается игре. Известные IOC ID исключаются до запроса.
Только после закрытия игры, успешного подтверждения отката WFP и отдельного согласия выполняется один запрос HTTPS/443 к фиксированному хосту и сконструированному пути. Никакого понижения на HTTP, игнорирования сертификата, прокси, переадресаций, cookies или авторизации. AMSI должен быть доступен и пройти безвредный тест. Статус только 200, один Content-Length 1–4 МиБ, без Content-Encoding, Transfer-Encoding, Content-Range; неполные или превышающие лимит ответы отклоняются. Скачанное только в памяти, без распаковки, записи, исполнения или передачи в игру. SHA-256 сравнивается с ID (это проверяемая гипотеза, не доказанный контракт CDN), сверяются известные IOC, выводится ограниченная магия и вердикт AMSI. Буфер очищается. Ни чистый AMSI, ни хеш не доказывают безопасность. Даже успешный результат не разрешает ресурс.
Если CDN не поддерживает HTTPS либо запрос иной формы, скачивания нет. При ошибке сети код справочный, стадия указывает место остановки. 128 проверок на Linux: 106 прежних + 10 metadata + 12 candidate/length. Реальная Windows-загрузка не проверена. Тест только на изолированной отдельной машине, не на основном ПК; никаких игротеки/матчей. Прислать основной отчёт, метаданные и, если отдельно согласились на HTTPS, отчёт карантина.

## v0.14.1
Пользовательский тест v0.14 показал запрос с расширением .wows, поэтому .wows добавлен как точный дополнительный суффикс исключительно для карантинного HTTPS-запроса. Это не доверенный формат и не разрешение на передачу игры. Остальные ограничения неизменны, включая фиксированный хост, hex ID, запрет редиректов/HTTP, 4 МиБ, анализ после закрытия игры, согласие и 0 байтов игре. Выводится конкретная причина отказа карантинного кандидата, отдельно от причины v0.8. Если подходящего кандидата нет, дополнительного запроса не будет. 133 проверки на стенде Linux, новый HTTPS-путь ещё не проверен на живой Windows. Только изолированный тестовый ПК.

## v0.15 — контроль трёх исторических превью
В отчёте пользователя v0.14.1 HTTPS вернул 404 для .wows: 0 принятых байт, контент не проверен. Добавлен отдельный режим, не запускающий игру: на изолированном ПК с закрытой SC2, по отдельному согласию до трёх запросов к прежним именам .s2mv из локального CSV-аудита (DDS, TGA, PNG по наблюдавшейся магии). Имена фиксированы, не доказано, что они являются SHA-256 или что объекты доступны сейчас. Точные имена в reference_fixture.h. Те же ограничения HTTPS/AMSI/размеров, никакой передачи игре. Проверка строгого подмножества DDS/TGA/PNG может отклонять нормальные файлы, JPEG не поддерживается. Результаты AMSI, IOC, размера, хеша и формата не являются разрешением на передачу или доказательством безопасности. В старом режиме WFP/proxy ничего не изменено в сетевой политике. 
Сборка x64 Windows, без установки Python на тестовой машине. Linux: 133 прежних проверки и 6 дополнительных сценариев построения контрольных путей. Новая ветка в Windows ещё не проверена. Для нового теста: закрыть SC2, изолировать компьютер от локальной сети и личных учётных записей, запустить EXE обычным способом, выбрать Да, Да, затем подтвердить отправку идентификаторов (или отменить). Прислать итоговый отчёт; игру не запускать. Windows 8/10 в этой итерации не проверены; Windows 8 не содержит штатного AMSI.

## v0.16 — диагностика реальных форматов
Результат v0.15 на тестовой Windows: DDS вернул 404, TGA и PNG — 200; у двух полученных объектов совпали размер из аудита и SHA-256 с запрошенным ID, AMSI не обнаружил угроз, строгие подмножества не прошли. Это подтверждает целостность двух загрузок, не доверенность контента.
В v0.16 те же три HTTPS-контрольных запроса при отдельном согласии на изолированной машине, игра закрыта. После успешного AMSI, совпадения SHA-256 и отсутствия известных IOC добавлены диагностические поля, без декодирования, без распаковки IDAT: TGA размеры, глубина, descriptor, наличие обычного footer, ненулевые указатели extension/developer (не разыменовываются), размер остатка; PNG размеры, тип цвета, глубина, interlace, количество chunks/IDAT и байтов, CRC, первый тип блока DEFLATE (0 stored, 1 fixed, 2 dynamic, 3 reserved), остаток после IEND. Флаги метаданных: 1 усечение, 2 заголовок, 4 порядок, 8 CRC, 16 остаток PNG, 32 лимит, 64 заголовок zlib. Не полный валидатор PNG/TGA; даже 0 флагов не доказывает валидность или безопасность. Не изменены gate.h, сетевые фильтры и запрет передачи игре. Отчёт содержит только числовые метаданные.
139 прежних проверок + 12 новых сценариев, проверка усечений и 10000 синтетических случайных входов; ASan/UBSan на Linux (LeakSanitizer отключён из-за ограничения ptrace в среде). Новая ветка Windows не испытана. Запуск: закрыть игру, на отдельном ПК без доступа к домашней сети/личным аккаунтам запустить EXE, Да, Да, подтвердить контрольные запросы; прислать итоговый отчёт. Не запускать игру.
Справка: https://www.w3.org/TR/png-3/ и https://loc.gov/preservation/digital/formats/fdd/fdd000180.shtml

## v0.17 — экспериментальный теневой валидатор TGA
Живой отчёт v0.16: TGA type 2, 225×150, 32 бит, descriptor 40, 26 байт footer, extension/developer offsets 0, размер 135044; PNG RGBA 800×600, 8 бит, без interlace, 52 chunks/48 IDAT, 2 вспомогательных, CRC ошибок 0, DEFLATE dynamic. Совпадение SHA-256 с ID и отсутствие обнаружения AMSI не доказывают безопасность.
Добавлен отдельный shadow_tga.h: проверяется ровно этот геометрический профиль сырого TGA, идентичная длина, отсутствие палитры/ID/дополнительных полей, нулевые 8 байт указателей footer, полная сигнатура TRUEVISION-XFILE. с завершающим NUL. До проверки обязательны совпадение ID с хешем, отсутствие известных IOC и чистый вердикт AMSI. Результат исключительно информационный, без выхода к sink; прежний gate.h не изменён. Самотест 22 сценария перед контрольными запросами (вердикты AMSI и хеша моделируются, реальные проверяются при загрузке); среди тестов усечение, лишний байт, неверный размер, тип, descriptor, указатели, сигнатура, отсутствие вердикта AMSI. PNG остаётся отклонённым старым валидатором; добавлены имена известных дополнительных chunks, без извлечения их данных и без распаковки DEFLATE.
139 прежних + 12 профильных + 22 новых = 173 проверки на Linux, плюс прежняя проверка усечений и 10000 случайных входов; ASan/UBSan для двух новых наборов (LSan отключён из-за среды ptrace). Windows-ветка ещё не проверена. Внешняя политика, WFP и передача игре не изменены. Контрольный тест на отдельном изолированном ПК с закрытой игрой: Да → Да → подтверждение запроса; прислать отчёт. Не запускать игру.

## v0.18 — ограниченный экспериментальный анализ растра PNG
Отчёт v0.17: новый TGA прошёл теневой алгоритм на реальном объекте; PNG содержит pHYs и iCCP, 48 IDAT, DEFLATE dynamic. Новый raster_probe.h реализован самостоятельно по RFC 1950/1951 и PNG 3, не является проверенной промышленной библиотекой. Только отдельный карантинный режим с явно подтверждённым ограниченным анализом DEFLATE, после SHA-256/AMSI/IOC и проверки оболочки. Предыдущий диагностический игровой режим этот анализ не вызывает. Ровно 800×600 RGBA8 non-interlaced, IHDR, необязательные pHYs/iCCP до последовательных IDAT, IEND без хвоста; CRC, ограничения на число блоков, 32 КиБ окно, строго 1920600 байт отфильтрованных строк, байт фильтра 0..4, проверка Adler-32 и конца потока. Декодирования/отображения пикселей нет, ICC не распаковывается, не интерпретируется и не считается проверенным. Сжатый IDAT и рабочее окно очищаются. Даже положительный результат проверки растра не является разрешением оригинального PNG. Передачи игре нет, прежние gate/WFP не изменены.
173 прежних проверок + 8 новых встроенных и 26 Linux сценариев с эталонным компрессором zlib (включая stored, fixed, dynamic, неправильный Adler, усечение, лишние данные и фильтр), 256 случайных потоков; ASan/UBSan (без LSan из-за ptrace). Windows ещё не испытана. Встроенный анализатор экспериментальный, поэтому тестировать только на изолированной машине, не запускать SC2. Да → Да → подтверждение. Прислать итоговый отчёт.
Спецификации: https://www.rfc-editor.org/rfc/rfc1950 ; https://www.rfc-editor.org/rfc/rfc1951 ; https://www.w3.org/TR/png-3/

## v0.20
v0.19 дошёл до авторизации и главного меню. Наблюдения прямого TCP/80/443 процесса SC2 равны нулю, оставались 9 наблюдений других TCP-портов. В v0.20 добавлены четыре правила UDP (80/443, IPv4/IPv6) к четырём проверенным TCP-правилам. Восемь правил в одной динамической сессии, точное чтение всех полей и проверка удаления. Самотест активного соединения только TCP/IPv4; UDP-правила пока только прочитаны и проверены по конфигурации. Добавлены проверка действительного пути SC2, список наблюдавшихся прямых TCP-портов игры, локальные UDP endpoint rows по процессам; одно компактное окно вместо двух. Windows-интеграция новой версии не проверена. 216 стендовых проверок (211 + 5 тестов конфигурации UDP). Это диагностика, не защита всей игротеки.

## v0.21 — строгий маршрут
Результат v0.20: главное меню и авторизация прошли, путь SC2 35/0/0, 8/8 старт и откат, SC2 прямой TCP только 1119 (23 наблюдения, 22 ESTABLISHED); UDP-сокеты не означают трафик. Новый эксперимент заменяет прежние правила шестью блокирующими: на ALE_AUTH_CONNECT IPv4/IPv6 для того же AppID:
- внешний TCP: блок, если remote port !=1119 и loopback flag не установлен;
- локальный TCP: блок, если remote port !=8573 и loopback flag установлен;
- UDP: блок целиком.
Это не разрешающие правила и не гарантирует доступ (другая политика ОС может запретить). Другие процессы и сетевые протоколы, принимаемые соединения, любые удалённые стороны TCP/1119, ранее кешированные данные не покрыты. Прокси отвечает только 403. 42 новых теста точного readback; 258 общих стендовых проверок. В Windows до запуска игры встроенный тест проверит на loopback разрешённый и блокируемый TCP, запрет UDP и восстановление после отката. Внешний TCP/1119 проверяется только чтением условий и наблюдениями, Windows-ветка ещё не испытана. Если самотест не прошёл, игра не запускается. Только изолированный ПК, до меню, без игротеки и матчей.


## v0.22 — профили совместимости
На Windows v0.21 клиент не дошёл до меню; после снятия WFP запуск восстановился. Вместо повторного строгого эксперимента — A/B/C с независимым изменением loopback TCP и UDP. Внешний TCP кроме 1119 остаётся заблокирован, прокси deny-only. Состав каждого набора проверяется при установке и удалении, добавлен счётчик локальных TCP-портов. Новые 26 тестов прошли в Linux, интеграция Windows пока не проверена. Не открывать игротеку.

## v0.23 — экспериментальная выдача превью
Оставлен A без выбора профиля. Добавлена привязка прокси-получателя к точному пути SC2, подключён HTTPS-карантин к ограниченному игровому маршруту .s2mv. Выдача только после хеша, IOC, AMSI и строгого формата PNG/TGA либо точного TGA-профиля; .wows по-прежнему отклоняется и при согласии отдельно анализируется после закрытия игры. Отдельные счётчики отказа, выдачи и ошибки передачи. Не полная защита, не запускать игротеку. Windows-интеграция не проверена.

## v0.24 — аудит кеша и реальная контрольная выдача
Новый быстрый read-only аудит, статистика .wows без загрузки неизвестных объектов, чтение ограниченных заголовков и метаданных, SHA-256 файлов размера сообщённого образца. Контрольный CDN-режим теперь вызывает тот же путь выдачи, что и игровой, но получатель — ограниченный внутренний буфер с отдельной проверкой HTTP-длины и SHA-256. Игровой WFP A и политика .s2mv не расширены. 24 новых теста и предыдущие прошли в Linux. Windows и безопасная работа игротеки ещё не подтверждены.

## v0.25 — расширение аудита и ограниченного PNG
Прогресс аудита, больший лимит чтения метаданных, локальные образцы DDS/PNG без повторных запросов CDN. Узкий PNG RGBA 800×600 без ICC и с проверенным DEFLATE допускается по прежней политике SHA-256/AMSI/IOC. DDS и ICC по-прежнему удерживаются. Обязательный самотест перед запуском сетевого режима. Windows и покрытие Arcade не подтверждены.

## v0.26 — DDS/ICC
Ограниченный DDS DXT профиль с проверкой mipmap, изменён допуск DDS после предыдущих проверок preflight, добавлен локальный самотест. ICC сравнивается со штатным системным профилем только в аудите; ICC не допускается. Новые диагностические поля DDS, ICC. 14 новых тестов и прежние регрессии прошли на Linux, Windows не проверена.

## v0.27 — проверка фактического DDS и предпусковой аудит
Добавлен узкий профиль DDS 512x512 DXT5 без LINEARSIZE с нулевым pitch и точной длиной; контроль до четырёх известных локальных DDS через SHA-256/AMSI и тестовый HTTP-получатель. Аудит перед сетевым стендом обязателен; неполный обход или признаки останавливают запуск. ICC блокируется. 14 новых проверок, Windows и Arcade ещё не подтверждены.
