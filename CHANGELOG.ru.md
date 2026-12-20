[English](CHANGELOG.md) | **Русский**

# Журнал изменений

Все заметные изменения проекта записываются в этот файл.

Формат основан на [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), проект следует
[семантическому версионированию](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2026-12-20

### Исправлено

- `htconv convert -h` и неверный ключ выводят строку использования на языке вывода:
  `Использование: htconv convert [ключи] ПУТЬ|-`, по-английски `Usage: htconv convert [flags] PATH|-`, вместо
  английского `Usage of convert:` из Go.
- Обратный перевод собственного `.htaccess` конвертера в nginx проходит без лишних заметок: его правила подзапросов
  (`RewriteCond %{IS_SUBREQ} =true` с `E=HP_LOC:,E=HP_PFX:` или `E=HP_SUBLOC:%{ENV:HP_LOC}`) убираются без заметки —
  подзапросов в nginx нет, — и нет заметки о `%2F` в пути: источником был nginx. Узнаются только эти
  точные формы: правило самого сайта на `IS_SUBREQ` заметку сохраняет.
- В русской справке `htconv convert` значения ключей по умолчанию — по-русски: `(по умолчанию …)` вместо `(default …)`.

## [0.3.1] - 2026-12-19

### Добавлено

- `README.ru.md` и `CHANGELOG.ru.md`: README и этот журнал на русском, с переключателем языка в начале каждого
  файла. Тесты держат переводы в ногу с оригиналом: у README — оглавление, команды, ссылки и таблицы; у журнала —
  версии, разделы, пункты, код и ссылки. В архивах выпуска все четыре файла.
- Go API (`webrules/i18n`): `Bundle` и `NewBundle` — каталог со словарями в одном каталоге, чтобы другая программа
  переводила свои сообщения так же, как конвертер; `Bundle.Check` перечисляет недостающие и лишние переводы и
  спецификаторы формата, которые расходятся с английскими; `FromEnv` выбирает язык программы командной строки по
  локали.

### Изменено

- Go API: `convcli.LangFromEnv(getenv)` больше не принимает язык по умолчанию. Без локали, с `C` / `POSIX` или с
  языком без словаря он даёт английский, как и `i18n.FromEnv`; `htconv` ведёт себя как раньше.

### Исправлено

- nginx → `.htaccess`, второй круг (из nginx самого конвертера): location без пароля внутри защищённого сайта
  (`auth_basic off`) возвращается в `<If>` с защитой для подзапросов, как на первом круге. `DirectoryIndex` ищет
  отсутствующий `index.php` подзапросом, и пароль сайта превращал список файлов этого location в 401.
- nginx → `.htaccess`: условие на собственную метку конвертера (`$hp_e_…`, например location запроса) читает
  `REDIRECT_…`, только если на этом проходе метка не задана. Страница ошибки или индексный файл со своим location
  больше не получают заголовки location до внутреннего перенаправления (`Cache-Control: no-store` от `/api/` на
  `/404.html`).
- nginx → `.htaccess`, второй круг: `expires` у location возвращается как `Header always set Cache-Control max-age=…`
  по метке location вместо заметки о том, что срок кеша не переводится.

## [0.3.0] - 2026-12-19

### Добавлено

- `.htaccess` → nginx: одна заметка на перевод с `RewriteRule` о `%2F` в пути. Apache отвечает на него 404 раньше
  любых правил (`AllowEncodedSlashes Off`), nginx раскодирует его в `/`. Проверка не добавляется: она сломала бы
  адреса, которым `%2F` нужен; заметка показывает, как добавить её вручную.
- nginx → `.htaccess`: `map $sent_http_content_type` (серверные конфиги h5bp) с `add_header` становится одной строкой
  `Header` на каждое значение по `%{CONTENT_TYPE}`, в порядке ключей nginx; с `expires` — `ExpiresDefault` и
  `ExpiresByType` (`epoch` и `-1` — через `Header`). Раньше была заметка.
- nginx → `.htaccess`: `return 204;` и другие коды 2xx без текста становятся `RewriteRule … - [R=N]` (именно 204;
  для 200, 202 и подобных — заметка: Apache отвечает своей HTML-страницей, nginx — пустым телом). `.htaccess` →
  nginx отмечает ту же разницу для `[R=200]`. Раньше было «не переводится».
- Заметки с готовой строкой: `SetEnv` и `RequestHeader set|unset` → `fastcgi_param` для PHP; nginx
  `fastcgi_param` → `SetEnv` или `RequestHeader` для PHP; `Header edit Set-Cookie` → настройки PHP
  `session.cookie_*`.
- `.htaccess` → nginx: `SSLRequireSSL` переводится. Запрос по обычному HTTP получает 403 раньше любых правил, как
  mod_ssl отвечает на этапе доступа; `Require all granted` из `<Files>` или подкаталога его не снимает, как и в
  Apache, а внутри `<Files>` он действует только на эти файлы. nginx → `.htaccess` возвращает его как
  `<If "%{HTTPS} !~ m#^on$# …"> Require all denied </If>`, то же правило. Раньше была заметка с готовой строкой.
- `.htaccess` → nginx: `CGIPassAuth` получает ту же заметку, что и `[E=HTTP_AUTHORIZATION]`: nginx сам передаёт
  `Authorization` в PHP. Раньше было «перенесите вручную».
- `.htaccess` → nginx: `<IfModule mod_php….c>` / `<IfModule lsapi_module>` с `php_value` / `php_flag` молча
  пропускался; теперь заметка перечисляет настройки, которые нужно перенести в настройки PHP сайта.

### Изменено

- `.htaccess` → nginx: `!-f` и `!-d` на одном `%{REQUEST_FILENAME}` (фронт-контроллер CodeIgniter, WordPress,
  Laravel) становятся одним `!-e`, как делает `FallbackResource`. Правило теперь одно
  `if (!-e "${request_filename}") { rewrite … last; }` без флага `$hp_rN` и без проверки «каталог без косой черты
  в конце», которая там сработать не может. Не объединяется под `[OR]` и для одного `!-f`.
- `.htaccess` → nginx: правило, которое отвечает сразу (`[R]`, `[F]`, `[G]`), с условиями `[OR]`, например редирект
  на `https://www.`, становится одним `if` на каждое условие без флага `$hp_rN` и его групп `$hp_rN_gJ`.
- `.htaccess` → nginx: фронт-контроллер последним правилом рядом с `Redirect`/`RedirectMatch` становится
  `set $hp_fcN $hp_alias; if (-e …) { set $hp_fcN 1; } if ($hp_fcN = 0) { rewrite … last; }` без `$hp_endN`.
  nginx → `.htaccess` сворачивает его обратно в `RewriteCond` + `RewriteRule [L]`.

### Исправлено

- Перевод туда и обратно `.htaccess` → nginx → `.htaccess` больше не разрастается с каждым кругом (у Contao 27 → 45 →
  53 переменных nginx, теперь 27 → 25 → 25; у SilverStripe 5 → 10 → 13, теперь 5 → 6 → 6):
  - nginx → `.htaccess` читает обратно свою форму сложных правил: группы правила в условиях (`$hp_prN`) — как `$N`,
    проверяемые строки условий (`$hp_tK`) — в самом условии, цели, начинающиеся с базы каталога или переменной
    (`$hp_pK` / `$hp_tN`), — как относительные;
  - nginx → `.htaccess` сворачивает заголовок, включаемый переменной окружения (`$hp_ehN`), обратно в
    `Header add Name value env=VAR`, без переменных `hp_ehN` и без восстановления `REDIRECT_VAR` (`add` — потому что
    `add_header` nginx не заменяет заголовок приложения);
  - `.htaccess` → nginx читает `hp_uri`, который nginx → `.htaccess` задаёт для проверок после перезаписи без флага,
    как `$uri`.
- Больше переводов туда и обратно устанавливаются к третьему кругу, с одинаковым nginx на третьем и пятом (Joomla,
  WordPress Multisite, BulletProof Security, SilverStripe):
  - предсжатые файлы Joomla (`RewriteRule "\.js\.gz$" "-" [T=text/javascript]`): location только с
    `types { } default_type` возвращаются как `ForceType` внутри `<If>` без правил выбора location и приходят в
    nginx теми же location;
  - цепочка `[OR]` без `%N` сохраняет в nginx исходный порядок (`-f [OR] -d` переворачивался на каждом круге);
  - `Vary`, который mod_rewrite добавляет для заголовков, читаемых его условиями, сворачивается обратно в правило
    вместо переменной `$hp_mhN` и условия `[NV]`;
  - пропуск `[S=N]` возвращается одним правилом с `[E=…]` вместо удвоенных защит и сбросов;
  - перезапись без `[L]` в область, закрытую через `<If>` (файлы `.ss` SilverStripe в `public/`): nginx снова
    проверяет доступ после перезаписи, как Apache снова вычисляет `<If>` после внутреннего перенаправления, и круг
    больше не добавляет второй `<If>` для тех же файлов.
- `.htaccess` → nginx: цель `%{ENV:BASE}/$1` в корне больше не получает лишний `/` перед переменной.
- `.htaccess` → nginx: `Header add … env=VAR`, где `VAR` задаёт `RewriteRule [E=…]`, не переводился; теперь он
  переводится так же, как `Header set … env=VAR`.
- nginx → `.htaccess`: переменная nginx с именем `$hp_pcN` или `$hp_prN` вне собственного свёрнутого правила
  конвертера становилась обратной ссылкой (`RewriteCond $1 =x`, которое никогда не совпадает); теперь это
  `%{ENV:…}`.
- nginx → `.htaccess`: `rewrite` без флага на путь с запятой или пробелом получает заметку: путь нельзя поместить в
  `[E=hp_uri:…]`, поэтому дальнейшие условия по `$uri` в `.htaccess` проверяют старый путь.

- nginx → `.htaccess`: редирект на `…${hp_ru}?` (`%{REQUEST_URI}` без `[NE]` в исходнике) возвращается без `[NE]`,
  поэтому Apache, как и раньше, экранирует путь не в ASCII вместо отправки сырого UTF-8 в `Location`.
- nginx → `.htaccess`: `[R]` с `%N` и условиями `[OR]` сворачивается обратно в `RewriteCond … [OR]` в исходном
  порядке вместо переменных окружения.
- `.htaccess` → nginx: короткий редирект с условиями `[OR]` перечисляет свои строки `if` в исходном порядке (они шли
  наоборот, и порядок менялся на каждом круге), а его `rewrite` берёт `^/`, как и форма с одним условием.
- `.htaccess` → nginx: редирект 301/302 на `%{REQUEST_URI}` становится `return 301 "…${hp_ru}"` вместо
  `rewrite … permanent`, который раскодировал часть пути (`%3C` → `<`, `%3F` → `?`) в `Location`. nginx → `.htaccess`
  сворачивает его обратно в `RewriteRule … [R=301,L]`.
- `.htaccess` → nginx: с `[NE]` пробелы, `"`, `#`, `%` и табуляции пути уходят в `Location` раскодированными, как их
  отправляет Apache (`/x%20y` → `/x y`); остальные управляющие символы и `?` сохраняют исходную кодировку.
- `.htaccess` → nginx: заметка о строке запроса при редиректе 301 на каталог выводится один раз на файл, а не у
  каждого правила, и не у правил, которые никогда не совпадают с каталогом.

## [0.2.0] - 2026-12-15

### Добавлено

- `--lang`: заметки конвертера, комментарии в результате и сообщения командной строки на выбранном языке — пока
  `en` или `ru` (`htconv convert --lang ru …`). Без флага язык берётся из `LC_ALL`, `LC_MESSAGES`, `LANG`; язык без
  словаря заменяется английским с одним предупреждением. `htconv --help` перечисляет языки. Новый язык — один файл
  `webrules/i18n/<lang>.json`, без изменений кода.
- `--json`: у переведённой заметки исходный текст остаётся в `src`.
- Go API: `webrules.Localize`, `LocalizeResult`, `TranslateText`, `TranslateOutput`, `Langs`.
- Сайт: заметки и комментарии в результате переводятся теми же словарями, что и в командной строке.
- nginx → `.htaccess`: заметка о `map` больше чем на 200 ключей (Apache проверяет каждое получившееся правило на
  каждом запросе; для большой таблицы быстрее `RewriteMap` в виртуальном хосте).

### Исправлено

- `.htaccess` → nginx: `ExpiresActive` и `ExpiresDefault` внутри `<If>` переводятся (типы из `ExpiresByType`
  сохраняют свой срок при том же условии). Конвертер теперь читает собственный вывод nginx → `.htaccess`, поэтому
  перевод apache → nginx → apache → nginx сохраняет срок кеша подкаталогов (Roundcube, Zen Cart).
- nginx → `.htaccess`: срок типа внутри подкаталога возвращается в `<If>` вместо заметки «срок кэша для подкаталогов
  и сложные условия срока не переводятся».
- nginx → `.htaccess`: редирект из `.htaccess` подкаталога, цель которого начинается с переменной
  (`%{ENV:BASE}/$1`, Contao, Symfony), возвращается в `RewriteRule … [R=301]` вместо заметки «if: переменная $hp_sub
  не переводится»; заметка предупреждает, что относительное значение получило бы базой `/`, а не подкаталог.
- nginx → `.htaccess`: собственная эмуляция DirectoryIndex конвертера возвращается как `DirectoryIndex` внутри `<If>`
  вместо десятков буквальных правил перезаписи, и `.htaccess` → nginx принимает `DirectoryIndex` внутри `<If>`.
  Перевод туда и обратно сохраняет срок кеша индексного файла подкаталога (Zen Cart `admin/`) и обходится меньшим
  числом переменных.
- nginx → `.htaccess`: собственные защиты срока кеша конвертера (`$hp_exrN`) распознаются, и срок типа внутри
  подкаталога возвращается как `<If> ExpiresByType … </If>`; `.htaccess` → nginx принимает `ExpiresByType` внутри
  `<If>`. Второй круг Zen Cart больше не даёт 78 заметок «переменная окружения [E=hp_exrN:1] не переводится».
- nginx → `.htaccess`: ограничения доступа (`Require all denied`, `<LimitExcept>`) возвращаются как
  `<If> Require all denied </If>` вместо правил перезаписи с `E=hp_a…`; нет `AddType` для типов, которые Apache и
  так знает (css, png, html…).
- `.htaccess` → nginx: условия на непересекающихся путях не сужаются через `!~`, а `Header add` одного имени на
  непересекающихся путях использует одну переменную. Перевод Zen Cart туда и обратно: 231 → 150 переменных, без
  предупреждения о `variables_hash_max_size`.
- Перевод apache → nginx → apache сохраняет `AddType` типа, который nginx уже знает, а таблица Apache может не знать
  (Debian отдаёт `.rss` как `application/x-rss+xml`): вывод nginx хранит его комментарием `# htconv: AddType …`.
- nginx → `.htaccess`: `include mime.types; types { … }` не даёт `AddType` для типов, которые у Apache уже есть
  (css, png…), и заметок о подключении или заменённой таблице типов.
- Английские заметки используют формы множественного числа («201 keys», «1 key»).
- `--lang` с языком без словаря: предупреждение на английском.
- `.htaccess` → nginx: предсжатый файл, на который перезаписывает правило (`app.js` → `app.js.gz`, `index.html.br`),
  получает тип расширения перед `.gz` / `.br`, когда то задаёт только кодировку (`RemoveType gz`, `.br`), и
  заголовки, выбираемые по `%{CONTENT_TYPE}` (CSP h5bp, `Referrer-Policy` и другие), отправляются с ним, как в
  Apache. `RemoveType` читается; `AddType text/css css.gz` получает заметку, что Apache никогда не сопоставляет
  двойное расширение.
- nginx → `.htaccess`: срок кеша, заданный для пути, например подкаталога, становится `ExpiresDefault` в `<If>`
  вместо заметки. Переменные заголовков, которые nginx сбрасывает перед `rewrite … last` (`Header … env=NAME`,
  переведённый из `.htaccess`), больше не восстанавливаются из `REDIRECT_…` на втором проходе Apache, поэтому
  фронт-контроллер больше не получает заголовок адреса, с которого его перезаписали (`Cache-Control` Contao на
  `/assets/`).
- nginx → `.htaccess`: проверки `$uri` после `rewrite` без флага на уровне сервера теперь видят перезаписанный путь,
  как в nginx (Apache не меняет `%{REQUEST_URI}` в пределах прохода). Перевод туда и обратно
  `rewrite ^/(.*)$ /public/$1` SilverStripe терял запреты из `public/.htaccess`: `/.env`, `/composer.json` и
  `/vendor/…` отдавались вместо 403.
- `.htaccess` → nginx: `AddType text/css .css.gz` вне `<FilesMatch>` получает заметку о двойном расширении, а не
  пропадает молча. С `RemoveType gz` (или `.br`) обычные веб-типы, запрошенные напрямую (`/b.js.gz`,
  `/plain.txt.gz`), получают тип расширения перед `.gz`, а не только цели правил. Перезапись на `.gz` без
  `RemoveType gz` получает заметку: Apache отправляет `application/gzip`, nginx — `application/octet-stream`.
- `.htaccess` ← nginx: заметка о `map` больше чем на 200 ключей использует правильные формы множественного числа
  в русском.

## [0.1.0] - 2026-12-14

Первый публичный выпуск.

### Добавлено

- `.htaccess` → nginx: `mod_rewrite` (`RewriteEngine`, `RewriteBase`, `RewriteCond`, `RewriteRule` и его флаги —
  `L`, `END`, `R`, `F`, `G`, `NC`, `OR`, `QSA`, `QSD`, `NE`, `B`, `DPI`, `E`, `C`, `S`, `N` и другие; то, что nginx
  выразить не может, уходит в заметки) с обработкой по каталогам, как в Apache: повторные проходы после внутренней
  перезаписи, `RewriteOptions Inherit`, файлы `.htaccess` нескольких каталогов в одном `server` nginx.
- `.htaccess` → nginx: `Redirect`, `RedirectMatch`, `RedirectPermanent`, `RedirectTemp`, `ErrorDocument`,
  `Require` / `Order` / `Allow` / `Deny`, `<Files>`, `<FilesMatch>`, `<If>`, `<IfModule>`, `Header`, `ExpiresByType`,
  `AddType`, `AddDefaultCharset`, `AddCharset`, `DirectoryIndex`, `FallbackResource`, `Options -Indexes`, базовая
  авторизация.
- nginx → `.htaccess`: `location` (префиксные, точные, по регулярному выражению), `return`, `rewrite`, `if`,
  `try_files`, `add_header`, `expires`, `error_page`, `allow` / `deny`, `auth_basic`; один корневой `.htaccess` или
  по одному на каталог.
- nginx → `.htaccess`: `gzip` → `mod_deflate`, `expires modified`.
- Таблицы `RewriteMap` из файлов (`--map NAME=[txt:|dbm:]FILE`).
- nginx → `.htaccess`: простые блоки `map` → `RewriteRule … [E=…]`; условия по заголовкам запроса получают `[NV]`.
- `.htaccess` → nginx: лексикографические сравнения `RewriteCond` (`<`, `>`, `<=`, `>=`); `AddEncoding` следует за
  адресом после внутренней перезаписи (предсжатые `.gz`); `Header set` без `always` сохраняет правило Apache
  «ответы приложения, а не собственные 301 и 404 сервера»; `Header set Cache-Control` поверх `ExpiresDefault`
  (`max-age`, `no-cache`, `no-store`) выключает `expires` nginx, поэтому второго `Cache-Control` нет.
- Перевод туда и обратно сохраняет `Options` и `LimitRequestBody` внутри `<If>` и срок кеша у перезаписанных
  файлов, без повторяющихся строк.
- `.htaccess` → nginx: целочисленные сравнения `RewriteCond` (`-eq`, `-ne`, `-lt`, `-le`, `-gt`, `-ge`). Правило с
  условием, которое нельзя перевести, пропускается с заметкой, а не срабатывает без условия.
- nginx → `.htaccess`: `ExpiresByType` идёт вместе с `AddType` типа nginx, поэтому срок кеша не зависит от
  `/etc/mime.types` дистрибутива (Ubuntu отдаёт `.rss` как `application/x-rss+xml`).
- Один `Vary: Accept-Encoding`, когда условие перезаписи и `Header append Vary` дают одно и то же имя, в том числе
  когда это правило перезаписывает на предсжатый файл `.gz` / `.br` и останавливается (`[L]`).
- `RewriteCond … -U` — всегда истинное условие, как в Apache (подзапрос не видит отсутствующий файл); заметки о
  `-s` / `!-s` объясняют, чем отличается пустой файл.
- Заметки обо всём, что нельзя перевести точно, с файлом, строкой и причиной. Известные пробелы и намеренные
  различия перечислены в README.
- Командная строка `htconv convert` для Linux, macOS и Windows (amd64, arm64).
- Сайт <https://htconv.dev> с конвертером на WebAssembly и его офлайн-версия.

[Unreleased]: https://github.com/HearthPanel/htconv/compare/v0.3.2...HEAD
[0.3.2]: https://github.com/HearthPanel/htconv/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/HearthPanel/htconv/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/HearthPanel/htconv/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/HearthPanel/htconv/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/HearthPanel/htconv/releases/tag/v0.1.0
