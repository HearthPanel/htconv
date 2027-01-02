[English](README.md) | **Русский**

# htconv

Переводит правила веб-сервера между `.htaccess` Apache и nginx в обе стороны, с настоящей семантикой обоих
серверов: перезаписи и их флаги, `Redirect*`, правила доступа, заголовки, кеширование, страницы ошибок, MIME-типы и
не только. То, что нельзя выразить точно, не переводится «примерно»: оно попадает в заметку с номером строки и
причиной.

Конвертер проверяется дифференциальными тестами: одни и те же запросы отправляются настоящему Apache с `.htaccess`
и настоящему nginx с переведёнными правилами, и ответы (статус, `Location`, заголовки, тело) должны совпасть.

Пользоваться им можно двумя способами:

- **Сайт** — <https://htconv.dev>. Работает целиком в браузере (Go, собранный в WebAssembly): правила не покидают
  ваш компьютер. Есть и офлайн-архив того же сайта.
- **Командная строка** — программа `htconv` для Linux, macOS и Windows. Переводит один файл или весь каталог сайта
  со всеми его `.htaccess`.

## Пример

Редирект и фронт-контроллер, как у WordPress:

```apache
RewriteEngine On
RewriteRule ^old-page$ /new-page [R=301,L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
```

`htconv convert --from apache --to nginx .htaccess` выдаёт директивы для блока `server { }` сайта. Кроме самих
правил, вывод воспроизводит то, что Apache делает сам: файлы `.ht*` закрыты, а каталог, запрошенный без `/` в
конце, получает от mod_dir редирект 301 на адрес с `/`. С русской локалью (или с `--lang ru`) комментарии
вывода — на русском:

```nginx
# .ht* закрыты, как у Apache по умолчанию
if ($uri ~ "/\\.ht[^/]*$") { return 403; }
# каталог без «/» в конце: редиректы правил действуют, а итог внутренней перезаписи mod_dir заменяет на 301 с «/» (DirectorySlash Off — 403, если правила не перезаписали адрес)
set $hp_dsu "/";
if ($request_uri ~ "^[/\\\\]*([^?]*)(\\?.*)?$") { set $hp_dsu "/$1/$2"; }
set $hp_dsl 1;
if ($uri ~ "/$") { set $hp_dsl 0; }
if (!-d $request_filename) { set $hp_dsl 0; }
# .htaccess:2
rewrite "^/old-page$" "${scheme}://${http_host}/new-page" permanent;
# .htaccess:5
if (!-e "${request_filename}") { rewrite "^/.*?." "/index.php" last; }
if ($hp_dsl = 1) { return 301 "$hp_dsu"; }
```

Комментарий над каждой строкой называет строку исходника. Тот же текст, вставленный на <https://htconv.dev>, даёт
тот же результат.

## Правила CMS в переводе

На сайте есть страница для стандартного `.htaccess` популярных CMS и фреймворков: исходный файл, его версия для
nginx, сделанная текущим конвертером, и заметки. Все они перечислены на <https://htconv.dev/cms.html>:

- [WordPress](https://htconv.dev/wordpress-htaccess-to-nginx.html)
- [Drupal](https://htconv.dev/drupal-htaccess-to-nginx.html)
- [Joomla](https://htconv.dev/joomla-htaccess-to-nginx.html)
- [Laravel](https://htconv.dev/laravel-htaccess-to-nginx.html)
- [Magento (Mage-OS)](https://htconv.dev/magento-htaccess-to-nginx.html)
- [PrestaShop](https://htconv.dev/prestashop-htaccess-to-nginx.html)
- [OpenCart](https://htconv.dev/opencart-htaccess-to-nginx.html)
- [Shopware](https://htconv.dev/shopware-htaccess-to-nginx.html)
- [TYPO3](https://htconv.dev/typo3-htaccess-to-nginx.html)
- [Nextcloud](https://htconv.dev/nextcloud-htaccess-to-nginx.html)
- [Grav](https://htconv.dev/grav-htaccess-to-nginx.html)
- [DokuWiki](https://htconv.dev/dokuwiki-htaccess-to-nginx.html)
- [phpBB](https://htconv.dev/phpbb-htaccess-to-nginx.html)

Те же страницы на русском — по адресу <https://htconv.dev/ru/>.

## Командная строка

### Установка

Скачайте архив для своей системы со страницы [выпусков](https://github.com/HearthPanel/htconv/releases), сверьте
его с `SHA256SUMS` и положите `htconv` в любой каталог из `PATH`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf htconv-0.4.5-linux-amd64.tar.gz
sudo install htconv-0.4.5-linux-amd64/htconv /usr/local/bin/
```

Или соберите его с Go 1.27+:

```sh
go install github.com/HearthPanel/htconv/cmd/htconv@latest
```

### Примеры

```sh
# один .htaccess → директивы nginx уровня server (заметки идут в stderr)
htconv convert --from apache --to nginx /var/www/site/.htaccess

# весь сайт: все .htaccess в каталоге и ниже, один блок директив nginx
htconv convert --from apache --to nginx /var/www/site > site-rules.conf

# стандартный ввод; в целевом nginx есть модуль headers-more
cat .htaccess | htconv convert --from apache --to nginx --nginx headers-more -

# nginx → .htaccess; --layout dirs кладёт простые правила `location /dir/` в .htaccess этого каталога
htconv convert --from nginx --to apache --layout dirs rules.conf

# записать файлы .htaccess в каталог сайта (существующие файлы никогда не перезаписываются)
htconv convert --from nginx --to apache --layout dirs --out /var/www/site rules.conf

# заметки, комментарии вывода и сообщения на русском (по умолчанию — по локали; без неё — английский)
htconv convert --lang ru --from apache --to nginx .htaccess

# JSON для скриптов: {"text": …, "files": {…}, "notes": [{"file", "line", "text", "src"}]}
htconv convert --from apache --to nginx --json .htaccess
```

Вывод `--to nginx` — набор директив для блока `server { }` сайта. Коды выхода: `0` — готово (заметки при этом
могут быть), `1` — файл не удалось прочитать, разобрать или записать, `2` — неверные аргументы.

### Флаги

| Флаг | Значение |
|---|---|
| `--from apache\|nginx`, `--to nginx\|apache` | направление |
| `--nginx merge\|headers-more\|plain` | целевой nginx: `merge` (по умолчанию) — nginx.org 1.29.3+ с `add_header_inherit merge;` в `server`; `headers-more` — модуль headers-more (пакеты nginx в Ubuntu и Debian); `plain` — старый nginx без модуля, заголовки уровня server, которые теряются в location, перечисляются в заметках |
| `--php-pass ADDR` | `fastcgi_pass` PHP сайта (например, `unix:/run/php/php.sock`): правила, которые перезаписывают на `index.php/path`, получают свой location с `PATH_INFO`; без флага они перечисляются в заметках |
| `--front /index.php` | фронт-контроллер сайта: совпадающий с ним `FallbackResource` не переводится |
| `--panel-auth` | защита паролем настроена в другом месте (в панели хостинга): `AuthType` / `AuthUserFile` идут только в заметки |
| `--own-root DIR` | каталог сайта, который работает на этом сервере (`/srv/www/site`): `AuthUserFile` внутри него берётся как есть, без заметки |
| `--header-inherit-merge` | nginx → apache: в исходном nginx есть `add_header_inherit merge` |
| `--builtin-location REGEX` | nginx → apache: location с регулярным выражением в исходном сервере вне переводимого текста, например `'\.php$'` (можно повторять) |
| `--layout single\|dirs` | nginx → apache: один корневой `.htaccess` (по умолчанию) или по одному на каталог |
| `--out DIR` | nginx → apache: записать файлы в `DIR` вместо стандартного вывода |
| `--map NAME=FILE` | таблица `RewriteMap` для `${NAME:key}`: файл `txt:` или `dbm:FILE` (текстовый источник для `httxt2dbm`); можно повторять |
| `--lang en\|ru` | язык заметок, комментариев вывода и сообщений (по умолчанию — из `LC_ALL`, `LC_MESSAGES`, `LANG`; английский, если для языка локали нет словаря) |
| `--json` | вывод в JSON |

### Языки

`htconv --help` показывает список языков. Каждый язык — словарь `webrules/i18n/<lang>.json`, встроенный в
программу: `name`, сообщения командной строки (`cli`) и заметки (`notes`, по ключам каталога
`webrules/i18n/messages.json`). Чтобы добавить язык, скопируйте `en.json` в `<lang>.json`, переведите значения
(сохраняя `%s`, `%d`, `%q` и `{0}`, `{1}` …) и запустите `go test ./webrules/i18n`: он проверит, что переведено каждое
сообщение и совпадают подстановки. Сообщение без перевода остаётся на исходном языке, английском; в `--json` у заметки
сохраняется оригинал в `src`.

## Требования

- **nginx 1.29.3+ для `--nginx merge`** (режим заголовков по умолчанию). Режим merge опирается на наследование
  `add_header`, появившееся в 1.29.3. Сам htconv не пишет `add_header_inherit merge;`: добавьте его в блок `server`
  или `http`. Без него `location` со своим `add_header` теряет заголовки уровня server — например, теряется
  заголовок, предназначенный для страницы ошибки (`location @hp_error404`). Для более старого nginx используйте
  `--nginx plain`: тогда заголовки повторяются в каждом `location`.
- Дифференциальные тесты идут на nginx 1.31 и Apache 2.4.72. Более старые выпуски Apache 2.4 могут вести себя иначе
  в пограничных случаях.

## Известные ограничения

htconv — молодой проект. Всё перечисленное ниже, если встречается, отмечается в заметке, но не переводится:

- **Контекст.** На входе — `.htaccess` или директивы nginx уровня `server`. `httpd.conf`, `<VirtualHost>`,
  `<Directory>` и уровень `http` nginx не читаются. Директивы nginx, которые не могут жить в `.htaccess`
  (`proxy_pass`, `fastcgi_*`, `limit_req`, тайм-ауты, буферы, `gzip_comp_level` и другие настройки сжатия), идут в
  заметки.
- **Символьные ссылки.** Каталог читается без перехода по ссылкам. О ссылке, за которой есть `.htaccess`, будет
  заметка: Apache применяет эти правила, а nginx не будет, пока их не перевести отдельно.
- **Ограничения доступа в `.htaccess`.** Запреты из nginx становятся правилами rewrite корневого `.htaccess`. Папка, в
  чьём `.htaccess` есть `RewriteEngine On`, их не получает: повторите их там. Если nginx выполнял только некоторые
  скрипты (`location ~ ^/index\.php`), Apache всё равно выполняет любой файл `.php`. Об этом говорят заметки.
- **Размер.** Правила, которые разрастаются больше 8 МБ или требуют слишком многих шагов, не переводятся: результат
  закрывает сайт (403).
- **mod_headers.** `Header echo` и `edit`, `edit*`, `merge`, `setifempty`, зависящие от заголовков запроса;
  `RequestHeader`; форматы, кроме `%{NAME}i`, `%{NAME}e` и `%%` (`%t`, `%D`). Для PHP заметка о
  `RequestHeader set|unset` даёт строку `fastcgi_param HTTP_…`, которую можно вставить; заметка о
  `Header edit Set-Cookie` указывает на настройки PHP `session.cookie_*`.
- **mod_setenvif / mod_env.** `SetEnv`, `PassEnv`, `UnsetEnv`; атрибут `SetEnvIf`, который является регулярным
  выражением по именам заголовков (`^User-Ag`): nginx не умеет перебирать заголовки запроса по шаблону. Для PHP
  заметка о `SetEnv` даёт строку `fastcgi_param`, которую можно вставить; в обратную сторону заметка о
  `fastcgi_param` даёт `SetEnv` или `RequestHeader`.
- **Настройки PHP.** `php_value` и `php_flag` относятся к настройкам PHP сайта. Внутри `<IfModule mod_php….c>` или
  `<IfModule lsapi_module>` блок под PHP-FPM ничего не делает, поэтому htconv его пропускает, а заметка перечисляет
  настройки — на случай, если на старом сервере PHP работал модулем.
- **mod_rewrite.** `RewriteMap` типов `prg:`, `rnd:`, `int:` и `dbd:` (`txt:` и `dbm:` работают с `--map`); флаги
  `[P]` (прокси) и `[H]` (обработчик); циклы `[N]`; условия `TIME_*`; переменные `REDIRECT_*`, которые существуют
  только после внутреннего редиректа.
- **Условия, которые нельзя перевести.** `RewriteRule`, у которого `RewriteCond` не переводится, не переводится
  целиком, с заметкой: если отбросить условие, правило срабатывало бы шире оригинала. Исключение — запрет (`[F]`,
  `[G]`): он действует без условия, если не закроет при этом весь сайт. Целочисленные сравнения `-eq`, `-ne`, `-lt`,
  `-le`, `-gt`, `-ge` переводятся в регулярные выражения по значению, с тем же прочтением числа, что у Apache
  (начальные пробелы и знак, цифры до первого другого символа, `0` для значения без цифр); число пишется сразу после
  оператора, `-gt10`, как того требует Apache (на `-gt 10` Apache отвечает 500 на весь каталог, поэтому htconv тоже
  такое не принимает). Пределы — до 9 цифр; значение с бо́льшим числом значащих цифр не совпадает ни со сравнением,
  ни с его отрицанием, тогда как Apache число бы переполнил. Сравнения с переменной справа (`-gt%{ENV:LIMIT}`) не
  переводятся.
- **nginx → `.htaccess`.** Блоки `map` с `hostnames`, `include` или группами в значениях (простые блоки `map`
  переводятся в `RewriteRule … [E=…]`, в том числе записанные из `RewriteMap`; таблица больше 200 ключей получает
  заметку, так как Apache проверяет каждое правило на каждый запрос); `$request_time` и похожие переменные, которым
  у Apache нет соответствия; сжатие в отдельных location; `expires @time` и сроки с переменными. Сам `RewriteMap`
  не может жить в `.htaccess`: это директива уровня сервера, поэтому таблицу из `--map` нужно объявить в
  виртуальном хосте.
- **Перевод туда и обратно.** Повторный перевод вывода обратно поддерживается и тестируется, но правила получаются
  длиннее оригинала, а условные заголовки, собранные из переменных, возвращаются не всегда.

## Различия по замыслу

Это не ошибки: два сервера ведут себя по-разному, и htconv сохраняет поведение, безопасное для настоящего сайта.

- **Причуды Apache не воспроизводятся.** Поведение, известное из исследования «Confusion Attacks» (двойное
  раскодирование, `%3F` и `%2F` внутри `$N`, `%00`, подмена обработчика через `file.php/x.css`), 403, который Apache
  2.4.57+ / 2.4.60+ отдаёт за `?`, пробелы или управляющие символы, пришедшие из `$N`, и 500 Apache на циклах
  перезаписи: nginx обслуживает запрос безопасным способом.
- **Экранирование с `[B]`, `[BNP]`, `[BCTLS]`.** Apache пишет пробел как `+` и шестнадцатеричные цифры строчными;
  nginx пишет `%20` и заглавные цифры. Оба варианта раскодируются в один и тот же адрес.
- **`Vary` от условий перезаписи.** Apache добавляет только заголовки тех условий, которые он действительно
  проверил (цепочка `[OR]` останавливается на первом совпадении); nginx отправляет их все, что безопасно для кешей.
- **Цепочки `[C]`, `QSL`, относительные редиректы без `RewriteBase`.** Результат Apache зависит от префикса
  каталога, который он отрезает и добавляет обратно; htconv пишет адрес, который имеет в виду правило, а не путь в
  файловой системе, который выдал бы Apache.
- **Сроки кеширования.** Когда `Header set Cache-Control` заменяет заголовок mod_expires, Apache всё равно
  отправляет `Expires` от mod_expires. `expires` в nginx не может отправить один заголовок без другого, поэтому при
  `max-age`, `s-maxage`, `no-cache` или `no-store` htconv выключает `expires` (`Cache-Control` в любом кеше всё
  равно важнее `Expires`), а при других значениях (`public`, `private`) оставляет его:
  `Cache-Control: max-age=N, public` значит то же, что пара заголовков Apache. Срок, заданный в `location`,
  становится в `.htaccess` заголовком `Cache-Control: max-age` без `Expires`. Смешанный срок «access» /
  «modification» nginx отсчитывает от времени запроса, поэтому он может отличаться на секунду-другую.
- **Проверки файлов.** nginx не проверяет ни размер, ни доступ: `-s` (не пустой) становится `-f`, так что пустой
  файл считается непустым (`!-s` на нём ложно); `-F` становится `-f`. `-U` — подзапрос без обработчика: Apache
  считает его истинным для любого адреса, к которому разрешён доступ, включая отсутствующий файл, поэтому он
  становится всегда истинным условием (адреса, закрытые `Require` или паролем, не различаются). Каждая такая замена
  идёт с заметкой. nginx не видит символических ссылок: `-l`, `-L`, `-h` ложны, а отрицание принимается только рядом
  с `!-f` и `!-d` на той же строке (шаблон фронт-контроллера), где отличается только битая ссылка; в остальных
  местах правило не переводится.
- **Коды успеха без тела.** `return 204` и `RewriteRule … - [R=204]` — одно и то же. Для других кодов 2xx
  (`return 200;`, `[R=200]`) Apache отправляет свою HTML-страницу («200 OK»), nginx — пустое тело; об этом говорит
  заметка. Для ответа на `OPTIONS` разницы обычно нет.
- **Страницы ошибок от PHP.** На отсутствующий файл `.php` в nginx отвечает PHP-FPM, а в Apache — сам Apache,
  поэтому заголовки, заданные без `always`, на этом 404 могут отличаться.
- **Предварительно сжатые файлы.** `file.js.gz`, отданный через перезапись, получает правильный `Content-Encoding`,
  а когда у `.gz` нет своего типа (`RemoveType gz` или `.br`), — тип `.js` из своего `location`, как в Apache. Тип
  получают расширения из шаблона правила (`\.(css|js)$`) или его цели (`index.html.gz`), а также частые веб-типы
  (`css`, `js`, `mjs`, `json`, `svg`, `html`, `htm`, `xml`, `txt`) при прямом запросе; остальные файлы получают тип
  своего последнего расширения. Без `RemoveType gz` Apache отправляет `application/gzip`, nginx —
  `application/octet-stream` (об этом говорит заметка). В nginx то же самое делает сам `gzip_static on`.

## Сайт и офлайн-версия

Сайт лежит в [`site/`](site/): Vite + TypeScript, без зависимостей во время работы. Нужны Node.js и npm, а для
сборки ядра — Go 1.27+.

```sh
cd site
npm ci
npm run wasm      # ядро → src/wasm/ (htconv.wasm, wasm_exec.js) и каталог сообщений
npm run dev       # http://localhost:5173/preview/
npm test          # модульные тесты
npm run build     # сайт → dist/
npm run e2e       # тесты в браузере (Playwright) на собранном сайте
npm run offline   # офлайн-архив → dist-offline/
```

Браузеры не запускают офлайн-версию из `file://` (модульные скрипты и WebAssembly для локальных файлов
заблокированы): распакуйте архив и раздайте каталог любым статическим сервером, например:

```sh
cd htconv-offline && python3 -m http.server 8000   # затем откройте http://127.0.0.1:8000/
```

## Устройство репозитория

| Путь | Что это |
|---|---|
| `webrules/` | конвертер: разбор `.htaccess` и nginx, оба направления, заметки |
| `webrules/convcli/` | командная строка, общая для `htconv convert` |
| `webrules/i18n/` | словари (`<lang>.json`) и каталог сообщений |
| `cmd/htconv/` | программа `htconv` |
| `cmd/htconv-wasm/` | вход WebAssembly для сайта |
| `site/` | сайт и офлайн-версия |
| `scripts/release.sh` | бинарники выпуска для linux / darwin / windows × amd64 / arm64 и `SHA256SUMS` |

```sh
go test ./...                 # тесты конвертера
scripts/release.sh            # бинарники → dist/
```

## Другие наши проекты

- [hp-migrate](https://hearthpanel.ru/migrate/) — переносит сайты между Plesk, HestiaCP, FASTPANEL, CloudPanel, ISPmanager, cPanel,
  Virtualmin и HearthPanel ([GitHub](https://github.com/HearthPanel/hp-migrate)).
- [HearthPanel](https://hearthpanel.ru/) — панель хостинга, закрытая бета.

## Поддержать проект

Если htconv сэкономил вам время, его развитие можно поддержать через [Ko-fi](https://ko-fi.com/coderanton),
[PayPal](https://paypal.me/AntonCosencov) или [Boosty](https://boosty.to/coderanton).

## Лицензия

Apache License 2.0 — см. [LICENSE](LICENSE) и [NOTICE](NOTICE). Сторонние компоненты и их лицензии перечислены в
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES). Изменения перечислены в [журнале изменений](CHANGELOG.ru.md).
