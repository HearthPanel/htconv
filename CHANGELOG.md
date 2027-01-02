**English** | [Русский](CHANGELOG.ru.md)

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.5] - 2027-01-02

### Added

- Links to our other projects in the README and in the footer of the pages: hp-migrate moves whole websites between hosting panels,
  HearthPanel is the panel itself. The rule translator has not changed.

## [0.4.4] - 2027-01-01

### Fixed

- Rules with a very large regular expression, for example hundreds of repeats like `a{1000}` in one line, are converted quickly and
  without extra memory. The expression itself goes to nginx as it is.
- Denials inside an `<IfModule LiteSpeed>` block are no longer lost: rules and redirects that answer 403, 404 or 410 and access
  restrictions are converted, the other lines of the block are not, and a note says so. The same refusal in a block of another
  unknown module is not converted, but now a note tells about it.
- The blocks `<IfModule mod_access.c>` and `<IfModule mod_auth.c>`, modules of the times of Apache 1.3 and 2.0, no longer close the folder:
  they do nothing in the Apache of today. When such a block holds a denial, a note says so.

## [0.4.3] - 2027-01-01

### Fixed

- An `.htaccess` with deeply nested `<IfModule>` blocks of an unknown module is converted at once.
- The line number in the notes on nginx directives is right after a line that ends with a backslash inside a word, too.
- nginx directives are read the way nginx itself reads them. A word with `}` inside, such as `rewrite ^/a}b$ /c;`, no longer gives an error, and a
  block right after `\$` does not run into the word. A text nginx would not accept, such as `{2}` in an unquoted regular expression, is read as before.

## [0.4.2] - 2026-12-30

### Fixed

- Files that `SetHandler` or `ForceType` inside `<Files>` or `<FilesMatch>` ran as PHP, for example `.inc` or a script without an extension, are
  closed in nginx (403), as those of `AddHandler` already were: nginx sent their source code. The same goes for files whose
  requests `SetHandler "proxy:http://…"` passed to an application; the note asks for a `location` of their own.
- A target of `RewriteRule` with escaped signs, as cPanel writes them (`https\:\/\/example\.com\/a\?b\=1`), leads to the same address as in Apache.

## [0.4.1] - 2026-12-30

### Added

- The changelog page has a feed of its own (Atom, `changelog.xml`) with every release.
- Command line: with `--json`, the list `denied` names the places the rules close to everyone or to all but some addresses.

### Fixed

- `AddOutputFilterByType DEFLATE` and `AddCharset` with a MIME type longer than 46 characters, for example the one of OpenDocument
  presentations: nginx refused the whole configuration. Such types are left out, and a note names them.
- The dates of the pages in the website's `sitemap.xml` match the pages again.
- The introduction to a release on the changelog page is no longer cut into separate lines.

## [0.4.0] - 2026-12-26

This release is about access: a rule that closes something must not get lost in the conversion. Results can be stricter
than before, so read the notes and convert again the rules you converted with an earlier version.

### Added

- Passwords for part of a site are converted: `AuthType Basic` inside `<Files>`, and a directory that takes its password
  settings from the `.htaccess` above it.
- More access rules are converted: `<RequireAll>`, `<RequireAny>` and `<RequireNone>`, `Require not ip`, `Require local`,
  `Require user`, IPv4 networks with any mask, `<If>` with `||`. From nginx: IPv6 networks in `allow` and `deny`.
- A note about a symbolic link with an `.htaccess` behind it: its rules are not read and have to be converted separately.
- Command line: `--own-root DIR` for a site that already works on this server (a password file inside `DIR` gets no note
  about the old server); with `--json`, the list `protected` names the places that have a password.

### Changed

- A restriction that cannot be converted exactly now closes its place, and a note says so. Before, such a line only got a
  note and the place stayed open: `Require group`, `AuthType Digest`, a password only for some methods
  in `<Limit>`, unknown addresses in `allow`.
- A denial whose condition cannot be converted now works without the condition, for all requests to its addresses. If it
  covers the whole site, the rule is left out as before, with a note.
- Where Apache had PHP turned off (`php_flag engine off`), or an nginx location served files without running PHP, scripts
  are now closed (403).
- Size limits: a line up to 8 KB, up to 64 nested blocks, up to 8 MB of result. A longer line or deeper nesting is an
  error; rules that grow too large give a result that closes the site (403), with a note, until they are shortened.
- Some requests with a line break in the address, or with `..` in a path taken from the address, now get 400.
- The original text of messages, the field `src` in `--json`, is now English instead of Russian. The text you see depends
  on `--lang`, as before.

### Fixed

- A directive inside `<Files>` or `<FilesMatch>` no longer acts on the whole directory. `RewriteEngine Off` for images
  used to turn off all pretty URLs, and inner pages answered 404. What cannot be limited to files gets a note.
- Headers and cache lifetimes after an internal rewrite follow the new address, as in Apache.
- `RewriteMap` tables with similar names no longer share one variable.
- Large `.htaccess` files are converted in reasonable time and memory.
- nginx → `.htaccess`: the host name is compared without its port, a trailing dot and letter case, and a comparison with
  a variable works.
- nginx → `.htaccess`: notes say that rules of the root file do not reach a folder that has its own `RewriteEngine On`,
  and that Apache runs every `.php` file even if nginx ran only some of them.
- Files not in UTF-8: the website names them and does not load them; `--json` stays valid, with a note about the line.
- Website: after a failure the converter restarts, and the previous result, which belonged to another text, is removed.
- CMS pages: the short configs of Drupal, OpenCart, phpBB, PrestaShop, Shopware and TYPO3 close the same files as the
  original rules, and the text says where to put them and what to change for a subdirectory.
- The website loads its scripts at low priority, so they do not compete with the page itself.

### Security

- `.htaccess` → nginx: denials and passwords also apply to the address after an internal rewrite, and an `.htaccess` in a
  subdirectory no longer lifts the denial of its parent by mistake.
- nginx → `.htaccess`: denials are no longer lost next to `break`, in `return 403` with a text, or for an address that
  continues after a script name; `.htaccess` and `.htpasswd` stay closed.
- A value from the source rules (a header, a name, a path) stays a value and cannot add a directive to the result.
- A `$` in `AuthName`, `RewriteBase`, `AddDefaultCharset`, `AddCharset` and `AddType` no longer becomes an nginx variable:
  in the password dialog it is dropped, the other lines are left out, each with a note.
- Named groups, `(?<name>…)`, become plain ones in the nginx output: for nginx a group name is a variable shared by all
  sites of the server. An expression that refers to its own group by name, `\k<name>`, keeps the names.
- Command line: `--out` writes only inside the given directory, also when there are symbolic links in it, and control
  characters from the source files do not reach the terminal.

## [0.3.2] - 2026-12-20

### Fixed

- `htconv convert -h` and a wrong flag print the usage line in the language of the output:
  `Usage: htconv convert [flags] PATH|-`, in Russian `Использование: htconv convert [ключи] ПУТЬ|-`, instead of Go's
  English `Usage of convert:`.
- Converting the converter's own `.htaccess` back to nginx is quiet: its subrequest rules
  (`RewriteCond %{IS_SUBREQ} =true` with `E=HP_LOC:,E=HP_PFX:` or `E=HP_SUBLOC:%{ENV:HP_LOC}`) are dropped without a
  note, as nginx has no subrequests, and there is no note on `%2F` in the path, as the source was nginx. Only these
  exact forms are recognized: a site's own rule on `IS_SUBREQ` keeps its note.
- The Russian help of `htconv convert` shows flag defaults in Russian: `(по умолчанию …)` instead of `(default …)`.

## [0.3.1] - 2026-12-19

### Added

- `README.ru.md` and `CHANGELOG.ru.md`: the README and this changelog in Russian, with a language switch at the top
  of each file. Tests keep the translations in step: the outline, commands, links and tables of the README; the
  versions, sections, items, code and links of the changelog. Release archives include all four files.
- Go API (`webrules/i18n`): `Bundle` and `NewBundle` — a catalog with its dictionaries in one directory, so another
  program translates its own messages the way the converter does; `Bundle.Check` lists missing and stray
  translations and format verbs that differ from English; `FromEnv` picks the language of a command line tool by
  the locale.

### Changed

- Go API: `convcli.LangFromEnv(getenv)` takes no default language. Without a locale, with `C` / `POSIX` or with a
  language that has no dictionary it gives English, as `i18n.FromEnv` does; `htconv` behaves as before.

### Fixed

- nginx → `.htaccess`, second round (from the converter's own nginx): a location without a password inside a
  protected site (`auth_basic off`) goes back into `<If>` with the guard for subrequests, as in the first round.
  `DirectoryIndex` looks up a missing `index.php` with a subrequest, and the site's password turned the directory
  listing of that location into 401.
- nginx → `.htaccess`: a condition on the converter's own label (`$hp_e_…`, such as the location of the request)
  reads `REDIRECT_…` only when this pass set no label. An error page or an index file with a location of its own no
  longer gets the headers of the location before the internal redirect (`Cache-Control: no-store` of `/api/` on
  `/404.html`).
- nginx → `.htaccess`, second round: `expires` of a location comes back as `Header always set Cache-Control max-age=…`
  by the location label instead of a note that the cache lifetime is not converted.

## [0.3.0] - 2026-12-19

### Added

- `.htaccess` → nginx: one note per translation with `RewriteRule`s about `%2F` in the path. Apache answers 404 to it
  before any rules (`AllowEncodedSlashes Off`), nginx decodes it into `/`. The check is not added: it would break URLs
  that need `%2F`; the note shows how to add it by hand.
- nginx → `.htaccess`: `map $sent_http_content_type` (the h5bp server configs) with `add_header` becomes one `Header`
  line per value on `%{CONTENT_TYPE}`, in nginx's order of keys; with `expires` it becomes `ExpiresDefault` and
  `ExpiresByType` (`epoch` and `-1` through `Header`). It was a note.
- nginx → `.htaccess`: `return 204;` and other 2xx codes without a text become `RewriteRule … - [R=N]` (204 exactly;
  for 200, 202 and the like a note: Apache answers with its own HTML page, nginx with an empty body). `.htaccess` →
  nginx notes the same difference for `[R=200]`. It was "not converted".
- Notes with a line to paste: `SetEnv` and `RequestHeader set|unset` → the `fastcgi_param` for PHP; nginx
  `fastcgi_param` → `SetEnv` or `RequestHeader` for PHP; `Header edit Set-Cookie` → PHP's `session.cookie_*`
  settings.
- `.htaccess` → nginx: `SSLRequireSSL` is converted. A request over plain HTTP gets 403 before any rules, as mod_ssl
  answers in the access phase; `Require all granted` of `<Files>` or of a subdirectory does not lift it, as in Apache,
  and inside `<Files>` it covers those files only. nginx → `.htaccess` gives it back as
  `<If "%{HTTPS} !~ m#^on$# …"> Require all denied </If>`, the same rule. It was a note with a line to paste.
- `.htaccess` → nginx: `CGIPassAuth` gets the same note as `[E=HTTP_AUTHORIZATION]`: nginx passes `Authorization`
  to PHP itself. It was "move it manually".
- `.htaccess` → nginx: `<IfModule mod_php….c>` / `<IfModule lsapi_module>` with `php_value` / `php_flag` was skipped
  silently; now a note lists the settings to move to the site's PHP settings.

### Changed

- `.htaccess` → nginx: `!-f` and `!-d` on the same `%{REQUEST_FILENAME}` (the front controller of CodeIgniter,
  WordPress, Laravel) become one `!-e`, as `FallbackResource` does. The rule is now a single
  `if (!-e "${request_filename}") { rewrite … last; }` without the `$hp_rN` flag and without the
  "directory without a trailing slash" check, which cannot fire there. Not merged under `[OR]` or for `!-f` alone.
- `.htaccess` → nginx: a rule that answers at once (`[R]`, `[F]`, `[G]`) with `[OR]` conditions, such as the redirect
  to `https://www.`, becomes one `if` per condition without the `$hp_rN` flag and its `$hp_rN_gJ` groups.
- `.htaccess` → nginx: the front controller as the last rule next to `Redirect`/`RedirectMatch` becomes
  `set $hp_fcN $hp_alias; if (-e …) { set $hp_fcN 1; } if ($hp_fcN = 0) { rewrite … last; }` without `$hp_endN`.
  nginx → `.htaccess` folds it back into `RewriteCond` + `RewriteRule [L]`.

### Fixed

- Round trips `.htaccess` → nginx → `.htaccess` no longer grow with every round (Contao 27 → 45 → 53 nginx variables,
  now 27 → 25 → 25; SilverStripe 5 → 10 → 13, now 5 → 6 → 6):
  - nginx → `.htaccess` reads back its own form of complex rules: groups of the rule in conditions (`$hp_prN`) as `$N`,
    test strings of conditions (`$hp_tK`) in the condition itself, targets led by the directory base or a variable
    (`$hp_pK` / `$hp_tN`) as relative ones;
  - nginx → `.htaccess` folds a header turned on by an environment variable (`$hp_ehN`) back into
    `Header add Name value env=VAR`, without `hp_ehN` variables and without restoring `REDIRECT_VAR` (`add`, as
    nginx's `add_header` does not replace the application's header);
  - `.htaccess` → nginx reads back `hp_uri`, which nginx → `.htaccess` sets for checks after a rewrite without a flag,
    as `$uri`.
- More round trips settle by the third round, with the same nginx on the third and fifth (Joomla, WordPress
  Multisite, BulletProof Security, SilverStripe):
  - Joomla's precompressed files (`RewriteRule "\.js\.gz$" "-" [T=text/javascript]`): the locations with only
    `types { } default_type` go back as `ForceType` inside `<If>` without the location selection rules, and come
    back to nginx as the same locations;
  - an `[OR]` chain without `%N` keeps the source order in nginx (`-f [OR] -d` was reversed on every round);
  - the `Vary` that mod_rewrite adds for the headers its conditions read folds back into the rule instead of a
    `$hp_mhN` variable and an `[NV]` condition;
  - an `[S=N]` skip goes back as one rule with `[E=…]` instead of doubled guards and resets;
  - a rewrite without `[L]` into an area denied by `<If>` (SilverStripe's `.ss` files in `public/`): nginx checks
    access again after the rewrite, as Apache evaluates `<If>` again after the internal redirect, and the round no
    longer adds a second `<If>` for the same files.
- `.htaccess` → nginx: a target `%{ENV:BASE}/$1` in the root no longer gets an extra `/` before the variable.
- `.htaccess` → nginx: `Header add … env=VAR` with `VAR` set by a `RewriteRule [E=…]` was not converted; now it is
  converted as `Header set … env=VAR` is.
- nginx → `.htaccess`: an nginx variable named `$hp_pcN` or `$hp_prN` outside the converter's own folded rule became a
  backreference (`RewriteCond $1 =x`, which never matches); now it is `%{ENV:…}`.
- nginx → `.htaccess`: a flagless `rewrite` to a path with a comma or a space gets a note: the path cannot go into
  `[E=hp_uri:…]`, so later `$uri` conditions in `.htaccess` test the old path.

- nginx → `.htaccess`: a redirect to `…${hp_ru}?` (`%{REQUEST_URI}` without `[NE]` in the source) goes back without
  `[NE]`, so Apache escapes a non-ASCII path as before instead of sending raw UTF-8 in `Location`.
- nginx → `.htaccess`: `[R]` with `%N` and `[OR]` conditions folds back into `RewriteCond … [OR]` in the source order
  instead of environment variables.
- `.htaccess` → nginx: the short redirect with `[OR]` conditions lists its `if` lines in the source order (they were
  reversed, so the order flipped on every round trip) and its `rewrite` takes `^/`, as the one-condition form does.
- `.htaccess` → nginx: a 301/302 redirect to `%{REQUEST_URI}` becomes `return 301 "…${hp_ru}"` instead of
  `rewrite … permanent`, which decoded part of the path (`%3C` → `<`, `%3F` → `?`) in `Location`. nginx → `.htaccess`
  folds it back into `RewriteRule … [R=301,L]`.
- `.htaccess` → nginx: with `[NE]`, spaces, `"`, `#`, `%` and tabs of the path go to `Location` decoded, as Apache
  sends them (`/x%20y` → `/x y`); other control characters and `?` keep their original encoding.
- `.htaccess` → nginx: the note about the query string of the directory 301 appears once per file instead of on
  every rule, and not on rules that never match a directory.

## [0.2.0] - 2026-12-15

### Added

- `--lang`: converter notes, comments in the output and command line messages in the chosen language — `en` or
  `ru` for now (`htconv convert --lang ru …`). Without the flag the language comes from `LC_ALL`, `LC_MESSAGES`,
  `LANG`; a language without a dictionary falls back to English with one warning. `htconv --help` lists the
  languages. A new language is one file, `webrules/i18n/<lang>.json`, with no code change.
- `--json`: a translated note keeps its original text in `src`.
- Go API: `webrules.Localize`, `LocalizeResult`, `TranslateText`, `TranslateOutput`, `Langs`.
- Website: notes and output comments are translated by the same dictionaries as the command line.
- nginx → `.htaccess`: a note on a `map` of more than 200 keys (Apache checks every resulting rule on each request;
  `RewriteMap` in the virtual host is faster for a big table).

### Fixed

- `.htaccess` → nginx: `ExpiresActive` and `ExpiresDefault` inside `<If>` are converted (the types of `ExpiresByType`
  keep their own lifetime under the same condition). The converter now reads its own nginx → `.htaccess` output, so
  the round trip apache → nginx → apache → nginx keeps the cache lifetime of subdirectories (Roundcube, Zen Cart).
- nginx → `.htaccess`: the lifetime of a type within a subdirectory goes back to `<If>` instead of the note «cache
  expiry for subdirectories and complex expiry conditions are not converted».
- nginx → `.htaccess`: a redirect from a subdirectory `.htaccess` whose target starts with a variable
  (`%{ENV:BASE}/$1`, Contao, Symfony) goes back to `RewriteRule … [R=301]` instead of the note «if: variable $hp_sub
  is not converted»; a note says that a relative value would get `/`, not the subdirectory, as its base.
- nginx → `.htaccess`: the converter's own DirectoryIndex emulation goes back as `DirectoryIndex` inside `<If>`
  instead of dozens of literal rewrite rules, and `.htaccess` → nginx accepts `DirectoryIndex` inside `<If>`. The
  round trip keeps the cache lifetime of a subdirectory index file (Zen Cart `admin/`) and uses fewer variables.
- nginx → `.htaccess`: the converter's own expiry guards (`$hp_exrN`) are recognised, and the lifetime of a type
  within a subdirectory goes back as `<If> ExpiresByType … </If>`; `.htaccess` → nginx accepts `ExpiresByType` inside
  `<If>`. The second round of Zen Cart no longer gives 78 notes «environment variable [E=hp_exrN:1] is not converted».
- nginx → `.htaccess`: access gates (`Require all denied`, `<LimitExcept>`) go back as `<If> Require all denied </If>`
  instead of rewrite rules with `E=hp_a…`; no `AddType` for types Apache already knows (css, png, html…).
- `.htaccess` → nginx: conditions on disjoint paths are not narrowed with `!~`, and `Header add` of one name on
  disjoint paths shares one variable. Zen Cart round trip: 231 → 150 variables, no `variables_hash_max_size` warning.
- Round trip apache → nginx → apache keeps `AddType` of a type nginx already knows but Apache's table may not
  (Debian serves `.rss` as `application/x-rss+xml`): the nginx output keeps it as a `# htconv: AddType …` comment.
- nginx → `.htaccess`: `include mime.types; types { … }` gives no `AddType` for types Apache already has (css, png…)
  and no notes about the include or the replaced type table.
- English notes use plural forms («201 keys», «1 key»).
- `--lang` with a language that has no dictionary: the warning is in English.
- `.htaccess` → nginx: a precompressed file a rule rewrites to (`app.js` → `app.js.gz`, `index.html.br`) gets the
  type of the extension before `.gz` / `.br` when that one only sets the encoding (`RemoveType gz`, `.br`), and
  headers chosen by `%{CONTENT_TYPE}` (h5bp's CSP, `Referrer-Policy` and others) are sent on it, as in Apache.
  `RemoveType` is read; `AddType text/css css.gz` gets a note that Apache never matches a double extension.
- nginx → `.htaccess`: an expiry set for a path, such as a subdirectory, becomes `ExpiresDefault` in `<If>` instead
  of a note. Header variables that nginx resets before `rewrite … last` (`Header … env=NAME` converted from
  `.htaccess`) are no longer restored from `REDIRECT_…` on Apache's second pass, so a front controller no longer gets
  the header of the URL it was rewritten from (Contao's `Cache-Control` on `/assets/`).
- nginx → `.htaccess`: `$uri` tests after a server-level `rewrite` without a flag now see the rewritten path, as in
  nginx (Apache keeps `%{REQUEST_URI}` unchanged within a pass). The round trip of SilverStripe's
  `rewrite ^/(.*)$ /public/$1` used to lose the denies of `public/.htaccess`: `/.env`, `/composer.json` and
  `/vendor/…` were served instead of 403.
- `.htaccess` → nginx: `AddType text/css .css.gz` outside `<FilesMatch>` gets the double-extension note instead of
  being dropped silently. With `RemoveType gz` (or `.br`) common web types requested directly (`/b.js.gz`,
  `/plain.txt.gz`) get the type of the extension before `.gz`, not only rule targets. A rewrite to `.gz` without
  `RemoveType gz` gets a note: Apache sends `application/gzip`, nginx `application/octet-stream`.
- `.htaccess` ← nginx: the note about a `map` of more than 200 keys uses the right Russian plural forms.

## [0.1.0] - 2026-12-14

First public release.

### Added

- `.htaccess` → nginx: `mod_rewrite` (`RewriteEngine`, `RewriteBase`, `RewriteCond`, `RewriteRule` and its flags
  — `L`, `END`, `R`, `F`, `G`, `NC`, `OR`, `QSA`, `QSD`, `NE`, `B`, `DPI`, `E`, `C`, `S`, `N` and others; what nginx
  cannot express goes to notes) with Apache's per-directory processing: repeated passes after an internal rewrite,
  `RewriteOptions Inherit`, `.htaccess` files of several directories in one nginx `server`.
- `.htaccess` → nginx: `Redirect`, `RedirectMatch`, `RedirectPermanent`, `RedirectTemp`, `ErrorDocument`,
  `Require` / `Order` / `Allow` / `Deny`, `<Files>`, `<FilesMatch>`, `<If>`, `<IfModule>`, `Header`, `ExpiresByType`,
  `AddType`, `AddDefaultCharset`, `AddCharset`, `DirectoryIndex`, `FallbackResource`, `Options -Indexes`, basic auth.
- nginx → `.htaccess`: `location` (prefix, exact, regex), `return`, `rewrite`, `if`, `try_files`, `add_header`,
  `expires`, `error_page`, `allow` / `deny`, `auth_basic`; one root `.htaccess` or one per directory.
- nginx → `.htaccess`: `gzip` → `mod_deflate`, `expires modified`.
- `RewriteMap` tables from files (`--map NAME=[txt:|dbm:]FILE`).
- nginx → `.htaccess`: plain `map` blocks → `RewriteRule … [E=…]`; request-header conditions get `[NV]`.
- `.htaccess` → nginx: lexicographic `RewriteCond` comparisons (`<`, `>`, `<=`, `>=`); `AddEncoding` follows the
  address after an internal rewrite (precompressed `.gz`); `Header set` without `always` keeps Apache's
  “responses of the application, not the server's own 301 and 404” rule; `Header set Cache-Control` over
  `ExpiresDefault` (`max-age`, `no-cache`, `no-store`) turns nginx `expires` off, so no second `Cache-Control`.
- Round trips keep `Options` and `LimitRequestBody` inside `<If>` and the expiry on rewritten files, without repeated
  lines.
- `.htaccess` → nginx: integer `RewriteCond` comparisons (`-eq`, `-ne`, `-lt`, `-le`, `-gt`, `-ge`). A rule with a
  condition that cannot be converted is left out with a note instead of firing without the condition.
- nginx → `.htaccess`: `ExpiresByType` comes with `AddType` of the nginx type, so the expiry does not depend on the
  distribution's `/etc/mime.types` (Ubuntu serves `.rss` as `application/x-rss+xml`).
- One `Vary: Accept-Encoding` when a rewrite condition and `Header append Vary` give the same name, also when that
  rule rewrites to a precompressed `.gz` / `.br` file and stops (`[L]`).
- `RewriteCond … -U` is an always true condition, as in Apache (the subrequest does not see a missing file);
  the notes on `-s` / `!-s` say how an empty file differs.
- Notes for everything that cannot be converted exactly, with the file, line and reason. Known gaps and differences
  by design are listed in the README.
- `htconv convert` command line for Linux, macOS and Windows (amd64, arm64).
- Website <https://htconv.dev> with the converter in WebAssembly, and its offline version.

[Unreleased]: https://github.com/HearthPanel/htconv/compare/v0.4.5...HEAD
[0.4.5]: https://github.com/HearthPanel/htconv/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/HearthPanel/htconv/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/HearthPanel/htconv/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/HearthPanel/htconv/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/HearthPanel/htconv/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/HearthPanel/htconv/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/HearthPanel/htconv/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/HearthPanel/htconv/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/HearthPanel/htconv/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/HearthPanel/htconv/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/HearthPanel/htconv/releases/tag/v0.1.0
