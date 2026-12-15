# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/HearthPanel/htconv/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/HearthPanel/htconv/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/HearthPanel/htconv/releases/tag/v0.1.0
