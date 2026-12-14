# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/HearthPanel/htconv/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/HearthPanel/htconv/releases/tag/v0.1.0
