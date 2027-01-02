**English** | [Русский](README.ru.md)

# htconv

Converts web server rules between Apache `.htaccess` and nginx, in both directions, with the real semantics of
both servers: rewrites and their flags, `Redirect*`, access rules, headers, caching, error pages, MIME types and
more. Whatever cannot be expressed exactly is not converted “approximately”: it goes to a note with the line
number and the reason.

The converter is tested differentially: the same requests are sent to a real Apache with the `.htaccess` and to a
real nginx with the converted rules, and the responses (status, `Location`, headers, body) must match.

There are two ways to use it:

- **Website** — <https://htconv.dev>. Runs entirely in the browser (Go compiled to WebAssembly): the rules never
  leave your computer. An offline archive of the same site is available too.
- **Command line** — the `htconv` binary for Linux, macOS and Windows. Converts a single file or a whole site
  directory with all its `.htaccess` files.

## Example

A redirect and a front controller, as in WordPress:

```apache
RewriteEngine On
RewriteRule ^old-page$ /new-page [R=301,L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
```

`htconv convert --from apache --to nginx .htaccess` gives directives for the site's `server { }` block. Besides
the rules themselves, the output reproduces what Apache does on its own: `.ht*` files are denied, and a directory
requested without a trailing `/` gets a 301 to the `/` URL from mod_dir:

```nginx
# .ht* files are denied, as in Apache by default
if ($uri ~ "/\\.ht[^/]*$") { return 403; }
# directory without a trailing “/”: rule redirects still apply, but mod_dir replaces the result of an internal rewrite with a 301 to the “/” URL (with DirectorySlash Off — 403 unless rules rewrote the URL)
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

The comment above each line names the source line. The same text pasted into <https://htconv.dev> gives the same
result.

## CMS rules converted

The site has a page for the stock `.htaccess` of popular CMS and frameworks: the original file, its nginx
version made by the current converter, and the notes. All of them are listed at <https://htconv.dev/cms.html>:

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

The same pages in Russian are under <https://htconv.dev/ru/>.

## Command line

### Install

Download the archive for your system from the [releases](https://github.com/HearthPanel/htconv/releases) page,
check it against `SHA256SUMS` and put `htconv` somewhere in your `PATH`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf htconv-0.4.5-linux-amd64.tar.gz
sudo install htconv-0.4.5-linux-amd64/htconv /usr/local/bin/
```

Or build it with Go 1.27+:

```sh
go install github.com/HearthPanel/htconv/cmd/htconv@latest
```

### Examples

```sh
# one .htaccess → nginx server-level directives (notes go to stderr)
htconv convert --from apache --to nginx /var/www/site/.htaccess

# a whole site: every .htaccess below the directory, one block of nginx directives
htconv convert --from apache --to nginx /var/www/site > site-rules.conf

# standard input; the target nginx has the headers-more module
cat .htaccess | htconv convert --from apache --to nginx --nginx headers-more -

# nginx → .htaccess; --layout dirs puts plain `location /dir/` rules into that directory's .htaccess
htconv convert --from nginx --to apache --layout dirs rules.conf

# write the .htaccess files into a site directory (existing files are never overwritten)
htconv convert --from nginx --to apache --layout dirs --out /var/www/site rules.conf

# notes, output comments and messages in Russian (default: from the locale; English without one)
htconv convert --lang ru --from apache --to nginx .htaccess

# JSON for scripts: {"text": …, "files": {…}, "notes": [{"file", "line", "text", "src"}]}
htconv convert --from apache --to nginx --json .htaccess
```

The output of `--to nginx` is a set of directives for the `server { }` block of the site. Exit codes: `0` — done
(notes may still be printed), `1` — a file could not be read, parsed or written, `2` — wrong arguments.

### Flags

| Flag | Meaning |
|---|---|
| `--from apache\|nginx`, `--to nginx\|apache` | direction |
| `--nginx merge\|headers-more\|plain` | target nginx: `merge` (default) — nginx.org 1.29.3+ with `add_header_inherit merge;` in `server`; `headers-more` — the headers-more module (nginx packages of Ubuntu and Debian); `plain` — older nginx without the module, server-level headers lost in locations are listed in notes |
| `--php-pass ADDR` | `fastcgi_pass` of the site's PHP (e.g. `unix:/run/php/php.sock`): rules that rewrite to `index.php/path` get their own location with `PATH_INFO`; without it they are listed in notes |
| `--front /index.php` | the site's front controller: a matching `FallbackResource` is not converted |
| `--panel-auth` | password protection is configured elsewhere (a hosting panel): `AuthType` / `AuthUserFile` go to notes only |
| `--own-root DIR` | the directory of a site that works on this server (`/srv/www/site`): an `AuthUserFile` inside it is used as is, without a note |
| `--header-inherit-merge` | nginx → apache: the source nginx has `add_header_inherit merge` |
| `--builtin-location REGEX` | nginx → apache: a regex location of the source server outside the converted text, e.g. `'\.php$'` (repeatable) |
| `--layout single\|dirs` | nginx → apache: one root `.htaccess` (default) or one per directory |
| `--out DIR` | nginx → apache: write the files into `DIR` instead of standard output |
| `--map NAME=FILE` | a `RewriteMap` table for `${NAME:key}`: a `txt:` file or `dbm:FILE` (the text source for `httxt2dbm`); repeatable |
| `--lang en\|ru` | language of notes, output comments and messages (default: from `LC_ALL`, `LC_MESSAGES`, `LANG`; English when the locale's language has no dictionary) |
| `--json` | JSON output |

### Languages

`htconv --help` lists the languages. Each one is a dictionary `webrules/i18n/<lang>.json`, built into the binary:
`name`, the command line messages (`cli`) and the notes (`notes`, keyed by the catalog `webrules/i18n/messages.json`).
To add a language, copy `en.json` to `<lang>.json`, translate the values (keep `%s`, `%d`, `%q` and `{0}`, `{1}` …)
and run `go test ./webrules/i18n`: it checks that every message is translated and the placeholders match. A message
without a translation stays in the source language, English; in `--json` the note keeps its original in `src`.

## Requirements

- **nginx 1.29.3+ for `--nginx merge`** (the default for headers). The merge mode relies on `add_header` inheritance
  that appeared in 1.29.3. htconv does not write `add_header_inherit merge;` itself: add it to the `server` or `http`
  block. Without it a `location` with its own `add_header` drops the server-level headers — for example, a header
  meant for an error page (`location @hp_error404`) is lost. For older nginx use `--nginx plain`: headers are repeated
  in every `location` instead.
- Differential tests run on nginx 1.31 and Apache 2.4.72. Older Apache 2.4 releases may differ in edge cases.

## Known limitations

htconv is young. Everything below is reported in a note when it occurs, but it is not converted:

- **Context.** The input is `.htaccess` or nginx `server`-level directives. `httpd.conf`, `<VirtualHost>`,
  `<Directory>` and the nginx `http` level are not read. nginx directives that `.htaccess` cannot hold (`proxy_pass`,
  `fastcgi_*`, `limit_req`, timeouts, buffers, `gzip_comp_level` and other compression settings) go to notes.
- **Symbolic links.** A directory is read without following links. A link with an `.htaccess` behind it gets a note:
  Apache applies those rules, nginx will not until they are converted separately.
- **Access rules in `.htaccess`.** From nginx, denials become rewrite rules of the root `.htaccess`. A folder whose own
  `.htaccess` has `RewriteEngine On` does not get them: repeat them there. If the nginx rules ran only some scripts
  (`location ~ ^/index\.php`), Apache still runs every `.php` file. Notes say both.
- **Size.** Rules that grow past 8 MB or take too many steps are not converted: the result closes the site (403).
- **mod_headers.** `Header echo` and `edit`, `edit*`, `merge`, `setifempty` that depend on request headers;
  `RequestHeader`; formats other than `%{NAME}i`, `%{NAME}e` and `%%` (`%t`, `%D`). For PHP the note on
  `RequestHeader set|unset` gives the `fastcgi_param HTTP_…` line to paste; the note on
  `Header edit Set-Cookie` points to PHP's `session.cookie_*` settings.
- **mod_setenvif / mod_env.** `SetEnv`, `PassEnv`, `UnsetEnv`; a `SetEnvIf` attribute that is a regular expression
  over header names (`^User-Ag`): nginx cannot iterate request headers by pattern. For PHP the note on `SetEnv` gives
  the `fastcgi_param` line to paste; the other way, the note on `fastcgi_param` gives `SetEnv` or `RequestHeader`.
- **PHP settings.** `php_value` and `php_flag` belong to the site's PHP settings. Inside `<IfModule mod_php….c>` or
  `<IfModule lsapi_module>` the block has no effect under PHP-FPM, so htconv skips it, and the note lists the settings
  in case PHP ran as a module on the old server.
- **mod_rewrite.** `RewriteMap` of types `prg:`, `rnd:`, `int:` and `dbd:` (`txt:` and `dbm:` work with `--map`);
  the `[P]` (proxy) and `[H]` (handler) flags; `[N]` loops; `TIME_*` conditions; `REDIRECT_*` variables that only
  exist after an internal redirect.
- **Conditions that cannot be converted.** A `RewriteRule` whose `RewriteCond` cannot be converted is not converted
  at all, with a note: dropping the condition would make the rule fire wider than the original. A denial (`[F]`,
  `[G]`) is the exception: it works without the condition, unless it would close the whole site. Integer comparisons
  `-eq`, `-ne`, `-lt`, `-le`, `-gt`, `-ge` are converted into regular expressions over the value, with Apache's
  reading of the number (leading spaces and sign, digits up to the first other character, `0` for a value without
  digits); the number is written right after the operator, `-gt10`, as Apache requires (`-gt 10` makes Apache answer
  500 for the whole directory, so htconv refuses it too). Limits are up to 9 digits; a value with more significant
  digits matches neither the comparison nor its negation, where Apache would wrap the number around. Comparisons
  with a variable on the right side (`-gt%{ENV:LIMIT}`) are not converted.
- **nginx → `.htaccess`.** `map` blocks with `hostnames`, `include` or captures in values (plain `map` blocks are
  converted into `RewriteRule … [E=…]`, including the ones written from `RewriteMap`; a table of more than 200 keys
  gets a note, since Apache checks every rule on each request); `$request_time` and similar variables that Apache has no equivalent for;
  per-location compression; `expires @time` and expiry with variables. `RewriteMap` itself cannot live in
  `.htaccess`: it is a server-level directive, so a map from `--map` must be declared in the virtual host.
- **Round trips.** Converting the output back again is supported and tested, but the rules grow longer than the
  original, and conditional headers built from variables do not always come back.

## Differences by design

These are not bugs: the two servers behave differently, and htconv keeps the behaviour that is safe for a real site.

- **Apache quirks are not reproduced.** Behaviour known from the “Confusion Attacks” research (double decoding,
  `%3F` and `%2F` inside `$N`, `%00`, `file.php/x.css` handler confusion), the 403 that Apache 2.4.57+ / 2.4.60+
  returns for `?`, spaces or control characters coming from `$N`, and Apache's 500 on rewrite loops: nginx serves
  the request the safe way.
- **Escaping with `[B]`, `[BNP]`, `[BCTLS]`.** Apache writes a space as `+` and hex in lowercase; nginx writes `%20`
  and uppercase hex. Both decode to the same address.
- **`Vary` from rewrite conditions.** Apache adds only the headers of the conditions it actually evaluated (an
  `[OR]` chain stops at the first match); nginx sends all of them, which is safe for caches.
- **`[C]` chains, `QSL`, relative redirects without `RewriteBase`.** Apache's result depends on the per-directory
  prefix it strips and adds back; htconv writes the address the rule means, not the file system path Apache would
  leak.
- **Expiry.** When `Header set Cache-Control` replaces mod_expires' header, Apache still sends mod_expires'
  `Expires`. nginx's `expires` cannot send one without the other, so with `max-age`, `s-maxage`, `no-cache` or
  `no-store` htconv turns `expires` off (`Cache-Control` wins over `Expires` in every cache anyway), and with other
  values (`public`, `private`) keeps it: `Cache-Control: max-age=N, public` means the same as Apache's pair. An expiry
  set in a `location` becomes `Cache-Control: max-age` in `.htaccess`, without `Expires`. nginx counts a mixed
  “access” / “modification” expiry from the request time, so it can differ by a second or two.
- **File tests.** nginx checks neither the size nor access: `-s` (not empty) becomes `-f`, so an empty file counts
  as not empty (`!-s` is false on it); `-F` becomes `-f`. `-U` is a subrequest that runs no handler: Apache finds it
  true for any URL access allows, a missing file included, so it becomes an always true condition (URLs closed by
  `Require` or a password are not told apart). Each comes with a note. nginx does not see symbolic links: `-l`, `-L`, `-h` are false, and the negated form
  is accepted only next to `!-f` and `!-d` on the same string (the front controller pattern), where only a dangling
  link differs; elsewhere the rule is not converted.
- **Success codes without a body.** `return 204` and `RewriteRule … - [R=204]` are the same. For other 2xx codes
  (`return 200;`, `[R=200]`) Apache sends its own HTML page (“200 OK”), nginx an empty body; a note says so. For an
  answer to `OPTIONS` this usually makes no difference.
- **Error pages from PHP.** A missing `.php` file is answered by PHP-FPM in nginx and by Apache itself, so headers
  set without `always` may differ on that 404.
- **Precompressed files.** `file.js.gz` served through a rewrite gets the right `Content-Encoding` and, when `.gz` has
  no type of its own (`RemoveType gz`, or `.br`), the type of `.js` from its own `location`, as in Apache. The
  extensions from the rule's pattern (`\.(css|js)$`) or its target (`index.html.gz`) get one, and so do common web
  types (`css`, `js`, `mjs`, `json`, `svg`, `html`, `htm`, `xml`, `txt`) requested directly; other files get the type
  of their last extension. Without `RemoveType gz` Apache sends `application/gzip`, nginx `application/octet-stream`
  (a note says so). In nginx `gzip_static on` does the same job by itself.

## Website and offline version

The site is in [`site/`](site/): Vite + TypeScript, no runtime dependencies. You need Node.js and npm, and Go 1.27+
to build the core.

```sh
cd site
npm ci
npm run wasm      # core → src/wasm/ (htconv.wasm, wasm_exec.js) and the message catalog
npm run dev       # http://localhost:5173/preview/
npm test          # unit tests
npm run build     # the site → dist/
npm run e2e       # browser tests (Playwright) on the built site
npm run offline   # offline archive → dist-offline/
```

Browsers do not run the offline version from `file://` (module scripts and WebAssembly are blocked for local files):
unpack the archive and serve the folder with any static server, for example:

```sh
cd htconv-offline && python3 -m http.server 8000   # then open http://127.0.0.1:8000/
```

## Repository layout

| Path | What it is |
|---|---|
| `webrules/` | the converter: parsers of `.htaccess` and nginx, both directions, notes |
| `webrules/convcli/` | the command line shared by `htconv convert` |
| `webrules/i18n/` | dictionaries (`<lang>.json`) and the message catalog |
| `cmd/htconv/` | the `htconv` binary |
| `cmd/htconv-wasm/` | the WebAssembly entry point for the website |
| `site/` | the website and the offline version |
| `scripts/release.sh` | release binaries for linux / darwin / windows × amd64 / arm64 and `SHA256SUMS` |

```sh
go test ./...                 # converter tests
scripts/release.sh            # binaries → dist/
```

## Related projects

- [hp-migrate](https://hearthpanel.com/migrate/) — moves websites between Plesk, HestiaCP, FASTPANEL, CloudPanel, ISPmanager, cPanel,
  Virtualmin and HearthPanel ([GitHub](https://github.com/HearthPanel/hp-migrate)).
- [HearthPanel](https://hearthpanel.com/) — hosting control panel, in closed beta.

## Support the project

If htconv saved you time, you can support its development via [Ko-fi](https://ko-fi.com/coderanton),
[PayPal](https://paypal.me/AntonCosencov) or [Boosty](https://boosty.to/coderanton).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components and their licenses are
listed in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES). Changes are listed in [CHANGELOG.md](CHANGELOG.md).
