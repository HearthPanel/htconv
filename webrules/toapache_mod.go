// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Translates nginx module directives that have an Apache counterpart: expires → mod_expires / Cache-Control, charset →
// AddDefaultCharset, etag → FileETag, autoindex → Options Indexes, client_max_body_size → LimitRequestBody,
// auth_basic → AuthType Basic, valid_referers → the invalid_referer flag, types → AddType, internal, limit_except.

// silent — directives that have nothing to match in .htaccess and do not affect how the site works.
var silent = map[string]bool{
	"access_log": true, "error_log": true, "log_not_found": true, "log_subrequest": true, "sendfile": true,
	"tcp_nopush": true, "tcp_nodelay": true, "open_file_cache": true, "open_file_cache_valid": true,
	"open_file_cache_min_uses": true, "open_file_cache_errors": true, "server_tokens": true, "rewrite_log": true,
	"uninitialized_variable_warn": true, "add_header_inherit": true, "aio": true, "directio": true,
	"output_buffers": true, "postpone_output": true, "keepalive_timeout": true, "send_timeout": true,
	"client_body_timeout": true, "client_header_timeout": true, "reset_timedout_connection": true,
}

// moduleNotes — directives without a counterpart: the reason is in the note.
var moduleNotes = map[string]string{
	"gzip": "сжатие ответов задаёт сервер назначения (mod_deflate / mod_brotli)", "gzip_types": "", "gzip_vary": "",
	"gzip_comp_level": "", "gzip_min_length": "", "gzip_proxied": "", "gzip_static": "", "gzip_disable": "",
	"gzip_http_version": "", "gzip_buffers": "", "brotli": "", "brotli_types": "", "brotli_static": "",
	"brotli_comp_level": "", "zstd": "", "zstd_types": "",
	"root":              "корень сайта задаёт сервер назначения; другой root не переводится",
	"alias":             "alias (другой каталог для части адресов) в .htaccess не записать — перенесите вручную",
	"proxy_pass":        "проксирование в .htaccess — RewriteRule [P] и mod_proxy, который у хостинга обычно выключен; перенесите вручную",
	"fastcgi_pass":      "обработчик PHP задаёт сервер назначения",
	"include":           "include: подключаемый файл не прочитан — переведите его отдельно",
	"map":               "map — уровня http, в «Своих директивах» его нет; переведите вручную",
	"limit_req":         "ограничение частоты запросов у Apache — отдельные модули (mod_evasive и др.); не переводится",
	"limit_conn":        "ограничение числа соединений у Apache не задаётся в .htaccess",
	"limit_rate":        "ограничение скорости отдачи у Apache — mod_ratelimit (SetOutputFilter RATE_LIMIT); не переводится",
	"default_type":      "default_type: у Apache 2.4 типа по умолчанию нет — для нужных расширений добавьте AddType",
	"ssi":               "SSI у Apache — Options +Includes и AddOutputFilter INCLUDES; перенесите вручную",
	"sub_filter":        "замена текста в ответе у Apache — mod_substitute; перенесите вручную",
	"absolute_redirect": "", "port_in_redirect": "", "server_name_in_redirect": "",
	"resolver": "", "satisfy": "satisfy any|all: у Apache — RequireAny / RequireAll; перенесите вручную",
}

// charsetTypes — the charset_types list that applies to the block: its own, else the server's (nil: nginx default).
func (c *acv) charsetTypes(loc *nloc) []string {
	blocks := [][]NDirective{c.srvDirs}
	if loc != nil {
		blocks = [][]NDirective{loc.body, c.srvDirs}
	}
	for _, b := range blocks {
		for _, d := range b {
			if d.Name == "charset_types" && len(d.Args) > 0 {
				return d.Args
			}
		}
	}
	return nil
}

func (c *acv) noteOnce(line int, key, format string, a ...any) {
	if c.noted == nil {
		c.noted = map[string]bool{}
	}
	if c.noted[key] {
		return
	}
	c.noted[key] = true
	c.note(line, format, a...)
}

// module — nginx module directives. loc is the location or nil (server), gate is the location selection conditions.
// true means the directive is handled (translated or noted).
func (c *acv) module(x NDirective, loc *nloc, gate []acond) bool {
	if silent[x.Name] {
		return true
	}
	if loc == nil && c.gzipOn() && strings.HasPrefix(x.Name, "gzip") && x.Name != "gzip_static" {
		c.gzip(x)
		return true
	}
	if x.Name == "default_type" && locForceType(loc) != "" {
		return true // the location's «types { }» became ForceType
	}
	if x.Name == "include" && loc == nil && len(x.Args) == 1 && path.Base(x.Args[0]) == "mime.types" {
		// nginx's type table (ToNginx writes it before types {}): Apache has its own
		c.mimeInc = true
		return true
	}
	if why, ok := moduleNotes[x.Name]; ok {
		if why == "" || x.Name == "gzip" {
			switch {
			case strings.HasPrefix(x.Name, "gzip"), strings.HasPrefix(x.Name, "brotli"), strings.HasPrefix(x.Name, "zstd"):
				why = moduleNotes["gzip"]
			default:
				why = "у Apache в .htaccess пары нет"
			}
			c.noteOnce(x.Line, why, "%s: %s", x.Name, why)
			return true
		}
		c.note(x.Line, "%s", why)
		return true
	}
	other := func(s ...string) {
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line))
		c.other = append(c.other, s...)
	}
	// put — server lines go into .htaccess; location lines into <If> with location selection (or directory .htaccess).
	put := func(what string, lines ...string) {
		if loc == nil {
			other(lines...)
			return
		}
		c.inIf(x, loc, what, lines...)
	}
	switch x.Name {
	case "location":
		c.note(x.Line, "вложенный location не переводится — перенесите вручную")
	case "expires":
		c.expires(x, loc, gate)
	case "charset":
		if len(x.Args) != 1 {
			return true
		}
		if x.Args[0] == "off" {
			if loc != nil {
				put("AddDefaultCharset Off", "AddDefaultCharset Off")
			}
			return true
		}
		// AddDefaultCharset covers text/html and text/plain only; the rest of nginx charset_types (its default list or
		// the one the block sets) gets the charset by editing Content-Type (a type that already names a charset does
		// not match the anchored pattern).
		edit := `^(text/xml|text/vnd\.wap\.wml|application/javascript|application/rss\+xml)$`
		if ts := c.charsetTypes(loc); ts != nil {
			var alt []string
			plain := false
			for _, t := range ts {
				switch t {
				case "*":
					alt = []string{`[^;\s]+`}
				case "text/html":
				case "text/plain":
					plain = true
				default:
					if len(alt) == 0 || alt[0] != `[^;\s]+` {
						alt = append(alt, regexp.QuoteMeta(t))
					}
				}
			}
			if !plain && (len(alt) == 0 || alt[0] != `[^;\s]+`) {
				c.note(x.Line, "charset_types без text/plain: AddDefaultCharset всё равно добавит charset к text/plain")
			}
			edit = ""
			if len(alt) > 0 {
				edit = "^(" + strings.Join(alt, "|") + ")$"
			}
		}
		lines := []string{"AddDefaultCharset " + x.Args[0]}
		if edit != "" {
			lines = append(lines, `Header edit Content-Type "`+edit+`" "$1; charset=`+x.Args[0]+`"`)
		}
		put("AddDefaultCharset", lines...)
	case "charset_types":
		// Read by charset in the same block (or in a location that inherits it).
	case "etag":
		if len(x.Args) != 1 {
			return true
		}
		if x.Args[0] == "off" {
			put("FileETag None", "FileETag None")
		} else if loc != nil {
			put("FileETag MTime Size", "FileETag MTime Size")
		}
	case "autoindex":
		if len(x.Args) != 1 {
			return true
		}
		if x.Args[0] == "on" {
			put("Options +Indexes", "Options +Indexes")
		} else if loc != nil {
			put("Options -Indexes", "Options -Indexes")
		}
	case "index":
		// DirectoryIndex takes the same list: names in the directory, and a last "/path" as the fallback URL.
		for _, a := range x.Args {
			if strings.Contains(a, "$") {
				c.note(x.Line, "index: имена с переменными не переводятся")
				return true
			}
		}
		put("DirectoryIndex", "DirectoryIndex "+strings.Join(x.Args, " "))
	case "autoindex_exact_size", "autoindex_localtime", "autoindex_format":
		c.noteOnce(x.Line, x.Name, "%s: вид списка файлов у Apache задаёт IndexOptions — не переводится", x.Name)
	case "client_max_body_size":
		if len(x.Args) != 1 {
			return true
		}
		n, err := nginxSize(x.Args[0])
		if err != nil {
			c.note(x.Line, "client_max_body_size: %v", err)
			return true
		}
		if n > 2147483647 {
			n = 0
			c.note(x.Line, "client_max_body_size %s: больше предела Apache (2 ГБ) — без ограничения", x.Args[0])
		}
		put("LimitRequestBody", "LimitRequestBody "+strconv.FormatInt(n, 10))
		c.noteOnce(x.Line, "body-php", "client_max_body_size: размер загрузки ограничивает и PHP (upload_max_filesize, post_max_size) — проверьте настройки PHP сайта")
	case "auth_basic":
		if loc != nil {
			return true // locAuth
		}
		if len(x.Args) == 1 && x.Args[0] != "off" {
			c.authRealm, c.authLine = x.Args[0], x.Line
		}
	case "auth_basic_user_file":
		if len(x.Args) == 1 && loc == nil {
			c.authFile = x.Args[0]
		}
	case "valid_referers":
		c.referers(x, gate)
	case "types":
		if t := locForceType(loc); t != "" && len(x.Block) == 0 {
			// «types { } default_type T» in a location: every file there gets type T (ToNginx's [T=…])
			put("ForceType", "ForceType "+t)
			return true
		}
		var lines []string
		for _, t := range x.Block {
			if len(t.Args) == 0 {
				continue
			}
			var ext []string
			for _, e := range t.Args {
				// Apache's own table already has this type (css, png…): no line
				if apacheSameMime[e] != t.Name {
					ext = append(ext, "."+e)
				}
			}
			if len(ext) > 0 {
				lines = append(lines, "AddType "+t.Name+" "+strings.Join(ext, " "))
			}
		}
		if len(lines) == 0 {
			return true
		}
		put("AddType", lines...)
		if loc != nil || !c.mimeInc {
			c.note(x.Line, "types у nginx заменяет весь список типов, у Apache AddType дополняет его — проверьте")
		}
	default:
		return false
	}
	return true
}

// locForceType returns T for a location with an empty «types { }» and «default_type T»: every file gets type T.
func locForceType(loc *nloc) string {
	if loc == nil {
		return ""
	}
	empty, t := false, ""
	for _, b := range loc.body {
		switch {
		case b.Name == "types" && len(b.Block) == 0:
			empty = true
		case b.Name == "default_type" && len(b.Args) == 1:
			t = b.Args[0]
		}
	}
	if !empty {
		return ""
	}
	return t
}

// authFinish — AuthType Basic, once both the realm and the password file are known.
func (c *acv) authFinish() {
	if c.authRealm == "" {
		return
	}
	if c.authFile == "" {
		c.note(c.authLine, "auth_basic без auth_basic_user_file не переводится")
		return
	}
	c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, c.authLine), "AuthType Basic", "AuthName "+aq(c.authRealm),
		"AuthUserFile "+aq(c.authFile), "Require valid-user")
	c.note(c.authLine, "AuthUserFile %s — путь с прежнего сервера: перенесите файл паролей и поправьте путь (формат htpasswd общий)", c.authFile)
}

// nginxTime — an nginx time (30d, 1h30m, 10, -1) in seconds.
func nginxTime(s string) (int64, error) {
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	units := map[string]int64{"y": 31536000, "M": 2592000, "w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
	re := regexp.MustCompile(`^(?:([0-9]+)(ms|[yMwdhms])?)`)
	var total int64
	if s == "" {
		return 0, fmt.Errorf("пустое время")
	}
	for s != "" {
		m := re.FindStringSubmatch(s)
		if m == nil {
			return 0, fmt.Errorf("время %q не разобрано", s)
		}
		n, _ := strconv.ParseInt(m[1], 10, 64)
		switch m[2] {
		case "ms":
			n /= 1000
		case "":
			if len(m[0]) != len(s) {
				return 0, fmt.Errorf("время %q не разобрано", s)
			}
		default:
			n *= units[m[2]]
		}
		total += n
		s = s[len(m[0]):]
	}
	if neg {
		total = -total
	}
	return total, nil
}

// nginxSize — an nginx size (10m, 512k, 1g, 1024) in bytes.
func nginxSize(s string) (int64, error) {
	mul := int64(1)
	switch strings.ToLower(s[len(s)-1:]) {
	case "k":
		mul = 1 << 10
	case "m":
		mul = 1 << 20
	case "g":
		mul = 1 << 30
	}
	num := s
	if mul > 1 {
		num = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("размер %q не разобран", s)
	}
	return n * mul, nil
}

// expires — for server: mod_expires (both headers, like nginx); for a location: Header Cache-Control with expr=, since
// mod_expires knows no environment flags, and browsers rank Cache-Control: max-age above Expires.
func (c *acv) expires(x NDirective, loc *nloc, gate []acond) {
	args := x.Args
	mod := false
	if len(args) == 2 && args[0] == "modified" {
		mod, args = true, args[1:]
	}
	if len(args) != 1 {
		c.note(x.Line, "expires %s не переводится", strings.Join(x.Args, " "))
		return
	}
	a := args[0]
	var sec int64
	switch {
	case a == "off":
		if loc != nil && c.serverExpires {
			c.locHeader(x.Line, loc, "Header unset Expires", "Header unset Cache-Control")
			c.note(x.Line, "expires off в location: срок кэша server здесь снят целиком")
		}
		return
	case a == "max":
		sec = 315360000
	case a == "epoch":
		sec = -1
	case strings.HasPrefix(a, "@") || strings.Contains(a, "$"):
		if loc == nil && c.ctExpires(x, a, mod) {
			return
		}
		c.note(x.Line, "expires %s (время суток или переменная) не переводится", a)
		return
	default:
		// expires (only it) takes a leading "+": "expires modified +24h"
		n, err := nginxTime(strings.TrimPrefix(a, "+"))
		if err != nil {
			c.note(x.Line, "expires: %v", err)
			return
		}
		sec = n
	}
	if loc == nil {
		c.serverExpires = true
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line))
		switch {
		case a == "epoch":
			c.other = append(c.other, `Header set Expires "Thu, 01 Jan 1970 00:00:01 GMT"`, "Header set Cache-Control no-cache")
		case sec < 0:
			c.other = append(c.other, "ExpiresActive On", `ExpiresDefault "access plus 0 seconds"`, "Header set Cache-Control no-cache")
		default:
			base := "access"
			if mod {
				base = "modification"
			}
			c.other = append(c.other, "ExpiresActive On", fmt.Sprintf(`ExpiresDefault "%s plus %d seconds"`, base, sec))
		}
		return
	}
	if mod {
		c.note(x.Line, "expires modified в location: у Apache срок от изменения файла задаётся только для всего каталога — переведён от времени запроса")
	}
	// nginx expires acts on the same codes as add_header without always, its own redirects included (dir → dir/);
	// Apache's onsuccess table misses those, so the always table with the code condition, as for add_header.
	cc := "Header always set Cache-Control " + aq("max-age="+strconv.FormatInt(sec, 10))
	if sec < 0 {
		cc = "Header always set Cache-Control no-cache"
	}
	// The always table and mod_expires' Cache-Control (onsuccess table) would both be sent: the latter goes, as nginx's
	// expires replaces Cache-Control (of PHP responses too). The unset goes first: the tables differ, so the order
	// changes nothing in Apache, while a reader that merges the tables (ToNginx) keeps the set after it.
	c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line),
		"Header unset Cache-Control "+aq(locExpr(loc.name)),
		cc+" "+aq(andExpr(locExpr(loc.name), okStatus)), "Header unset Expires "+aq(locExpr(loc.name)))
}

// locCond — "the response comes from location name": selected for this request, or — when the request has no
// location of its own — for the request before an internal rewrite that keeps the location (rewrite … break,
// try_files alternatives: [END] skips the selection in the .htaccess pass after it). After [L] (rewrite … last,
// the last argument of try_files) the location is selected anew, as in nginx, and the earlier one does not count.
// locCond — "the response comes from location name". HP_SUBLOC goes first: after a DirectoryIndex subrequest Apache
// keeps the main request's HP_LOC (the directory's location), while nginx answers from the index file's location.
func locCond(name string) string {
	return fmt.Sprintf("%%{ENV:HP_SUBLOC} == '%s' || -z %%{ENV:HP_SUBLOC} && "+
		"(%%{ENV:HP_LOC} == '%s' || -z %%{ENV:HP_LOC} && %%{ENV:REDIRECT_HP_LOC} == '%s')", name, name, name)
}

func locExpr(name string) string { return "expr=" + locCond(name) }

// locHeader — Header lines for the selected location (expr= on the HP_LOC flag, as for add_header).
func (c *acv) locHeader(line int, loc *nloc, lines ...string) {
	expr := locExpr(loc.name)
	c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, line))
	for _, l := range lines {
		c.other = append(c.other, l+" "+aq(expr))
	}
}

// internal — a location for internal redirects only: 404 from outside. In Apache an internal redirect is visible by
// REDIRECT_STATUS.
func (c *acv) internal(l nloc, gate []acond) {
	for _, x := range l.body {
		if x.Name == "internal" {
			c.emit(x.Line, append(append([]acond{}, gate...), acond{test: "%{ENV:REDIRECT_STATUS}", pat: "^$"}), "^", "-", []string{"R=404"})
			return
		}
	}
}

// limitExcept — limit_except methods { allow …; deny all; }: other methods get 403 (in nginx, in the access phase).
func (c *acv) limitExcept(x NDirective, gate []acond) {
	methods := map[string]bool{}
	var list []string
	for _, m := range x.Args {
		m = strings.ToUpper(m)
		if !methods[m] {
			methods[m] = true
			list = append(list, m)
		}
	}
	if methods["GET"] && !methods["HEAD"] {
		list = append(list, "HEAD") // in nginx, GET also allows HEAD
	}
	var allowed []string
	for i, b := range x.Block {
		switch {
		case b.Name == "allow" && len(b.Args) == 1 && b.Args[0] != "all":
			allowed = append(allowed, b.Args[0])
		case b.Name == "deny" && len(b.Args) == 1 && b.Args[0] == "all" && i == len(x.Block)-1:
		default:
			c.note(b.Line, "limit_except: %s %s не переводится", b.Name, strings.Join(b.Args, " "))
			return
		}
	}
	conds := append(append([]acond{}, gate...), acond{test: "%{REQUEST_METHOD}", pat: "!^(?:" + strings.Join(list, "|") + ")$"})
	if len(allowed) > 0 {
		re, ok := ipPattern(allowed)
		if !ok {
			c.note(x.Line, "limit_except: allow %s — только IPv4 и сети /8, /16, /24, /32", strings.Join(allowed, " "))
			return
		}
		conds = append(conds, acond{test: "%{REMOTE_ADDR}", pat: "!" + re})
	}
	c.emit(x.Line, conds, "^", "-", []string{"F"})
}

// referers — valid_referers: the invalid_referer environment flag, "1" means the referer is not in the list.
func (c *acv) referers(x NDirective, gate []acond) {
	c.setVars["invalid_referer"] = true
	c.emit(x.Line, gate, "^", "-", []string{"E=invalid_referer:1"})
	valid := func(conds ...acond) {
		c.emit(x.Line, append(append([]acond{}, gate...), conds...), "^", "-", []string{"E=invalid_referer:0"})
	}
	host := func(h string) string { // host name mask: *.example.com, example.*
		switch {
		case strings.HasPrefix(h, "*."):
			return `[^/:]*\.` + regexp.QuoteMeta(h[2:])
		case strings.HasSuffix(h, ".*"):
			return regexp.QuoteMeta(h[:len(h)-2]) + `\.[^/:]*`
		}
		return regexp.QuoteMeta(h)
	}
	for _, a := range x.Args {
		switch {
		case a == "none":
			valid(acond{test: "%{HTTP_REFERER}", pat: "^$"})
		case a == "blocked":
			valid(acond{test: "%{HTTP_REFERER}", pat: "."}, acond{test: "%{HTTP_REFERER}", pat: "!^https?://", flags: []string{"NC"}})
		case a == "server_names":
			valid(acond{test: "%{HTTP_REFERER}#%{HTTP_HOST}", pat: `^https?://([^/:#]+)[^#]*#\1(?::[0-9]+)?$`, flags: []string{"NC"}})
			c.noteOnce(x.Line, "server_names", "valid_referers server_names: сверяется с именем из запроса (Host), а не со всеми именами сайта — добавьте псевдонимы списком")
		case strings.HasPrefix(a, "~"):
			re := a[1:]
			p := `^https?://.*(?:` + re + `)`
			if strings.HasPrefix(re, "^") {
				p = `^https?://(?:` + re[1:] + `)`
			}
			valid(acond{test: "%{HTTP_REFERER}", pat: p, flags: []string{"NC"}})
		default:
			h, path, _ := strings.Cut(a, "/")
			p := `^https?://` + host(h)
			if path != "" {
				p += "/" + regexp.QuoteMeta(path)
			} else {
				p += `(?:[:/]|$)`
			}
			valid(acond{test: "%{HTTP_REFERER}", pat: p, flags: []string{"NC"}})
		}
	}
}

// capture — an nginx variable Apache lacks: a rule at the top of .htaccess puts it into the environment.
func (c *acv) capture(env string, conds []acond, value string) string {
	if c.capKeys == nil {
		c.capKeys = map[string]bool{}
	}
	if !c.capKeys[env] {
		c.capKeys[env] = true
		var b []string
		for _, x := range conds {
			b = append(b, condLine(x))
		}
		b = append(b, "RewriteRule ^ - "+rq("[E="+env+":"+value+"]"))
		c.top = append(c.top, b...)
	}
	return "%{ENV:" + env + "}"
}

// literal — a character a flag value cannot hold, put into the environment by a rule at the top of .htaccess.
func (c *acv) literal(env, ch string) string {
	return c.capture(env, []acond{{test: ch, pat: "^(.)$"}}, "%1")
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// avarExtra — $arg_*, $cookie_*, $is_args, $content_type and the like; "" means not from this set.
func (c *acv) avarExtra(n string) (string, error) {
	switch {
	case strings.HasPrefix(n, "arg_") && nameRe.MatchString(n[4:]):
		return c.capture("hp_"+n, []acond{{test: "%{QUERY_STRING}", pat: `(?:^|&)` + regexp.QuoteMeta(n[4:]) + `=([^&]*)`, flags: []string{"NC"}}}, "%1"), nil
	case strings.HasPrefix(n, "cookie_") && nameRe.MatchString(n[7:]):
		return c.capture("hp_"+n, []acond{{test: "%{HTTP_COOKIE}", pat: `(?:^|;\s*)` + regexp.QuoteMeta(n[7:]) + `=([^;]*)`, flags: []string{"NC"}}}, "%1"), nil
	case n == "is_args":
		return c.capture("hp_is_args", []acond{{test: "%{QUERY_STRING}", pat: "."}}, "?"), nil
	case n == "content_type":
		return "%{HTTP:Content-Type}", nil
	case n == "content_length":
		return "%{HTTP:Content-Length}", nil
	case n == "invalid_referer":
		return "%{ENV:invalid_referer}", nil
	}
	return "", nil
}

// hval — an add_header / more_set_headers value for mod_headers: $http_x → %{X}i, environment variables → %{name}e,
// other variables go through the environment (a rule at the top of .htaccess); "%" → "%%".
func (c *acv) hval(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '%' {
			b.WriteString("%%")
			continue
		}
		if ch != '$' {
			b.WriteByte(ch)
			continue
		}
		m := nvarRe.FindString(s[i:])
		if m == "" {
			b.WriteByte(ch)
			continue
		}
		i += len(m) - 1
		name := strings.Trim(m[1:], "{}")
		if name[0] >= '0' && name[0] <= '9' {
			return "", fmt.Errorf("$%s в заголовке не переводится", name)
		}
		v, err := c.avar(name)
		if err != nil {
			return "", err
		}
		switch {
		case strings.HasPrefix(v, "%{HTTP:"):
			b.WriteString("%{" + v[7:len(v)-1] + "}i")
		case strings.HasPrefix(v, "%{ENV:"):
			b.WriteString("%{" + v[6:len(v)-1] + "}e")
		default:
			env := "hp_v_" + strings.ToLower(name)
			c.capture(env, nil, v)
			b.WriteString("%{" + env + "}e")
		}
	}
	return b.String(), nil
}

// gzip — server-level "gzip on" becomes mod_deflate for the same response types: nginx compresses text/html always
// and the types of gzip_types. mod_deflate adds Vary: Accept-Encoding by itself (gzip_vary) and skips bodies too
// small to gain (gzip_min_length); both are dropped silently.
func (c *acv) gzip(x NDirective) {
	switch x.Name {
	case "gzip_comp_level", "gzip_disable", "gzip_proxied", "gzip_http_version", "gzip_buffers":
		c.note(x.Line, "%s: у mod_deflate настраивается сервером, в .htaccess не переводится", x.Name)
		return
	case "gzip":
	default:
		return
	}
	lines := []string{"<IfModule mod_deflate.c>", "    SetOutputFilter DEFLATE", "</IfModule>"}
	types := []string{"text/html"}
	for _, d := range c.srvDirs {
		if d.Name != "gzip_types" {
			continue
		}
		for _, t := range d.Args {
			if !slices.Contains(types, t) {
				types = append(types, t)
			}
		}
	}
	if !slices.Contains(types, "*") {
		lines[1] = "    AddOutputFilterByType DEFLATE " + strings.Join(types, " ")
	}
	c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line))
	c.other = append(c.other, lines...)
}

// gzipOn — the server turns gzip on.
func (c *acv) gzipOn() bool {
	for _, d := range c.srvDirs {
		if d.Name == "gzip" && len(d.Args) == 1 && d.Args[0] == "on" {
			return true
		}
	}
	return false
}
