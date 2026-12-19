// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"net/textproto"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ApacheOptions — what is known about the server the nginx directives come from.
type ApacheOptions struct {
	// File — the source name used in notes.
	File string
	// BuiltinRegex — the server's own regex locations (not from the translated text), e.g. "\.php$" of the panel's
	// PHP handler: nginx selects them on a par with its own, and a prefix location then does not apply.
	BuiltinRegex []string
	// HeaderInheritMerge — server add_header also applies in a location with its own add_header (add_header_inherit
	// merge, nginx.org 1.29+); otherwise, as in plain nginx, a location's own add_header cancels server headers.
	HeaderInheritMerge bool
	// Split — put directives of simple "/dir/" locations (password protection, charset, autoindex, ETag, request
	// size, types) into that directory's .htaccess (Result.Files), not into <If> of the root file; rewrite stays in root.
	Split bool
}

// ToApache translates server-level nginx directives into the site root .htaccess.
//
// The nginx order is reproduced as follows: server rules (rewrite, if, set, return) → location selection (environment
// flags HP_LOC / HP_PFX, like nginx: exact match, longest prefix, "^~", regexes in order) → rules of the
// selected location → access (allow / deny, in nginx after rewrite) → try_files. set variables become Apache
// environment variables ([E=…], %{ENV:…}).
func ToApache(ds []NDirective, o ApacheOptions) Result {
	if o.File == "" {
		o.File = "nginx"
	}
	c := &acv{o: o, setVars: map[string]bool{}}
	ds = c.keepTypes(ds)
	// before own(), which drops the «if ($hp_lk = 1)» blocks
	c.lkReset = lkResets(ds, map[string]bool{})
	ds = c.own(ds)
	c.run(ds)
	r := Result{Text: c.text(), Notes: c.notes}
	if len(c.files) > 0 {
		r.Files = map[string]string{}
		for f, lines := range c.files {
			r.Files[f] = strings.Join(lines, "\n") + "\n"
		}
	}
	return r
}

type acond struct {
	test, pat string
	flags     []string
	vary      bool // a request header that mod_rewrite adds to Vary by itself (ToNginx's $hp_mhN of the rule): no [NV]
}

type nloc struct {
	name, mod, arg string
	line           int
	body           []NDirective
}

type acv struct {
	selFrom, selTo int             // c.rules lines of selectLoc (selTo 0: none); dropSelect removes them when nothing reads the flags
	keptExt        map[string]bool // extensions of «# htconv: AddType» comments (keepTypes)
	mimeInc        bool            // server-level «include mime.types»: types {} there only adds to the table
	lkReset        map[string]bool // variables reset under «if ($hp_lk = 1)»: not restored from REDIRECT_…
	srvLoop        bool            // server-level statements are being translated
	uriLast        int             // line of the last server-level «if» that tests $uri (0: none)
	uriEnv         bool            // a server-level rewrite without a flag moved the path: later $uri tests read %{ENV:hp_uri}
	o              ApacheOptions
	rules          []string // RewriteCond / RewriteRule
	other          []string // ErrorDocument, Header, DirectoryIndex
	notes          []Note
	setVars        map[string]bool
	srvDirs        []NDirective // the server block's directives (inherited settings such as charset_types)
	ifN            int
	srv            []acond // guard for server rules on a repeated pass after rewrite last

	top     []string // rules at the top: nginx variables Apache lacks ($arg_*, $cookie_*)
	capKeys map[string]bool
	noted   map[string]bool

	serverExpires       bool
	locs                []nloc
	hasRewrite          bool
	ifOrder             []string
	ifExpr              map[string]string
	ifBody              map[string][]string
	files               map[string][]string // subdirectory .htaccess files (ApacheOptions.Split)
	authRealm, authFile string
	authAny             bool // there is password protection in a location <If>
	authLine            int

	// ToNginx's own output (toapache_own.go)
	ands    []andRule
	andPat  string   // RewriteRule pattern of the hp_and rule: source of $1…$9 in return and set
	inAnd   bool     // andEmit is writing the hp_and rule: $hp_pcN / $hp_prN are its %N / $N (avar)
	extra   []string // flags that emit appends to every rule (NS)
	hdefs   map[string][]hdef
	hbad    map[string]bool
	hmax    map[string]hmaxv    // map $status:$hp_exp $hp_hN (Header … when Cache-Control is max-age=N) by variable
	hguard  map[string][]gterm  // $hp_hgN guard: its conditions (all must hold); nil entry = not expressible
	hdead   map[string]bool     // guards reset unconditionally (set $hp_hgN 0): what they guard never applies
	ecodes  map[string][]string // $hp_hN → error codes whose response gets $hp_hN_e (return NNN, @hp_errorNNN)
	aliasRe map[string]bool     // Redirect regexes ($hp_alias)
	named   map[string]nloc     // named locations (@name) for try_files … @name
	dirChk  bool                // try_files without $uri/: rewrite must win over the mod_dir slash redirect
	errHdr  map[string][]string // "name\x00value" of add_header … always in @hp_errorNNN → codes NNN
	errName map[string]string   // errHdr key → header name as written
	errUsed map[string]bool     // errHdr keys a root add_header of the same name and value already covers
	hok     map[string]string   // map $upstream_status:$status $hp_hN (Header without always, okHeader) → value
	envHdr  map[string]envHdrv  // $hp_ehN of ToNginx's «Header set … env=VAR» → VAR and the value (ownEnvHdr)
	hstat   map[string][]hstatv // map $status $hp_hN { default ""; NNN value; } (Header always … by status) by variable
	vmaps   map[string]*vmap    // map $src $name { … } with plain keys and values: rules at each use (vmap.go)
	mhVary  map[string]bool     // $hp_mhN that only «add_header Vary» reads (ToNginx's Vary of a fired rule)
	mhDone  map[string]bool     // those of them folded back into their rule (andSeq): Apache adds the Vary by itself
	setGen  int                 // count of set directives translated so far
	setAt   map[string]int      // variable → setGen of its last set: a map is evaluated again after its source changes
}

func (c *acv) note(line int, format string, a ...any) {
	c.notes = append(c.notes, Note{File: c.o.File, Line: line, Text: fmt.Sprintf(format, a...)})
}

// noIfModule — a note at the top of the output: rules are deliberately not wrapped in <IfModule mod_rewrite.c>. Without
// the module, the wrapper would silently drop denials too ([F] from return 403); unwrapped, Apache returns 500 and logs it.
const noIfModule = "# без <IfModule mod_rewrite.c>: если mod_rewrite выключен, Apache ответит 500 и запишет причину\n" +
	"# в журнал, а не пропустит правила (и запреты в них) молча\n"

// dirCheck — nginx try_files without $uri/ sends a directory requested without the slash to the fallback; Apache's
// mod_dir answers 301 to "dir/" even after a rewrite (DirectoryCheckHandler does not stop it for .htaccess rewrites).
// So the slash redirect is turned off and given back by rules where nginx gives it: try_files … $uri/ and requests
// no rule has rewritten (the static file handler).
const dirCheck = "# каталог без «/» уходит в запасной путь try_files, как у nginx, а не получает 301 от mod_dir;\n" +
	"# там, где nginx отвечает 301 на каталог без «/», его дают правила ниже\n" +
	"DirectorySlash Off\n"

// noDirTry — there is a try_files without $uri/ that ends in a redirect (not =code).
func noDirTry(ds []NDirective) bool {
	for _, d := range ds {
		if d.Name == "try_files" && len(d.Args) >= 2 && !strings.HasPrefix(d.Args[len(d.Args)-1], "=") &&
			!slices.Contains(d.Args[:len(d.Args)-1], "$uri/") {
			return true
		}
		if noDirTry(d.Block) {
			return true
		}
	}
	return false
}

const ruriVar = "%{ENV:hp_request_uri}"

// dropUnused removes the capture rule of a variable ($request_uri, $is_args) when no line uses it any more: emit
// replaces them in substitutions. The rule is "RewriteCond … / RewriteRule ^ - [E=env:…]".
func (c *acv) dropUnused(env string) {
	for _, ls := range [][]string{c.rules, c.other, c.ifText()} {
		for _, l := range ls {
			if strings.Contains(l, "%{ENV:"+env+"}") {
				return
			}
		}
	}
	for i, l := range c.top {
		if strings.HasPrefix(l, "RewriteRule ^ - [E="+env+":") && i > 0 {
			c.top = append(c.top[:i-1:i-1], c.top[i+1:]...)
			return
		}
	}
}

// dropSubLoc removes the HP_SUBLOC rule (see subLocNote) when no Header condition reads it.
func (c *acv) dropSubLoc() {
	for _, l := range c.other {
		if strings.Contains(l, "%{ENV:HP_SUBLOC}") {
			return
		}
	}
	for i, l := range c.rules {
		if l == subLocNote && i+2 < len(c.rules) {
			c.rules = append(c.rules[:i:i], c.rules[i+3:]...)
			return
		}
	}
}

// dropSelect removes the location selection rules when no other line reads HP_LOC / HP_PFX / HP_SUBLOC: locations whose
// directives all went into <If> (ap_expr repeats the selection on %{REQUEST_URI}) or nowhere. The server's built-in PHP
// location keeps them: its 404 rule is inside the block.
func (c *acv) dropSelect() {
	if c.selTo == 0 || len(c.o.BuiltinRegex) > 0 {
		return
	}
	reads := func(l string) bool {
		return strings.Contains(l, "HP_LOC") || strings.Contains(l, "HP_PFX") || strings.Contains(l, "HP_SUBLOC")
	}
	for _, ls := range [][]string{c.rules[:c.selFrom], c.rules[c.selTo:], c.top, c.other, c.ifText()} {
		if slices.ContainsFunc(ls, reads) {
			return
		}
	}
	c.rules = append(c.rules[:c.selFrom:c.selFrom], c.rules[c.selTo:]...)
	c.selTo = 0
}

func (c *acv) text() string {
	c.dropUnused("hp_request_uri")
	c.dropUnused("hp_is_args")
	c.dropSelect()
	c.dropSubLoc()
	var b strings.Builder
	if len(c.rules) > 0 || len(c.top) > 0 {
		b.WriteString(noIfModule)
		b.WriteString("RewriteEngine On\n")
		if c.dirChk {
			b.WriteString(dirCheck)
		}
		for _, l := range c.top {
			b.WriteString(l + "\n")
		}
		for _, l := range c.rules {
			b.WriteString(l + "\n")
		}
		if c.dirChk {
			b.WriteString("# каталог без «/», который не перезаписали правила выше: 301, как у nginx и mod_dir\n" +
				"RewriteCond %{REQUEST_FILENAME} -d\nRewriteRule [^/]$ %{REQUEST_URI}/ [R=301,L]\n")
		}
	}
	for _, l := range c.other {
		b.WriteString(l + "\n")
	}
	for _, l := range c.ifText() {
		b.WriteString(l + "\n")
	}
	return b.String()
}

// aq — an Apache argument: quoted if it contains spaces or quotes.
func aq(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"'") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// rq — a mod_rewrite argument (RewriteCond, RewriteRule): mod_rewrite splits its lines itself (parseargline), not like
// other directives. A quote only at the start opens a quoted argument, which ends at the next such quote; a backslash
// escapes only whitespace and stays in the argument (a regex and a substitution read it as the space itself). So an
// escaped quote inside quotes does not work: a quote in the pattern of BulletProof Security broke the .htaccess (500).
func rq(s string) string {
	switch {
	case s == "":
		return `""`
	case !strings.ContainsAny(s, " \t") && s[0] != '"' && s[0] != '\'':
		return s
	case !strings.Contains(s, `"`):
		return `"` + s + `"`
	case !strings.Contains(s, "'"):
		return "'" + s + "'"
	}
	// both quotes: unquoted, whitespace escaped; a leading quote escaped (the character itself for a regex)
	s = strings.NewReplacer(" ", `\ `, "\t", "\\\t").Replace(s)
	if s[0] == '"' || s[0] == '\'' {
		s = `\` + s
	}
	return s
}

// condLine — RewriteCond for a condition. A request header in it gets [NV]: mod_rewrite would add the header to Vary
// by itself, nginx never does; where the source has Vary, it comes as its own Header line.
func condLine(x acond) string {
	l := "RewriteCond " + rq(x.test) + " " + rq(x.pat)
	flags := x.flags
	if varyTestRe.MatchString(x.test) && !x.vary && !slices.Contains(flags, "NV") {
		flags = append(slices.Clone(flags), "NV")
	}
	if len(flags) > 0 {
		l += " [" + strings.Join(flags, ",") + "]"
	}
	return l
}

var varyTestRe = regexp.MustCompile(`(?i)%\{(?:HTTP:|HTTP_(?:ACCEPT|COOKIE|FORWARDED|PROXY_CONNECTION|REFERER|USER_AGENT)\})`)

func (c *acv) emit(line int, conds []acond, pattern, subst string, flags []string) {
	if t, ok := strings.CutSuffix(subst, "%{ENV:hp_is_args}%{QUERY_STRING}"); ok && !strings.Contains(t, "?") {
		// $is_args$args after a path: the same "?" from a variable (see below); without "?" in the substitution
		// Apache passes the query string on by itself, so nothing is needed.
		subst = t
		flags = slices.DeleteFunc(slices.Clone(flags), func(f string) bool { return f == "QSD" })
	}
	if i := strings.Index(subst, ruriVar); i >= 0 && !strings.Contains(subst[:i], "?") {
		// Apache 2.4.60+ refuses a "?" that a variable brings into the path part of a substitution (AH10508, needs
		// UnsafeAllow3F, which older versions reject). There the path alone is enough: without "?" in the
		// substitution Apache passes the original query string on as is, which gives nginx's $request_uri.
		subst = subst[:i] + c.capture("hp_request_path", []acond{{test: "%{THE_REQUEST}", pat: `^\S+\s+(?:https?://[^/]+)?([^?\s]*)`, flags: []string{"NC"}}}, "%1") + subst[i+len(ruriVar):]
	}
	if line > 0 {
		c.rules = append(c.rules, fmt.Sprintf("# %s:%d", c.o.File, line))
	}
	for _, x := range conds {
		if c.uriEnv && x.test == "%{REQUEST_URI}" {
			// within one pass Apache keeps %{REQUEST_URI} as it came, nginx's $uri is the rewritten path
			x.test = "%{ENV:hp_uri}"
		}
		c.rules = append(c.rules, condLine(x))
	}
	if refInPath(subst, flags) {
		c.noteOnce(line, fmt.Sprintf("403:%d", line), note403)
	}
	l := "RewriteRule " + rq(pattern) + " " + rq(subst)
	flags = append(append([]string{}, flags...), c.extra...)
	if len(flags) > 0 {
		// a value with a space ([E=v:a b], cookie text) needs quotes, or Apache stops at "bad flag delimiters"
		l += " " + aq("["+strings.Join(flags, ",")+"]")
	}
	c.rules = append(c.rules, l)
}

// ---------- values ----------

// capSrc — where nginx $1…$9 come from at this point: '$' the RewriteRule pattern, '%' the last condition, 0 nowhere.
type capSrc byte

var nvarRe = regexp.MustCompile(`^\$(\{[A-Za-z0-9_]+\}|[A-Za-z_][A-Za-z0-9_]*|[0-9])`)

// aval translates an nginx value into an Apache string. Literal "$" and "%" before a digit or "{" are escaped.
func (c *acv) aval(s string, caps capSrc, line int) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '$' {
			m := nvarRe.FindString(s[i:])
			if m == "" {
				b.WriteString(`\$`)
				continue
			}
			name := strings.Trim(m[1:], "{}")
			i += len(m) - 1
			if name[0] >= '0' && name[0] <= '9' {
				if caps == 0 {
					return "", fmt.Errorf("$%s: здесь нет выражения, из которого он берётся", name)
				}
				b.WriteString(string(caps) + name)
				continue
			}
			v, err := c.avar(name)
			if err != nil {
				return "", err
			}
			b.WriteString(v)
			continue
		}
		if (ch == '%' || ch == '$') && i+1 < len(s) && (s[i+1] >= '0' && s[i+1] <= '9' || s[i+1] == '{') {
			b.WriteByte('\\')
		}
		if ch == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	return b.String(), nil
}

func (c *acv) avar(name string) (string, error) {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "http_") {
		// canonical case: mod_rewrite adds the name to Vary as written (Vary: accept-encoding otherwise)
		return "%{HTTP:" + textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(n[5:], "_", "-")) + "}", nil
	}
	m := map[string]string{
		"uri": "REQUEST_URI", "document_uri": "REQUEST_URI", "args": "QUERY_STRING", "query_string": "QUERY_STRING",
		"host": "HTTP_HOST", "scheme": "REQUEST_SCHEME", "https": "HTTPS", "remote_addr": "REMOTE_ADDR",
		"remote_port": "REMOTE_PORT", "remote_user": "REMOTE_USER", "request_method": "REQUEST_METHOD",
		"request_filename": "REQUEST_FILENAME", "document_root": "DOCUMENT_ROOT", "realpath_root": "DOCUMENT_ROOT",
		"server_name": "SERVER_NAME", "server_port": "SERVER_PORT", "server_addr": "SERVER_ADDR",
		"server_protocol": "SERVER_PROTOCOL", "request": "THE_REQUEST", "time_iso8601": "TIME",
	}
	if v, ok := m[n]; ok {
		return "%{" + v + "}", nil
	}
	if n == "request_uri" {
		// nginx $request_uri is the original request target as sent, with the query string; Apache %{REQUEST_URI} is
		// the decoded path with merged slashes and without the query. The original comes from the request line.
		return c.capture("hp_request_uri", []acond{{test: "%{THE_REQUEST}", pat: `^\S+\s+(?:https?://[^/]+)?(\S+)`, flags: []string{"NC"}}}, "%1"), nil
	}
	// only inside the hp_and rule: elsewhere a variable of that name is an ordinary one (%{ENV:…} below)
	if c.inAnd && len(n) == 6 && strings.HasPrefix(n, "hp_pc") && n[5] >= '0' && n[5] <= '9' {
		return "%" + n[5:6], nil // condition %N of the hp_and rule (toapache_own.go)
	}
	if c.inAnd && len(n) == 6 && strings.HasPrefix(n, "hp_pr") && n[5] >= '0' && n[5] <= '9' {
		return "$" + n[5:6], nil // rule pattern group $N in a condition of the hp_and rule (andTests)
	}
	if n == "hp_rs" {
		return "%{ENV:REDIRECT_STATUS}", nil
	}
	if e, ok := strings.CutPrefix(name, "hp_e_"); ok && e != "" {
		return "%{ENV:" + e + "}", nil
	}
	if c.setVars[name] {
		return "%{ENV:" + name + "}", nil
	}
	if m := c.vmaps[name]; m != nil {
		return c.mapUse(name, m)
	}
	if v, err := c.avarExtra(n); v != "" || err != nil {
		return v, err
	}
	return "", fmt.Errorf("переменная $%s не переводится", name)
}

// ---------- path regexes ----------

// uriRule — an nginx regex on $uri as a RewriteRule pattern of the root .htaccess (path without the leading "/").
// false means it cannot be written so (then a condition on %{REQUEST_URI} is used).
func uriRule(re string) (string, bool) {
	carets, alt := scanRegex(re)
	switch {
	case alt:
		return "", false
	case re == "^":
		return "^", true
	case len(carets) == 1 && carets[0] == 0 && strings.HasPrefix(re, "^/"):
		return "^" + re[2:], true
	case len(carets) == 0 && strings.HasPrefix(re, "/"):
		return "(?:^|/)" + re[1:], true
	case len(carets) == 0 && !strings.HasPrefix(re, `\/`):
		return re, true
	}
	return "", false
}

// uriMatch — a $uri check: the rule pattern and, if it cannot be a pattern, a condition (last, as the source of %N).
func uriMatch(re string, nc, neg bool) (pattern string, cond *acond, caps capSrc) {
	if p, ok := uriRule(re); ok {
		if neg {
			p = "!" + p
		}
		return p, nil, '$'
	}
	x := &acond{test: "%{REQUEST_URI}", pat: re}
	if neg {
		x.pat = "!" + re
	}
	if nc {
		x.flags = []string{"NC"}
	}
	return "^", x, '%'
}

func ruleFlags(nc bool, f ...string) []string {
	if nc {
		f = append([]string{"NC"}, f...)
	}
	return f
}

// ---------- traversal ----------

// rerun — whether there is a rewrite after which nginx selects a location again (last or no flag).
func rerun(ds []NDirective) bool {
	for _, x := range ds {
		if x.Name == "rewrite" && len(x.Args) >= 2 {
			isURL := hasScheme(x.Args[1]) || strings.HasPrefix(x.Args[1], "$scheme") || strings.HasPrefix(x.Args[1], "${scheme}")
			if len(x.Args) == 3 && x.Args[2] == "last" || len(x.Args) == 2 && !isURL {
				return true
			}
		}
		if rerun(x.Block) {
			return true
		}
	}
	return false
}

// uriTestLine — the line of the last «if» on $uri outside location blocks.
func uriTestLine(ds []NDirective) int {
	last := 0
	for _, x := range ds {
		if x.Name == "location" {
			continue
		}
		if a := ifArgs(x); x.Name == "if" && len(a) > 0 && a[0] == "$uri" && x.Line > last {
			last = x.Line
		}
		if l := uriTestLine(x.Block); l > last {
			last = l
		}
	}
	return last
}

// lkResets — variables set to "" inside «if ($hp_lk = 1) { … }», at any depth; returned in seen.
func lkResets(ds []NDirective, seen map[string]bool) map[string]bool {
	for _, x := range ds {
		if a := ifArgs(x); x.Name == "if" && len(a) == 3 && a[0] == "$hp_lk" && a[1] == "=" && a[2] == "1" {
			for _, y := range x.Block {
				if n, v, ok := setVar(y); ok && v == "" {
					seen[n] = true
				}
			}
		}
		lkResets(x.Block, seen)
	}
	return seen
}

// setNames — names of all set variables, in order of appearance.
func setNames(ds []NDirective, seen map[string]bool, out []string) []string {
	for _, x := range ds {
		if x.Name == "set" && len(x.Args) == 2 {
			n := strings.Trim(strings.TrimPrefix(x.Args[0], "$"), "{}")
			if e, ok := strings.CutPrefix(n, "hp_e_"); ok && e != "" {
				n = e
			}
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		if x.Name == "location" && phpHandler(x) {
			continue
		}
		out = setNames(x.Block, seen, out)
	}
	return out
}

func (c *acv) run(ds []NDirective) {
	c.srvDirs = ds
	c.dirChk = noDirTry(ds)
	if rerun(ds) {
		// In nginx, rewrite last selects a location again but does not repeat server rules; in Apache, [L] starts a new
		// pass over the whole .htaccess, and environment variables of the previous pass get the REDIRECT_ prefix.
		c.rules = append(c.rules,
			"# HP_SRV — метка «правила уровня server уже отработали»: её ставит [E=HP_SRV:1] (rewrite … last у nginx).",
			"# После внутренней перезаписи Apache читает .htaccess заново и переименовывает метку в REDIRECT_HP_SRV,",
			"# поэтому условие «%{ENV:REDIRECT_HP_SRV} !=1» не даёт правилам server сработать второй раз — как у nginx,",
			"# где rewrite … last заново выбирает location, но правила server не повторяет.")
		// variables reset under «if ($hp_lk = 1)» before rewrite … last stand for environment variables that Apache
		// itself loses on an internal redirect (only REDIRECT_… stays): they must not be restored
		names := setNames(ds, c.lkReset, nil)
		if len(names) > 0 {
			c.rules = append(c.rules,
				"# Переменные set прошлого прохода Apache тоже переименовал в REDIRECT_…: строки ниже возвращают им прежние имена.")
		}
		for _, n := range names {
			c.emit(0, []acond{{test: "%{ENV:REDIRECT_HP_SRV}", pat: "=1"}, {test: "%{ENV:REDIRECT_" + n + "}", pat: "^(.*)$"}},
				"^", "-", []string{"E=" + n + ":%1"})
		}
		c.srv = []acond{{test: "%{ENV:REDIRECT_HP_SRV}", pat: "!=1"}}
	}
	var locs []nloc
	named := map[string]nloc{}
	var access, tries []NDirective
	var headers []NDirective
	c.srvLoop, c.uriLast = true, uriTestLine(ds)
	for _, x := range ds {
		switch x.Name {
		case "location":
			if phpHandler(x) {
				// PHP handler (also with PATH_INFO, as ToNginx outputs with PHPPass): in Apache the server handles PHP
				// and the path tail after the script; the location stays empty so the selection order does not change
				c.noteOnce(x.Line, "php-handler", "location %s — обработчик PHP: у Apache его задаёт сервер назначения, адреса «скрипт.php/путь» (PATH_INFO) он принимает сам", strings.Join(x.Args, " "))
				x.Block = nil
			}
			l, ok := c.parseLoc(x)
			if !ok {
				continue
			}
			if strings.HasPrefix(l.arg, "@") {
				named[l.arg] = l
				continue
			}
			l.body = c.fallback404(l.body)
			l.name = fmt.Sprintf("loc%d", len(locs)+1)
			locs = append(locs, l)
		case "allow", "deny":
			access = append(access, x)
		case "try_files":
			tries = append(tries, x)
		case "add_header", "more_set_headers", "more_clear_headers", "fastcgi_hide_header", "proxy_hide_header":
			headers = append(headers, x)
		case "error_page":
			c.errorPage(x, named)
		default:
			if !c.module(x, nil, nil) {
				c.stmt(x, c.srv, 0, "")
			}
		}
	}
	// location rules: Apache applies them on the next pass, where %{REQUEST_URI} is already the new path
	c.srvLoop, c.uriEnv = false, false
	c.authFinish()
	c.named = named
	c.locs = locs
	c.hasRewrite = hasRewrite(ds)
	// error_page with a named location may come before the location: second pass.
	for _, x := range ds {
		if x.Name == "error_page" && len(x.Args) > 0 && strings.HasPrefix(x.Args[len(x.Args)-1], "@") {
			c.errorPageNamed(x, named)
		}
	}
	if len(locs) > 0 {
		c.selectLoc(locs)
	}
	for _, l := range locs {
		gate := []acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}}
		var lcaps capSrc
		lpat := ""
		if l.mod == "~" || l.mod == "~*" {
			if p, ok := uriRule(l.arg); ok {
				lcaps, lpat = '$', p
				if l.mod == "~*" {
					lpat = "(?i)" + p
				}
			}
		}
		c.internal(l, gate)
		c.locAuth(&l)
		for _, x := range l.body {
			switch x.Name {
			case "allow", "deny", "try_files", "add_header", "more_set_headers", "more_clear_headers", "fastcgi_hide_header", "proxy_hide_header",
				"internal", "limit_except":
			default:
				if !c.module(x, &l, gate) {
					c.stmt(x, gate, lcaps, lpat)
				}
			}
		}
	}
	// Access: in nginx, after rewrite. A location's own allow/deny cancels the server rules.
	var own []string
	for _, l := range locs {
		var la []NDirective
		for _, x := range l.body {
			if x.Name == "allow" || x.Name == "deny" {
				la = append(la, x)
			}
		}
		if len(la) > 0 {
			own = append(own, l.name)
			c.access(la, []acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}})
		}
		for _, x := range l.body {
			if x.Name == "limit_except" {
				c.limitExcept(x, []acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}})
			}
		}
	}
	if len(access) > 0 {
		var gate []acond
		if len(own) > 0 {
			gate = append(gate, acond{test: "%{ENV:HP_LOC}", pat: "!^(" + strings.Join(own, "|") + ")$"})
		}
		c.access(access, gate)
	}
	// try_files: in nginx, in the content phase, after all rules; a location's own try_files replaces the server one.
	var ownTry []string
	for _, l := range locs {
		for _, x := range l.body {
			if x.Name == "try_files" {
				ownTry = append(ownTry, l.name)
				c.tryFiles(x, []acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}})
			}
		}
	}
	for _, x := range tries {
		var gate []acond
		if len(ownTry) > 0 {
			gate = append(gate, acond{test: "%{ENV:HP_LOC}", pat: "!^(" + strings.Join(ownTry, "|") + ")$"})
		}
		c.tryFiles(x, gate)
	}
	c.headers(headers, locs)
}

// hasRewrite — whether there are rules that change the URI (rewrite, try_files, error_page with a redirect).
func hasRewrite(ds []NDirective) bool {
	for _, x := range ds {
		switch x.Name {
		case "rewrite", "try_files":
			return true
		}
		if hasRewrite(x.Block) {
			return true
		}
	}
	return false
}

func (c *acv) parseLoc(x NDirective) (nloc, bool) {
	l := nloc{line: x.Line, body: x.Block}
	switch len(x.Args) {
	case 1:
		l.arg = x.Args[0]
		// nginx also takes the modifier glued to the path: "=/x", "^~/x", "~^/x", "~*\.php$"
		for _, m := range []string{"=", "^~", "~*", "~"} {
			if strings.HasPrefix(l.arg, m) && len(l.arg) > len(m) {
				l.mod, l.arg = m, l.arg[len(m):]
				break
			}
		}
	case 2:
		l.mod, l.arg = x.Args[0], x.Args[1]
	default:
		c.note(x.Line, "location без пути — пропущен")
		return l, false
	}
	switch l.mod {
	case "", "=", "^~", "~", "~*":
	default:
		c.note(x.Line, "location %s %s не переводится", l.mod, l.arg)
		return l, false
	}
	return l, true
}

// selectLoc — environment flags HP_LOC (selected location) and HP_PFX (longest prefix), selected as nginx does.
func (c *acv) selectLoc(locs []nloc) {
	c.selFrom = len(c.rules)
	defer func() { c.selTo = len(c.rules) }()
	line := locs[0].line
	empty := acond{test: "%{ENV:HP_LOC}", pat: "^$"}
	c.rules = append(c.rules, "# выбор location, как у nginx")
	// A subrequest (DirectoryIndex looking up index.php, -F, -U) gets a copy of the main request's environment, so
	// HP_LOC would keep the location of "dir/". nginx selects the location anew for the index file.
	c.rules = append(c.rules, "# подзапрос (DirectoryIndex и т. п.) наследует метки главного запроса: location выбирается заново")
	c.emit(0, []acond{{test: "%{IS_SUBREQ}", pat: "=true"}}, "^", "-", []string{"E=HP_LOC:", "E=HP_PFX:"})
	for _, l := range locs {
		if l.mod == "=" {
			p, cond, _ := uriMatch("^"+regexp.QuoteMeta(l.arg)+"$", false, false)
			conds := []acond{empty}
			if cond != nil {
				conds = append(conds, *cond)
			}
			c.emit(l.line, conds, p, "-", []string{"E=HP_LOC:" + l.name})
		}
	}
	var pfx []nloc
	var stop []string
	for _, l := range locs {
		if l.mod == "" || l.mod == "^~" {
			pfx = append(pfx, l)
			if l.mod == "^~" {
				stop = append(stop, l.name)
			}
		}
	}
	sort.SliceStable(pfx, func(i, j int) bool { return len(pfx[i].arg) > len(pfx[j].arg) })
	for _, l := range pfx {
		p, cond, _ := uriMatch("^"+regexp.QuoteMeta(l.arg), false, false)
		conds := []acond{empty, {test: "%{ENV:HP_PFX}", pat: "^$"}}
		if cond != nil {
			conds = append(conds, *cond)
		}
		c.emit(l.line, conds, p, "-", []string{"E=HP_PFX:" + l.name})
	}
	if len(stop) > 0 {
		c.emit(line, []acond{empty, {test: "%{ENV:HP_PFX}", pat: "^(" + strings.Join(stop, "|") + ")$"}}, "^", "-",
			[]string{"E=HP_LOC:%{ENV:HP_PFX}"})
	}
	regexN := 0
	for _, l := range locs {
		if l.mod != "~" && l.mod != "~*" {
			continue
		}
		regexN++
		p, cond, _ := uriMatch(l.arg, l.mod == "~*", false)
		conds := []acond{empty}
		if cond != nil {
			conds = append(conds, *cond)
		}
		c.emit(l.line, conds, p, "-", ruleFlags(l.mod == "~*" && cond == nil, "E=HP_LOC:"+l.name))
	}
	for i, re := range c.o.BuiltinRegex {
		_ = i
		p, cond, _ := uriMatch(re, false, false)
		conds := []acond{empty}
		if cond != nil {
			conds = append(conds, *cond)
		}
		c.emit(line, conds, p, "-", []string{"E=HP_LOC:builtin"})
	}
	if len(pfx) > 0 {
		c.emit(line, []acond{empty, {test: "%{ENV:HP_PFX}", pat: "!^$"}}, "^", "-", []string{"E=HP_LOC:%{ENV:HP_PFX}"})
	}
	if len(c.o.BuiltinRegex) > 0 {
		c.rules = append(c.rules, builtinNote)
		c.emit(0, []acond{{test: "%{ENV:HP_LOC}", pat: "=builtin"}, {test: "%{REQUEST_FILENAME}", pat: "!-f"}}, "^", "-",
			[]string{"R=404"})
	}
	c.rules = append(c.rules, subLocNote)
	c.emit(0, []acond{{test: "%{IS_SUBREQ}", pat: "=true"}}, "^", "-", []string{"E=HP_SUBLOC:%{ENV:HP_LOC}"})
}

// builtinNote — the panel's PHP location has try_files $uri =404: a missing script is nginx's 404 (with the site's
// error_page), while Apache would hand it to php-fpm ("File not found.").
const builtinNote = "# location PHP сервера (try_files $uri =404): несуществующий скрипт — 404 со страницей ошибки сайта, как у nginx"

const subLocNote = "# после подзапроса DirectoryIndex Apache оставляет метки главного запроса (location каталога), а nginx\n" +
	"# отвечает из location индексного файла: location подзапроса — в отдельной метке, её читают условия Header"

// ---------- rewrite-phase directives ----------

// stmt translates rewrite, return, set, break, if. gate is the location selection conditions; lcaps/lpat is the
// regex of a regex location for $1…$9 in return and set.
func (c *acv) stmt(x NDirective, gate []acond, lcaps capSrc, lpat string) {
	switch x.Name {
	case "rewrite":
		c.rewrite(x, gate, nil)
	case "return":
		c.ret(x, gate, nil, lcaps, lpat)
	case "set":
		c.set(x, gate, nil, lcaps, lpat)
	case "break":
		c.emit(x.Line, gate, "^", "-", []string{"END"})
	case "if":
		c.ifBlock(x, gate, lcaps, lpat)
	case "hp_and":
		c.andEmit(x, gate)
	case "limit_except", "internal":
		c.note(x.Line, "%s бывает только в location", x.Name)
	case "fastcgi_param":
		c.note(x.Line, "директива %s не переводится%s", x.Name, fcgiHint(x.Args))
	default:
		c.note(x.Line, "директива %s не переводится", x.Name)
	}
}

var fcgiNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// fcgiHint — the .htaccess line for a constant fastcgi_param (an application variable or a request header), for
// the note: with PHP-FPM Apache passes SetEnv variables and request headers to the script the same way.
func fcgiHint(a []string) string {
	if len(a) != 2 || strings.ContainsAny(a[1], `$\"`) || !fcgiNameRe.MatchString(a[0]) {
		return ""
	}
	if h, ok := strings.CutPrefix(a[0], "HTTP_"); ok && h != "" {
		ws := strings.Split(strings.ToLower(h), "_")
		for i, w := range ws {
			if w != "" {
				ws[i] = strings.ToUpper(w[:1]) + w[1:]
			}
		}
		h = strings.Join(ws, "-")
		if a[1] == "" {
			return fmt.Sprintf(": в .htaccess для PHP — RequestHeader unset %s", h)
		}
		return fmt.Sprintf(": в .htaccess для PHP — RequestHeader set %s %s", h, aq(a[1]))
	}
	switch a[0] {
	case "SCRIPT_FILENAME", "SCRIPT_NAME", "PATH_INFO", "PATH_TRANSLATED", "DOCUMENT_ROOT", "QUERY_STRING",
		"REQUEST_METHOD", "CONTENT_TYPE", "CONTENT_LENGTH", "REQUEST_URI", "DOCUMENT_URI", "SERVER_PROTOCOL",
		"REQUEST_SCHEME", "HTTPS", "GATEWAY_INTERFACE", "SERVER_SOFTWARE", "REMOTE_ADDR", "REMOTE_PORT",
		"SERVER_ADDR", "SERVER_PORT", "SERVER_NAME", "REDIRECT_STATUS":
		return ""
	}
	return fmt.Sprintf(": в .htaccess для PHP — SetEnv %s %s", a[0], aq(a[1]))
}

func (c *acv) rewrite(x NDirective, gate, ifc []acond) {
	esc := len(x.Args) > 0 && x.Args[len(x.Args)-1] == escMark
	if esc {
		x.Args = x.Args[:len(x.Args)-1]
	}
	if len(x.Args) < 2 || len(x.Args) > 3 {
		c.note(x.Line, "rewrite: нужно выражение, замена и флаг")
		return
	}
	re, repl := x.Args[0], x.Args[1]
	flag := ""
	if len(x.Args) == 3 {
		flag = x.Args[2]
	}
	p, cond, caps := uriMatch(re, false, false)
	conds := append(append([]acond{}, gate...), ifc...)
	if cond != nil {
		conds = append(conds, *cond)
	}
	isURL := hasScheme(repl) || strings.HasPrefix(repl, "$scheme") || strings.HasPrefix(repl, "${scheme}")
	var flags []string
	switch flag {
	case "last":
		// New location selection without server rules (see run).
		flags = append(flags, "L", "E=HP_SRV:1")
	case "break":
		flags = append(flags, "END")
	case "redirect":
		flags = append(flags, "R=302", "L", "NE")
	case "permanent":
		flags = append(flags, "R=301", "L", "NE")
	case "":
		if isURL {
			flags = append(flags, "R=302", "L", "NE")
		} else {
			flags = append(flags, "E=HP_SRV:1")
		}
	default:
		c.note(x.Line, "rewrite: неизвестный флаг %s", flag)
		return
	}
	// Query string: nginx appends the original arguments unless the replacement ends with "?".
	if i := strings.IndexByte(repl, '?'); i >= 0 {
		switch {
		case strings.HasSuffix(repl, "?") && i == len(repl)-1:
			// "/x?" means no arguments: the same in Apache.
		case strings.HasSuffix(repl, "?"):
			repl = strings.TrimSuffix(repl, "?")
		default:
			flags = append(flags, "QSA")
		}
	}
	if flag != "last" && flag != "break" && (flag != "" || isURL) {
		repl = selfHost(repl)
	}
	t, err := c.aval(repl, caps, x.Line)
	if err != nil {
		c.note(x.Line, "rewrite: %v", err)
		return
	}
	if esc && strings.HasSuffix(t, "%{REQUEST_URI}") && !strings.ContainsAny(strings.NewReplacer("%{HTTP_HOST}", "",
		"%{HTTP:Host}", "", "%{REQUEST_URI}", "", "%{REQUEST_SCHEME}", "").Replace(t), "$%") {
		// the path from $hp_ru: Apache escapes the decoded %{REQUEST_URI} without [NE], as the source rule did
		flags = slices.DeleteFunc(flags, func(f string) bool { return f == "NE" })
	}
	if flag == "" && !isURL && strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "//") && !slices.ContainsFunc(gate, func(a acond) bool {
		return strings.Contains(a.test, "HP_LOC") // in a location nginx selects a location anew after a changed URI
	}) {
		// nginx goes on with the next directives for the new $uri. In .htaccess a substitution with a leading "/" is a
		// URL path, and the following rules would see it with the slash ("^new/" does not match "/new/a"); a relative
		// one gets the directory prefix, which mod_rewrite strips before the next rule, and at the end of the rules
		// Apache turns the file name back into the URL. The rules go into the root .htaccess, so the path is the same.
		// Server level only. [DPI]: before the next rule Apache would append to the result the rest of the address
		// past an existing directory (PATH_INFO: /old/a → new/a/a), nginx does not.
		t = t[1:]
		flags = append(flags, "DPI")
		// Within the same pass %{REQUEST_URI} stays the original path, while the following nginx tests of $uri see
		// the new one (e.g. «deny» rules of a subdirectory after «rewrite ^/(.*)$ /public/$1»): hp_uri carries the
		// current path, set to %{REQUEST_URI} before the first such rewrite and to the new path by each of them.
		if path, _, _ := strings.Cut(t, "?"); c.srvLoop && x.Line < c.uriLast && !strings.ContainsAny(path, ", ") {
			if !c.uriEnv {
				c.emit(0, gate, "^", "-", []string{"E=hp_uri:%{REQUEST_URI}"})
			}
			flags = append(flags, "E=hp_uri:/"+path)
			c.emit(x.Line, conds, p, t, flags)
			c.uriEnv = true
			return
		} else if c.srvLoop && x.Line < c.uriLast {
			// a comma or a space would break the flag list of [E=…]
			c.note(x.Line, "rewrite на путь с запятой или пробелом: следующие условия по $uri в .htaccess проверяют прежний путь, а nginx — новый")
		}
	}
	c.emit(x.Line, conds, p, t, flags)
}

func (c *acv) ret(x NDirective, gate, ifc []acond, lcaps capSrc, lpat string) {
	if len(x.Args) == 0 || len(x.Args) > 2 {
		c.note(x.Line, "return: нужен код")
		return
	}
	code, err := strconv.Atoi(x.Args[0])
	target := ""
	if err != nil {
		code, target = 302, x.Args[0]
	} else if len(x.Args) == 2 {
		target = x.Args[1]
	}
	conds := append(append([]acond{}, gate...), ifc...)
	pat, caps := "^", capSrc(0)
	if c.andPat != "" {
		pat, caps = c.andPat, '$'
	} else if len(ifc) > 0 && ifc[len(ifc)-1].regex() {
		caps = '%'
	} else if lpat != "" {
		pat, caps = lpat, lcaps
	}
	switch {
	case code >= 301 && code <= 308 && code != 304 && code != 305 && code != 306:
		if target == "" {
			c.note(x.Line, "return %d без адреса не переводится", code)
			return
		}
		flags := []string{"R=" + strconv.Itoa(code), "L", "NE"}
		// return does not append arguments by itself; Apache appends them unless the target contains "?".
		tgt := target
		switch {
		case strings.HasSuffix(tgt, "$is_args$args"), strings.HasSuffix(tgt, "${is_args}${args}"):
			tgt = strings.TrimSuffix(strings.TrimSuffix(tgt, "$is_args$args"), "${is_args}${args}")
		case strings.HasSuffix(tgt, "$request_uri"), strings.HasSuffix(tgt, "${request_uri}"):
		case strings.Contains(tgt, "?"):
		default:
			flags = append(flags, "QSD")
		}
		t, err := c.aval(selfHost(tgt), caps, x.Line)
		if err != nil {
			c.note(x.Line, "return: %v", err)
			return
		}
		if !hasScheme(t) && !strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "%{") {
			c.note(x.Line, "return %d %s: адрес не от корня сайта", code, target)
		}
		c.emit(x.Line, conds, pat, t, flags)
	case code == 403 && target == "":
		c.emit(x.Line, conds, pat, "-", []string{"F"})
	case code == 410 && target == "":
		c.emit(x.Line, conds, pat, "-", []string{"G"})
	case code == 444:
		c.emit(x.Line, conds, pat, "-", []string{"F"})
		c.note(x.Line, "return 444 (закрыть соединение) переведён как 403")
	case code >= 400 && code <= 599 && target == "":
		c.emit(x.Line, conds, pat, "-", []string{"R=" + strconv.Itoa(c.errStatus(x.Line, code))})
	case target == "" && apacheSuccess[code]:
		// [R=N] outside 3xx stops rewriting with that status, as return does; only 204 has no body in Apache
		c.emit(x.Line, conds, pat, "-", []string{"R=" + strconv.Itoa(code)})
		if code != 204 {
			c.note(x.Line, "return %d: Apache отвечает на [R=%d] своей HTML-страницей «%d …», а nginx — пустым телом "+
				"(для ответа на OPTIONS это обычно неважно)", code, code, code)
		}
	case target == "":
		c.note(x.Line, "return %d без текста не переводится", code)
	default:
		c.note(x.Line, "return %d с текстом ответа не переводится (у Apache — ErrorDocument)", code)
	}
}

// apacheSuccess — the 2xx codes Apache knows (RewriteRule [R=N] with another one fails the whole .htaccess).
var apacheSuccess = map[int]bool{200: true, 201: true, 202: true, 203: true, 204: true, 205: true, 206: true,
	207: true, 208: true, 226: true}

// apacheErrors — the 4xx/5xx codes Apache knows: RewriteRule [R=N] with any other code makes the whole .htaccess
// fail with 500 ("invalid HTTP response code").
var apacheErrors = map[int]bool{421: true, 422: true, 423: true, 424: true, 425: true, 426: true, 428: true,
	429: true, 431: true, 451: true, 500: true, 501: true, 502: true, 503: true, 504: true, 505: true, 506: true,
	507: true, 508: true, 510: true, 511: true}

// errStatus — an error code Apache accepts in [R=N]: an unknown one becomes 400 or 500 of its class, with a note.
func (c *acv) errStatus(line, code int) int {
	if code <= 418 || apacheErrors[code] {
		return code
	}
	alt := 400
	if code >= 500 {
		alt = 500
	}
	c.note(line, "код %d Apache не знает (весь .htaccess отвечал бы 500) — переведён как %d", code, alt)
	return alt
}

// selfHost — a redirect URL to the same site ("$scheme://$host/path") as a path: Apache adds the scheme and host
// name to a redirect path by itself.
func selfHost(t string) string {
	for _, h := range []string{"${scheme}://${http_host}", "$scheme://$http_host", "${scheme}://${host}", "$scheme://$host"} {
		if strings.HasPrefix(t, h+"/") {
			return t[len(h):]
		}
	}
	return t
}

func (x acond) regex() bool {
	p := strings.TrimPrefix(x.pat, "!")
	return x.pat == p && condKind(p) == kRegex
}

func (c *acv) set(x NDirective, gate, ifc []acond, lcaps capSrc, lpat string) {
	if len(x.Args) != 2 || !strings.HasPrefix(x.Args[0], "$") {
		c.note(x.Line, "set: нужно имя и значение")
		return
	}
	name := strings.Trim(x.Args[0][1:], "{}")
	if e, ok := strings.CutPrefix(name, "hp_e_"); ok && e != "" {
		name = e
	}
	conds := append([]acond{}, gate...)
	if hpRuleRe.MatchString(name) && x.Args[1] == "0" && len(ifc) > 0 {
		// a rule flag is only ever cleared while set: checking it first keeps the condition (a request header that
		// mod_rewrite would add to Vary) unevaluated for requests the rule does not concern, as in the source
		conds = append(conds, acond{test: "%{ENV:" + name + "}", pat: "=1"})
	}
	conds = append(conds, ifc...)
	pat, caps := "^", capSrc(0)
	if c.andPat != "" {
		pat, caps = c.andPat, '$'
	} else if len(ifc) > 0 && ifc[len(ifc)-1].regex() {
		caps = '%'
	} else if lpat != "" {
		pat, caps = lpat, lcaps
	}
	v, err := c.aval(x.Args[1], caps, x.Line)
	if err != nil {
		c.note(x.Line, "set $%s: %v", name, err)
		return
	}
	// Apache splits flags on "," with no escaping, so a comma (and "]", which would end the field) comes from a
	// variable: flags are split before the value is expanded.
	if strings.Contains(v, ",") {
		v = strings.ReplaceAll(v, ",", c.literal("hp_comma", ","))
	}
	if strings.Contains(v, "]") {
		v = strings.ReplaceAll(v, "]", c.literal("hp_rbracket", "]"))
	}
	c.setVars[name] = true
	c.setGen++
	if c.setAt == nil {
		c.setAt = map[string]int{}
	}
	c.setAt[name] = c.setGen
	c.emit(x.Line, conds, pat, "-", []string{"E=" + name + ":" + v})
}

// ifBlock — nginx if: the condition becomes RewriteCond placed before each directive of the block. If the block changes
// a variable of its own condition, the condition is first saved in a flag.
func (c *acv) ifBlock(x NDirective, gate []acond, lcaps capSrc, lpat string) {
	conds, err := c.ifCond(x)
	if err != nil {
		c.note(x.Line, "if: %v", err)
		return
	}
	uses := map[string]bool{}
	for _, a := range x.Args {
		for _, m := range regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`).FindAllStringSubmatch(a, -1) {
			uses[m[1]] = true
		}
	}
	changes := false
	for _, b := range x.Block {
		if b.Name == "set" && len(b.Args) > 0 && uses[strings.Trim(strings.TrimPrefix(b.Args[0], "$"), "{}")] {
			changes = true
		}
	}
	if changes && len(x.Block) > 1 {
		hasCaps := false
		for _, b := range x.Block {
			for _, a := range b.Args {
				if regexp.MustCompile(`\$\{?[0-9]`).MatchString(a) {
					hasCaps = true
				}
			}
		}
		if hasCaps {
			c.note(x.Line, "if: блок меняет переменную условия и берёт из него $N — не переводится")
			return
		}
		c.ifN++
		flag := fmt.Sprintf("hp_if%d", c.ifN)
		c.emit(x.Line, append(append([]acond{}, gate...), conds...), "^", "-", []string{"E=" + flag + ":1"})
		c.emit(x.Line, append(append([]acond{}, gate...), acond{test: "%{ENV:" + flag + "}", pat: "!=1"}), "^", "-", []string{"E=" + flag + ":0"})
		conds = []acond{{test: "%{ENV:" + flag + "}", pat: "=1"}}
	}
	for _, b := range x.Block {
		switch b.Name {
		case "rewrite":
			c.rewrite(b, gate, conds)
		case "return":
			c.ret(b, gate, conds, lcaps, lpat)
		case "set":
			c.set(b, gate, conds, lcaps, lpat)
		case "break":
			c.emit(b.Line, append(append([]acond{}, gate...), conds...), "^", "-", []string{"END"})
		default:
			c.note(b.Line, "директива %s внутри if не переводится", b.Name)
		}
	}
}

// ifCond — an nginx if condition as RewriteCond (several mean "and"; -e gives two with [OR]).
func (c *acv) ifCond(x NDirective) ([]acond, error) {
	if len(x.Args) == 0 {
		return nil, fmt.Errorf("пустое условие")
	}
	args := ifArgs(x)
	switch len(args) {
	case 1: // if ($var): not empty and not "0"
		v, err := c.aval(args[0], 0, x.Line)
		if err != nil {
			return nil, err
		}
		return []acond{{test: v, pat: "!^$"}, {test: v, pat: "!=0"}}, nil
	case 2:
		op, operand := args[0], args[1]
		v, err := c.aval(operand, 0, x.Line)
		if err != nil {
			return nil, err
		}
		switch op {
		case "-f", "-d", "-x":
			return []acond{{test: v, pat: op}}, nil
		case "!-f", "!-d", "!-x":
			return []acond{{test: v, pat: op}}, nil
		case "-e":
			return []acond{{test: v, pat: "-f", flags: []string{"OR"}}, {test: v, pat: "-d"}}, nil
		case "!-e":
			return []acond{{test: v, pat: "!-f"}, {test: v, pat: "!-d"}}, nil
		}
		return nil, fmt.Errorf("оператор %s не переводится", op)
	case 3:
		left, op, right := args[0], args[1], args[2]
		if strings.Trim(left, "${}") == "https" && (op == "=" || op == "!=") && right == "" {
			// $https in nginx is "on" or empty, in Apache "on" or "off".
			if op == "=" {
				return []acond{{test: "%{HTTPS}", pat: "!=on"}}, nil
			}
			return []acond{{test: "%{HTTPS}", pat: "=on"}}, nil
		}
		v, err := c.aval(left, 0, x.Line)
		if err != nil {
			return nil, err
		}
		switch op {
		case "=", "!=":
			r, err := c.aval(right, 0, x.Line)
			if err != nil {
				return nil, err
			}
			p := "=" + r
			if r == "" {
				p = "^$"
			}
			if op == "!=" {
				p = "!" + p
			}
			return []acond{{test: v, pat: p}}, nil
		case "~", "~*", "!~", "!~*":
			x := acond{test: v, pat: right}
			if strings.HasPrefix(op, "!") {
				x.pat = "!" + right
			}
			if strings.HasSuffix(op, "*") {
				x.flags = []string{"NC"}
			}
			return []acond{x}, nil
		}
		return nil, fmt.Errorf("оператор %s не переводится", op)
	}
	return nil, fmt.Errorf("условие %q не разобрано", strings.Join(x.Args, " "))
}

// ---------- access, try_files, error pages, headers ----------

// access — allow / deny in order, the first match decides (as in nginx). Addresses become a regex on %{REMOTE_ADDR}.
func (c *acv) access(list []NDirective, gate []acond) {
	var allowed []string
	for i, x := range list {
		if len(x.Args) != 1 {
			c.note(x.Line, "%s: нужен один адрес", x.Name)
			return
		}
		a := x.Args[0]
		if x.Name == "deny" && a == "all" {
			conds := append([]acond{}, gate...)
			if len(allowed) > 0 {
				re, ok := ipPattern(allowed)
				if !ok {
					c.note(x.Line, "allow %s: только IPv4 и сети /8, /16, /24, /32", strings.Join(allowed, " "))
					return
				}
				conds = append(conds, acond{test: "%{REMOTE_ADDR}", pat: "!" + re})
			}
			c.emit(x.Line, conds, "^", "-", []string{"F"})
			if i != len(list)-1 {
				c.note(list[i+1].Line, "allow / deny после deny all не действуют")
			}
			return
		}
		if x.Name == "allow" && a != "all" {
			allowed = append(allowed, a)
			continue
		}
		if x.Name == "allow" && a == "all" {
			return
		}
		// deny for an address: deny it (unless allowed earlier).
		re, ok := ipPattern([]string{a})
		if !ok {
			c.note(x.Line, "deny %s: только IPv4 и сети /8, /16, /24, /32", a)
			return
		}
		conds := append(append([]acond{}, gate...), acond{test: "%{REMOTE_ADDR}", pat: re})
		if len(allowed) > 0 {
			re2, ok := ipPattern(allowed)
			if !ok {
				c.note(x.Line, "allow %s: только IPv4 и сети /8, /16, /24, /32", strings.Join(allowed, " "))
				return
			}
			conds = append(conds, acond{test: "%{REMOTE_ADDR}", pat: "!" + re2})
		}
		c.emit(x.Line, conds, "^", "-", []string{"F"})
	}
}

// fallback404 — "error_page 404 = @name" in a location without try_files (the front controller of old CMSs: a
// missing file goes to the named location) becomes "try_files $uri $uri/ @name". The 404 of the static handler
// is a missing file; other codes of the same error_page are left out with a note.
func (c *acv) fallback404(body []NDirective) []NDirective {
	var ep *NDirective
	for i := range body {
		switch body[i].Name {
		case "try_files", "return", "proxy_pass", "fastcgi_pass":
			return body
		case "error_page":
			a := body[i].Args
			if len(a) >= 3 && strings.HasPrefix(a[len(a)-1], "@") && strings.HasPrefix(a[len(a)-2], "=") && slices.Contains(a[:len(a)-2], "404") {
				ep = &body[i]
			}
		}
	}
	if ep == nil {
		return body
	}
	out := make([]NDirective, 0, len(body))
	for _, b := range body {
		if b.Line == ep.Line && b.Name == "error_page" {
			if len(b.Args) > 3 {
				c.note(b.Line, "error_page … %s: переведён только код 404 (нет файла), остальные коды — нет", b.Args[len(b.Args)-1])
			}
			c.note(b.Line, "error_page 404 = %s переведён как try_files $uri $uri/ %s: запасной путь срабатывает, когда нет файла или каталога", b.Args[len(b.Args)-1], b.Args[len(b.Args)-1])
			out = append(out, NDirective{Name: "try_files", Args: []string{"$uri", "$uri/", b.Args[len(b.Args)-1]}, Line: b.Line})
			continue
		}
		out = append(out, b)
	}
	return out
}

// tryFiles — try_files: the first existing file or directory, otherwise the last argument.
func (c *acv) tryFiles(x NDirective, gate []acond) {
	if len(x.Args) < 2 {
		c.note(x.Line, "try_files: нужно не меньше двух аргументов")
		return
	}
	for _, a := range x.Args[:len(x.Args)-1] {
		switch a {
		case "$uri":
			c.emit(x.Line, append(append([]acond{}, gate...), acond{test: "%{REQUEST_FILENAME}", pat: "-f"}), "^", "-", []string{"END"})
		case "$uri/":
			if c.dirChk {
				// DirectorySlash Off is on (see dirCheck): the slash redirect mod_dir would give is done here.
				c.emit(x.Line, append(append([]acond{}, gate...), acond{test: "%{REQUEST_FILENAME}", pat: "-d"}), "[^/]$", "%{REQUEST_URI}/", []string{"R=301", "L"})
			}
			c.emit(x.Line, append(append([]acond{}, gate...), acond{test: "%{REQUEST_FILENAME}", pat: "-d"}), "^", "-", []string{"END"})
		default:
			v, err := c.aval(a, 0, x.Line)
			if err != nil || !strings.HasPrefix(v, "%{REQUEST_URI}") && !strings.HasPrefix(v, "/") {
				c.note(x.Line, "try_files %s не переводится", a)
				return
			}
			isDir := strings.HasSuffix(v, "/")
			test := "%{DOCUMENT_ROOT}" + v
			kind := "-f"
			if isDir {
				kind = "-d"
			}
			c.emit(x.Line, append(append([]acond{}, gate...), acond{test: test, pat: kind}), "^", v, []string{"END"})
		}
	}
	last := x.Args[len(x.Args)-1]
	if strings.HasPrefix(last, "=") {
		code, err := strconv.Atoi(last[1:])
		if err != nil {
			c.note(x.Line, "try_files %s не переводится", last)
			return
		}
		f := []string{"R=" + strconv.Itoa(c.errStatus(x.Line, code))}
		if code == 403 {
			f = []string{"F"}
		} else if code == 410 {
			f = []string{"G"}
		}
		c.emit(x.Line, gate, "^", "-", f)
		return
	}
	if !strings.HasPrefix(last, "/") && !strings.HasPrefix(last, "@") && !strings.HasPrefix(last, "$") {
		// nginx redirects to the relative URI as is: no location serves "index.php" without "/", the answer is 404
		// (Apache would resolve it against the directory).
		c.note(x.Line, "try_files: запасной путь %s без «/» в начале — nginx отвечает 404, так и переведено; если нужен скрипт, допишите «/»", last)
		c.emit(x.Line, gate, "^", "-", []string{"R=404"})
		return
	}
	if strings.HasPrefix(last, "@") {
		// Named location: none of the files exists, so its rules run for the current URI. rewrite there is
		// matched against the URI as in any location; directives without a rule equivalent get their own notes.
		l, ok := c.named[last]
		if !ok {
			c.note(x.Line, "try_files … %s: нет такого location", last)
			return
		}
		if len(l.body) == 0 {
			c.note(x.Line, "try_files … %s: location пуст — запрос не перенаправляется", last)
			return
		}
		for _, b := range l.body {
			if !c.module(b, &l, gate) {
				c.stmt(b, gate, 0, "")
			}
		}
		return
	}
	// The last argument is an internal redirect: nginx selects the location anew and runs the server rules again
	// (unlike rewrite … last), so [L] without HP_SRV — the .htaccess pass after the rewrite does the same.
	flags := []string{"L"}
	t := last
	if i := strings.IndexByte(t, '?'); i >= 0 {
		// /index.php?$args and /index.php?$query_string pass arguments as is, which Apache does without "?".
		switch t[i+1:] {
		case "$args", "${args}", "$query_string", "${query_string}", "$is_args$args":
			t = t[:i]
		}
	} else if !strings.Contains(t, "request_uri") {
		// Without "?" try_files redirects with empty arguments (/index.php sees no query string), while Apache would
		// pass the query string on: QSD drops it. emit lifts QSD again for a trailing $is_args$args. $request_uri
		// carries the query itself: it becomes the path only, and Apache's own appending keeps the query.
		flags = append(flags, "QSD")
	}
	v, err := c.aval(t, 0, x.Line)
	if err != nil {
		c.note(x.Line, "try_files: %v", err)
		return
	}
	c.emit(x.Line, gate, "^", v, flags)
}

func (c *acv) errorPage(x NDirective, named map[string]nloc) {
	if len(x.Args) < 2 {
		return
	}
	target := x.Args[len(x.Args)-1]
	if strings.HasPrefix(target, "@") {
		return // second pass
	}
	codes := x.Args[:len(x.Args)-1]
	if eq := codes[len(codes)-1]; strings.HasPrefix(eq, "=") {
		if eq != "=" || len(codes) < 2 {
			c.note(x.Line, "error_page с заменой кода (=…) не переводится")
			return
		}
		// "=" alone: nginx answers with the status the target gives. Apache keeps the error status unless the
		// script sets its own, which is what error scripts usually do.
		codes = codes[:len(codes)-1]
		c.note(x.Line, "error_page … = %s: у nginx код ответа даёт сам скрипт, у Apache остаётся код ошибки, если скрипт не задаст свой", target)
	}
	for _, code := range codes {
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), "ErrorDocument "+code+" "+aq(target))
	}
}

// errorPageNamed — error_page to a named location with `return code "text"` becomes ErrorDocument with text.
func (c *acv) errorPageNamed(x NDirective, named map[string]nloc) {
	target := x.Args[len(x.Args)-1]
	l, ok := named[target]
	if !ok {
		c.note(x.Line, "error_page %s: нет такого location", target)
		return
	}
	// ToNginx's own output: root headers with always and the same file; in Apache this is a plain ErrorDocument
	// (Header set applies on the error page anyway).
	if code, ok := strings.CutPrefix(target, "@hp_error"); ok && len(x.Args) == 2 && x.Args[0] == code {
		file := ""
		var hdrs []string
		for _, b := range l.body {
			switch {
			case b.Name == "add_header" && len(b.Args) == 3 && b.Args[2] == "always":
				hdrs = append(hdrs, strings.ToLower(b.Args[0])+"\x00"+b.Args[1])
				if c.errName == nil {
					c.errName = map[string]string{}
				}
				c.errName[hdrs[len(hdrs)-1]] = b.Args[0]
			case b.Name == "add_header" || b.Name == "more_set_headers":
			case b.Name == "gzip" && len(b.Args) == 1 && b.Args[0] == "off":
				// Apache never compresses an ErrorDocument response (ToNginx writes this for it)
			case b.Name == "set" && len(b.Args) == 2 && strings.HasPrefix(b.Args[0], "$hp_h") && strings.HasSuffix(b.Args[1], "_e"):
				// ToNginx: header values of the error page, computed for its own address
			case b.Name == "try_files" && len(b.Args) == 2 && b.Args[1] == "="+code && strings.HasPrefix(b.Args[0], "/"):
				file = b.Args[0]
			default:
				file = ""
				goto plain
			}
		}
		if file != "" {
			// A root add_header repeated here keeps applying on this error page: its status list gets the code.
			if c.errHdr == nil {
				c.errHdr = map[string][]string{}
			}
			for _, k := range hdrs {
				c.errHdr[k] = append(c.errHdr[k], code)
			}
			c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), "ErrorDocument "+code+" "+aq(file))
			return
		}
	}
plain:
	text := ""
	for _, b := range l.body {
		switch {
		case b.Name == "return" && len(b.Args) == 2:
			text = b.Args[1]
		case b.Name == "default_type":
		default:
			c.note(x.Line, "error_page %s: location с %s не переводится", target, b.Name)
			return
		}
	}
	if text == "" {
		c.note(x.Line, "error_page %s: нет текста ответа", target)
		return
	}
	for _, code := range x.Args[:len(x.Args)-1] {
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), "ErrorDocument "+code+" "+`"`+strings.ReplaceAll(text, `"`, `\"`)+`"`)
	}
}

// headers — server and location headers (for a location, via expr= with the HP_LOC flag).
func (c *acv) headers(server []NDirective, locs []nloc) {
	var ownHdr []string
	for _, l := range locs {
		var lh []NDirective
		for _, x := range l.body {
			switch x.Name {
			case "add_header", "more_set_headers", "more_clear_headers", "fastcgi_hide_header", "proxy_hide_header":
				lh = append(lh, x)
			}
		}
		if len(lh) == 0 {
			continue
		}
		ownHdr = append(ownHdr, l.name)
		c.header(lh, locExpr(l.name))
	}
	expr := ""
	if len(ownHdr) > 0 && !c.o.HeaderInheritMerge {
		// Without add_header_inherit merge, a location's own add_header cancels the server headers.
		var parts []string
		for _, n := range ownHdr {
			parts = append(parts, "!("+locCond(n)+")")
		}
		expr = "expr=" + strings.Join(parts, " && ")
	}
	c.header(server, expr)
	// a header of an error page (@hp_errorNNN) that no root add_header repeats: ToNginx computed its value for the
	// error page's own address; in Apache it applies on that error status
	var keys []string
	for k := range c.errHdr {
		if !c.errUsed[k] && !strings.Contains(k, "$") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		_, val, _ := strings.Cut(k, "\x00")
		name := c.errName[k]
		c.other = append(c.other, "Header always add "+name+" "+aq(val)+" "+aq("expr="+statusExpr(c.errHdr[k])))
	}
}

// statusExpr — the condition on response codes: == NNN for one, =~ /^(NNN|MMM)$/ for several.
func statusExpr(codes []string) string {
	cs := slices.Compact(slices.Sorted(slices.Values(codes)))
	if len(cs) == 1 {
		return "%{REQUEST_STATUS} == " + cs[0]
	}
	return "%{REQUEST_STATUS} =~ /^(" + strings.Join(cs, "|") + ")$/"
}

// okStatus — the response codes nginx's add_header without always applies to.
const (
	okStatusCond = "%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/"
	okStatus     = "expr=" + okStatusCond
)

// okStatusWith — okStatusCond plus error codes whose error page (error_page → @hp_errorNNN) repeats the header.
func okStatusWith(codes []string) string {
	cs := slices.Sorted(slices.Values(codes))
	return strings.TrimSuffix(okStatusCond, ")$/") + "|" + strings.Join(slices.Compact(cs), "|") + ")$/"
}

// okStatusCodes — the extra error codes of an okStatusWith condition; ok is false for any other expression.
func okStatusCodes(e string) ([]string, bool) {
	rest, ok := strings.CutPrefix(e, strings.TrimSuffix(okStatusCond, ")$/"))
	if !ok {
		return nil, false
	}
	if rest == ")$/" {
		return nil, true
	}
	list, ok := strings.CutSuffix(rest, ")$/")
	if !ok || !strings.HasPrefix(list, "|") {
		return nil, false
	}
	codes := strings.Split(list[1:], "|")
	for _, c := range codes {
		if len(c) != 3 || strings.Trim(c, "0123456789") != "" {
			return nil, false
		}
	}
	return codes, true
}

// hvalVarRe — a Header value that is one variable only: %{name}e (environment) or %{name}i (request header).
var hvalVarRe = regexp.MustCompile(`^%\{([A-Za-z0-9_-]+)\}([ei])$`)

// nonEmptyExpr — the ap_expr condition "the variable is not empty" for a Header value that is one variable; else "".
func nonEmptyExpr(val string) string {
	m := hvalVarRe.FindStringSubmatch(val)
	if m == nil {
		return ""
	}
	if m[2] == "e" {
		return "-n %{ENV:" + m[1] + "}"
	}
	return "-n %{HTTP:" + m[1] + "}"
}

// andExpr joins two "expr=…" conditions (either may be empty) with &&.
func andExpr(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return "expr=(" + strings.TrimPrefix(a, "expr=") + ") && " + strings.TrimPrefix(b, "expr=")
}

func (c *acv) header(list []NDirective, expr string) {
	seen := map[string]bool{}
	hidden := map[string]bool{}
	for _, x := range list {
		if x.Name == "fastcgi_hide_header" || x.Name == "proxy_hide_header" || x.Name == "more_clear_headers" {
			for _, a := range x.Args {
				if !strings.HasPrefix(a, "-") {
					hidden[strings.ToLower(a)] = true
				}
			}
		}
	}
	add := func(line int, s string, expr string) {
		if expr != "" {
			s += " " + aq(expr)
		}
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, line), s)
	}
	for _, x := range list {
		switch x.Name {
		case "add_header":
			if len(x.Args) < 2 {
				continue
			}
			name, val := x.Args[0], x.Args[1]
			always := len(x.Args) > 2 && x.Args[2] == "always"
			// ToNginx's emulation of Apache's plain Header: back to the onsuccess table, without a status condition
			onsucc := false
			if v, ok := c.hok[strings.Trim(strings.TrimPrefix(val, "$"), "{}")]; ok && always && strings.HasPrefix(val, "$") {
				val, always, onsucc = v, false, true
				x.Args = []string{name, v}
			}
			act := "set"
			if seen[strings.ToLower(name)] {
				act = "add"
			} else if !hidden[strings.ToLower(name)] {
				// add_header does not replace the application's header but adds another one.
				act = "add"
			}
			// Without always nginx adds the header only to 200, 201, 204, 206, 301, 302, 303, 304, 307 and 308 — whoever
			// produced the response. Apache's plain Header (onsuccess) differs both ways: it is lost on redirects and
			// errors Apache itself produces (mod_dir's slash, Redirect) and kept on a 404 from the application, so the
			// nginx list is spelled out on the always table.
			if c.errUsed == nil {
				c.errUsed = map[string]bool{}
			}
			c.errUsed[strings.ToLower(name)+"\x00"+val] = true
			if onsucc {
				// Apache's onsuccess table also reaches a local ErrorDocument page: the copy ToNginx put into
				// @hp_errorNNN for that page is this same header
				for k := range c.errHdr {
					if strings.HasPrefix(k, strings.ToLower(name)+"\x00") {
						c.errUsed[k] = true
					}
				}
			}
			if eh, ok := c.envHdr[strings.Trim(strings.TrimPrefix(val, "$"), "{}")]; ok && expr == "" && strings.HasPrefix(val, "$") {
				// back to «Header … Name value env=VAR» (ownEnvHdr): the rule's [E=VAR:…] turns the header on. ToNginx
				// does not hide the application's header here, so nginx adds a second one: act, as for the other headers
				p := "Header "
				if always {
					p = "Header always "
				}
				v, _ := c.hval(eh.val)
				add(x.Line, p+act+" "+name+" "+aq(v)+" env="+eh.env, "")
				seen[strings.ToLower(name)] = true
				continue
			}
			if vs, ok := c.hstat[strings.Trim(strings.TrimPrefix(val, "$"), "{}")]; ok && always && strings.HasPrefix(val, "$") {
				// back to «Header always set Name value "expr=%{REQUEST_STATUS} == NNN"»
				for _, v := range vs {
					add(x.Line, "Header always "+act+" "+name+" "+aq(v.val), andExpr(expr, "expr="+statusExpr(v.codes)))
				}
				seen[strings.ToLower(name)] = true
				continue
			}
			pre, e := "Header always ", expr
			if onsucc {
				pre = "Header "
			} else if !always {
				e = andExpr(expr, okStatus)
				if codes := c.errHdr[strings.ToLower(name)+"\x00"+val]; expr == "" && len(codes) > 0 {
					e = "expr=" + okStatusWith(codes)
				}
			}
			if m, ok := c.hmax[strings.Trim(strings.TrimPrefix(val, "$"), "{}")]; ok && strings.HasPrefix(val, "$") {
				// back to the source form: mod_expires has set max-age by the time Header runs
				p := "Header "
				if always {
					p = pre
				}
				add(x.Line, p+m.act+" "+name+" "+aq(m.val), andExpr(expr, "expr=%{resp:Cache-Control} == 'max-age="+m.sec+"'"))
				seen[strings.ToLower(name)] = true
				continue
			}
			if c.ctHeader(x, pre, act, e) {
				// map by the response type: a line per value on %{CONTENT_TYPE} (toapache_ctmap.go)
				seen[strings.ToLower(name)] = true
				continue
			}
			if c.ownHeader(x, pre, act, e) {
				seen[strings.ToLower(name)] = true
				continue
			}
			val, err := c.hval(val)
			if err != nil {
				c.note(x.Line, "add_header %s: %v", name, err)
				continue
			}
			seen[strings.ToLower(name)] = true
			if ne := nonEmptyExpr(val); ne != "" {
				// nginx drops a header whose value came out empty; Apache would send "Name: " (or "(null)")
				e = andExpr(e, "expr="+ne)
			}
			add(x.Line, pre+act+" "+name+" "+aq(val), e)
		case "more_set_headers":
			for _, a := range x.Args {
				if strings.HasPrefix(a, "-") {
					c.note(x.Line, "more_set_headers %s не переводится", a)
					continue
				}
				name, val, ok := strings.Cut(a, ":")
				if !ok {
					continue
				}
				val, err := c.hval(strings.TrimSpace(val))
				if err != nil {
					c.note(x.Line, "more_set_headers %s: %v", name, err)
					continue
				}
				add(x.Line, "Header always set "+strings.TrimSpace(name)+" "+aq(val), expr)
			}
		case "more_clear_headers", "fastcgi_hide_header", "proxy_hide_header":
			for _, a := range x.Args {
				if strings.HasPrefix(a, "-") {
					continue
				}
				// A header that add_header then sets again is a "Header set": a separate unset is not needed.
				replaced := false
				for _, y := range list {
					if y.Name == "add_header" && len(y.Args) > 0 && strings.EqualFold(y.Args[0], a) {
						replaced = true
					}
				}
				if !replaced {
					add(x.Line, "Header always unset "+a, expr)
				}
			}
		}
	}
}

// phpHandler — a location made only of PHP handler directives: fastcgi_*, include, try_files $fastcgi_script_name,
// set $x $fastcgi_path_info; fastcgi_pass is required.
func phpHandler(x NDirective) bool {
	pass := false
	for _, b := range x.Block {
		switch {
		case b.Name == "fastcgi_pass":
			pass = true
		case strings.HasPrefix(b.Name, "fastcgi_"), b.Name == "include":
		case b.Name == "try_files" && len(b.Args) == 2 && b.Args[0] == "$fastcgi_script_name":
		case b.Name == "set" && len(b.Args) == 2 && b.Args[1] == "$fastcgi_path_info":
		default:
			return false
		}
	}
	return pass
}

// keepTypes takes ToNginx's «# htconv: AddType T .ext» comments (ParseNginx gives them as pseudo-directives) back to
// AddType; ownExpires then writes no AddType of its own for these extensions.
func (c *acv) keepTypes(ds []NDirective) []NDirective {
	out := ds[:0:0]
	for _, x := range ds {
		if x.Name != keepTypeName {
			out = append(out, x)
			continue
		}
		if c.keptExt == nil {
			c.keptExt = map[string]bool{}
		}
		for _, e := range x.Args[1:] {
			c.keptExt[strings.TrimPrefix(e, ".")] = true
		}
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), "AddType "+strings.Join(x.Args, " "))
	}
	return out
}
