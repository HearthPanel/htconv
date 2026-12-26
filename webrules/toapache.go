// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"net/textproto"
	"path"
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
func ToApache(ds []NDirective, o ApacheOptions) (res Result) {
	defer func() {
		if x := recover(); x != nil {
			if _, ok := x.(tooBig); !ok {
				panic(x)
			}
			res = Result{Text: tooBigApache, Notes: []Note{{Text: "the rules are too large to convert: the site is closed (403) until they are shortened or moved by hand"}}}
		}
	}()
	if o.File == "" {
		o.File = "nginx"
	}
	o.File = oneLine(o.File)
	c := &acv{o: o, setVars: map[string]bool{}}
	ds = c.clean(ds)
	ds = c.keepTypes(ds)
	// before own(), which drops the «if ($hp_lk = 1)» blocks
	c.lkReset = lkResets(ds, map[string]bool{})
	ds = c.own(ds)
	c.run(ds)
	r := Result{Text: c.text(), Notes: c.notes}
	if len(c.files) > 0 {
		r.Files = map[string]string{}
		for f, lines := range c.files {
			var b strings.Builder
			for _, l := range lines {
				b.WriteString(endLine(l))
			}
			r.Files[f] = b.String()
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
	tail           bool // the location closes a script: its regex also takes a path after the script (scriptEnd)
	php            bool // the PHP handler (phpHandler)
	files          bool // the location is for files: /x.php/a.css, which Apache gives to the script, is not its address (forFiles)
}

type acv struct {
	selFrom, selTo int             // c.rules lines of selectLoc (selTo 0: none); dropSelect removes them when nothing reads the flags
	keptExt        map[string]bool // extensions of «# htconv: AddType» comments (keepTypes)
	mimeInc        bool            // server-level «include mime.types»: types {} there only adds to the table
	lkReset        map[string]bool // variables reset under «if ($hp_lk = 1)»: not restored from REDIRECT_…
	srvLoop        bool            // server-level statements are being translated
	uriRead        bool            // a server-level directive after the current one reads $uri
	uriEnv         bool            // a server-level rewrite without a flag moved the path: later $uri tests read %{ENV:hp_uri}
	o              ApacheOptions
	rules          []string // RewriteCond / RewriteRule
	other          []string // ErrorDocument, Header, DirectoryIndex
	deny           []string // <If> … Require all denied: after the password sections, the last Require wins
	outN, workN    int      // see limits.go
	acc            locAcc   // the access phase of the location being translated
	srvLast        bool     // more phases follow the server rules: a server-level break must not end the rules
	denyIf         bool     // the condition of an if that answers with an error (ifCond)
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
const noIfModule = "# without <IfModule mod_rewrite.c>: if mod_rewrite is off, Apache answers 500 and logs the reason\n" +
	"# to the log, instead of silently skipping the rules (and the denials in them)\n"

// dirCheck — nginx try_files without $uri/ sends a directory requested without the slash to the fallback; Apache's
// mod_dir answers 301 to "dir/" even after a rewrite (DirectoryCheckHandler does not stop it for .htaccess rewrites).
// So the slash redirect is turned off and given back by rules where nginx gives it: try_files … $uri/ and requests
// no rule has rewritten (the static file handler).
const dirCheck = "# a directory without “/” goes to the try_files fallback, as in nginx, instead of getting a 301 from mod_dir;\n" +
	"# where nginx answers 301 to a directory without “/”, the rules below give it\n" +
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
			b.WriteString(endLine(l))
		}
		for _, l := range c.rules {
			b.WriteString(endLine(l))
		}
		if c.dirChk {
			b.WriteString("# a directory without “/” that the rules above did not rewrite: 301, as in nginx and mod_dir\n" +
				"RewriteCond %{REQUEST_FILENAME} -d\nRewriteRule [^/]$ %{REQUEST_URI}/ [R=301,L]\n")
		}
	}
	for _, l := range c.other {
		b.WriteString(endLine(l))
	}
	for _, l := range c.ifText() {
		b.WriteString(endLine(l))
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
	// a backslash before the quote would escape the escape, and the value would end there
	return `"` + escQuotes(s) + `"`
}

// escQuotes escapes the quotes of a quoted argument; the backslashes right before a quote (also the closing one) are
// doubled, or they would escape it.
func escQuotes(s string) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			b.WriteString(strings.Repeat(`\`, n) + `\`)
		}
		if s[i] == '\\' {
			n++
		} else {
			n = 0
		}
		b.WriteByte(s[i])
	}
	return b.String() + strings.Repeat(`\`, n)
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
		c.grow(len(x.test) + len(x.pat))
	}
	c.grow(len(pattern) + len(subst) + 64)
	if refInPath(subst, flags) {
		c.noteOnce(line, fmt.Sprintf("403:%d", line), note403)
	}
	l := "RewriteRule " + rq(pattern) + " " + rq(subst)
	flags = append(append([]string{}, flags...), c.extra...)
	if len(flags) > 0 {
		// a value with a space ([E=v:a b], cookie text) needs quotes, or Apache stops at "bad flag delimiters"
		f := aq("[" + strings.Join(flags, ",") + "]")
		c.grow(len(f))
		l += " " + f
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
					return "", fmt.Errorf("$%s: there is no expression here to take it from", name)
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
		if c.uriEnv && v == "REQUEST_URI" {
			return "%{ENV:hp_uri}", nil
		}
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
	return "", fmt.Errorf("variable $%s is not converted", name)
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
	case len(carets) == 0 && slashFree(re): // the rule sees the path without its first "/"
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
	x := &acond{test: "%{REQUEST_URI}", pat: rePat(re)}
	if neg {
		x.pat = "!" + x.pat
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

var uriRefRe = regexp.MustCompile(`\$(?:\{(?:document_)?uri\}|(?:document_)?uri\b)`)

// readsURI reports for each of the server-level directives whether one after it reads the current path: directly or
// through a map.
func (c *acv) readsURI(ds []NDirective) []bool {
	maps := map[string]bool{}
	for n, m := range c.vmaps {
		if uriRefRe.MatchString(m.src) {
			maps[n] = true
		}
	}
	var reads func(x NDirective) bool
	reads = func(x NDirective) bool {
		switch x.Name {
		case "if", "set", "return", "rewrite", "hp_and":
		default:
			return false
		}
		for _, a := range x.Args {
			if uriRefRe.MatchString(a) {
				return true
			}
			for _, m := range varRefRe.FindAllStringSubmatch(a, -1) {
				if maps[m[1]] {
					return true
				}
			}
		}
		return slices.ContainsFunc(x.Block, reads)
	}
	out := make([]bool, len(ds))
	for i := len(ds) - 2; i >= 0; i-- {
		out[i] = out[i+1] || reads(ds[i+1])
	}
	for i, x := range ds { // inside the block of an if as well
		out[i] = out[i] || x.Name == "if" && len(x.Block) > 1 && slices.ContainsFunc(x.Block[1:], reads)
	}
	return out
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
	c.srvLast = slices.ContainsFunc(ds, func(x NDirective) bool {
		return x.Name == "allow" || x.Name == "deny" || x.Name == "try_files" ||
			x.Name == "location" && len(x.Args) > 0 && !strings.HasPrefix(x.Args[0], "@") && !phpHandler(x)
	})
	if rerun(ds) || c.srvLast && srvBreak(ds) {
		// In nginx, rewrite last selects a location again but does not repeat server rules; in Apache, [L] starts a new
		// pass over the whole .htaccess, and environment variables of the previous pass get the REDIRECT_ prefix.
		c.rules = append(c.rules,
			"# HP_SRV is the “server-level rules have already run” marker: [E=HP_SRV:1] sets it (rewrite … last in nginx).",
			"# After an internal rewrite Apache reads .htaccess again and renames the marker to REDIRECT_HP_SRV,",
			"# so the condition “%{ENV:REDIRECT_HP_SRV} !=1” keeps the server rules from running a second time — as in nginx,",
			"# where rewrite … last selects a location again but does not repeat the server rules.")
		// variables reset under «if ($hp_lk = 1)» before rewrite … last stand for environment variables that Apache
		// itself loses on an internal redirect (only REDIRECT_… stays): they must not be restored
		names := setNames(ds, c.lkReset, nil)
		if len(names) > 0 {
			c.rules = append(c.rules,
				"# Apache also renamed the set variables of the previous pass to REDIRECT_…: the lines below give them back their names.")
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
	c.srvLoop = true
	uriReads := c.readsURI(ds)
	for i, x := range ds {
		c.uriRead = uriReads[i]
		switch x.Name {
		case "location":
			php := false
			if phpHandler(x) {
				// PHP handler (also with PATH_INFO, as ToNginx outputs with PHPPass): in Apache the server handles PHP
				// and the path tail after the script; the location stays empty so the selection order does not change
				c.noteOnce(x.Line, "php-handler", "location %s is the PHP handler: in Apache the target server sets it, and “script.php/path” addresses (PATH_INFO) work as is", strings.Join(x.Args, " "))
				c.handlerNotes(x)
				x.Block, php = nil, true
			}
			l, ok := c.parseLoc(x)
			if !ok {
				continue
			}
			l.php, l.tail = php, closesAny(l.body)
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
				n := len(c.rules)
				c.stmt(x, c.srv, 0, "")
				if slices.ContainsFunc(c.rules[n:], func(l string) bool { return strings.Contains(l, "[E="+brkVar+":1") }) {
					c.srv = append(slices.Clone(c.srv), acond{test: "%{ENV:" + brkVar + "}", pat: "!=1"})
				}
			}
		}
	}
	// location rules: Apache applies them on the next pass, where %{REQUEST_URI} is already the new path
	if c.uriEnv { // the maps by the path as well: hp_uri does not outlive the pass
		if c.setAt == nil {
			c.setAt = map[string]int{}
		}
		c.setGen++
		c.setAt["uri"], c.setAt["document_uri"] = c.setGen, c.setGen
	}
	c.srvLoop, c.uriEnv = false, false
	c.authFinish()
	phpAt := slices.IndexFunc(locs, func(l nloc) bool {
		return (l.mod == "~" || l.mod == "~*") && scriptExtRe.MatchString(l.arg) && (hasPass(l.body) || l.php)
	})
	c.fewScripts(locs)
	c.forFiles(locs, phpAt, len(access) > 0 || c.authRealm != "" && c.authFile != "")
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
	c.srvLast = false
	accs := make([]locAcc, len(locs))
	for i, l := range locs {
		a := &accs[i]
		for _, x := range l.body {
			switch x.Name {
			case "allow", "deny":
				a.list = append(a.list, x)
			case "limit_except":
				a.limits = append(a.limits, x)
			}
		}
		if noPHP(l, phpAt >= 0 && phpAt < i) && !l.php {
			a.scripts = true
			c.note(l.line, "location %s: nginx sent the files here as they are and ran no PHP — PHP scripts are closed (403)", strings.TrimSpace(l.mod+" "+l.arg))
		}
	}
	for i, l := range locs {
		gate := []acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}}
		c.acc = accs[i]
		if len(c.acc.list) == 0 {
			c.acc.list = access
		}
		var lcaps capSrc
		lpat := ""
		if l.mod == "~" || l.mod == "~*" {
			p, ok := uriRule(l.arg)
			if lcaps, lpat = '$', p; !ok {
				lcaps, lpat = '%', l.arg // from a condition on the address (locCaps)
			}
			if l.mod == "~*" {
				lpat = "(?i)" + lpat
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
	for i, l := range locs {
		if len(accs[i].list) > 0 {
			own = append(own, l.name)
		}
		c.acc = accs[i]
		c.locAccess([]acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}}, "^")
	}
	c.acc = locAcc{}
	if len(access) > 0 {
		var gate []acond
		if len(own) > 0 {
			gate = append(gate, acond{test: "%{ENV:HP_LOC}", pat: "!^(" + strings.Join(own, "|") + ")$"})
		}
		c.access(access, gate, "^")
	}
	// try_files: in nginx, in the content phase, after all rules; a location's own try_files replaces the server one.
	var ownTry []string
	for _, l := range locs {
		for _, x := range l.body {
			if x.Name == "try_files" {
				ownTry = append(ownTry, l.name)
				c.tryFiles(x, []acond{{test: "%{ENV:HP_LOC}", pat: "=" + l.name}}, &l)
			}
		}
	}
	for _, x := range tries {
		var gate []acond
		if len(ownTry) > 0 {
			gate = append(gate, acond{test: "%{ENV:HP_LOC}", pat: "!^(" + strings.Join(ownTry, "|") + ")$"})
		}
		c.tryFiles(x, gate, nil)
	}
	c.headers(headers, locs)
	if slices.ContainsFunc(c.rules, func(l string) bool { return denyRuleRe.MatchString(l) }) {
		c.note(0, "the denials are rewrite rules of the root .htaccess: a folder whose own .htaccess has RewriteEngine On does not get them — repeat them there")
	}
}

var denyRuleRe = regexp.MustCompile(`^RewriteRule .*\[(?:[^\]]*,)?(?:F|G|R=4\d\d)[,\]]`)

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
		c.note(x.Line, "location without a path — skipped")
		return l, false
	}
	switch l.mod {
	case "", "=", "^~", "~", "~*":
	default:
		c.note(x.Line, "location %s %s is not converted", l.mod, l.arg)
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
	c.rules = append(c.rules, "# location selection, as in nginx")
	// A subrequest (DirectoryIndex looking up index.php, -F, -U) gets a copy of the main request's environment, so
	// HP_LOC would keep the location of "dir/". nginx selects the location anew for the index file.
	c.rules = append(c.rules, "# a subrequest (DirectoryIndex and the like) inherits the main request's tags: the location is selected anew")
	c.emit(0, []acond{{test: "%{IS_SUBREQ}", pat: "=true"}}, "^", "-", []string{"E=HP_LOC:", "E=HP_PFX:"})
	for _, l := range locs {
		if l.mod == "=" {
			p, cond, _ := uriMatch(l.re(), false, false)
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
		conds := append([]acond{empty, {test: "%{ENV:HP_PFX}", pat: "^$"}}, l.notScript()...)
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
		p, cond, _ := uriMatch(l.re(), l.mod == "~*", false)
		conds := append([]acond{empty}, l.notScript()...)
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
const builtinNote = "# the server's PHP location (try_files $uri =404): a missing script gives 404 with the site's error page, as in nginx"

const subLocNote = "# after a DirectoryIndex subrequest Apache keeps the main request's tags (the directory's location), while nginx\n" +
	"# answers from the location of the index file: the subrequest's location is in a separate tag, read by the Header conditions"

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
		c.brk(x.Line, gate, "^")
	case "if":
		c.ifBlock(x, gate, lcaps, lpat)
	case "hp_and":
		c.andEmit(x, gate)
	case "limit_except", "internal":
		c.note(x.Line, "%s is only allowed inside location", x.Name)
	case "fastcgi_param":
		c.note(x.Line, "directive %s is not converted%s", x.Name, fcgiHint(x.Args))
	default:
		c.note(x.Line, "directive %s is not converted", x.Name)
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
			return fmt.Sprintf(": in .htaccess for PHP — RequestHeader unset %s", h)
		}
		return fmt.Sprintf(": in .htaccess for PHP — RequestHeader set %s %s", h, aq(a[1]))
	}
	switch a[0] {
	case "SCRIPT_FILENAME", "SCRIPT_NAME", "PATH_INFO", "PATH_TRANSLATED", "DOCUMENT_ROOT", "QUERY_STRING",
		"REQUEST_METHOD", "CONTENT_TYPE", "CONTENT_LENGTH", "REQUEST_URI", "DOCUMENT_URI", "SERVER_PROTOCOL",
		"REQUEST_SCHEME", "HTTPS", "GATEWAY_INTERFACE", "SERVER_SOFTWARE", "REMOTE_ADDR", "REMOTE_PORT",
		"SERVER_ADDR", "SERVER_PORT", "SERVER_NAME", "REDIRECT_STATUS":
		return ""
	}
	return fmt.Sprintf(": in .htaccess for PHP — SetEnv %s %s", a[0], aq(a[1]))
}

func (c *acv) rewrite(x NDirective, gate, ifc []acond) {
	esc := len(x.Args) > 0 && x.Args[len(x.Args)-1] == escMark
	if esc {
		x.Args = x.Args[:len(x.Args)-1]
	}
	if len(x.Args) < 2 || len(x.Args) > 3 {
		c.note(x.Line, "rewrite: a pattern, a replacement and a flag are required")
		return
	}
	re, repl := x.Args[0], x.Args[1]
	flag := ""
	if len(x.Args) == 3 {
		flag = x.Args[2]
	}
	if flag == "break" && c.srvLoop && c.srvLast {
		flag = "last" // the same at the server level: the location is selected for the new address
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
		c.note(x.Line, "rewrite: unknown flag %s", flag)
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
		if path, _, _ := strings.Cut(t, "?"); c.srvLoop && c.uriRead && !strings.ContainsAny(path, ", ") {
			if !c.uriEnv {
				c.emit(0, gate, "^", "-", []string{"E=hp_uri:%{REQUEST_URI}"})
			}
			flags = append(flags, "E=hp_uri:/"+path)
			c.emit(x.Line, conds, p, t, flags)
			c.uriEnv = true
			return
		} else if c.srvLoop && c.uriRead {
			// a comma or a space would break the flag list of [E=…]
			c.note(x.Line, "rewrite to a path with a comma or a space: the following $uri conditions in .htaccess test the old path, while nginx tests the new one")
		}
	}
	if flag == "break" {
		c.endAccess(conds, p)
	}
	c.emit(x.Line, conds, p, t, flags)
}

// exStr — a value of aval as a string of ap_expr.
func exStr(v string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if ch == '%' && strings.HasPrefix(v[i:], "%{") {
			if n := strings.IndexByte(v[i:], '}'); n > 0 {
				b.WriteString(v[i : i+n+1])
				i += n
				continue
			}
		}
		if ch == '\\' && i+1 < len(v) {
			i++
			ch = v[i]
		}
		if ch < 0x80 && !isAlnum(ch) && strings.IndexByte("_-./:;,?&= ", ch) < 0 {
			fmt.Fprintf(&b, `\%03o`, ch)
			continue
		}
		b.WriteByte(ch)
	}
	b.WriteByte('\'')
	return b.String()
}

func (c *acv) ret(x NDirective, gate, ifc []acond, lcaps capSrc, lpat string) {
	if len(x.Args) == 0 || len(x.Args) > 2 {
		c.note(x.Line, "return: a status code is required")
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
		pat, caps, conds = locCaps(x, lcaps, lpat, conds)
	}
	switch {
	case code >= 301 && code <= 308 && code != 304 && code != 305 && code != 306:
		if target == "" {
			c.note(x.Line, "return %d without an address is not converted", code)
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
			c.note(x.Line, "return %d %s: the address is not relative to the site root", code, target)
		}
		c.emit(x.Line, conds, pat, t, flags)
	case code == 403:
		c.emit(x.Line, conds, pat, "-", []string{"F"})
		c.retText(x.Line, code, target)
	case code == 410:
		c.emit(x.Line, conds, pat, "-", []string{"G"})
		c.retText(x.Line, code, target)
	case code == 444:
		c.emit(x.Line, conds, pat, "-", []string{"F"})
		c.note(x.Line, "return 444 (close the connection) converted as 403")
	case code >= 400 && code <= 599:
		c.emit(x.Line, conds, pat, "-", []string{"R=" + strconv.Itoa(c.errStatus(x.Line, code))})
		c.retText(x.Line, code, target)
	case target == "" && apacheSuccess[code]:
		// [R=N] outside 3xx stops rewriting with that status, as return does; only 204 has no body in Apache
		c.emit(x.Line, conds, pat, "-", []string{"R=" + strconv.Itoa(code)})
		if code != 204 {
			c.note(x.Line, "return %d: Apache answers [R=%d] with its own HTML page “%d …”, while nginx has an empty "+
				"body (usually irrelevant for an OPTIONS answer)", code, code, code)
		}
	case target == "":
		c.note(x.Line, "return %d without a text is not converted", code)
	default:
		c.note(x.Line, "return %d with a response text is not converted (in Apache that is ErrorDocument)", code)
	}
}

// retText — the note about the text of an error answer.
func (c *acv) retText(line, code int, text string) {
	if text != "" {
		c.note(line, "return %d with a response text: the status is converted, the text is not (in Apache that is ErrorDocument)", code)
	}
}

// brkVar — a server-level `break` ends the server rules only; the locations, allow / deny and try_files still work.
const brkVar = "HP_BRK"

func (c *acv) brk(line int, conds []acond, pat string) {
	if c.srvLoop && c.srvLast {
		c.emit(line, conds, pat, "-", []string{"E=" + brkVar + ":1"})
		return
	}
	c.endAccess(conds, pat)
	c.emit(line, conds, pat, "-", []string{"END"})
}

// srvBreak — there is a server-level «rewrite … break».
func srvBreak(ds []NDirective) bool {
	return slices.ContainsFunc(ds, func(x NDirective) bool {
		return x.Name == "rewrite" && len(x.Args) >= 3 && x.Args[2] == "break" || x.Name != "location" && srvBreak(x.Block)
	})
}

// locCaps — where return and set in a regex location take $1…$9 from: the rule pattern or, when the regex cannot be one,
// a condition on the address.
func locCaps(x NDirective, lcaps capSrc, lpat string, conds []acond) (string, capSrc, []acond) {
	if lcaps == '$' {
		return lpat, lcaps, conds
	}
	if len(x.Args) > 0 && groupRefRe.MatchString(x.Args[len(x.Args)-1]) {
		conds = append(conds, acond{test: "%{REQUEST_URI}", pat: rePat(lpat)})
	}
	return "^", lcaps, conds
}

var groupRefRe = regexp.MustCompile(`\$\{?[0-9]`)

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
	c.note(line, "Apache does not know code %d (the whole .htaccess would answer 500) — converted as %d", code, alt)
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
		c.note(x.Line, "set: a name and a value are required")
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
		pat, caps, conds = locCaps(x, lcaps, lpat, conds)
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
	c.denyIf = slices.ContainsFunc(x.Block, denies)
	conds, err := c.ifCond(x)
	c.denyIf = false
	if err != nil {
		c.note(x.Line, "if: %v", err)
		c.lostRefusal(x.Line, x.Block)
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
			c.note(x.Line, "if: the block changes the condition variable and uses $N from it — not converted")
			c.lostRefusal(x.Line, x.Block)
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
			c.brk(b.Line, append(append([]acond{}, gate...), conds...), "^")
		default:
			c.note(b.Line, "directive %s inside if is not converted", b.Name)
		}
	}
}

// lostRefusal — a block that could not be converted held a refusal: the note about the condition alone does not say that
// what the source closed is open now.
func (c *acv) lostRefusal(line int, block []NDirective) {
	if i := slices.IndexFunc(block, denies); i >= 0 {
		c.note(line, "the refusal %s of this rule is lost: the requests it stopped now pass — close them by hand", block[i].Args[0])
	}
}

// ifCond — an nginx if condition as RewriteCond (several mean "and"; -e gives two with [OR]).
func (c *acv) ifCond(x NDirective) ([]acond, error) {
	if len(x.Args) == 0 {
		return nil, fmt.Errorf("empty condition")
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
		return nil, fmt.Errorf("operator %s is not converted", op)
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
			if strings.Contains(r, "%{") {
				// mod_rewrite does not expand variables in a pattern: it would compare with the text "%{…}"
				l, r := exStr(v), exStr(r)
				if op == "=" {
					op = "=="
				}
				return []acond{{test: "expr", pat: l + " " + op + " " + r, flags: []string{"NV"}}}, nil
			}
			p := "=" + right // literally: nothing is escaped there
			switch {
			case r == "":
				p = "^$"
			case strings.Trim(left, "${}") == "host" && !strings.Contains(right, "$"):
				if op == "!=" {
					return []acond{{test: v, pat: "!" + hostPattern("^"+regexp.QuoteMeta(right)+"$"), flags: []string{"NC"}}}, nil
				}
				return []acond{{test: v, pat: hostPattern("^" + regexp.QuoteMeta(right) + "$"), flags: []string{"NC"}}}, nil
			case c.denyIf && op == "=" && v == "%{REQUEST_URI}" && scriptExtRe.MatchString(right) && !strings.Contains(right, "$"):
				return []acond{{test: v, pat: scriptEnd("^" + regexp.QuoteMeta(right) + "$")}}, nil
			}
			if op == "!=" {
				p = "!" + p
			}
			return []acond{{test: v, pat: p}}, nil
		case "~", "~*", "!~", "!~*":
			host := strings.Trim(left, "${}") == "host"
			if host {
				right = hostPattern(right)
			} else if c.denyIf && v == "%{REQUEST_URI}" && op[0] != '!' {
				right = scriptEnd(right)
			}
			x := acond{test: v, pat: rePat(right)}
			if strings.HasPrefix(op, "!") {
				x.pat = "!" + x.pat
			}
			if strings.HasSuffix(op, "*") || host {
				x.flags = []string{"NC"}
			}
			return []acond{x}, nil
		}
		return nil, fmt.Errorf("operator %s is not converted", op)
	}
	return nil, fmt.Errorf("cannot parse condition %q", strings.Join(x.Args, " "))
}

// ---------- access, try_files, error pages, headers ----------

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
				c.note(b.Line, "error_page … %s: only code 404 (no file) is converted, the other codes are not", b.Args[len(b.Args)-1])
			}
			c.note(b.Line, "error_page 404 = %s converted as try_files $uri $uri/ %s: the fallback fires when there is no such file or directory", b.Args[len(b.Args)-1], b.Args[len(b.Args)-1])
			out = append(out, NDirective{Name: "try_files", Args: []string{"$uri", "$uri/", b.Args[len(b.Args)-1]}, Line: b.Line})
			continue
		}
		out = append(out, b)
	}
	return out
}

// tryFiles — try_files: the first existing file or directory, otherwise the last argument.
func (c *acv) tryFiles(x NDirective, gate []acond, loc *nloc) {
	if len(x.Args) < 2 {
		c.note(x.Line, "try_files: at least two arguments are required")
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
				c.note(x.Line, "try_files %s is not converted", a)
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
			c.note(x.Line, "try_files %s is not converted", last)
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
		c.note(x.Line, "try_files: fallback %s without a leading “/” — nginx answers 404, and so does the conversion; if a script is meant, add the “/”", last)
		c.emit(x.Line, gate, "^", "-", []string{"R=404"})
		return
	}
	if strings.HasPrefix(last, "@") {
		// Named location: none of the files exists, so its rules run for the current URI. rewrite there is
		// matched against the URI as in any location; directives without a rule equivalent get their own notes.
		l, ok := c.named[last]
		if !ok {
			c.note(x.Line, "try_files … %s: there is no such location", last)
			return
		}
		if len(l.body) == 0 {
			c.note(x.Line, "try_files … %s: the location is empty — the request is not redirected", last)
			return
		}
		c.namedAuth(x, l, loc)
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
			c.note(x.Line, "error_page with a status override (=…) is not converted")
			return
		}
		// "=" alone: nginx answers with the status the target gives. Apache keeps the error status unless the
		// script sets its own, which is what error scripts usually do.
		codes = codes[:len(codes)-1]
		c.note(x.Line, "error_page … = %s: in nginx the script itself sets the response code, in Apache the error code stays unless the script sets its own", target)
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
		c.note(x.Line, "error_page %s: no such location", target)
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
			c.note(x.Line, "error_page %s: a location with %s is not converted", target, b.Name)
			return
		}
	}
	if text == "" {
		c.note(x.Line, "error_page %s: no response text", target)
		return
	}
	for _, code := range x.Args[:len(x.Args)-1] {
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), "ErrorDocument "+code+" "+`"`+escQuotes(text)+`"`)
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
		if slices.ContainsFunc(lh, func(x NDirective) bool { return x.Name == "add_header" }) {
			ownHdr = append(ownHdr, l.name) // the other directives do not cancel the server's add_header
		}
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
		c.grow(len(s))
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
					c.note(x.Line, "more_set_headers %s is not converted", a)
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

// handlerNotes — what of a PHP handler location is lost: an include that is not the usual list of fastcgi_param may hold
// restrictions, PHP_VALUE and PHP_ADMIN_VALUE are settings of PHP.
func (c *acv) handlerNotes(x NDirective) {
	where := strings.Join(x.Args, " ")
	for _, b := range x.Block {
		switch {
		case b.Name == "include" && len(b.Args) == 1:
			switch path.Base(b.Args[0]) {
			case "fastcgi_params", "fastcgi.conf", "fastcgi-php.conf":
			default:
				c.note(b.Line, "location %s: the included file %s was not read — if it restricts access, the restriction is lost: convert it separately", where, b.Args[0])
			}
		case b.Name == "fastcgi_param" && len(b.Args) > 0 && (b.Args[0] == "PHP_VALUE" || b.Args[0] == "PHP_ADMIN_VALUE"):
			c.note(b.Line, "location %s: PHP settings of %s are not converted — set them in the site's PHP settings", where, b.Args[0])
		}
	}
}

// fewScripts notes PHP locations that run some scripts only: nginx sent the other .php files as text, Apache runs them.
func (c *acv) fewScripts(locs []nloc) {
	if len(c.o.BuiltinRegex) > 0 {
		return
	}
	at := -1
	for i, l := range locs {
		if !l.php && !hasPass(l.body) || !scriptExtRe.MatchString(l.arg) {
			continue
		}
		if l.mod != "=" {
			re, err := rxCompile(l.arg)
			if err != nil || re.MatchString("/hp-any.php") {
				return
			}
		}
		if at < 0 {
			at = i
		}
	}
	if at >= 0 {
		l := locs[at]
		c.note(l.line, "location %s: nginx ran only these scripts, Apache runs every .php file, also an uploaded one — close PHP where files are uploaded", strings.TrimSpace(l.mod+" "+l.arg))
	}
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
