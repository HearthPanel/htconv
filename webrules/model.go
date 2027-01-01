// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Note is something that was not translated exactly or needs human attention: file, line, reason.
type Note struct {
	File string
	Line int
	Text string
	// Src is the source (Russian) text when Localize translated Text; empty otherwise.
	Src string
	// Untranslated is set by Localize when some of the text had no translation and stays in the source language.
	Untranslated bool
}

func (n Note) String() string {
	switch {
	case n.File != "" && n.Line > 0:
		return fmt.Sprintf("%s:%d: %s", n.File, n.Line, n.Text)
	case n.File != "":
		return n.File + ": " + n.Text
	}
	return n.Text
}

// Dir holds the rules of one directory in the Apache sense: what its .htaccess set. The intermediate model for both
// directions: the nginx parser also builds a Dir (for the site root), the generators write nginx or .htaccess from it.
type Dir struct {
	Path string // URL path of the directory: "/" or "/sub/"
	File string // file name for notes

	RewriteSet bool // the file has mod_rewrite directives: they replace the parent's rules (without Inherit)
	EngineSet  bool // RewriteEngine is present; without it the state is the parent's
	RewriteOn  bool
	Inherit    int // 0: none, 1: RewriteOptions Inherit (parent's rules after own), 2: InheritBefore
	Base       string
	Rules      []Rule
	Redirects  []Redirect
	ErrorDocs  []ErrorDoc
	Fallback   string
	FallbackAt int
	Index      []string
	IndexAt    int
	Access     []Access
	Headers    []Header
	Limits     []Limit
	Expires    []Expire
	ExpiresOn  int // 0: not set, 1: ExpiresActive On, -1: Off
	ExpiresAt  int
	ExpiresOff []FilesOff // ExpiresActive Off and ExpiresDefault inside <Files>/<FilesMatch>
	IfExps     []IfExp    // ExpiresActive and ExpiresDefault inside <If>, one entry per <If> block
	Charset    string
	CharsetAt  int
	Types      []ExtMap  // AddType: type and extensions
	Charsets   []ExtMap  // AddCharset: charset and extensions
	Deflate    []ExtMap  // AddOutputFilterByType DEFLATE: response types in Exts
	DeflateLvl int       // DeflateCompressionLevel
	Encodings  []ExtMap  // AddEncoding: encoding (gzip, br…) and extensions
	NoTypes    []ExtMap  // RemoveType: extensions (also inside <FilesMatch> that covers these files, h5bp: "\.gz$")
	ETagOff    int       // line of FileETag None
	Indexes    int       // line of Options +Indexes
	NoIndexes  int       // line of Options -Indexes: takes the parent's listing away
	IfIndexes  []IfOpt   // Options ±Indexes inside <If>
	IfIdx      []IfIndex // DirectoryIndex inside <If>
	IfTypes    []IfType  // ForceType inside <If>
	BodyLimits []BodyLimit
	DirSlash   int // 1: DirectorySlash Off, -1: On, 0: not set
	DirSlashAt int
	Auth       Auth
	IfAuths    []IfAuth
	EnvIfs     []EnvIf
	Notes      []Note

	curIf   []IfCond // during parsing: conditions of the enclosing <If> blocks
	curBlk  int      // during parsing: number of the innermost <If> block (ifSeq counts them)
	ifSeq   int
	curAuth *IfAuth  // during parsing: password protection of the current <If> or <Files>
	sec     *section // during parsing: Require / Order / Allow / Deny of the current section

	litespeed int // during parsing: inside <IfModule LiteSpeed> whose denials alone are read
}

// ExtMap is a value and its file extensions (AddType, AddCharset) or response types (AddOutputFilterByType).
type ExtMap struct {
	Line  int
	Value string
	Exts  []string
}

// EnvIf is SetEnvIf / SetEnvIfNoCase: request attribute, expression and what to set ("name", "name=value", "!name").
type EnvIf struct {
	Line    int
	Attr    string
	Regex   string
	NC      bool
	Sets    []string
	Files   string // inside <Files>/<FilesMatch>: only for matching file names
	FilesRe bool
}

// IfAuth is password protection inside <If> or <Files>: Require valid-user (with AuthName / AuthUserFile of the block or the
// directory) or its removal (Require all granted, AuthType None). Apache applies <If> after directories, in order.
type IfAuth struct {
	Line       int
	If         []IfCond
	Files      string // <Files> / <FilesMatch>: only for these files
	Regex      bool
	Type       string // AuthType of the block; empty: not set there
	Name, File string
	Valid, Off int
	Users      []string // Require user: only these of the password file
}

// Auth is directory password protection: AuthType Basic, AuthName, AuthUserFile, Require valid-user (outside <Files>).
type Auth struct {
	Type, Name, File string
	TypeAt, At       int      // lines of AuthType and of the first of the directives
	Valid            int      // line of Require valid-user or Require user
	Users            []string // Require user: only these of the password file
	None             int      // line of directory-level AuthType None / Require all granted: removes the parent's protection
}

// Limit is <Limit methods> / <LimitExcept methods> denying everyone.
type Limit struct {
	Line    int
	Methods []string // upper case; for <Limit GET> and <LimitExcept GET>, with HEAD
	Except  bool
}

// Expire is ExpiresDefault (empty Type) / ExpiresByType; Seconds count from the request time, Modified from file change.
// FilesOff is a directive that turns off mod_expires for the files of a <Files>/<FilesMatch> section.
type FilesOff struct {
	Line  int
	Files string
	Regex bool
	// Default means ExpiresDefault inside the section (otherwise ExpiresActive Off): the lifetime for its files unless
	// ExpiresByType sets the response type (in Apache a type beats the default, and <Files> merges after directories).
	Default  bool
	Seconds  int64
	Modified bool
}

type Expire struct {
	Line     int
	Type     string
	Seconds  int64
	Modified bool
}

// Cond — RewriteCond.
type Cond struct {
	Line    int
	Test    string // test string with %{VAR}, $N, %N
	Pattern string // without "!"
	Negate  bool
	NoCase  bool
	Or      bool
	NoVary  bool // [NV]: the header from the condition is not added to Vary
	Bad     bool // not parsed: the rule is not translated (dropping the condition would widen it)
}

// Rule is a RewriteRule with conditions.
type Rule struct {
	File    string
	Line    int
	Conds   []Cond
	Pattern string // without "!"
	Negate  bool
	Subst   string
	F       Flags
}

// literalChars — the characters ToApache puts into the environment, since a flag value cannot hold them.
var literalChars = map[string]string{"HP_COMMA": ",", "HP_RBRACKET": "]"}

// literalRule — ToApache's rule for one of literalChars: RewriteCond <char> ^(.)$ + RewriteRule ^ - [E=<env>:%1].
func literalRule(r Rule) bool {
	if len(r.Conds) != 1 || len(r.F.Env) != 1 || r.Pattern != "^" || r.Subst != "-" || r.Negate {
		return false
	}
	c := r.Conds[0]
	env, val, _ := strings.Cut(r.F.Env[0], ":")
	ch, ok := literalChars[strings.ToUpper(env)]
	return ok && val == "%1" && c.Test == ch && c.Pattern == "^(.)$" && !c.Negate && !c.Or &&
		len(r.F.Other) == 0 && !r.F.L && !r.F.End && r.F.Skip == 0 && !r.F.Chain
}

// Flags are the RewriteRule flags that are translated; the rest go to Other (a note).
type Flags struct {
	L, End, NC, QSA, QSD, NE, F, G, Chain bool
	NS                                    bool // do not apply in subrequests
	DPI                                   bool // [DPI]: do not append PATH_INFO to the result
	R                                     int  // 0: not a redirect
	Skip                                  int
	Env                                   []string
	Other                                 []string
}

// Redirect — Redirect / RedirectMatch (mod_alias).
type Redirect struct {
	Line   int
	Regex  bool
	Status int
	From   string
	To     string
}

// ErrorDoc — ErrorDocument.
type ErrorDoc struct {
	Line   int
	Code   int
	Target string
}

// Access is an access denial: the whole directory or files by name (<Files>) / regex (<FilesMatch>).
type Access struct {
	Line     int
	Files    string   // empty: the whole directory
	Regex    bool     // Files is a regex over the file name
	Deny     bool     // denied to everyone
	Grant    bool     // granted to everyone (an exception from the directory denial)
	AllowIPs []string // denied to everyone but these
	DenyIPs  []string // denied to these only
	Scripts  bool     // PHP was off here: only scripts are closed
	Old      bool     // from Order / Allow / Deny: Require does not lift it, and it does not lift Require
	If       []IfCond // inside <If>/<ElseIf>/<Else>: all conditions hold
}

// IfCond is one comparison of an <If> expression: %{Var} matches (or not, Neg) the regex Re.
type IfCond struct {
	Var string
	Re  string
	NC  bool
	Neg bool
}

var ifExprRe = regexp.MustCompile(`^\s*%\{([A-Za-z0-9_:-]+)\}\s*(=~|!~|==|!=)\s*(.+?)\s*$`)

// parseIfExpr parses an <If> expression from a simple subset of ap_expr: %{VAR} =~ /re/ (m#re#, flag i), !~, == 'str', !=.
func parseIfExpr(s string) (IfCond, error) {
	m := ifExprRe.FindStringSubmatch(s)
	if m == nil {
		return IfCond{}, fmt.Errorf("expression %q: only comparing %%{VARIABLE} with =~ !~ == != is converted", s)
	}
	c := IfCond{Var: m[1], Neg: m[2] == "!~" || m[2] == "!="}
	rhs := m[3]
	if m[2] == "==" || m[2] == "!=" {
		if len(rhs) < 2 || (rhs[0] != '\'' && rhs[0] != '"') || rhs[len(rhs)-1] != rhs[0] {
			return IfCond{}, fmt.Errorf("expression %q: the string is not quoted", s)
		}
		c.Re = "^" + regexp.QuoteMeta(rhs[1:len(rhs)-1]) + "$"
		return c, nil
	}
	delim := byte('/')
	if strings.HasPrefix(rhs, "m") && len(rhs) > 1 {
		delim, rhs = rhs[1], rhs[1:]
	}
	end := strings.LastIndexByte(rhs, delim)
	if len(rhs) < 2 || rhs[0] != delim || end == 0 {
		return IfCond{}, fmt.Errorf("expression %q: the regular expression is not parsed", s)
	}
	for _, f := range rhs[end+1:] {
		if f != 'i' {
			return IfCond{}, fmt.Errorf("expression %q: the flag %q is not converted", s, f)
		}
		c.NC = true
	}
	c.Re = rhs[1:end]
	return c, nil
}

// Header — Header set/unset/append/add.
type Header struct {
	Line   int
	Always bool
	Action string
	Name   string
	Value  string
	Files  string
	Regex  bool
	Env    string // env=NAME (with a leading "!": env=!NAME)
	If     []IfCond
	// Codes: "always" limited to error statuses only (%{REQUEST_STATUS} == 404): in nginx the header goes to the error
	// page of these codes only (@hp_errorNNN), not to the server level.
	Codes []string
	// OkOnly: "always" limited to exactly nginx's codes for add_header without always (ToApache's translation of a plain
	// add_header): the plain add_header, not repeated on the error pages.
	OkOnly bool
	// NgxOk: "always" limited to nginx's codes for add_header without always — the source was nginx's plain add_header,
	// which goes back as is (not as Apache's onsuccess table, okHeader).
	NgxOk bool
}

// modules are the modules Apache has in Plesk / HestiaCP; <IfModule> for any other is treated as false.
var modules = map[string]bool{
	"rewrite": true, "alias": true, "headers": true, "expires": true, "dir": true, "mime": true, "deflate": true,
	"filter": true, "setenvif": true, "authz_core": true, "authz_host": true, "access_compat": true, "env": true,
	"version": true, "authn_core": true, "auth_basic": true, "authn_file": true, "authz_user": true, "autoindex": true,
	"negotiation": true, "ssl": true, "proxy_fcgi": true, "proxy": true,
}

// sourceVersion is the source Apache version for <IfVersion>: sites move from Apache 2.4 (2.2 has no releases since 2017).
var sourceVersion = [3]int{2, 4, 66}

// ifVersion reports whether the condition <IfVersion [[!]operator] version> holds for Apache 2.4.
func ifVersion(args []string) (bool, error) {
	op, v := "=", ""
	switch len(args) {
	case 1:
		v = args[0]
	case 2:
		op, v = args[0], args[1]
	default:
		return false, fmt.Errorf("expected “operator version”")
	}
	neg := strings.HasPrefix(op, "!")
	op = strings.TrimPrefix(op, "!")
	src := fmt.Sprintf("%d.%d.%d", sourceVersion[0], sourceVersion[1], sourceVersion[2])
	var res bool
	if strings.HasPrefix(v, "/") && strings.HasSuffix(v, "/") && len(v) > 1 {
		op, v = "~", v[1:len(v)-1]
	}
	if op == "~" {
		re, err := rxCompile(v)
		if err != nil {
			return false, err
		}
		res = re.MatchString(src)
	} else {
		var want [3]int
		parts := strings.Split(v, ".")
		if len(parts) > 3 {
			return false, fmt.Errorf("version %q", v)
		}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				return false, fmt.Errorf("version %q", v)
			}
			want[i] = n
		}
		c := 0
		for i := 0; i < 3 && c == 0; i++ {
			switch {
			case sourceVersion[i] < want[i]:
				c = -1
			case sourceVersion[i] > want[i]:
				c = 1
			}
		}
		switch op {
		case "=", "==":
			res = c == 0
		case ">":
			res = c > 0
		case ">=":
			res = c >= 0
		case "<":
			res = c < 0
		case "<=":
			res = c <= 0
		default:
			return false, fmt.Errorf("operator %q", op)
		}
	}
	return res != neg, nil
}

func moduleName(arg string) (string, bool) {
	neg := strings.HasPrefix(arg, "!")
	m := strings.ToLower(strings.TrimPrefix(arg, "!"))
	m = strings.TrimSuffix(strings.TrimSuffix(m, ".c"), "_module")
	m = strings.TrimPrefix(m, "mod_")
	return m, neg
}

// phpModule — the module runs PHP inside the web server (mod_php, LiteSpeed's lsapi): php_value applies only there.
func phpModule(m string) bool {
	return m == "lsapi" || strings.HasPrefix(m, "php") && strings.Trim(m[3:], "0123456789") == ""
}

// phpSettings lists the php_value / php_flag lines of a block (nested <IfModule> included).
func phpSettings(ds []Directive) []string {
	var r []string
	for _, x := range ds {
		switch n := strings.ToLower(x.Name); {
		case n == "php_value" || n == "php_flag" || n == "php_admin_value" || n == "php_admin_flag":
			r = append(r, strings.Join(append([]string{x.Name}, x.Args...), " "))
		case n == "<ifmodule":
			r = append(r, phpSettings(x.Block)...)
		}
	}
	return r
}

// LoadApache builds the model of directory dirPath from a parsed .htaccess.
func LoadApache(dirPath, file string, ds []Directive) *Dir {
	if !strings.HasSuffix(dirPath, "/") {
		dirPath += "/"
	}
	d := &Dir{Path: path.Clean(dirPath) + "/", File: printable(file)}
	if d.Path == "//" {
		d.Path = "/"
	}
	var pending []Cond
	d.sec = &section{}
	d.load(ds, "", false, &pending)
	d.closeSection()
	if len(pending) > 0 {
		d.note(pending[0].Line, "RewriteCond without a RewriteRule after it — Apache ignores it")
	}
	return d
}

// IfOpt is Options +Indexes (On) or -Indexes inside <If>.
type IfOpt struct {
	Line int
	On   bool
	If   []IfCond
}

// IfType is ForceType inside <If> (ToApache's «types { } default_type T» of a regex location).
type IfType struct {
	Line int
	Type string
	If   []IfCond
}

// BodyLimit is LimitRequestBody (bytes, 0 — no limit), If — the conditions of the enclosing <If> blocks.
type BodyLimit struct {
	Line int
	N    int64
	If   []IfCond
}

// IfIndex is DirectoryIndex inside <If> (ToApache's translation of ToNginx's DirectoryIndex emulation).
type IfIndex struct {
	Line  int
	If    []IfCond
	Names []string
}

// IfExp is ExpiresActive Off inside <If>: no cache expiry where the conditions hold.
type IfExp struct {
	Line  int
	If    []IfCond
	On    int      // 1: ExpiresActive On in the block, -1: Off, 0: not set
	Def   *Expire  // ExpiresDefault of the block
	Types []Expire // ExpiresByType of the block
	blk   int      // the <If> block (Dir.curBlk)
}

func (d *Dir) note(line int, format string, a ...any) {
	d.Notes = append(d.Notes, Note{File: d.File, Line: line, Text: fmt.Sprintf(format, a...)})
}

// exprDirs are the directives with regular expressions that are translated.
var exprDirs = map[string]bool{
	"rewriterule": true, "rewritecond": true, "redirectmatch": true, "<files": true, "<filesmatch": true, "<if": true,
	"<elseif": true, "setenvif": true, "setenvifnocase": true, "browsermatch": true, "browsermatchnocase": true,
}

// noDollar are the directives whose value goes to nginx as text, in a place where nginx reads variables.
var noDollar = map[string]bool{"authname": true, "rewritebase": true, "adddefaultcharset": true, "addcharset": true, "addtype": true}

// plainArgs returns the arguments of a directive with the names of groups removed from its expressions (plainGroups).
func plainArgs(name string, args []string) []string {
	out := slices.Clone(args)
	for i, a := range out {
		if exprDirs[name] || name == "header" && strings.HasPrefix(strings.ToLower(a), "expr=") {
			out[i] = plainGroups(a)
		}
	}
	return out
}

func (d *Dir) load(ds []Directive, files string, filesRegex bool, pending *[]Cond) {
	var chain []IfCond // negations of the conditions of previous branches of the <If>/<ElseIf> chain
	chainOK := false
	for _, x := range ds {
		name := strings.ToLower(x.Name)
		x.Args = plainArgs(name, x.Args)
		if noDollar[name] && strings.Contains(strings.Join(x.Args, " "), "$") {
			// nginx would take "$name" for a variable and give its value away: in the password dialog, in Content-Type, in a URL.
			d.note(x.Line, "%s: a “$” sign cannot be written in an nginx string", x.Name)
			if name != "authname" {
				continue
			}
			for i, a := range x.Args {
				x.Args[i] = cmp.Or(strings.TrimSpace(strings.ReplaceAll(a, "$", "")), "Restricted") // the protection stays
			}
		}
		if name != "<elseif" && name != "<else" {
			chain, chainOK = nil, false
		}
		if d.curAuth != nil && (name == "authtype" || name == "authname" || name == "authuserfile") && len(x.Args) == 1 {
			switch name {
			case "authtype":
				d.curAuth.Type = strings.ToLower(x.Args[0])
				if d.curAuth.Type == "none" && files == "" {
					d.curAuth.Off = x.Line
				}
			case "authname":
				d.curAuth.Name = x.Args[0]
			default:
				d.curAuth.File = x.Args[0]
			}
			continue
		}
		if len(d.curIf) > 0 && files == "" && (name == "expiresactive" || name == "expiresdefault" ||
			name == "expiresbytype" && len(x.Args) > 1) && len(x.Args) > 0 {
			// e.g. ToApache's subdirectory lifetime: <If "%{REQUEST_URI} =~ m#^/dir(?:/|$)#"> ExpiresActive On,
			// ExpiresDefault "access plus N seconds" </If>
			var e *IfExp
			if n := len(d.IfExps); n > 0 && d.IfExps[n-1].blk == d.curBlk {
				e = &d.IfExps[n-1]
			} else {
				d.IfExps = append(d.IfExps, IfExp{Line: x.Line, If: slices.Clone(d.curIf), blk: d.curBlk})
				e = &d.IfExps[len(d.IfExps)-1]
			}
			if name == "expiresactive" {
				e.On = -1
				if strings.EqualFold(x.Args[0], "on") {
					e.On = 1
				}
				continue
			}
			args := x.Args
			if name == "expiresbytype" {
				args = args[1:]
			}
			sec, mod, err := parseExpires(strings.Join(args, " "))
			if err != nil {
				d.note(x.Line, "%s: %v", x.Name, err)
				continue
			}
			if name == "expiresbytype" {
				e.Types = append(e.Types, Expire{Line: x.Line, Type: strings.ToLower(x.Args[0]), Seconds: sec, Modified: mod})
				continue
			}
			e.Def = &Expire{Line: x.Line, Seconds: sec, Modified: mod}
			continue
		}
		if name == "limitrequestbody" && files == "" && len(x.Args) == 1 {
			if n, err := strconv.ParseInt(x.Args[0], 10, 64); err == nil && n >= 0 {
				d.BodyLimits = append(d.BodyLimits, BodyLimit{Line: x.Line, N: n, If: slices.Clone(d.curIf)})
				continue
			}
		}
		if len(d.curIf) > 0 && files == "" && name == "options" && ifIndexesOnly(x.Args) {
			for _, a := range x.Args {
				if la := strings.ToLower(a); strings.HasSuffix(la, "indexes") {
					d.IfIndexes = append(d.IfIndexes, IfOpt{Line: x.Line, On: la != "-indexes", If: slices.Clone(d.curIf)})
				}
			}
			continue
		}
		if len(d.curIf) > 0 && files == "" && name == "forcetype" && len(x.Args) == 1 {
			d.IfTypes = append(d.IfTypes, IfType{Line: x.Line, Type: x.Args[0], If: slices.Clone(d.curIf)})
			continue
		}
		if len(d.curIf) > 0 && files == "" && name == "directoryindex" && len(x.Args) > 0 {
			d.IfIdx = append(d.IfIdx, IfIndex{Line: x.Line, If: slices.Clone(d.curIf), Names: x.Args})
			continue
		}
		if d.scriptsOff(x, name, files, filesRegex) {
			continue
		}
		if len(d.curIf) > 0 && !(name == "require" || name == "sslrequiressl" || name == "header" || name == "<ifmodule" || name == "<ifversion" ||
			name == "<if" || name == "<elseif" || name == "<else" || name == "<files" || name == "<filesmatch" ||
			name == "order" || name == "allow" || name == "deny" || name == "satisfy" || strings.HasPrefix(name, "<require")) {
			d.note(x.Line, "%s inside <If> is not converted", x.Name)
			d.lost(x, []Directive{x}, files, filesRegex)
			continue
		}
		// Inside <Files>/<FilesMatch> only what keeps the file scope (access, headers, expiry, SetEnvIf) or only gives a
		// note is taken; anything else would apply to the whole directory: RewriteEngine Off for images turns off
		// every rewrite rule, ErrorDocument and Options +Indexes act on all addresses.
		if files != "" && !strings.HasPrefix(name, "<") && !inFilesOK[name] {
			d.note(x.Line, "%s inside <Files> is not converted", x.Name)
			continue
		}
		switch {
		case name == "<if" && len(x.Args) == 1 && x.Args[0] == subreqIfExpr:
			// written by ToApache for DirectoryIndex subrequests; nginx index does this by itself
		case name == "<if" && len(x.Args) == 1 && x.Args[0] == htIfExpr && len(x.Block) == 1 && strings.EqualFold(strings.Join(append([]string{x.Block[0].Name}, x.Block[0].Args...), " "), "Require all denied"):
			// written by ToApache too: ToNginx always writes the denial of .ht files
		case name == "<if" || name == "<elseif" || name == "<else":
			var own []IfCond
			var alts [][]IfCond // "A || B": the block for each of them, when it only restricts access
			ok := true
			switch {
			case name != "<if" && !chainOK:
				d.note(x.Line, "the %s block is not converted: the condition of the previous branch is not converted", x.Name+">")
				ok = false
			case name == "<else":
			case len(x.Args) != 1:
				d.note(x.Line, "the %s block is not parsed", x.Name+">")
				ok = false
			default:
				cs, err := parseIfConj(x.Args[0])
				if err != nil && accessOnly(x.Block) {
					if alts = parseIfAlts(x.Args[0]); len(alts) > 0 {
						cs, err = alts[0], nil
					}
				}
				if err != nil {
					d.note(x.Line, "the %s block is not converted: %v", x.Name+">", err)
					ok = false
				}
				own = cs
			}
			if !ok {
				d.lost(x, x.Block, files, filesRegex)
				chain, chainOK = nil, false
				continue
			}
			if name == "<if" {
				chain = nil
			}
			if len(alts) == 0 {
				alts = [][]IfCond{own}
			}
			for i, cs := range alts {
				saved, savedBlk, notes := d.curIf, d.curBlk, len(d.Notes)
				d.ifSeq++
				d.curBlk = d.ifSeq
				d.curIf = append(append(append([]IfCond{}, saved...), chain...), cs...)
				d.scope(x, x.Block, files, filesRegex, pending)
				d.curIf, d.curBlk = saved, savedBlk
				if i > 0 {
					d.Notes = d.Notes[:notes] // the same notes as for the first alternative
				}
			}
			// negating one condition gives a condition; negating several (an "or") can't be written as a condition set
			chainOK = name != "<else" && len(own) <= 1 && len(alts) == 1 && len(chain) < maxBranches
			for _, c := range own {
				c.Neg = !c.Neg
				chain = append(chain, c)
			}
		case name == "<ifmodule":
			if len(x.Args) == 0 {
				continue
			}
			m, neg := moduleName(x.Args[0])
			if ls := m == "litespeed" && d.litespeed > 0; ls && neg {
				continue // inside a block that LiteSpeed alone reads
			} else if modules[m] != neg || ls {
				d.load(x.Block, files, filesRegex, pending)
				continue
			}
			keep, found, denies, whole := denialsOf(x.Block)
			if !neg && m == "litespeed" && found && whole {
				// LiteSpeed reads this block and Apache passes it by. Which of the two the old server was is not known here, and
				// a denial that is left out opens what was closed.
				d.note(x.Line, "<IfModule %s>: LiteSpeed reads this block, so its denials are converted; the other lines of the block are not", x.Args[0])
				d.litespeed++
				d.load(keep, files, filesRegex, pending)
				d.litespeed--
				continue
			}
			if access, php := restricts(x.Block); access && !neg && !goneModules[m] {
				d.lostAs(x, files, filesRegex, access, php) // the old server may have had the module
			} else if (denies || access) && !neg { // a rule refuses an address, not the folder; a gone module closed nothing for long
				d.note(x.Line, "%s restricts access and is not converted: the restriction does NOT work, move it manually", blockName(x))
			} else if ps := phpSettings(x.Block); !neg && phpModule(m) && len(ps) > 0 {
				ps = slices.DeleteFunc(ps, func(p string) bool { return engineOff(strings.Fields(p)) })
				for _, y := range engineLines(x.Block) {
					d.scriptsOff(y, "php_flag", files, filesRegex)
				}
				if len(ps) == 0 {
					continue
				}
				d.note(x.Line, "<IfModule %s> skipped: it has no effect with PHP-FPM. If PHP ran as an Apache or LiteSpeed "+
					"module on the old server, move these to the site's PHP settings: %s", x.Args[0], strings.Join(ps, "; "))
			}
		case name == "<ifversion":
			ok, err := ifVersion(x.Args)
			if err != nil {
				d.note(x.Line, "the <IfVersion> block is not parsed: %v", err)
				d.lost(x, x.Block, files, filesRegex)
				continue
			}
			if ok {
				d.load(x.Block, files, filesRegex, pending)
			}
		case name == "<ifdefine" || name == "<ifdirective" || name == "<iffile":
			d.note(x.Line, "block %s is not converted: it tests the source server", x.Name+">")
			d.lost(x, x.Block, files, filesRegex)
		case name == "<files" || name == "<filesmatch":
			if files != "" {
				d.note(x.Line, "nested %s is not converted", x.Name+">")
				d.lost(x, x.Block, files, filesRegex)
				continue
			}
			re := name == "<filesmatch"
			args := x.Args
			if len(args) == 2 && args[0] == "~" {
				re, args = true, args[1:]
			}
			if len(args) != 1 {
				d.note(x.Line, "cannot parse %s", x.Name+">")
				d.lost(x, x.Block, files, filesRegex)
				continue
			}
			d.scope(x, x.Block, args[0], re, pending)
		case name == "<limit" || name == "<limitexcept":
			d.limit(x, name == "<limitexcept", files, filesRegex)
		case strings.HasPrefix(name, "<require"):
			d.sec.req = append(d.sec.req, parseRequire(x))
		case strings.HasPrefix(name, "<"):
			d.note(x.Line, "block %s cannot be converted automatically: move it manually", x.Name+">")
			d.lost(x, x.Block, files, filesRegex)
		case name == "rewriteengine":
			d.RewriteSet, d.EngineSet = true, true
			d.RewriteOn = len(x.Args) > 0 && strings.EqualFold(x.Args[0], "on")
		case name == "rewritebase":
			d.RewriteSet = true
			if len(x.Args) > 0 {
				d.Base = x.Args[0]
			}
		case name == "rewriteoptions":
			d.RewriteSet = true
			for _, a := range x.Args {
				switch strings.ToLower(a) {
				case "inherit":
					d.Inherit = 1
				case "inheritbefore":
					d.Inherit = 2
				default:
					d.note(x.Line, "RewriteOptions %s is not converted", a)
				}
			}
		case name == "rewritecond":
			d.RewriteSet = d.RewriteSet || files == ""
			if files != "" {
				d.note(x.Line, "RewriteCond inside <Files> is not converted")
				*pending = append(*pending, Cond{Line: x.Line, Bad: true})
				continue
			}
			c, err := parseCond(x)
			if err != nil {
				d.note(x.Line, "%v — the rule is not converted", err)
				c = Cond{Line: x.Line, Bad: true}
			}
			*pending = append(*pending, c)
		case name == "rewriterule":
			d.RewriteSet = d.RewriteSet || files == ""
			if files != "" {
				if r, err := parseRule(x); err == nil && (r.F.F || r.F.G) && !r.Negate && anyPattern(r.Pattern) && len(*pending) == 0 {
					d.Access = append(d.Access, Access{Line: x.Line, Files: files, Regex: filesRegex, Deny: true, If: slices.Clone(d.curIf)})
					continue
				}
				d.note(x.Line, "RewriteRule inside <Files> is not converted")
				*pending = nil
				continue
			}
			r, err := parseRule(x)
			if err != nil {
				d.note(x.Line, "%v", err)
				*pending = nil
				continue
			}
			r.Conds = *pending
			r.File = d.File
			*pending = nil
			if literalRule(r) {
				// ToApache's own "," or "]" for a flag value: nginx writes the character itself
				continue
			}
			d.Rules = append(d.Rules, r)
		case name == "redirect" || name == "redirectmatch" || name == "redirectpermanent" || name == "redirecttemp":
			if files != "" {
				d.note(x.Line, "%s inside <Files> is not converted", x.Name)
				continue
			}
			r, err := parseRedirect(x)
			if err != nil {
				d.note(x.Line, "%v", err)
				continue
			}
			d.Redirects = append(d.Redirects, r)
		case name == "errordocument":
			if len(x.Args) != 2 {
				d.note(x.Line, "cannot parse ErrorDocument")
				continue
			}
			code, err := strconv.Atoi(x.Args[0])
			if err != nil {
				d.note(x.Line, "cannot parse ErrorDocument code %q", x.Args[0])
				continue
			}
			d.ErrorDocs = append(d.ErrorDocs, ErrorDoc{Line: x.Line, Code: code, Target: x.Args[1]})
		case name == "fallbackresource":
			if len(x.Args) == 1 {
				d.Fallback, d.FallbackAt = x.Args[0], x.Line
			}
		case name == "directoryindex":
			d.Index, d.IndexAt = x.Args, x.Line
		case name == "directoryslash" && len(x.Args) == 1:
			d.DirSlash, d.DirSlashAt = -1, x.Line
			if strings.EqualFold(x.Args[0], "off") {
				d.DirSlash = 1
			}
		case name == "require":
			d.sec.req = append(d.sec.req, parseRequire(x))
		case name == "deny" || name == "allow" || name == "order" || name == "satisfy":
			d.legacyAccess(x)
		case name == "header":
			h, ok := parseHeader(x)
			if !ok {
				hint := ""
				a := x.Args
				if len(a) > 0 && (strings.EqualFold(a[0], "always") || strings.EqualFold(a[0], "onsuccess")) {
					a = a[1:]
				}
				if len(a) >= 2 && strings.HasPrefix(strings.ToLower(a[0]), "edit") && strings.EqualFold(a[1], "Set-Cookie") {
					// the usual "Header always edit Set-Cookie ^(.*)$ $1;HttpOnly;Secure": PHP sets these flags itself
					hint = ": nginx does not edit the Set-Cookie of a PHP response — session cookie flags are set by the " +
						"site's PHP settings session.cookie_httponly, session.cookie_secure and " +
						"session.cookie_samesite"
				}
				d.note(x.Line, "Header %s is not converted%s", strings.Join(x.Args, " "), hint)
				continue
			}
			h.Files, h.Regex, h.If = files, filesRegex, append(append([]IfCond{}, d.curIf...), h.If...)
			d.Headers = append(d.Headers, h)
		case name == "options":
			if len(x.Args) > 0 && !strings.ContainsAny(x.Args[0][:min(1, len(x.Args[0]))], "+-") {
				d.Indexes, d.NoIndexes = 0, x.Line // a list without signs replaces the parent's
			}
			for _, a := range x.Args {
				la := strings.ToLower(a)
				switch la {
				case "none":
				case "-indexes":
					// nginx lists nothing by itself, but a parent directory may have turned listing on
					d.Indexes, d.NoIndexes = 0, x.Line
				case "-multiviews", "+followsymlinks", "followsymlinks", "+symlinksifownermatch", "-execcgi", "-includes":
					// nginx already behaves this way: no file listing, no MultiViews, symlinks are served
				case "+indexes", "indexes", "all":
					d.Indexes, d.NoIndexes = x.Line, 0
				default:
					d.note(x.Line, "Options %s is not converted", a)
				}
			}
		case name == "php_value" || name == "php_flag" || name == "php_admin_value" || name == "php_admin_flag":
			d.note(x.Line, "%s — move it to the site's PHP settings", strings.Join(append([]string{x.Name}, x.Args...), " "))
		case (name == "authtype" || name == "authname" || name == "authuserfile") && len(x.Args) == 1 && files == "":
			if d.Auth.At == 0 {
				d.Auth.At = x.Line
			}
			switch name {
			case "authtype":
				d.Auth.Type, d.Auth.TypeAt = strings.ToLower(x.Args[0]), x.Line
				if d.Auth.Type == "none" {
					d.Auth.None = x.Line
				}
			case "authname":
				d.Auth.Name = x.Args[0]
			default:
				d.Auth.File = x.Args[0]
			}
		case name == "authtype" || name == "authname" || name == "authuserfile" || name == "authgroupfile":
			d.note(x.Line, "%s is not converted (only AuthType Basic with AuthUserFile for the whole directory)", strings.Join(append([]string{x.Name}, x.Args...), " "))
		case name == "adddefaultcharset" && len(x.Args) == 1:
			if !strings.EqualFold(x.Args[0], "off") && !strings.EqualFold(x.Args[0], "on") {
				d.Charset, d.CharsetAt = x.Args[0], x.Line
			}
		case name == "addencoding" && len(x.Args) >= 2 && files == "" && len(d.curIf) == 0:
			m := ExtMap{Line: x.Line, Value: strings.TrimPrefix(strings.ToLower(x.Args[0]), "x-")}
			for _, e := range x.Args[1:] {
				m.Exts = append(m.Exts, strings.ToLower(strings.TrimPrefix(e, ".")))
			}
			d.Encodings = append(d.Encodings, m)
		case name == "removetype" && len(x.Args) >= 1 && len(d.curIf) == 0:
			// Inside <FilesMatch "\.gz$"> RemoveType gz acts on the same files as at the directory level.
			m := ExtMap{Line: x.Line}
			for i, e := range x.Args {
				e = strings.ToLower(strings.TrimPrefix(e, "."))
				if files == "" || i < 50 && filesCover(files, filesRegex, "x."+e) { // the expression is run for each of them
					m.Exts = append(m.Exts, e)
				}
			}
			if len(m.Exts) == 0 {
				d.note(x.Line, "RemoveType is not converted: move it manually if you need it")
				break
			}
			d.NoTypes = append(d.NoTypes, m)
		case (name == "addtype" || name == "addhandler") && len(x.Args) >= 2 && !noPHPHandler(x.Args[0]):
			d.phpTypeExts(x)
		case (name == "addtype" || name == "addcharset") && len(x.Args) >= 2 && files == "" && len(d.curIf) == 0:
			m := ExtMap{Line: x.Line, Value: x.Args[0]}
			for _, e := range x.Args[1:] {
				if e = strings.ToLower(strings.TrimPrefix(e, ".")); strings.Contains(e, ".") {
					// mod_mime looks up the file name's extensions one by one: a key with a dot ("css.gz") never matches
					d.note(x.Line, "%s %s: Apache matches file extensions one at a time, so the double \"%s\" matches no file — the line does nothing", x.Name, strings.Join(x.Args, " "), e)
					continue
				}
				m.Exts = append(m.Exts, e)
			}
			if len(m.Exts) == 0 {
				break
			}
			if name == "addtype" {
				m.Value = strings.ToLower(m.Value)
				// A MIME parameter ("text/html; charset=UTF-8"): nginx types {} takes a bare type, and the charset is
				// the same as AddCharset for these extensions.
				if t, params, ok := strings.Cut(m.Value, ";"); ok {
					m.Value = strings.TrimSpace(t)
					for _, p := range strings.Split(params, ";") {
						k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
						v = strings.Trim(strings.TrimSpace(v), `"`)
						switch {
						case strings.TrimSpace(k) == "charset" && v != "":
							d.Charsets = append(d.Charsets, ExtMap{Line: x.Line, Value: v, Exts: m.Exts})
						case strings.TrimSpace(p) != "":
							d.note(x.Line, "AddType %s: the type parameter %q is not converted", x.Args[0], strings.TrimSpace(p))
						}
					}
				}
				d.Types = append(d.Types, m)
			} else {
				d.Charsets = append(d.Charsets, m)
			}
		case name == "adddefaultcharset" || name == "addcharset":
			d.note(x.Line, "%s: the site already uses charset utf-8 — check the page encoding", x.Name)
		case name == "addoutputfilterbytype" && len(x.Args) >= 2 && files == "" && len(d.curIf) == 0 &&
			slices.ContainsFunc(strings.Split(x.Args[0], ";"), func(f string) bool { return strings.EqualFold(f, "deflate") }):
			m := ExtMap{Line: x.Line, Value: "DEFLATE"}
			for _, t := range x.Args[1:] {
				m.Exts = append(m.Exts, strings.ToLower(t))
			}
			d.Deflate = append(d.Deflate, m)
		case name == "setoutputfilter" && len(x.Args) == 1 && files == "" && len(d.curIf) == 0 &&
			slices.ContainsFunc(strings.Split(x.Args[0], ";"), func(f string) bool { return strings.EqualFold(f, "deflate") }):
			// SetOutputFilter DEFLATE compresses every response type: gzip_types *.
			d.Deflate = append(d.Deflate, ExtMap{Line: x.Line, Value: "DEFLATE", Exts: []string{"*"}})
		case name == "deflatecompressionlevel" && len(x.Args) == 1:
			if n, err := strconv.Atoi(x.Args[0]); err == nil && n >= 1 && n <= 9 {
				d.DeflateLvl = n
			}
		case name == "expiresactive" && files != "":
			if len(x.Args) > 0 && strings.EqualFold(x.Args[0], "on") {
				d.note(x.Line, "ExpiresActive On inside <Files> is not converted")
				continue
			}
			d.ExpiresOff = append(d.ExpiresOff, FilesOff{Line: x.Line, Files: files, Regex: filesRegex})
		case name == "expiresactive":
			d.ExpiresOn, d.ExpiresAt = -1, x.Line
			if len(x.Args) > 0 && strings.EqualFold(x.Args[0], "on") {
				d.ExpiresOn = 1
			}
		case name == "expiresdefault" || name == "expiresbytype":
			args := x.Args
			e := Expire{Line: x.Line}
			if name == "expiresbytype" {
				if len(args) < 2 {
					d.note(x.Line, "cannot parse %s", x.Name)
					continue
				}
				e.Type, args = strings.ToLower(args[0]), args[1:]
			}
			sec, mod, err := parseExpires(strings.Join(args, " "))
			if err != nil {
				d.note(x.Line, "%s: %v", x.Name, err)
				continue
			}
			if files != "" && e.Type == "" {
				d.ExpiresOff = append(d.ExpiresOff, FilesOff{Line: x.Line, Files: files, Regex: filesRegex, Default: true, Seconds: sec, Modified: mod})
				continue
			}
			if files != "" {
				d.note(x.Line, "%s inside <Files> is not converted", x.Name)
				continue
			}
			e.Seconds, e.Modified = sec, mod
			d.Expires = append(d.Expires, e)
		case name == "fileetag" && len(x.Args) == 1 && strings.EqualFold(x.Args[0], "none"):
			d.ETagOff = x.Line
		case name == "setenvif" && len(x.Args) >= 3 && strings.EqualFold(x.Args[0], "authorization"):
			// SetEnvIf Authorization … HTTP_AUTHORIZATION=$1 passes the header to PHP: nginx passes it by itself.
		case (name == "setenvif" || name == "setenvifnocase") && len(x.Args) >= 3 && len(d.curIf) == 0:
			// Environment variables for Header … env=NAME; other uses (PHP, mod_rewrite) are not translated.
			d.EnvIfs = append(d.EnvIfs, EnvIf{Line: x.Line, Attr: x.Args[0], Regex: x.Args[1], NC: name == "setenvifnocase", Sets: x.Args[2:], Files: files, FilesRe: filesRegex})
		case (name == "browsermatch" || name == "browsermatchnocase") && len(x.Args) >= 2 && len(d.curIf) == 0:
			// BrowserMatch is SetEnvIf User-Agent.
			d.EnvIfs = append(d.EnvIfs, EnvIf{Line: x.Line, Attr: "User-Agent", Regex: x.Args[0], NC: name == "browsermatchnocase", Sets: x.Args[1:], Files: files, FilesRe: filesRegex})
		case name == "addoutputfilterbytype" || name == "setoutputfilter" || strings.HasPrefix(name, "deflate"):
			d.note(x.Line, "%s: response compression is enabled on the target server", x.Name)
		case (name == "sethandler" || name == "forcetype") && len(x.Args) == 1 && d.phpFiles(x, files, filesRegex):
		case name == "addtype" || name == "addhandler" || name == "sethandler" || name == "forcetype" || name == "removehandler":
			hint := ""
			for _, a := range x.Args[min(1, len(x.Args)):] {
				if a = strings.ToLower(a); strings.HasSuffix(a, ".gz") || strings.HasSuffix(a, ".br") {
					// precompressed files (h5bp: rewrite to file.gz + AddType/AddEncoding): nginx has its own mechanism
					hint = "; for pre-compressed files nginx has gzip_static on (for .br — brotli_static of the brotli module)"
				}
			}
			if double := doubleExt(x.Args[min(1, len(x.Args)):]); name == "addtype" && double != "" {
				// mod_mime looks up the file name's extensions one by one: a key with a dot ("js.gz") never matches
				d.note(x.Line, "%s %s: Apache matches file extensions one at a time, so the double \"%s\" matches no file — the line does nothing", x.Name, strings.Join(x.Args, " "), double)
				break
			}
			d.note(x.Line, "%s %s — types and handlers are set by the destination server: check manually%s", x.Name, strings.Join(x.Args, " "), hint)
		case name == "rewritemap":
			// The table itself comes from --map; a rule using a map without one gets its own note.
		case name == "serversignature" || name == "fileetag" || name == "limitrequestbody":
			d.note(x.Line, "%s: configured at server level, not converted", x.Name)
		case name == "setenv" && (len(x.Args) == 1 || len(x.Args) == 2):
			d.note(x.Line, "SetEnv %s is not converted: for PHP in nginx it is %s in the location that passes the request "+
				"to PHP-FPM (after include fastcgi_params)", strings.Join(x.Args, " "), fcgiParam(x.Args[0], x.Args[1:]))
		case name == "requestheader" && len(x.Args) >= 2 && len(x.Args) <= 3 && !strings.Contains(x.Name+strings.Join(x.Args, ""), "%{") &&
			(strings.EqualFold(x.Args[0], "set") && len(x.Args) == 3 || strings.EqualFold(x.Args[0], "unset") && len(x.Args) == 2):
			// RequestHeader unset Proxy is the httpoxy mitigation: fastcgi_param HTTP_PROXY "" does the same for PHP
			hn := "HTTP_" + strings.ToUpper(strings.ReplaceAll(x.Args[1], "-", "_"))
			d.note(x.Line, "RequestHeader %s is not converted: for PHP in nginx it is %s in the location that passes the "+
				"request to PHP-FPM (after include fastcgi_params)", strings.Join(x.Args, " "), fcgiParam(hn, x.Args[2:]))
		case name == "cgipassauth":
			d.note(x.Line, "CGIPassAuth is not needed: nginx passes the Authorization header to PHP itself")
		case name == "sslrequiressl" && len(x.Args) == 0:
			// mod_ssl answers 403 to plain HTTP in the access phase, before the rules, as Require does; nothing lifts it:
			// not Require all granted of <Files> or of a subdirectory. «<If "%{HTTPS} != 'on'"> Require all denied» is the
			// same (<If> merges last, a nested .htaccess keeps the parent's), and the access blocks translate it.
			d.Access = append(d.Access, Access{Line: x.Line, Files: files, Regex: filesRegex, Deny: true,
				If: append(slices.Clone(d.curIf), IfCond{Var: "HTTPS", Re: "^on$", Neg: true})})
		default:
			d.note(x.Line, "directive %s is not converted: move it manually if you need it", x.Name)
		}
	}
}

// inFilesOK are the directives Dir.load takes inside <Files>/<FilesMatch>: they keep the section's file scope, or
// they give their own note (rewrite rules, redirects, PHP settings, types and handlers, server-level settings).
var inFilesOK = map[string]bool{
	"rewritecond": true, "rewriterule": true, "redirect": true, "redirectmatch": true, "redirectpermanent": true, "redirecttemp": true,
	"require": true, "deny": true, "allow": true, "order": true, "satisfy": true, "sslrequiressl": true,
	"header": true, "removetype": true, "expiresactive": true, "expiresdefault": true, "expiresbytype": true,
	"setenvif": true, "setenvifnocase": true, "browsermatch": true, "browsermatchnocase": true,
	"php_value": true, "php_flag": true, "php_admin_value": true, "php_admin_flag": true,
	"authtype": true, "authname": true, "authuserfile": true, "authgroupfile": true,
	"addtype": true, "addhandler": true, "sethandler": true, "forcetype": true, "removehandler": true,
	"addoutputfilterbytype": true, "setoutputfilter": true, "setenv": true, "requestheader": true, "cgipassauth": true,
	"serversignature": true, "limitrequestbody": true, "rewritemap": true,
}

// fcgiParam — the nginx line passing variable name with the value (empty if none) to PHP-FPM, for notes.
func fcgiParam(name string, v []string) string {
	val := ""
	if len(v) > 0 {
		val = v[0]
	}
	return "fastcgi_param " + name + " " + `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(val) + `";`
}

func parseCond(x Directive) (Cond, error) {
	if len(x.Args) < 2 || len(x.Args) > 3 {
		return Cond{}, fmt.Errorf("cannot parse RewriteCond")
	}
	c := Cond{Line: x.Line, Test: x.Args[0], Pattern: x.Args[1]}
	if strings.HasPrefix(c.Pattern, "!") {
		c.Negate, c.Pattern = true, c.Pattern[1:]
	}
	// `""` after a string comparison operator is the empty string (Symfony: %{ENV:REDIRECT_STATUS} ="").
	for _, op := range []string{"<=", ">=", "=", "<", ">"} {
		if c.Pattern == op+`""` {
			c.Pattern = op
			break
		}
	}
	if len(x.Args) == 3 {
		if a := strings.TrimSpace(x.Args[2]); !strings.HasPrefix(a, "[") || !strings.HasSuffix(a, "]") {
			hint := ""
			if intOps[strings.ToLower(c.Pattern)] {
				hint = fmt.Sprintf(": write the number without spaces, %s%s", c.Pattern, a)
			}
			return Cond{}, fmt.Errorf("RewriteCond: the third word %q is not in square brackets — Apache rejects such an .htaccess (500 for the whole directory)%s", a, hint)
		}
		for _, f := range splitFlags(x.Args[2]) {
			switch strings.ToLower(f) {
			case "nc", "nocase":
				c.NoCase = true
			case "or", "ornext":
				c.Or = true
			case "nv", "novary":
				c.NoVary = true
			default:
				return Cond{}, fmt.Errorf("RewriteCond flag [%s] is not converted (Apache does not know this flag: 500 for the whole directory)", f)
			}
		}
	}
	return c, nil
}

func splitFlags(s string) []string {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func parseRule(x Directive) (Rule, error) {
	if len(x.Args) < 2 || len(x.Args) > 3 {
		return Rule{}, fmt.Errorf("cannot parse RewriteRule")
	}
	r := Rule{Line: x.Line, Pattern: x.Args[0], Subst: plainSubst(x.Args[1])}
	if strings.HasPrefix(r.Pattern, "!") {
		r.Negate, r.Pattern = true, r.Pattern[1:]
	}
	if len(x.Args) == 3 {
		for _, f := range splitFlags(x.Args[2]) {
			k, v, _ := strings.Cut(f, "=")
			switch strings.ToLower(k) {
			case "l", "last":
				r.F.L = true
			case "end":
				r.F.End = true
			case "nc", "nocase":
				r.F.NC = true
			case "qsa", "qsappend":
				r.F.QSA = true
			case "qsd", "qsdiscard":
				r.F.QSD = true
			case "ne", "noescape":
				r.F.NE = true
			case "f", "forbidden":
				r.F.F = true
			case "g", "gone":
				r.F.G = true
			case "c", "chain":
				r.F.Chain = true
			case "r", "redirect":
				r.F.R = 302
				if v != "" {
					switch strings.ToLower(v) {
					case "permanent":
						r.F.R = 301
					case "temp":
						r.F.R = 302
					case "seeother":
						r.F.R = 303
					default:
						n, err := strconv.Atoi(v)
						if err != nil {
							return Rule{}, fmt.Errorf("cannot parse flag [R=%s]", v)
						}
						r.F.R = n
					}
				}
			case "s", "skip":
				n, err := strconv.Atoi(v)
				if err != nil {
					return Rule{}, fmt.Errorf("cannot parse flag [S=%s]", v)
				}
				r.F.Skip = n
			case "e", "env":
				r.F.Env = append(r.F.Env, v)
			case "ns", "nosubreq":
				r.F.NS = true
			case "dpi", "discardpath":
				r.F.DPI = true
			case "pt", "passthrough", "l=":
				// nginx has no mod_include subrequests and no PATH_INFO from mod_rewrite; there are no mod_alias aliases
			default:
				r.F.Other = append(r.F.Other, f)
			}
		}
	}
	return r, nil
}

// plainSubst drops the backslashes that change nothing in the target of a RewriteRule: cPanel writes its redirects as https\:\/\/example\.com\/a\?b\=1.
// Apache drops them before it looks for a scheme and for the query string.
func plainSubst(s string) string {
	if s == `\-` || !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if strings.IndexByte(":/.-_~,;=@+!&'()*?", s[i+1]) < 0 {
				b.WriteByte(s[i])
			}
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseRedirect(x Directive) (Redirect, error) {
	r := Redirect{Line: x.Line, Status: 302, Regex: x.is("RedirectMatch")}
	args := x.Args
	switch {
	case x.is("RedirectPermanent"):
		r.Status = 301
	case x.is("RedirectTemp"):
		r.Status = 302
	default:
		if len(args) > 0 {
			switch strings.ToLower(args[0]) {
			case "permanent":
				r.Status, args = 301, args[1:]
			case "temp":
				r.Status, args = 302, args[1:]
			case "seeother":
				r.Status, args = 303, args[1:]
			case "gone":
				r.Status, args = 410, args[1:]
			default:
				if n, err := strconv.Atoi(args[0]); err == nil {
					r.Status, args = n, args[1:]
				}
			}
		}
	}
	switch {
	case len(args) == 1 && (r.Status < 300 || r.Status > 399):
		r.From = args[0]
	case len(args) == 2:
		r.From, r.To = args[0], args[1]
	default:
		return r, fmt.Errorf("cannot parse %s", x.Name)
	}
	return r, nil
}

// parseHeaderExpr parses expr= of Header: one comparison or "&&" of several (as in <If>). A comparison with
// %{ENV:REDIRECT_X} paired with the same comparison of %{ENV:X} (ToApache output: the value after an internal redirect)
// is dropped, since nginx keeps the variable anyway; then "||" with the one remaining comparison is allowed too.
func parseHeaderExpr(s string) ([]IfCond, bool) {
	op, parts := "||", splitExpr(s, "||")
	if len(parts) == 1 {
		op, parts = "&&", flatAnd(s)
	}
	var all, out []IfCond
	for _, part := range parts {
		c, err := parseIfExpr(unparen(strings.TrimSpace(part)))
		if err != nil {
			return nil, false
		}
		all = append(all, c)
	}
	dropped := false
	for _, c := range all {
		if len(c.Var) > 13 && strings.EqualFold(c.Var[:13], "ENV:REDIRECT_") {
			pair := false
			for _, o := range all {
				pair = pair || (strings.EqualFold(o.Var, "ENV:"+c.Var[13:]) && o.Re == c.Re && o.Neg == c.Neg)
			}
			if pair {
				dropped = true
				continue
			}
		}
		out = append(out, c)
	}
	if len(out) == 0 || (op == "||" && (len(out) > 1 || !dropped)) {
		return nil, false
	}
	return out, true
}

// flatAnd splits "a && (b && c)" into its comparisons a, b, c: a conjunction nested in parentheses is the same
// conjunction (ToApache writes the status check and the condition of a header as two such groups).
func flatAnd(s string) []string {
	var out []string
	for _, p := range splitExpr(s, "&&") {
		p = unparen(strings.TrimSpace(p))
		if q := splitExpr(p, "&&"); len(q) > 1 {
			out = append(out, flatAnd(p)...)
		} else {
			out = append(out, p)
		}
	}
	return out
}

// splitExpr splits an ap_expr expression at op outside parentheses, quoted strings and regular expressions
// (/re/ and m#re# after =~ or !~).
func splitExpr(s, op string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'' || c == '"':
			if j := strings.IndexByte(s[i+1:], c); j >= 0 {
				i += j + 1
			}
		case (c == '=' || c == '!') && i+1 < len(s) && s[i+1] == '~':
			j := i + 2
			for j < len(s) && s[j] == ' ' {
				j++
			}
			delim := byte('/')
			if j+1 < len(s) && s[j] == 'm' {
				delim, j = s[j+1], j+1
			}
			if j < len(s) && s[j] == delim {
				k := j + 1
				for k < len(s) && (s[k] != delim || s[k-1] == '\\') {
					k++
				}
				i = k
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], op):
			out = append(out, s[start:i])
			start = i + len(op)
			i += len(op) - 1
		}
	}
	return append(out, s[start:])
}

// unparen drops parentheses around the whole expression ("(a) && (b)" keeps them).
func unparen(e string) string {
	var open []int
	pair := map[int]int{} // where the parenthesis at a position closes
	for i := 0; i < len(e); i++ {
		switch e[i] {
		case '(':
			open = append(open, i)
		case ')':
			if len(open) == 0 {
				return e
			}
			pair[open[len(open)-1]] = i
			open = open[:len(open)-1]
		}
	}
	from, to := 0, len(e)
	for from < to {
		if end, ok := pair[from]; !ok || end != to-1 {
			break
		}
		from, to = from+1, to-1
		for from < to && strings.IndexByte(" \t\r\n", e[from]) >= 0 {
			from++
		}
		for from < to && strings.IndexByte(" \t\r\n", e[to-1]) >= 0 {
			to--
		}
	}
	return e[from:to]
}

// locExprRe — ToApache's check "the response comes from nginx location X" (the subrequest's own label, the main
// request's, the label before an internal redirect).
var locExprRe = regexp.MustCompile(`^(!)?\(?%\{ENV:HP_SUBLOC\} == '([^']+)' \|\| -z %\{ENV:HP_SUBLOC\} && \(%\{ENV:HP_LOC\} == '([^']+)' \|\| -z %\{ENV:HP_LOC\} && %\{ENV:REDIRECT_HP_LOC\} == '([^']+)'\)\)?$`)

// locRedirRe — the same check as ToApache writes it back from nginx's $hp_e_HP_LOC: the label, or the label before an
// internal redirect while the request has none of the later locations.
var locRedirRe = regexp.MustCompile(`^\(?%\{ENV:HP_LOC\} == '([^']+)' \|\| %\{ENV:REDIRECT_HP_LOC\} == '([^']+)'(?: && %\{ENV:(?:REDIRECT_)?HP_LOC\} != '[^']+')*\)?$`)

// locOwnRe — the same check as ToApache writes it back from nginx's $hp_e_HP_LOC: the label of this pass, or the
// label before an internal redirect when this pass set none.
var locOwnRe = regexp.MustCompile(`^(!)?\(?%\{ENV:HP_LOC\} == '([^']+)' \|\| -z %\{ENV:HP_LOC\} && %\{ENV:REDIRECT_HP_LOC\} == '([^']+)'\)?$`)

// hpLocOnly reduces locExprRe (locCond) to the HP_LOC label alone: nginx has no Apache subrequests, and after an internal
// redirect (error_page, index) it selects the location — and recomputes the label — anew.
func hpLocOnly(e string) string {
	if m := locOwnRe.FindStringSubmatch(e); m != nil && m[2] == m[3] && strings.HasPrefix(e, m[1]+"(") == strings.HasSuffix(e, ")") &&
		(m[1] == "" || strings.HasPrefix(e, "!(")) {
		op := "=="
		if m[1] != "" {
			op = "!="
		}
		return "%{ENV:HP_LOC} " + op + " '" + m[2] + "'"
	}
	if m := locRedirRe.FindStringSubmatch(e); m != nil && m[1] == m[2] && strings.HasPrefix(e, "(") == strings.HasSuffix(e, ")") {
		return "%{ENV:HP_LOC} == '" + m[1] + "'"
	}
	m := locExprRe.FindStringSubmatch(e)
	if m == nil || m[2] != m[3] || m[3] != m[4] || (m[1] == "" && strings.HasPrefix(e, "(")) {
		return e
	}
	op := "=="
	if m[1] != "" {
		op = "!="
	}
	return "%{ENV:HP_LOC} " + op + " '" + m[2] + "'"
}

// errStatusRe — an ap_expr check of the response status against error codes only: == 404, -eq 404, =~ /^(404|410)$/.
var errStatusRe = regexp.MustCompile(`^%\{REQUEST_STATUS\}\s+(?:(?:==|-eq)\s+'?([45]\d\d)'?|=~\s+/\^\(?([45]\d\d(?:\|[45]\d\d)*)\)?\$/)$`)

// errStatusCodes returns the codes of a header condition that is a check of the response status against error codes only.
func errStatusCodes(e string) ([]string, bool) {
	m := errStatusRe.FindStringSubmatch(strings.TrimSpace(e))
	if m == nil {
		return nil, false
	}
	if m[1] != "" {
		return []string{m[1]}, true
	}
	return strings.Split(m[2], "|"), true
}

func parseHeader(x Directive) (Header, bool) {
	args := x.Args
	h := Header{Line: x.Line}
	if len(args) > 0 && (strings.EqualFold(args[0], "always") || strings.EqualFold(args[0], "onsuccess")) {
		h.Always = strings.EqualFold(args[0], "always")
		args = args[1:]
	}
	if len(args) < 2 {
		return h, false
	}
	h.Action, h.Name = strings.ToLower(args[0]), strings.TrimSuffix(args[1], ":") // "Header set Name: …": Apache drops the colon
	if !headerNameRe.MatchString(h.Name) {
		return h, false
	}
	if n := len(args); n > 2 && strings.HasPrefix(strings.ToLower(args[n-1]), "expr=") {
		e := strings.TrimSpace(args[n-1][5:])
		if ne := nonEmptyExpr(args[2]); ne != "" && n == 4 {
			// "the variable is not empty" (ToApache): nginx drops a header with an empty value by itself
			if e == ne {
				e = ""
			} else if p, ok := strings.CutSuffix(e, ") && "+ne); ok && strings.HasPrefix(p, "(") {
				e = p[1:]
			}
		}
		// "always" limited to nginx's codes for add_header without always (what ToApache writes for it) is the
		// plain add_header; a condition before it stays.
		if h.Always {
			if codes, ok := errStatusCodes(e); ok {
				h.Codes, e = codes, ""
			} else if codes, ok := okStatusCodes(e); ok {
				// with error codes: ToNginx repeats a plain Header on its error pages (@hp_errorNNN) anyway; without
				// them the header stays off the error pages
				h.Always, h.OkOnly, h.NgxOk, e = false, len(codes) == 0, true, ""
			} else if p, ok := strings.CutSuffix(e, ") && "+okStatusCond); ok && strings.HasPrefix(p, "(") {
				h.Always, h.OkOnly, h.NgxOk, e = false, true, true, p[1:]
			} else if p, ok := strings.CutPrefix(e, "("+okStatusCond+") && "); ok {
				h.Always, h.OkOnly, h.NgxOk, e = false, true, true, p
			}
		}
		e = hpLocOnly(unparen(e))
		if e != "" {
			cs, ok := parseHeaderExpr(e)
			if !ok {
				return h, false
			}
			h.If = cs
		}
		args = args[:n-1]
	}
	switch h.Action {
	case "set", "append", "add", "merge":
		if len(args) == 4 && strings.HasPrefix(strings.ToLower(args[3]), "env=") {
			h.Env = args[3][4:]
			args = args[:3]
		}
		if len(args) != 3 {
			return h, false
		}
		h.Value = args[2]
	case "unset":
		if len(args) != 2 {
			return h, false
		}
	default:
		return h, false
	}
	return h, true
}

// parseExpires — «access plus 1 month 2 days», «modification plus …», «A2592000», «M3600».
func parseExpires(s string) (int64, bool, error) {
	s = strings.TrimSpace(strings.Trim(s, `"`))
	if len(s) > 1 && (s[0] == 'A' || s[0] == 'M') {
		if n, err := strconv.ParseInt(s[1:], 10, 64); err == nil {
			return n, s[0] == 'M', nil
		}
	}
	f := strings.Fields(strings.ToLower(s))
	if len(f) == 1 && (f[0] == "access" || f[0] == "now" || f[0] == "modification") {
		return 0, f[0] == "modification", nil // "access" without "plus …" means lifetime 0 (h5bp: text/html, json)
	}
	if len(f) < 2 {
		return 0, false, fmt.Errorf("cannot parse expiry %q", s)
	}
	mod := false
	switch f[0] {
	case "access", "now":
	case "modification":
		mod = true
	default:
		return 0, false, fmt.Errorf("cannot parse expiry %q", s)
	}
	f = f[1:]
	if f[0] == "plus" {
		f = f[1:]
	}
	if len(f) == 0 {
		return 0, false, fmt.Errorf("cannot parse expiry %q", s)
	}
	units := map[string]int64{"year": 31536000, "month": 2592000, "week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1}
	var total int64
	for i := 0; i+1 < len(f); i += 2 {
		n, err := strconv.ParseInt(f[i], 10, 64)
		u, ok := units[strings.TrimSuffix(f[i+1], "s")]
		if err != nil || !ok {
			return 0, false, fmt.Errorf("cannot parse expiry %q", s)
		}
		total += n * u
	}
	if len(f)%2 != 0 {
		return 0, false, fmt.Errorf("cannot parse expiry %q", s)
	}
	return total, mod, nil
}

// ifIndexesOnly reports whether Options inside <If> has only ±Indexes and arguments nginx already behaves like.
func ifIndexesOnly(args []string) bool {
	for _, a := range args {
		switch strings.ToLower(a) {
		case "+indexes", "-indexes", "-multiviews", "+followsymlinks", "+symlinksifownermatch", "-execcgi", "-includes":
		default:
			return false
		}
	}
	return len(args) > 0
}

// doubleExt returns the first AddType extension with a dot inside ("js.gz"), or "" if all of them are plain.
func doubleExt(exts []string) string {
	for _, e := range exts {
		if strings.Contains(strings.TrimPrefix(e, "."), ".") {
			return strings.TrimPrefix(e, ".")
		}
	}
	return ""
}

// filesCover reports whether a <Files>/<FilesMatch> section with pattern files applies to the file name name.
func filesCover(files string, re bool, name string) bool {
	if re {
		m, err := rxCompile(files)
		return err == nil && m.MatchString(name)
	}
	m, err := path.Match(files, name)
	return err == nil && m
}
