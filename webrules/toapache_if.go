// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Location directives that .htaccess cannot restrict by an environment flag (AuthType, AddDefaultCharset, Options,
// FileETag, LimitRequestBody, AddType) go into the root .htaccess inside <If>. <If> is evaluated before
// mod_rewrite, so HP_LOC is not available to it: nginx location selection is repeated with an ap_expr expression on
// %{REQUEST_URI} (in Apache, the decoded path, like $uri in nginx). After an internal redirect (rewrite last →
// [L]) <If> is evaluated again for the new URI, just like a new location selection in nginx.

// exRe — an ap_expr regex: m#…# (flag i: case-insensitive). A quote inside <If "…"> cannot be expressed.
func exRe(re string, nc bool) (string, bool) {
	if strings.Contains(re, `"`) {
		return "", false
	}
	for _, d := range []string{"#", "|", "!", "%", ",", ";"} {
		if !strings.Contains(re, d) {
			s := "%{REQUEST_URI} =~ m" + d + re + d
			if nc {
				s += "i"
			}
			return s, true
		}
	}
	return "", false
}

// locMatch — the URI matches the location, ignoring other locations.
func locMatch(l nloc) (string, bool) {
	switch l.mod {
	case "=":
		return exRe(l.re(), false)
	default:
		s, ok := exRe(l.re(), l.mod == "~*")
		if ok && l.files {
			s += " && %{REQUEST_URI} !~ m#" + scriptPath + "#i"
		}
		return s, ok
	}
}

// exNot — "none of": !(a || b); empty if there are no parts. In ap_expr, && binds tighter than ||.
func exNot(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	return "!(" + strings.Join(parts, " || ") + ")"
}

// locSelect — an expression for "nginx selects this location": an exact match; otherwise the longest prefix; unless it
// is "^~", the first matching regex (own ones in order, then the server's built-in regexes); otherwise the prefix.
func (c *acv) locSelect(l nloc) (string, bool) {
	match := func(x nloc) string {
		s, ok := locMatch(x)
		if !ok {
			return ""
		}
		c.spend(len(s))
		return s
	}
	pfxSel := func(p nloc) (string, bool) {
		m := match(p)
		if m == "" {
			return "", false
		}
		parts := []string{m}
		for _, q := range c.locs {
			if (q.mod == "" || q.mod == "^~") && len(q.arg) > len(p.arg) && strings.HasPrefix(q.arg, p.arg) {
				qm := match(q)
				if qm == "" {
					return "", false
				}
				parts = append(parts, exNot([]string{qm}))
			}
		}
		return strings.Join(parts, " && "), true
	}
	var exact, regexBefore []string
	var stop []string
	for _, q := range c.locs {
		if q.mod == "=" && q.name != l.name {
			m := match(q)
			if m == "" {
				return "", false
			}
			exact = append(exact, m)
		}
	}
	var parts []string
	if e := exNot(exact); e != "" && l.mod != "=" {
		parts = append(parts, e)
	}
	switch l.mod {
	case "=":
		m := match(l)
		if m == "" {
			return "", false
		}
		return m, true
	case "", "^~":
		s, ok := pfxSel(l)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
		if l.mod == "" {
			var re []string
			for _, q := range c.locs {
				if q.mod == "~" || q.mod == "~*" {
					m := match(q)
					if m == "" {
						return "", false
					}
					re = append(re, m)
				}
			}
			for _, b := range c.o.BuiltinRegex {
				m, ok := exRe(b, false)
				if !ok {
					return "", false
				}
				re = append(re, m)
			}
			if e := exNot(re); e != "" {
				parts = append(parts, e)
			}
		}
	default:
		for _, q := range c.locs {
			if q.mod == "^~" {
				s, ok := pfxSel(q)
				if !ok {
					return "", false
				}
				stop = append(stop, s)
			}
			if q.name == l.name {
				break
			}
			if q.mod == "~" || q.mod == "~*" {
				m := match(q)
				if m == "" {
					return "", false
				}
				regexBefore = append(regexBefore, m)
			}
		}
		// A "^~" after this location in the list also stops regexes.
		seen := false
		for _, q := range c.locs {
			if q.name == l.name {
				seen = true
				continue
			}
			if seen && q.mod == "^~" {
				s, ok := pfxSel(q)
				if !ok {
					return "", false
				}
				stop = append(stop, s)
			}
		}
		if e := exNot(stop); e != "" {
			parts = append(parts, e)
		}
		if e := exNot(regexBefore); e != "" {
			parts = append(parts, e)
		}
		m := match(l)
		if m == "" {
			return "", false
		}
		parts = append(parts, m)
	}
	return strings.Join(parts, " && "), true
}

// inIf — lines inside the <If> of the selected location; each such decision becomes a line in the report.
func (c *acv) inIf(x NDirective, loc *nloc, what string, lines ...string) {
	where := "location " + strings.TrimSpace(loc.mod+" "+loc.arg)
	if c.o.Split {
		dir, why := c.splitDir(*loc)
		if why == "" {
			if c.files == nil {
				c.files = map[string][]string{}
			}
			f := dir + ".htaccess"
			c.files[f] = append(c.files[f], fmt.Sprintf("# %s:%d", c.o.File, x.Line))
			c.files[f] = append(c.files[f], lines...)
			c.note(x.Line, "%s in %s → %s in %s (works if the directory exists on disk; if it already has its own .htaccess, append manually instead of replacing)", x.Name, where, what, f)
			return
		}
		c.noteOnce(x.Line, "split-"+loc.name, "%s: placed in an <If> of the root file instead of the directory's .htaccess — %s", where, why)
	}
	expr, ok := c.locSelect(*loc)
	if !ok {
		c.note(x.Line, "%s in %s: selecting this location cannot be expressed with <If> — move it manually", x.Name, where)
		return
	}
	if c.ifBody == nil {
		c.ifBody = map[string][]string{}
		c.ifExpr = map[string]string{}
	}
	if _, ok := c.ifExpr[loc.name]; !ok {
		c.ifOrder = append(c.ifOrder, loc.name)
		c.ifExpr[loc.name] = expr
		c.grow(len(expr))
	}
	c.ifBody[loc.name] = append(c.ifBody[loc.name], fmt.Sprintf("    # %s:%d", c.o.File, x.Line))
	for _, s := range lines {
		c.ifBody[loc.name] = append(c.ifBody[loc.name], "    "+s)
	}
	c.note(x.Line, "%s in %s → %s in the root .htaccess inside <If> that selects the location the way nginx does", x.Name, where, what)
}

func (c *acv) ifText() []string {
	var out []string
	for _, n := range c.ifOrder {
		out = append(out, `<If "`+c.ifExpr[n]+`">`)
		out = append(out, c.ifBody[n]...)
		out = append(out, "</If>")
	}
	out = append(out, c.deny...)
	if len(c.ifOrder) > 0 && slices.ContainsFunc(out, func(l string) bool {
		return strings.HasSuffix(l, "Require all granted") || strings.HasSuffix(l, "Require valid-user")
	}) {
		out = append(out, "# the sections above must not open .htaccess and .htpasswd, which the server closes",
			`<If "`+htIfExpr+`">`, "    Require all denied", "</If>")
	}
	if c.authAny || (c.authRealm != "" && c.authFile != "" && len(c.ifOrder) > 0) {
		// DirectoryIndex checks index.php with a subrequest: the nginx index module only checks whether the file
		// exists, while in Apache a subrequest to a nonexistent /dir/index.php would hit the password of location
		// "\.php$", and a 401 would come instead of the directory listing.
		out = append(out, "# DirectoryIndex subrequests to missing files go without a password, like the nginx index module",
			`<If "`+subreqIfExpr+`">`, "    Require all granted", "</If>")
	}
	return out
}

// subreqIfExpr — the condition of the block that lets DirectoryIndex subrequests to missing files through without a
// password. ToNginx skips this block silently: the nginx index module never asks for a password there.
const subreqIfExpr = "%{IS_SUBREQ} == 'true' && !(-e %{REQUEST_FILENAME})"

// locAuth — auth_basic / auth_basic_user_file of a location: its own or inherited from server.
//
// nginx responds with return (rewrite phase) and deny all (access phase) before asking for a password, while Apache
// checks the password before mod_rewrite: for such locations the password is lifted ("Require all granted": the
// RewriteRule gives the response) or replaced with a denial ("Require all denied").
func (c *acv) locAuth(l *nloc) {
	var realm, file string
	line := 0
	var at NDirective
	for _, x := range l.body {
		switch {
		case x.Name == "auth_basic" && len(x.Args) == 1:
			realm, line, at = x.Args[0], x.Line, x
		case x.Name == "auth_basic_user_file" && len(x.Args) == 1:
			file = x.Args[0]
			if line == 0 {
				line, at = x.Line, x
			}
		}
	}
	server := c.authRealm != "" && c.authFile != ""
	protected := (realm == "" && server) || (realm != "" && realm != "off")
	if protected {
		if term, x := locTerminal(l); term == "denied" || term != "" && c.retWorks(x, l) {
			c.authAny = true
			c.inIf(x, l, "Require all "+term, "Require all "+term)
			return
		}
	}
	if line == 0 {
		return
	}
	if realm == "off" {
		if server {
			c.inIf(at, l, "Require all granted", "Require all granted")
		}
		return
	}
	if realm == "" {
		realm = c.authRealm
	}
	if file == "" {
		file = c.authFile
	}
	if realm == "" {
		return // only auth_basic_user_file without auth_basic: nginx has no protection either
	}
	if file == "" {
		c.note(line, "auth_basic without auth_basic_user_file is not converted")
		return
	}
	c.authAny = true
	c.inIf(at, l, "AuthType Basic", "AuthType Basic", "AuthName "+aq(realm), "AuthUserFile "+aq(file), "Require valid-user")
	c.note(line, "AuthUserFile %s is a path on the old server: copy the password file and fix the path (the htpasswd format is shared)", file)
	if c.hasRewrite {
		c.noteOnce(line, "auth-before-rewrite", "password protection of a location: Apache checks the password for the original URL before rewrite rules, nginx for the URL after rewrite; check rules that rewrite URLs into or out of the protected directory")
	}
}

// retWorks reports a return that gets a rule (see ret): otherwise the password must stay.
func (c *acv) retWorks(x NDirective, l *nloc) bool {
	if len(x.Args) == 0 || len(x.Args) > 2 {
		return false
	}
	code, err := strconv.Atoi(x.Args[0])
	target := x.Args[len(x.Args)-1]
	switch {
	case err != nil:
	case code >= 400 && code <= 599:
		return true
	case len(x.Args) == 1:
		return apacheSuccess[code]
	case code < 301 || code > 308 || code >= 304 && code <= 306:
		return false
	}
	var caps capSrc
	if strings.HasPrefix(l.mod, "~") {
		caps = '$'
	}
	_, err = c.aval(selfHost(target), caps, x.Line)
	return err == nil
}

// locTerminal — whether the location responds before the password check: "granted" if the first rewrite-phase
// directive is return; "denied" if deny all without allow closes access (nginx checks allow / deny before password).
func locTerminal(l *nloc) (string, NDirective) {
	for _, x := range l.body {
		switch x.Name {
		case "return":
			return "granted", x
		case "rewrite", "if", "set", "break":
			goto access
		}
	}
access:
	var deny NDirective
	for _, x := range l.body {
		switch {
		case x.Name == "allow":
			return "", NDirective{}
		case x.Name == "deny" && len(x.Args) == 1 && x.Args[0] == "all":
			deny = x
		}
	}
	if deny.Name != "" {
		return "denied", deny
	}
	return "", NDirective{}
}

// splitDir — the directory for the location's .htaccess, or the reason this is impossible without changing behavior.
func (c *acv) splitDir(l nloc) (string, string) {
	if l.mod != "" && l.mod != "^~" {
		return "", "the location is not a plain prefix"
	}
	if l.arg == "/" || !strings.HasPrefix(l.arg, "/") || !strings.HasSuffix(l.arg, "/") {
		return "", "the location path is not a directory like /dir/"
	}
	if strings.ContainsAny(l.arg, "*?[]{}\\\"' ") || strings.Contains(l.arg, "/../") || strings.Contains(l.arg, "/./") || strings.Contains(l.arg, "//") {
		return "", "the location path has special characters"
	}
	for _, q := range c.locs {
		if q.name == l.name {
			continue
		}
		if q.mod == "=" && strings.HasPrefix(q.arg, l.arg) {
			return "", "it contains an exact location " + q.arg + " — in nginx it does not inherit the directory's directives"
		}
		if (q.mod == "" || q.mod == "^~") && len(q.arg) > len(l.arg) && strings.HasPrefix(q.arg, l.arg) {
			return "", "it contains a location " + q.arg + " — in nginx it does not inherit the directory's directives"
		}
	}
	if l.mod == "" {
		for _, q := range c.locs {
			if q.mod == "~" || q.mod == "~*" {
				return "", "regex location " + q.arg + " may capture the directory's URLs (the directory's nginx directives then do not apply)"
			}
		}
		if len(c.o.BuiltinRegex) > 0 {
			return "", "server regex location " + c.o.BuiltinRegex[0] + " may capture the directory's URLs (for example .php — the directory's nginx directives then do not apply)"
		}
	}
	return strings.TrimPrefix(l.arg, "/"), ""
}

// namedAuth — the password of a named location: asked for the addresses try_files x (of the location loc, nil: of the
// server) sends there, that is without a file.
func (c *acv) namedAuth(x NDirective, l nloc, loc *nloc) {
	realm, file, line := "", c.authFile, 0
	for _, b := range l.body {
		switch {
		case b.Name == "auth_basic" && len(b.Args) == 1:
			realm, line = b.Args[0], b.Line
		case b.Name == "auth_basic_user_file" && len(b.Args) == 1:
			file = b.Args[0]
		}
	}
	if realm == "" || realm == "off" {
		return
	}
	if file == "" {
		c.note(line, "auth_basic without auth_basic_user_file is not converted")
		return
	}
	parts := []string{"!(-f %{REQUEST_FILENAME})"}
	if slices.Contains(x.Args, "$uri/") {
		parts = append(parts, "!(-d %{REQUEST_FILENAME})")
	}
	name := l.arg
	if loc != nil {
		sel, ok := c.locSelect(*loc)
		if !ok {
			c.note(line, "%s in %s: selecting this location cannot be expressed with <If> — move it manually", "auth_basic", "location "+l.arg)
			return
		}
		parts, name = append(parts, sel), name+" "+loc.name
	}
	c.authAny = true
	if c.ifBody == nil {
		c.ifBody, c.ifExpr = map[string][]string{}, map[string]string{}
	}
	if _, ok := c.ifExpr[name]; ok {
		return
	}
	c.ifOrder = append(c.ifOrder, name)
	c.ifExpr[name] = strings.Join(parts, " && ")
	c.grow(len(c.ifExpr[name]))
	c.ifBody[name] = []string{fmt.Sprintf("    # %s:%d", c.o.File, line), "    AuthType Basic", "    AuthName " + aq(realm),
		"    AuthUserFile " + aq(file), "    Require valid-user"}
	c.note(line, "auth_basic in location %s → AuthType Basic in the root .htaccess for the addresses without a file", l.arg)
	c.note(line, "AuthUserFile %s is a path on the old server: copy the password file and fix the path (the htpasswd format is shared)", file)
}
