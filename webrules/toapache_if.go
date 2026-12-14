// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp"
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
		return exRe("^"+regexp.QuoteMeta(l.arg)+"$", false)
	case "", "^~":
		return exRe("^"+regexp.QuoteMeta(l.arg), false)
	default:
		return exRe(l.arg, l.mod == "~*")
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
			c.note(x.Line, "%s в %s → %s в %s (действует, если каталог есть на диске; если там уже есть свой .htaccess — допишите вручную, не заменяйте)", x.Name, where, what, f)
			return
		}
		c.noteOnce(x.Line, "split-"+loc.name, "%s: не в .htaccess каталога, а в <If> корневого файла — %s", where, why)
	}
	expr, ok := c.locSelect(*loc)
	if !ok {
		c.note(x.Line, "%s в %s: выбор этого location не выражается в <If> — перенесите вручную", x.Name, where)
		return
	}
	if c.ifBody == nil {
		c.ifBody = map[string][]string{}
		c.ifExpr = map[string]string{}
	}
	if _, ok := c.ifExpr[loc.name]; !ok {
		c.ifOrder = append(c.ifOrder, loc.name)
		c.ifExpr[loc.name] = expr
	}
	c.ifBody[loc.name] = append(c.ifBody[loc.name], fmt.Sprintf("    # %s:%d", c.o.File, x.Line))
	for _, s := range lines {
		c.ifBody[loc.name] = append(c.ifBody[loc.name], "    "+s)
	}
	c.note(x.Line, "%s в %s → %s в корневом .htaccess внутри <If> с выбором location, как у nginx", x.Name, where, what)
}

func (c *acv) ifText() []string {
	var out []string
	for _, n := range c.ifOrder {
		out = append(out, `<If "`+c.ifExpr[n]+`">`)
		out = append(out, c.ifBody[n]...)
		out = append(out, "</If>")
	}
	if c.authAny || (c.authRealm != "" && c.authFile != "" && len(c.ifOrder) > 0) {
		// DirectoryIndex checks index.php with a subrequest: the nginx index module only checks whether the file
		// exists, while in Apache a subrequest to a nonexistent /dir/index.php would hit the password of location
		// "\.php$", and a 401 would come instead of the directory listing.
		out = append(out, "# подзапросы DirectoryIndex к несуществующим файлам — без пароля, как модуль index nginx",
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
		if term, x := locTerminal(l); term != "" {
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
		c.note(line, "auth_basic без auth_basic_user_file не переводится")
		return
	}
	c.authAny = true
	c.inIf(at, l, "AuthType Basic", "AuthType Basic", "AuthName "+aq(realm), "AuthUserFile "+aq(file), "Require valid-user")
	c.note(line, "AuthUserFile %s — путь с прежнего сервера: перенесите файл паролей и поправьте путь (формат htpasswd общий)", file)
	if c.hasRewrite {
		c.noteOnce(line, "auth-before-rewrite", "защита паролем location: Apache проверяет пароль для исходного адреса до правил rewrite, nginx — для адреса после rewrite; проверьте правила, которые переводят адреса в защищённый каталог или из него")
	}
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
		return "", "location не простой префикс"
	}
	if l.arg == "/" || !strings.HasPrefix(l.arg, "/") || !strings.HasSuffix(l.arg, "/") {
		return "", "путь location не каталог вида /каталог/"
	}
	if strings.ContainsAny(l.arg, "*?[]{}\\\"' ") || strings.Contains(l.arg, "/../") || strings.Contains(l.arg, "/./") || strings.Contains(l.arg, "//") {
		return "", "в пути location особые символы"
	}
	for _, q := range c.locs {
		if q.name == l.name {
			continue
		}
		if q.mod == "=" && strings.HasPrefix(q.arg, l.arg) {
			return "", "внутри есть точный location " + q.arg + " — у nginx он не наследует директивы каталога"
		}
		if (q.mod == "" || q.mod == "^~") && len(q.arg) > len(l.arg) && strings.HasPrefix(q.arg, l.arg) {
			return "", "внутри есть location " + q.arg + " — у nginx он не наследует директивы каталога"
		}
	}
	if l.mod == "" {
		for _, q := range c.locs {
			if q.mod == "~" || q.mod == "~*" {
				return "", "регулярный location " + q.arg + " может перехватить адреса каталога (у nginx директивы каталога тогда не действуют)"
			}
		}
		if len(c.o.BuiltinRegex) > 0 {
			return "", "регулярный location сервера " + c.o.BuiltinRegex[0] + " может перехватить адреса каталога (например, .php — у nginx директивы каталога тогда не действуют)"
		}
	}
	return strings.TrimPrefix(l.arg, "/"), ""
}
