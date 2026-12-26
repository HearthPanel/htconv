// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Restrictions of nginx on the way to .htaccess. The rule of the whole file: what cannot be written exactly stays
// closed, and a note names it; an unsupported exception never takes the denial away with it.

// locAcc — the access phase of the location being translated: `break` ends the rewrite phase of nginx only, while [END]
// ends all the rules of Apache, so the denials go before it (endAccess).
type locAcc struct {
	list    []NDirective // allow / deny: the location's own, else the server's
	limits  []NDirective // limit_except
	scripts bool         // nginx never ran PHP here: scripts are closed
}

// addrConds — RewriteCond lines "the visitor is none of these addresses". An address that cannot be written loses its
// access, with a note: the denial stays.
func (c *acv) addrConds(list []string, line int) []acond {
	var out []acond
	re, rest := ipPatternOf(list)
	if re != "" {
		out = append(out, acond{test: "%{REMOTE_ADDR}", pat: "!" + re})
	}
	for _, a := range rest {
		if n, ok := addrNet(a); ok {
			out = append(out, acond{test: "expr", pat: "! -R '" + n + "'"})
		} else {
			c.note(line, "allow %s: the address is not converted — it has no access now", a)
		}
	}
	return out
}

// addrNet — an address or a network Apache's -R takes (IPv6 networks: the others are regexes, ipPatternOf).
func addrNet(a string) (string, bool) {
	if p, err := netip.ParsePrefix(a); err == nil {
		return p.Masked().String(), true
	}
	if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" {
		return ip.String(), true
	}
	return "", false
}

// access — allow / deny in order, the first match decides (as in nginx). pat is the RewriteRule pattern ("^" for any).
func (c *acv) access(list []NDirective, gate []acond, pat string) {
	var allowed []string
	for i, x := range list {
		if len(x.Args) != 1 {
			c.note(x.Line, "%s: exactly one address is required", x.Name)
			continue
		}
		a := x.Args[0]
		if a == "all" {
			if x.Name == "deny" {
				c.emit(x.Line, append(slices.Clone(gate), c.addrConds(allowed, x.Line)...), pat, "-", []string{"F"})
				if i != len(list)-1 {
					c.note(list[i+1].Line, "allow / deny after deny all have no effect")
				}
			}
			return
		}
		if x.Name == "allow" {
			allowed = append(allowed, a)
			continue
		}
		// deny for an address: deny it (unless allowed earlier).
		conds := slices.Clone(gate)
		if re, ok := ipPattern([]string{a}); ok {
			conds = append(conds, acond{test: "%{REMOTE_ADDR}", pat: re})
		} else if n, ok := addrNet(a); ok {
			conds = append(conds, acond{test: "expr", pat: "-R '" + n + "'"})
		} else {
			c.note(x.Line, "deny %s: the address is not converted — it is not denied now", a)
			continue
		}
		c.emit(x.Line, append(conds, c.addrConds(allowed, x.Line)...), pat, "-", []string{"F"})
	}
}

// limitExcept — limit_except methods { allow …; deny all; }: other methods get 403 (in nginx, in the access phase).
func (c *acv) limitExcept(x NDirective, gate []acond, pat string) {
	var list []string
	for _, m := range x.Args {
		if m = strings.ToUpper(m); !slices.Contains(list, m) {
			list = append(list, m)
		}
	}
	if slices.Contains(list, "GET") && !slices.Contains(list, "HEAD") {
		list = append(list, "HEAD") // in nginx, GET also allows HEAD
	}
	conds := append(slices.Clone(gate), acond{test: "%{REQUEST_METHOD}", pat: "!^(?:" + strings.Join(list, "|") + ")$"})
	for _, b := range x.Block {
		if b.Name != "allow" && b.Name != "deny" {
			c.note(b.Line, "limit_except: %s is not converted — the other methods are closed (403)", b.Name)
			c.emit(x.Line, conds, pat, "-", []string{"F"})
			return
		}
	}
	c.access(x.Block, conds, pat)
}

// locAccess — the access phase of the current location (c.acc).
func (c *acv) locAccess(gate []acond, pat string) {
	if len(c.acc.list) > 0 {
		c.access(c.acc.list, gate, pat)
	}
	for _, x := range c.acc.limits {
		c.limitExcept(x, gate, pat)
	}
	if c.acc.scripts {
		if pat == "^" {
			c.emit(0, gate, scriptPattern, "-", []string{"NC", "F"})
		} else {
			c.emit(0, append(slices.Clone(gate), acond{test: "%{REQUEST_URI}", pat: scriptPattern, flags: []string{"NC"}}), pat, "-", []string{"F"})
		}
	}
}

// endAccess writes the denials of the location before a rule with [END] that has the same conditions and pattern. The
// notes come from the main copy.
func (c *acv) endAccess(conds []acond, pat string) {
	n := len(c.notes)
	c.locAccess(conds, pat)
	c.notes = c.notes[:n]
}

const scriptPattern = `\.(?:php\d?|phtml|phar)(?:/|$)`

var (
	scriptExtRe = regexp.MustCompile(`(?i)ph[pt(\[]|phar|cgi`)
	wideTailRe  = regexp.MustCompile(`(?:\.|\]|\\S|\\w)[*+]\)?\$$`)
)

// noPHP reports a location whose files nginx sent as they are, scripts too: it wins over the PHP location (^~, an exact
// one or a regex before it) and has no handler. Apache chooses the PHP handler by the extension, whatever the location.
func noPHP(l nloc, phpBefore bool) bool {
	switch l.mod {
	case "^~":
	case "=":
		if !scriptExtRe.MatchString(l.arg) {
			return false
		}
	case "~", "~*":
		if phpBefore || strings.HasSuffix(l.arg, "$") && !strings.HasSuffix(l.arg, `\$`) && !scriptExtRe.MatchString(l.arg) && !wideTailRe.MatchString(l.arg) {
			return false
		}
	default:
		return false
	}
	if term, _ := locTerminal(&l); term != "" {
		return false
	}
	return !hasPass(l.body)
}

// scriptPath — an address with a path after the script.
const scriptPath = `\.(?:php\d?|phtml|phar)/`

// forFiles marks the locations for files (nloc.files) when something else of the site is restricted. nginx looks for the
// file /x.php/a.css there and answers 404; Apache runs /x.php, so the restrictions of /x.php must stay. phpAt is the PHP
// location (-1: none), server — the server itself has a password or a list of addresses.
func (c *acv) forFiles(locs []nloc, phpAt int, server bool) {
	if !server && !slices.ContainsFunc(locs, func(l nloc) bool {
		return closesAny(l.body) && (l.mod == "" || l.mod != "=" && l.mod != "^~" && scriptExtRe.MatchString(l.arg))
	}) {
		return
	}
	for i := range locs {
		l := &locs[i]
		if l.php || hasPass(l.body) || noPHP(*l, phpAt >= 0 && phpAt < i) || slices.ContainsFunc(l.body, func(x NDirective) bool {
			return x.Name != "if" && x.Name != "allow" && closesAny([]NDirective{x})
		}) {
			continue
		}
		switch l.mod {
		case "~", "~*":
			l.files = true
		case "": // the script itself belongs to the PHP location, not to this one
			l.files = (phpAt >= 0 || len(c.o.BuiltinRegex) > 0) && slices.ContainsFunc(l.body, func(x NDirective) bool {
				return x.Name == "allow" || x.Name == "auth_basic"
			})
		}
	}
}

// notScript — the RewriteCond lines of nloc.files.
func (l nloc) notScript() []acond {
	if !l.files {
		return nil
	}
	return []acond{{test: "%{REQUEST_URI}", pat: "!" + scriptPath, flags: []string{"NC"}}}
}

// hasPass — some handler (fastcgi_pass, proxy_pass, …) answers in the block or in a nested one.
func hasPass(ds []NDirective) bool {
	return slices.ContainsFunc(ds, func(x NDirective) bool { return strings.HasSuffix(x.Name, "_pass") || hasPass(x.Block) })
}

// closesAny — the directives close something: an address, a method, a password, an error answer.
func closesAny(ds []NDirective) bool {
	return slices.ContainsFunc(ds, func(x NDirective) bool {
		switch x.Name {
		case "allow", "deny", "limit_except", "internal":
			return true
		case "auth_basic":
			return len(x.Args) == 1 && x.Args[0] != "off"
		case "return":
			return denies(x)
		case "if":
			return closesAny(x.Block)
		}
		return false
	})
}

// denies — return with an error status.
func denies(x NDirective) bool {
	if x.Name != "return" || len(x.Args) == 0 {
		return false
	}
	code, err := strconv.Atoi(x.Args[0])
	return err == nil && code >= 400
}

// scriptEnd — a regex for the end of a script's address that also takes a path after the script: Apache runs
// /x.php for /x.php/a, and nginx does not send that address to PHP.
func scriptEnd(re string) string {
	if !scriptExtRe.MatchString(re) || strings.Contains(re, "/|$)") {
		return re
	}
	return replaceDollars(re, "(?:/|$)")
}

// re — the location's path as a regex.
func (l nloc) re() string {
	switch l.mod {
	case "=":
		re := "^" + regexp.QuoteMeta(l.arg) + "$"
		if l.tail {
			re = scriptEnd(re)
		}
		return re
	case "", "^~":
		return "^" + regexp.QuoteMeta(l.arg)
	}
	if l.tail {
		return scriptEnd(l.arg)
	}
	return l.arg
}

// hostPattern — a regex on nginx $host for %{HTTP_HOST}: $host is in lower case and has neither the port nor the final
// dot, Apache's variable is the header as the visitor sent it.
func hostPattern(re string) string { return replaceDollars(re, `\.?(?::\d+)?$`) }

// rePat — a regex as a pattern of mod_rewrite, which reads "=", "<", ">", "!" and "-" at the start as operators.
func rePat(re string) string {
	if re != "" && strings.IndexByte("=<>!-", re[0]) >= 0 {
		return "(?:" + re + ")"
	}
	return re
}

// slashFree — a match of the regex never needs the "/" the address begins with: the first thing it takes is an ordinary
// character. Anything not understood is false.
func slashFree(re string) bool {
	re = strings.TrimPrefix(re, "(?i)")
	for strings.HasPrefix(re, ".*") && !strings.HasPrefix(re, ".*?") && !strings.HasPrefix(re, ".*+") {
		re = re[2:]
	}
	if re == "" || re == "$" {
		return true
	}
	n := 1
	switch ch := re[0]; {
	case ch == '\\' && len(re) > 1 && strings.IndexByte(".-_~+()[]{}$^|?*dw", re[1]) >= 0:
		n = 2
	case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '_', ch == '-', ch == '~', ch == '%':
	case ch == '[':
		end := classEnd(re, 0)
		if end >= len(re) || !plainClassRe.MatchString(re[1:end]) {
			return false
		}
		n = end + 1
	case ch == '(':
		end := groupEnd(re)
		if end < 0 {
			return false
		}
		in := re[1:end]
		if strings.HasPrefix(in, "?") {
			var ok bool
			if in, ok = strings.CutPrefix(in, "?:"); !ok {
				return false
			}
		}
		for _, a := range topAlts(in) {
			if a == "" || a == ".*" || !slashFree(a) {
				return false
			}
		}
		n = end + 1
	default:
		return false
	}
	return n >= len(re) || strings.IndexByte("?*{", re[n]) < 0
}

var plainClassRe = regexp.MustCompile(`^(?:a-z|A-Z|0-9|\\[dw.-]|[A-Za-z0-9_.])+-?$`)

// groupEnd — the index of the ")" that closes the group at the start of the regex, -1 if there is none.
func groupEnd(re string) int {
	depth := 0
	for i := 0; i < len(re); i++ {
		switch re[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(re, i)
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// htIfExpr — the condition of the last block: the <If> sections above set Require anew, also for .htaccess and
// .htpasswd, which the server's own <Files ".ht*"> closes. ToNginx skips the block: it always writes this denial.
const htIfExpr = `%{REQUEST_URI} =~ m#/\.ht#`
