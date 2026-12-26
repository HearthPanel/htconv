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

// An internal rewrite in Apache is a new pass: access and the password are checked for the new address too. In nginx a
// server-level «rewrite … last» ends the server's lines, so where the target may be closed the rewrite goes without last,
// the checks are repeated for the new address and only then the lines end (recheckMark, recheckRewrites).

// recheckMark is the line after a «rewrite … last» whose target may be closed.
const recheckMark = "#hp-recheck"

// hdrMark is the line after a «rewrite … last» whose target is known only when it runs: headers and cache expiry are computed
// again after it (headerBlock).
const hdrMark = "#hp-headers"

// maxHdrCopies is how much text the copies of headerBlock may take: beyond it the headers of the first address are dropped.
const maxHdrCopies = 32 << 10

// xfComment is the comment of earlySets before the cache expiry.
const xfComment = "# cache expiry by the original path — for break (the same file)\n"

// headerBlock is the copy of the header lines (earlySets) for the address after an internal rewrite; xf — with a cache expiry.
func headerBlock(early string, xf bool) string {
	i := strings.IndexByte(early, '\n')
	if i < 0 {
		return ""
	}
	blk := "# headers by the new address (Apache evaluates them again after the rewrite)\n" + strings.ReplaceAll(early[i+1:], "set $hp_exp off;\n", "")
	blk = strings.ReplaceAll(blk, xfComment, "")
	if xf {
		blk += "if ($hp_rk = 1) { set $hp_exp $hp_xfp; }\n"
	}
	return blk
}

// What the target of a rewrite keeps from the requested address: rules on that part were already checked.
const (
	keepName = 1 << iota // the file name
	keepDir              // the directory
	keepSafe             // the name is not a .ht one, or it is the name requested
)

// mayBeClosed reports whether the target of an internal rewrite of directory d (with $N and variables) may fall under an
// access rule or a password that the requested address does not.
func (g *gen) mayBeClosed(d *Dir, tgt string, keep int) bool {
	p, _, _ := strings.Cut(tgt, "?")
	pre, name, fixed := p, "", true
	if i := strings.IndexByte(p, '$'); i >= 0 {
		pre, fixed = p[:i], false
		if tail := p[strings.LastIndexByte(p, '$'):]; strings.Contains(tail, "/") {
			name = path.Base(tail)
		}
	}
	within := func(dir string) bool {
		return strings.HasPrefix(pre+"/", dir) || !fixed && strings.HasPrefix(dir, pre)
	}
	files := func(x *Dir, pat string, re bool) bool {
		if !within(x.Path) {
			return false
		}
		if !fixed && x.Path != "" {
			// api.php/$1: the script runs, whatever follows it
			for _, s := range strings.Split(pre, "/") {
				if scriptExt(path.Ext(s)) {
					r := pat
					if !re {
						r = "^" + globRegex(pat) + "$"
					}
					if rx, err := rxCompile(r); err != nil || rx.MatchString(s) {
						return true
					}
				}
			}
		}
		if keep&keepName != 0 && strings.HasPrefix(d.Path, x.Path) {
			return false
		}
		if !fixed && name == "" {
			return true
		}
		if !re {
			pat = "^" + globRegex(pat) + "$"
		}
		rx, err := rxCompile(pat)
		if err != nil {
			return true
		}
		if !fixed {
			return rx.MatchString(name)
		}
		return slices.ContainsFunc(strings.Split(p, "/"), rx.MatchString)
	}
	if base := p[strings.LastIndexByte(p, '/')+1:]; keep&(keepName|keepSafe) == 0 && len(g.dirs) > 0 &&
		(strings.HasPrefix(base, "$") && !strings.HasPrefix(strings.TrimLeft(base, "$"), "d/") || strings.HasPrefix(base, ".ht") || strings.HasPrefix(base, ".$") || strings.HasPrefix(base, ".h$")) {
		return true // the denial of .ht* files
	}
	onURI := func(cs []IfCond) bool {
		return slices.ContainsFunc(cs, func(c IfCond) bool { return strings.EqualFold(c.Var, "REQUEST_URI") })
	}
	cond := func(cs []IfCond) bool {
		for _, c := range cs {
			if !strings.EqualFold(c.Var, "REQUEST_URI") {
				continue
			}
			if !fixed {
				if !c.Neg && strings.HasPrefix(c.Re, "^/") && !topAlt(c.Re) && !prefixMayMatch(c.Re, c.NC, pre) {
					return false
				}
			} else {
				if m, ok := uriCondStatic(reCond("$uri", c.Re, c.Neg, c.NC), p); ok && !m {
					return false
				}
			}
		}
		return true
	}
	other := func(x *Dir) bool { // the rules of a directory the request may have been outside of
		return x.Path != "/" && keep&keepDir == 0 && within(x.Path) && !strings.HasPrefix(d.Path, x.Path)
	}
	for _, x := range g.dirs {
		g.spend(1 + len(x.Access))
		for _, a := range x.Access {
			switch {
			case a.Grant || !cond(a.If):
			case a.Files != "":
				if files(x, a.Files, a.Regex) {
					return true
				}
			case onURI(a.If):
				if within(x.Path) && !(a.Scripts && !fixed && name != "" && !scriptExt(path.Ext(name))) {
					return true
				}
			case x.Path == "/" && len(a.If) == 0 && keep&keepDir == 0 && len(g.dirScope(x, a.Old)) > 0:
				return true // the requested address may have been an exception from the denial of the whole site
			case other(x):
				return true
			}
		}
		if len(x.Limits) > 0 && other(x) {
			return true
		}
	}
	if g.o.PanelAuth || len(g.authTab) == 0 {
		return false
	}
	if fixed { // authAtTarget puts the protection of a known address before the rewrite
		_, ok := authFor(g.authTab, p)
		return !ok
	}
	for _, x := range g.dirs {
		if x.Auth.Valid > 0 && other(x) {
			return true
		}
		for _, a := range x.IfAuths {
			if a.Valid > a.Off && (a.Files != "" && files(x, a.Files, a.Regex) || a.Files == "" && onURI(a.If) && within(x.Path)) {
				return true
			}
		}
	}
	return false
}

// recheck marks the line just written, which ends with «rewrite … last», when its target may be closed.
// pass is the block of the second pass over the rules, if there is one.
func (g *gen) recheck(d *Dir, tgt string, keep int, pass string) {
	if g.mayBeClosed(d, tgt, keep) || pass != "" && g.authed(tgt) {
		g.line("%s", recheckMark)
	}
	if pass != "" {
		g.line("%s %d", passMark, len(g.passes))
		g.passes = append(g.passes, pass)
	}
}

// keeps returns what the target of a rule keeps of the requested address: the name, if both end with the same whole group.
func keeps(r Rule) int {
	p, _ := splitSubst(r.Subst)
	safe := 0
	if nameSafe(r, p[strings.LastIndexByte(p, '/')+1:]) {
		safe = keepSafe
	}
	return safe | keepsName(r, p)
}

// nameSafe reports that the last segment of a target cannot be a .ht* name of an existing file: it has an extension after its
// variables, or they hold no dots.
func nameSafe(r Rule, base string) bool {
	i := strings.LastIndexAny(base, "$%")
	if i < 0 || strings.EqualFold(base, "%{REQUEST_URI}") || base == "$0" {
		return true
	}
	if i > 0 && !strings.ContainsAny(base[:1], "$%.") {
		return true
	}
	end := i + 2
	if i+1 < len(base) && base[i+1] == '{' {
		end = i + strings.IndexByte(base[i:]+"}", '}') + 1
	}
	if end < len(base) {
		return true
	}
	if i > 0 || len(base) != 2 {
		return false
	}
	n := int(base[1] - '0')
	if base[0] == '$' {
		return !r.Negate && noDots(r.Pattern, n)
	}
	for _, c := range r.Conds {
		if !c.Negate && condKind(c.Pattern) == kRegex && !noDots(c.Pattern, n) {
			return false
		}
	}
	return true
}

func keepsName(r Rule, p string) int {
	groups := wholeGroups(r.Pattern)
	if n := len(p) - 2; n >= 0 && !r.Negate && p[n] == '$' && (n == 0 || p[n-1] == '/') && strings.HasSuffix(strings.TrimSuffix(r.Pattern, "$"), ")") {
		if i := int(p[n+1] - '0'); i > 0 && i == strings.Count(r.Pattern, "(") && groups[i] {
			return keepName
		}
	}
	return 0
}

var recheckRe = regexp.MustCompile(`(?m)^(?:if \((.*)\) \{ (.*))?rewrite ("(?:[^"\\]|\\.)*"|\^) ("(?:[^"\\]|\\.)*"|\$\w+) last;(?: \})?\n(?:(` + hdrMark + `)\n)?(` + recheckMark + `\n)?(?:` + passMark + ` (\d+)\n)?`)

// onceRe are the lines of the access block that stand in a server once: directives of other phases and the initial state.
var onceRe = regexp.MustCompile(`(?m)^(?:set \$hp_auth off;|set \$hp_authf "(?:[^"\\]|\\.)*";|(?:auth_basic|auth_basic_user_file|allow|deny) .*;)\n`)

// recheckBlock is the access and password block of the output for the address after an internal rewrite. A password the
// requested address asked for stays.
func recheckBlock(acc string) string {
	blk := onceRe.ReplaceAllString(acc, "")
	if strings.Contains(acc, "$hp_auth ") {
		blk = "set $hp_autho $hp_auth;\nset $hp_authof $hp_authf;\n" + blk +
			"if ($hp_auth = off) { set $hp_authf $hp_authof; set $hp_auth $hp_autho; }\n"
	}
	return "# access by the new address\n" + blk
}

// recheckRewrites replaces the marked rewrites; blk is recheckBlock.
func recheckRewrites(text, blk, hdr string, passes []string) string {
	if !strings.Contains(text, hdrMark) && !strings.Contains(text, recheckMark) && !strings.Contains(text, passMark) {
		return text
	}
	text = recheckRe.ReplaceAllStringFunc(text, func(l string) string {
		m := recheckRe.FindStringSubmatch(l)
		if m[5] == "" && m[6] == "" && m[7] == "" {
			return l
		}
		after := ""
		if m[5] != "" {
			after = hdr
		}
		if m[6] != "" {
			after += blk
		}
		if n, err := strconv.Atoi(m[7]); err == nil && n < len(passes) {
			after += passes[n]
		}
		if m[1] != "" {
			l = fmt.Sprintf("set $hp_rk 0;\nif (%s) { %sset $hp_rk 1; rewrite %s %s; }\n", m[1], m[2], m[3], m[4])
		} else {
			pat := m[3]
			if pat == "^" {
				pat = `"^"`
			}
			l = fmt.Sprintf("set $hp_rk 0;\nif ($uri ~ %s) { set $hp_rk 1; }\nrewrite %s %s;\n", pat, m[3], m[4])
		}
		return l + after + "if ($hp_rk = 1) { break; }\n"
	})
	return strings.ReplaceAll(text, recheckMark+"\n", "")
}

// dotDotGuard refuses a request for which an internal target gets a «..» segment from its variables: Apache resolves
// such a path, nginx takes it as is, and a location that serves files would lead out of its folder.
func dotDotGuard(id int, tgt string) []string {
	p, _, _ := strings.Cut(tgt, "?")
	if !strings.Contains(p, "$") {
		return nil
	}
	v := fmt.Sprintf("hp_dd%d", id)
	return []string{
		fmt.Sprintf(`set $%s %s;`, v, q(fmt.Sprintf("${hp_r%d}", id)+p)),
		fmt.Sprintf(`if ($%s ~ %s) { return 400; }`, v, q(`^1/(?:.*/)?\.\.(?:/|$)`)),
	}
}

var wholeSegRe = regexp.MustCompile(`^(?:\.[*+]\??|\[\^/\][*+]|\[(?:\\.|[\w-])+\][*+]|\\[wd][*+])$`)

// plainTarget reports that the path of an internal target cannot get a «..» segment: its $N are whole path segments of the
// requested address (nginx has already resolved its dots), and there are no other variables but the address itself.
func plainTarget(r Rule) bool {
	p, _ := splitSubst(r.Subst)
	whole := wholeGroups(r.Pattern)
	for i := 0; i+1 < len(p); i++ {
		if p[i] != '$' && p[i] != '%' {
			continue
		}
		end, before, dotless := i+2, false, false // before: the group ends before «.», so «.» must follow it here too
		switch {
		case p[i] == '$' && p[i+1] >= '1' && p[i+1] <= '9':
			full, ok := whole[int(p[i+1]-'0')]
			dotless = noDots(r.Pattern, int(p[i+1]-'0'))
			if !ok && !dotless || r.Negate {
				return false
			}
			before = !full && !dotless
		case strings.HasPrefix(strings.ToUpper(p[i:]), "%{REQUEST_URI}"):
			end = i + len("%{REQUEST_URI}")
		case p[i] == '$' && p[i+1] == '0' && !r.Negate && strings.HasPrefix(r.Pattern, "^") && strings.HasSuffix(r.Pattern, "$") && !topAlt(r.Pattern):
			// the whole path
		case p[i] == '%' && p[i+1] >= '1' && p[i+1] <= '9':
			for _, c := range r.Conds {
				if c.Negate || condKind(c.Pattern) != kRegex {
					continue
				}
				// nginx answers 400 to a Host with «..» or «/»
				if t := strings.ToUpper(c.Test); t != "%{HTTP_HOST}" && t != "%{HTTP:HOST}" && !noDots(c.Pattern, int(p[i+1]-'0')) {
					return false
				}
			}
			dotless = true
		case p[i] == '$' || p[i+1] == '{' || p[i+1] >= '0' && p[i+1] <= '9':
			return false
		default:
			continue
		}
		dot := end+1 < len(p) && p[end] == '.' && alnum(p[end+1])
		if dotless {
			if i > 0 && p[i-1] == '.' || end < len(p) && p[end] == '.' && !dot {
				return false
			}
			i = end - 1
			continue
		}
		if i > 0 && p[i-1] != '/' || end < len(p) && p[end] != '/' && !dot || before && !dot {
			return false
		}
		i = end - 1
	}
	return true
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// wholeGroups returns the groups of a pattern that hold whole path segments: ^(.*)$, ^a/([^/]+)/(.*)$. The value is false for
// a group before «.»: ^(.*)\.html$.
func wholeGroups(p string) map[int]bool {
	out := map[int]bool{}
	n := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(p, i)
		case '(':
			if i+1 < len(p) && p[i+1] == '?' {
				continue
			}
			n++
			end := i + strings.IndexByte(p[i:], ')')
			if end < i || i == 0 || i == 1 && p[0] != '^' || i > 1 && p[i-1] != '/' || !wholeSegRe.MatchString(p[i+1:end]) {
				continue
			}
			switch rest := p[end+1:]; {
			case rest == "" && !strings.HasSuffix(p[i+1:end], "?"), rest == "$", rest == "/?$", strings.HasPrefix(rest, "/") && rest != "/?":
				out[n] = true
			case len(rest) > 2 && rest[:2] == `\.` && alnum(rest[2]):
				out[n] = false
			}
		}
	}
	return out
}

// noDots reports that group n of a pattern cannot match a dot: ([a-z]+), (\d{4}), (a|b).
func noDots(p string, n int) bool {
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(p, i)
		case '(':
			if i+1 < len(p) && p[i+1] == '?' {
				continue
			}
			if n--; n == 0 {
				return dotlessRe.MatchString(p[i:])
			}
		}
	}
	return false
}

// dotlessRe is a group of plain characters, \d, \w and classes of them.
var dotlessRe = regexp.MustCompile(`^\((?:[A-Za-z0-9_/|,+*?{}-]|\\[dw/-]|\[(?:[A-Za-z0-9_/,+-]|\\[dw/-])+\])*\)`)

// Values of redirects and response headers that nginx writes as they are, and the variables with the decoded address in them.
var (
	outValueRe = regexp.MustCompile(`(?m)(?:return 30\d |set \$hp_(?:mh|eh|h)\d+ |add_header [\w-]+ )("(?:[^"\\]|\\.)*"|\$\w+)|rewrite (?:"(?:[^"\\]|\\.)*"|\^) ("(?:[^"\\]|\\.)*") (?:permanent|redirect);`)
	decodedRe  = regexp.MustCompile(`\$\{?(?:uri|document_uri|request_filename|hp_r\d+_\w+|hp_e_\w+|hp_p\d+)\b`)
	returnNRe  = regexp.MustCompile(`return 30\d "(?:[^"\\]|\\.)*\$[0-9]`)
)

// ctlGuard refuses an address with control characters when a part of it goes to a redirect or a header: nginx writes a
// decoded line break there as is, and the rest of the address would become a header. Where only a dot of a denial needs the
// check, it refuses the line break alone: a dot in nginx matches the other control characters, and Apache serves them.
func ctlGuard(text string, maps []string) string {
	need := returnNRe.MatchString(text)
	for _, m := range maps {
		_, values, _ := strings.Cut(m, "{\n")
		need = need || decodedRe.MatchString(values)
	}
	for _, m := range outValueRe.FindAllStringSubmatch(text, -1) {
		need = need || decodedRe.MatchString(m[1]+m[2])
	}
	why, line := "# parts of the address go to a redirect or a header: a line break in it must not get there\n", ctlLine
	if !need {
		if !closesRe.MatchString(strings.Replace(text, htFiles, "", 1)) || !dotURI(text) {
			return text
		}
		why, line = "# in Apache a dot in the rules matches any character, in nginx any but a line break\n", lineBreakLine
	}
	return why + line + "\n" + text
}

var (
	closesRe = regexp.MustCompile(`return 4\d\d;|deny |auth_basic `)
	uriTest  = regexp.MustCompile(`\$uri !?~\*? "((?:[^"\\]|\\.)*)"`)
	noDotRe  = regexp.MustCompile(`\\\\.|\[[^\]]*\]`)
)

// dotURI reports a test of the address with a dot for any character.
func dotURI(text string) bool {
	return slices.ContainsFunc(uriTest.FindAllStringSubmatch(text, -1), func(m []string) bool {
		return strings.Contains(noDotRe.ReplaceAllString(m[1], ""), ".")
	})
}

// htFiles is the denial of .ht* files at the start of the output.
const htFiles = `if ($uri ~ "/\\.ht[^/]*$") { return 403; }`

// ctlLine and lineBreakLine are the checks of ctlGuard.
var (
	ctlLine       = "if ($uri ~ " + q(ctlChars) + ") { return 400; }"
	lineBreakLine = "if ($uri ~ " + q(lineBreak) + ") { return 400; }"
)

const (
	ctlChars  = `[\x00-\x08\x0a-\x1f\x7f]`
	lineBreak = `\x0a`
)

var ddRe = regexp.MustCompile(`^hp_dd\d+$`)

// dropOwnChecks removes from the converter's own nginx text what Apache does by itself: the check for control characters
// (ctlGuard), the check for «..» (dotDotGuard) and the password for the address after a rewrite (recheckBlock).
func dropOwnChecks(ds []NDirective) []NDirective {
	var out []NDirective
	again := false // inside a repeated check
	for _, x := range ds {
		a := ifArgs(x)
		n, _, ok := setVar(x)
		switch {
		case ok && n == "hp_rk":
			again = true
		case x.Name == "if" && slices.Equal(a, []string{"$hp_rk", "=", "1"}):
			again = false
		case x.Name == "if" && (slices.Equal(a, []string{"$uri", "~", ctlChars}) || slices.Equal(a, []string{"$uri", "~", lineBreak}) || len(a) == 3 && ddRe.MatchString(strings.TrimPrefix(a[0], "$"))),
			ok && ddRe.MatchString(n),
			again && strings.HasPrefix(n, "hp_auth"),
			again && x.Name == "if" && slices.ContainsFunc(x.Block, func(y NDirective) bool {
				n, _, ok := setVar(y)
				return ok && strings.HasPrefix(n, "hp_auth")
			}):
			continue
		}
		out = append(out, x)
	}
	return out
}

// dropAuthSets removes the password authAtTarget sets before a rewrite: ownAuth has turned the protection into Apache's,
// which is checked again for the new address.
func dropAuthSets(ds []NDirective) []NDirective {
	if slices.ContainsFunc(ds, func(x NDirective) bool { return x.Name == "auth_basic" && slices.Equal(x.Args, []string{"$hp_auth"}) }) {
		return ds
	}
	own := func(x NDirective) bool {
		n, _, ok := setVar(x)
		return ok && (n == "hp_auth" || n == "hp_authf" || n == "hp_at")
	}
	var out []NDirective
	for _, x := range ds {
		if own(x) {
			continue
		}
		if x.Name == "if" && slices.ContainsFunc(x.Block, own) {
			if x.Block = slices.DeleteFunc(slices.Clone(x.Block), own); len(x.Block) == 0 {
				continue
			}
		}
		out = append(out, x)
	}
	return out
}

// foldRechecks gives the rewrite its last back where nothing is left of the repeated access check: ownAccess turned the
// denials into <If>, and Apache evaluates it again after an internal rewrite.
func foldRechecks(ds []NDirective) []NDirective {
	var out []NDirective
	for i := 0; i < len(ds); i++ {
		n, v, ok := setVar(ds[i])
		end := -1
		if ok && n == "hp_rk" && v == "0" {
			end = slices.IndexFunc(ds[i:], func(y NDirective) bool {
				return y.Name == "if" && slices.Equal(ifArgs(y), []string{"$hp_rk", "=", "1"})
			})
		}
		if end < 0 {
			out = append(out, ds[i])
			continue
		}
		var rw *NDirective
		left := false
		for _, y := range ds[i+1 : i+end] {
			body := slices.DeleteFunc(slices.Clone(y.Block), func(z NDirective) bool {
				n, _, ok := setVar(z)
				return ok && n == "hp_rk"
			})
			switch {
			case y.Name == "rewrite" && len(y.Args) == 2 && rw == nil:
				y.Args = append(slices.Clone(y.Args), "last")
				rw = &y
			case y.Name == "if" && len(body) == 0:
			case y.Name == "if" && len(body) < len(y.Block) && rw == nil && body[len(body)-1].Name == "rewrite" && len(body[len(body)-1].Args) == 2:
				z := &body[len(body)-1]
				z.Args = append(slices.Clone(z.Args), "last")
				y.Block = body
				rw = &y
			case y.Name == "if" && slices.Equal(ifArgs(y), []string{"$uri", "~", hpHtDeny}):
			default:
				left = true
			}
		}
		if left || rw == nil {
			out = append(out, ds[i])
			continue
		}
		out = append(out, *rw)
		i += end
	}
	return out
}
