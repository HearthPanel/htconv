// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"strings"
)

// diffNotes adds notes about Apache vs nginx differences that the translation doesn't remove but can detect from the
// directory rules. This way everything that behaves differently ends up in the report, not only in the documentation.
func (g *gen) diffNotes(d *Dir, rules []Rule, plans []*passPlan) {
	for i, r := range rules {
		if r.F.Chain && r.Subst != "-" && r.F.R == 0 && i+1 < len(rules) && !r.F.DPI {
			file := r.File
			if file == "" {
				file = d.File
			}
			g.note(file, r.Line, "a [C] chain with a substitution: if the address goes on past a file or a non-existent "+
				"directory (PATH_INFO), Apache appends this rest to the result before the next rule, nginx does "+
				"not; add [DPI]")
		}
	}
	for i, r := range rules {
		if !internalLast(r) {
			continue
		}
		t := r.Subst
		path, query := t, ""
		if k := strings.IndexByte(t, '?'); k >= 0 {
			path, query = t[:k], t[k+1:]
		}
		literal := !strings.ContainsAny(path, "$%")
		abs := absPath(r.Subst, path, d)
		repeated := len(g.passDenies(d, rules, i)) > 0 // the output repeats the denial for the target: no difference
		if literal && !r.F.End && !g.chainsInto(d, abs) && !repeated && !g.cont[contKey{r.File, r.Line}] {
			j := g.secondPass(d, rules, i, abs)
			if j >= 0 && plans[i] != nil && isDeny(rules[j]) {
				j = -1 // the output has this denial after the rewrite
			}
			if j == i {
				g.note(r.File, r.Line, "after the internal rewrite to %s Apache applies this same rule again and loops (error "+
					"500 after 10 rounds), nginx serves the target — replace [L] with [END] or exclude %s in the "+
					"conditions", abs, abs)
			} else if j >= 0 {
				g.note(r.File, r.Line, "after an internal rewrite to %s Apache runs the directory rules again and applies "+
					"line %d (%s); nginx does not run the rules a second time — replace [L] with [END] or "+
					"exclude %s in the conditions", abs, rules[j].Line, rules[j].Subst, abs)
			}
		}
		if !literal && !r.F.End && !repeated && plans[i] == nil {
			// target with references: a trial substitution finds an [F]/[G] denial Apache would apply on the second pass
			probe := absPath(r.Subst, refProbe.ReplaceAllString(path, "x"), d)
			if j := denyOnPass(d, rules, i, probe); j >= 0 {
				file := r.File
				if file == "" {
					file = d.File
				}
				g.note(file, r.Line, "after an internal rewrite (for example, to %s) Apache runs the directory rules again, "+
					"and the denial on line %d fires; nginx does not run the rules a second time and serves the "+
					"target — replace [L] with [END] and repeat the denial in this rule's conditions", probe, rules[j].Line)
			}
		}
		if ext := staticExt(path); ext != "" && g.expiresAny() {
			// ToNginx drops the note if lastGuards computes the lifetime for this target in advance
			if g.expNote == nil {
				g.expNote = map[int]string{}
			}
			g.expNote[len(g.notes)] = abs
			g.note(r.File, r.Line, "cache expiry of a file after an internal rewrite (*.%s): Apache sets it by the type of "+
				"the served file, nginx does not", ext)
		}
		if query != "" && strings.ContainsAny(query, "$%") && d.DirSlash != 1 && !g.chainsInto(d, abs) && !notDir(r) &&
			!g.dsqNoted[r.File] {
			if g.dsqNoted == nil {
				g.dsqNoted = map[string]bool{}
			}
			g.dsqNoted[r.File] = true
			g.note(r.File, r.Line, "if the URL is a directory without a trailing “/”, Apache returns a 301 with the "+
				"query string from the rule's target, nginx with the original one (here and in the other rules of "+
				"the file)")
		}
	}
}

// secondPass returns the index of the rule Apache applies on the second pass over the rewritten URL abs, or -1;
// self means the rule itself: it fires again and Apache loops.
// The target is assumed to exist (it is a site file): rules with "not a file" / "not a directory" don't fire on it.
// Conditions on %{REQUEST_URI} are checked against abs. A "- [L]" rule stops the second pass, just as its absence
// does in nginx, so there is no difference.
func (g *gen) secondPass(d *Dir, rules []Rule, self int, abs string) int {
	for j, r := range rules {
		re, err := rxCompile(absPattern(r.Pattern, d.Path, r.F.NC, false))
		if err != nil || re.MatchString(abs) == r.Negate || envDep(r) || uriCondFalse(r, abs) || passedOnFirst(rules, j, self) {
			continue
		}
		if j == self {
			if hasExistCheck(r) || chained(rules, j) || r.F.Chain {
				continue
			}
			if path, _, _ := strings.Cut(r.Subst, "?"); d.Base == "" && !strings.HasPrefix(path, "/") &&
				!strings.Contains(path, "://") && !refProbe.MatchString(path) {
				// a relative fixed path again: it becomes the same file name, and Apache ignores the rewrite ("initial URL
				// equal rewritten URL"; Drupal: ^core/install\.php → core/install.php?rewrite=ok). An absolute path or
				// RewriteBase makes it a URL, which differs from the file name, so Apache redirects internally and loops.
				return -1
			}
			return j
		}
		if r.Subst == "-" && r.F.R == 0 && !r.F.F && !r.F.G {
			if stopRule(r) && onlyExists(r) {
				return -1 // stops the second pass before the following rules
			}
			continue
		}
		if hasExistCheck(r) || chained(rules, j) {
			continue
		}
		return j
	}
	return -1
}

// passDenies returns checks for the internal rewrite rules[i] that repeat the directory [F]/[G] denials Apache would
// apply to its target on the second pass: nginx runs the server rules once, so after «rewrite … last» the denial
// would not fire (/p2/(.*) → /priv/$1 past «RewriteCond %{REQUEST_URI} ^/priv» + «RewriteRule ^ - [F]»).
// Each check is rule i itself with «- [F]» (or [G]) and conditions that test the denial's pattern and its
// %{REQUEST_URI} conditions against the target with $N substituted. A fixed target gets the denial only if it is
// the first rule of the second pass to fire (secondPass); a target with $N gets every denial that may match, since
// which one applies depends on the address (the rules before the denial are not weighed here).
func (g *gen) passDenies(d *Dir, rules []Rule, i int) []passCheck {
	r := rules[i]
	if !internalLast(r) || r.F.End || chained(rules, i) || envDep(r) || skippedRule(r) {
		return nil
	}
	path, _, _ := strings.Cut(r.Subst, "?")
	// %N would refer to the added conditions; a leading reference may be a full path or need RewriteBase
	if path == "" || path[0] == '$' || strings.Contains(path, "%") || strings.Contains(path, "${") {
		return nil
	}
	abs := absPath(r.Subst, path, d)
	if g.chainsInto(d, abs) {
		return nil
	}
	var deny []int
	if !strings.Contains(path, "$") {
		if j := g.secondPass(d, rules, i, abs); j >= 0 && j != i && (rules[j].F.F || rules[j].F.G) && passDeny(rules, j) {
			deny = append(deny, j)
		}
	} else {
		// the literal start of the target: a denial anchored on another start can't match it (/static/$1 vs ^/priv)
		lit := abs[:strings.IndexByte(abs, '$')]
		for j := range rules {
			if j != i && (rules[j].F.F || rules[j].F.G) && passDeny(rules, j) && denyMayMatch(rules[j], d, lit) {
				deny = append(deny, j)
			}
		}
	}
	var out []passCheck
	for _, j := range deny {
		dr := rules[j]
		s := Rule{File: r.File, Line: r.Line, Pattern: r.Pattern, Negate: r.Negate, Subst: "-",
			F: Flags{NC: r.F.NC, F: dr.F.F, G: dr.F.G}}
		s.Conds = append(s.Conds, r.Conds...)
		if p := absPattern(dr.Pattern, d.Path, dr.F.NC, false); dr.Negate || p != "^/" && p != "^" {
			s.Conds = append(s.Conds, Cond{Line: dr.Line, Test: abs, Pattern: p, Negate: dr.Negate})
		}
		for _, c := range dr.Conds {
			s.Conds = append(s.Conds, Cond{Line: c.Line, Test: abs, Pattern: c.Pattern, Negate: c.Negate, NoCase: c.NoCase})
		}
		out = append(out, passCheck{s, dr.Line})
	}
	return out
}

// passCheck is a repeated denial: the check rule and the line of the denial it repeats.
type passCheck struct {
	rule Rule
	line int
}

// skippedRule reports a rule the translation skips ([P], [H], [N]): nothing to repeat for its target.
func skippedRule(r Rule) bool {
	for _, f := range r.F.Other {
		switch k, _, _ := strings.Cut(strings.ToLower(f), "="); k {
		case "p", "proxy", "h", "handler", "n", "next":
			return true
		}
	}
	return false
}

// denyMayMatch reports that the denial's pattern and conditions may match a URL starting with lit: each of them that
// is anchored with «^» must have a literal start compatible with lit (one a prefix of the other).
func denyMayMatch(r Rule, d *Dir, lit string) bool {
	if !r.Negate && !prefixMayMatch(absPattern(r.Pattern, d.Path, r.F.NC, false), r.F.NC, lit) {
		return false
	}
	for _, c := range r.Conds {
		if !c.Negate && !strings.HasPrefix(c.Pattern, "=") && !prefixMayMatch(c.Pattern, c.NoCase, lit) {
			return false
		}
	}
	return true
}

// prefixMayMatch reports that regexp re may match a string starting with lit; only a literal start after «^» is weighed.
func prefixMayMatch(re string, nocase bool, lit string) bool {
	if !strings.HasPrefix(re, "^") || strings.Contains(re, "|") {
		return true
	}
	a, b := litHead(re[1:]), lit
	if nocase {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// passDeny reports a denial whose second-pass result depends only on the URL: no environment, no chain, conditions
// only on %{REQUEST_URI} (without [OR]).
func passDeny(rules []Rule, j int) bool {
	r := rules[j]
	if envDep(r) || chained(rules, j) || !onlyURIConds(r) {
		return false
	}
	_, err := rxCompile(absPattern(r.Pattern, "/", r.F.NC, false))
	return err == nil
}

// refProbe matches references in the target ($N, %N, %{VAR}) for a trial substitution.
var refProbe = regexp.MustCompile(`\$[0-9]|%[0-9]|%\{[^}]*\}`)

// denyOnPass finds a directory [F]/[G] denial (other than rule self) that fires on URL abs in the second pass.
func denyOnPass(d *Dir, rules []Rule, self int, abs string) int {
	for j, r := range rules {
		if j == self || !(r.F.F || r.F.G) || envDep(r) || chained(rules, j) {
			continue
		}
		re, err := rxCompile(absPattern(r.Pattern, d.Path, r.F.NC, false))
		if err != nil || re.MatchString(abs) == r.Negate || uriCondFalse(r, abs) || !onlyURIConds(r) {
			continue
		}
		return j
	}
	return -1
}

// onlyURIConds reports whether all the rule's conditions are on %{REQUEST_URI} (uriCondFalse checks them).
func onlyURIConds(r Rule) bool {
	for _, c := range r.Conds {
		if !strings.EqualFold(c.Test, "%{REQUEST_URI}") || strings.HasPrefix(c.Pattern, "-") || c.Or {
			return false
		}
	}
	return true
}

// hasExistCheck reports a "not a file" / "not a directory" / "not a symlink" condition: it is false on an existing target.
func hasExistCheck(r Rule) bool {
	for _, c := range r.Conds {
		if c.Negate && (c.Pattern == "-f" || c.Pattern == "-d" || c.Pattern == "-s" || c.Pattern == "-F") {
			return true
		}
	}
	return false
}

// uriCondFalse reports that the rule's conditions are surely false for URL abs (then the rule won't fire on it).
// Conditions are ANDed, a condition with [OR] is ORed with the next one; only conditions on %{REQUEST_URI} are known,
// the rest are unknown, and a group with an unknown member may be true.
func uriCondFalse(r Rule, abs string) bool {
	group := false // the current [OR] group: some member true or unknown
	for _, c := range r.Conds {
		if v, known := uriCond(c, abs); !known || v {
			group = true
		}
		if c.Or {
			continue
		}
		if !group {
			return true
		}
		group = false
	}
	return false
}

// uriCond evaluates a condition on %{REQUEST_URI} for URL abs; known is false for other conditions.
func uriCond(c Cond, abs string) (v, known bool) {
	if !strings.EqualFold(c.Test, "%{REQUEST_URI}") || strings.HasPrefix(c.Pattern, "-") {
		return false, false
	}
	var m bool
	if strings.HasPrefix(c.Pattern, "=") {
		m = c.Pattern[1:] == abs || c.NoCase && strings.EqualFold(c.Pattern[1:], abs)
	} else {
		p := c.Pattern
		if c.NoCase {
			p = "(?i)" + p
		}
		re, err := rxCompile(p)
		if err != nil {
			return false, false
		}
		m = re.MatchString(abs)
	}
	return m != c.Negate, true
}

// requestVars don't change between the passes over .htaccess: they describe the client's request, not the URL.
var requestVars = map[string]bool{"REQUEST_METHOD": true, "HTTP_HOST": true, "HTTPS": true, "HTTP_USER_AGENT": true,
	"HTTP_REFERER": true, "HTTP_COOKIE": true, "HTTP_ACCEPT": true, "HTTP_FORWARDED": true, "HTTP_PROXY_CONNECTION": true,
	"SERVER_PORT": true, "SERVER_NAME": true, "SERVER_PROTOCOL": true, "REMOTE_ADDR": true, "REMOTE_HOST": true,
	"REQUEST_SCHEME": true, "THE_REQUEST": true}

// passedOnFirst reports that rule j (before self) can't fire on the second pass: its pattern matches any path and its
// conditions depend only on the client's request, so it had the same result on the first pass — and had it fired
// there, it would have ended processing before self (Mage-OS: TRACE → 405 before the front controller).
func passedOnFirst(rules []Rule, j, self int) bool {
	r := rules[j]
	if j >= self || r.Negate || len(r.Conds) == 0 || chained(rules, j) || !(r.F.F || r.F.G || r.F.R != 0 || r.F.L) {
		return false
	}
	switch r.Pattern {
	case ".*", "^", "^.*", "^.*$", "^(.*)$", "(.*)", "":
	default:
		return false
	}
	for _, c := range r.Conds {
		t := strings.ToUpper(c.Test)
		v, ok := strings.CutPrefix(t, "%{")
		v, ok2 := strings.CutSuffix(v, "}")
		if !ok || !ok2 || strings.Contains(v, "}") || !(requestVars[v] || strings.HasPrefix(v, "HTTP:")) {
			return false
		}
	}
	return true
}

// onlyExists reports that the rule has only "file / directory / symlink exists" conditions (or none): true on the target.
func onlyExists(r Rule) bool {
	for _, c := range r.Conds {
		if c.Negate || !strings.HasPrefix(c.Pattern, "-") {
			return false
		}
	}
	return true
}

// envDep reports a condition on an environment variable: its value on the second pass is not known in advance (this is
// also how the service output of ToApache works: HP_SRV / HP_LOC), so we don't judge.
func envDep(r Rule) bool {
	for _, c := range r.Conds {
		if strings.Contains(strings.ToUpper(c.Test), "%{ENV:") {
			return true
		}
	}
	return false
}

// chained reports a rule inside a [C] chain (the result depends on its neighbours): we don't judge.
func chained(rules []Rule, j int) bool {
	return rules[j].F.Chain || j > 0 && rules[j-1].F.Chain
}

// staticExt returns the static file extension (not a script) in the target path, or "".
func staticExt(path string) string {
	seg := path[strings.LastIndexByte(path, '/')+1:]
	k := strings.LastIndexByte(seg, '.')
	if k < 0 {
		return ""
	}
	ext := strings.ToLower(seg[k+1:])
	if ext == "" || strings.ContainsAny(ext, "$%{}()") {
		return ""
	}
	switch ext {
	case "php", "phtml", "php5", "php7", "php8", "pl", "py", "cgi", "fcgi":
		return ""
	}
	return ext
}

// expiresAny reports whether mod_expires is enabled in at least one directory.
func (g *gen) expiresAny() bool {
	for _, d := range g.dirs {
		if d.ExpiresOn == 1 {
			return true
		}
	}
	return false
}

// passOn reports an internal rewrite rules[i] ([L], not [END]) whose target a later rule of the directory takes on
// Apache's second pass, while no earlier rule (nor the rule itself) does: «^old/(.*)$ /new/$1 [L]» before
// «^new/(.*)$ /index.php?p=$1 [L]». In nginx a server-level «rewrite … last» does not rerun the server rules, so such a
// rewrite goes without last (as into a subdirectory with its own rules, action.chain): the following rules see the
// new URL, which is Apache's second pass for them. A target with references is probed with «x» for them; its file
// may not exist, so a later rule with «not a file» conditions may fire on it.
func (g *gen) passOn(d *Dir, rules []Rule, i int) bool {
	r := rules[i]
	if !internalLast(r) || r.F.End || chained(rules, i) || envDep(r) || skippedRule(r) {
		return false
	}
	path, _, _ := strings.Cut(r.Subst, "?")
	if path == "" || path[0] == '$' || path[0] == '%' || strings.Contains(path, "${") {
		return false
	}
	literal := !strings.ContainsAny(path, "$%")
	abs := absPath(r.Subst, refProbe.ReplaceAllString(path, "x"), d)
	if g.chainsInto(d, abs) || len(g.passDenies(d, rules, i)) > 0 {
		return false
	}
	for j, x := range rules {
		re, err := rxCompile(absPattern(x.Pattern, d.Path, x.F.NC, false))
		if err != nil {
			return false
		}
		if re.MatchString(abs) == x.Negate || uriCondFalse(x, abs) || passedOnFirst(rules, j, i) {
			continue
		}
		if envDep(x) || chained(rules, j) || skippedRule(x) {
			return false
		}
		exists := literal && hasExistCheck(x) // the target is a site file: «not a file» rules don't fire on it
		switch {
		case stopRule(x):
			return false // stops the second pass (or may): as without a second pass
		case exists:
			continue
		case j <= i:
			return false // an earlier rule or the rule itself takes the target: Apache goes back, nginx can't
		case x.Subst == "-" && x.F.R == 0 && !x.F.F && !x.F.G:
			continue // sets only variables or headers
		}
		return true
	}
	return false
}

// notDir reports whether the rule never fires on an existing directory: it has «!-d» (or «!-f» with «!-d») on
// %{REQUEST_FILENAME} outside an [OR] chain.
func notDir(r Rule) bool {
	for i, c := range r.Conds {
		if c.Negate && c.Pattern == "-d" && strings.EqualFold(c.Test, "%{REQUEST_FILENAME}") && !c.Or && (i == 0 || !r.Conds[i-1].Or) {
			return true
		}
	}
	return false
}
