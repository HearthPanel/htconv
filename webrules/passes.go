// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// After an internal rewrite Apache runs the rules once more, for the new address, and the denials among them apply to
// it. nginx runs the server's lines once. passDenies repeats the plain denials before the rewrite; here is the rest: the
// rules of the second pass that decide whether the new address is closed are written after the rewrite.

// passMark is the line after a «rewrite … last» with the number of its block in gen.passes.
const passMark = "#hp-pass"

// passTarget is what is known about the address an internal rewrite leads to.
type passTarget struct {
	path  string // with $N; without the query string
	lit   string // the constant start
	tail  string // the constant end: «/index.php» of an index file
	fixed bool   // no references: path is the address
	whole bool   // lit and the whole requested path after it
	name  bool   // the file name is the one requested
	index bool   // the file of a directory: rules with [R] and [NS] do not run for it
}

// passSet is the rules of a directory that may decide about the new address: use[k] — rules[k] is written.
type passSet struct {
	dir   *Dir
	rules []Rule
	use   []bool
}

// passPlan is a second pass: rule sets and Redirect lines with an error status.
type passPlan struct {
	sets  []passSet
	alias []string // expressions over $uri with their status: «403 ^/private/»
}

func isDeny(r Rule) bool { return r.F.F || r.F.G || r.F.R >= 400 }

// endsPass reports a rule after which the others do not run.
func endsPass(r Rule) bool {
	return isDeny(r) || r.F.R != 0 || r.F.L || r.F.End || hasScheme(r.Subst) || skippedRule(r)
}

// ruleTarget describes the target of the internal rewrite r of directory d.
func ruleTarget(d *Dir, r Rule) (passTarget, bool) {
	p, _, _ := strings.Cut(r.Subst, "?")
	if p == "" {
		return passTarget{}, false
	}
	t := passTarget{name: keeps(r)&keepName != 0}
	lead := p[0] == '$' || p[0] == '%'
	abs := absPath(r.Subst, p, d)
	i := strings.IndexAny(abs, "$%")
	if i < 0 {
		t.path, t.fixed = dotSegments(abs), true
		t.lit = t.path
		return t, true
	}
	t.path, t.lit = abs, abs[:i]
	if strings.Contains(t.lit, "/.") {
		t.lit = dotSegments(t.lit)
	}
	if lead {
		t.lit = "/" // the value may be a path from the root
	}
	if up := strings.ToUpper(abs[i:]); up == "%{REQUEST_URI}" || up == "$1" && slices.Contains(wholePath, r.Pattern) && !r.Negate {
		t.whole = strings.HasPrefix(d.Path, "/") && (d.Path == "/" || up != "$1")
	}
	return t, true
}

var wholePath = []string{"^(.*)$", "(.*)", "^(.*)", "^(.+)$", "(.+)", "^(.+)"}

// extOnlyRe is an expression over the end of a file name only: \.(sql|bak)$, \.php$.
var extOnlyRe = regexp.MustCompile(`^(?:\.\*)?\\\.(?:\w+|\((?:\?:)?[\w|?]+\))\$$`)

// tailSafe reports that expression p says the same about the new address as about the requested one.
func (t passTarget) tailSafe(p string) bool {
	if extOnlyRe.MatchString(p) && t.name {
		return true
	}
	if !t.whole {
		return false
	}
	rest := strings.NewReplacer("(^|/)", "/", "(?:^|/)", "/", "(/|^)", "/", "(?:/|^)", "/").Replace(p)
	if strings.Contains(rest, "^") {
		return false
	}
	for _, s := range strings.Split(t.lit, "/") {
		if s != "" && strings.Contains(strings.ToLower(rest), strings.ToLower(s)) {
			return false
		}
	}
	return true
}

// mayTake reports whether rule r of directory x may fire on the new address.
func (t passTarget) mayTake(x *Dir, r Rule) bool {
	pat := absPattern(r.Pattern, x.Path, r.F.NC, false)
	if t.fixed {
		re, err := rxCompile(pat)
		return (err != nil || re.MatchString(t.path) != r.Negate) && !uriCondFalse(r, t.path)
	}
	if !r.Negate {
		if !prefixMayMatch(pat, r.F.NC, t.lit) {
			return false
		}
		if t.tail != "" && extOnlyRe.MatchString(r.Pattern) {
			re, err := rxCompile(absPattern(r.Pattern, "/", r.F.NC, false))
			return err != nil || re.MatchString(t.tail)
		}
	}
	for i, c := range r.Conds {
		if strings.EqualFold(c.Test, "%{REQUEST_URI}") && condKind(c.Pattern) == kRegex && !c.Negate && !c.Or && (i == 0 || !r.Conds[i-1].Or) &&
			!prefixMayMatch(c.Pattern, c.NoCase, t.lit) {
			return false
		}
	}
	return true
}

// settled reports that a rule which ran before the rewrite would give the same on the new address: it did not fire then.
func (t passTarget) settled(r Rule) bool {
	if any := anyPattern(r.Pattern); r.Negate || !any && !t.tailSafe(r.Pattern) && !(t.index && t.dirOnly(r)) {
		return false
	}
	for _, c := range r.Conds {
		v, ok := strings.CutPrefix(strings.ToUpper(c.Test), "%{")
		v, ok2 := strings.CutSuffix(v, "}")
		switch {
		case !ok || !ok2 || strings.Contains(v, "}"):
			return false
		case requestVars[v] || strings.HasPrefix(v, "HTTP:"), v == "QUERY_STRING" && t.index:
		case v == "REQUEST_URI" && !c.Negate && condKind(c.Pattern) == kRegex && t.tailSafe(c.Pattern):
		default:
			return false
		}
	}
	return true
}

// dirOnly reports that the pattern does not reach the file name added to the address of a directory: ^admin/, (^|/)\.git.
func (t passTarget) dirOnly(r Rule) bool {
	if strings.ContainsAny(r.Pattern, "$*+") {
		return false
	}
	re, err := rxCompile(absPattern(r.Pattern, "/", r.F.NC, false))
	return err == nil && !re.MatchString(t.tail)
}

// guardRedirect reports a temporary redirect that closes a place: «no session cookie → /login.php», or a part of the
// site from which a rule before it lets some visitors out.
func (t passTarget) guardRedirect(x *Dir, rules []Rule, j int) bool {
	r := rules[j]
	if t.fixed || t.index || r.F.R != 302 && r.F.R != 303 && r.F.R != 307 || r.Negate {
		return false
	}
	p := absPattern(r.Pattern, x.Path, r.F.NC, false)
	if !strings.HasPrefix(p, "^/") || len(litHead(p[1:])) <= len(x.Path) {
		return false
	}
	return requestConds(r) || slices.ContainsFunc(rules[:j], func(s Rule) bool { return stopRule(s) && requestConds(s) && t.mayTake(x, s) })
}

// requestConds reports a condition on the visitor, not on the address or the files.
func requestConds(r Rule) bool {
	return slices.ContainsFunc(r.Conds, func(c Cond) bool {
		return !strings.EqualFold(c.Test, "%{REQUEST_URI}") && !strings.EqualFold(c.Test, "%{REQUEST_FILENAME}") && condKind(c.Pattern) != kFile
	})
}

// passPlan chooses the rules to repeat for target t of rule self of directory d (-1: not a rule, all rules of d have run).
func (g *gen) passPlan(d *Dir, own []Rule, self int, t passTarget) *passPlan {
	if g.ownApache {
		return nil // ToApache's output marks its second pass itself
	}
	set := func(x *Dir) bool { return x.RewriteSet }
	cont := self >= 0 && g.cont[contKey{own[self].File, own[self].Line}]
	pl := &passPlan{}
	var covered []passCheck
	if self >= 0 {
		covered = g.passDenies(d, own, self)
	}
	onlyCovered := true
	for _, x := range g.dirs {
		if !x.RewriteSet || !strings.HasPrefix(t.lit, x.Path) && (t.fixed || !strings.HasPrefix(x.Path, t.lit)) || !g.engineOn(x) {
			continue
		}
		if slices.ContainsFunc(g.dirs, func(y *Dir) bool {
			return y != x && set(y) && strings.HasPrefix(y.Path, x.Path) && strings.HasPrefix(t.lit, y.Path)
		}) {
			continue // the rules of the inner directory replace these
		}
		rules := own
		if x != d {
			rules = docRootTargets(g.effRules(x))
		}
		g.spend(2 * len(rules))
		last, skips := -1, false
		rel := make([]bool, len(rules))
		for j, r := range rules {
			skips = skips || r.F.Skip > 0
			if x == d && cont && j > self {
				break // these see the new address anyway
			}
			ran := x == d && (self < 0 || j < self)
			if t.index && (r.F.NS || r.F.R != 0 && !isDeny(r)) {
				continue
			}
			takes := t.mayTake(x, r)
			if takes && (isDeny(r) || t.guardRedirect(x, rules, j)) && !(ran && !skips && !chained(rules, j) && t.settled(r)) {
				rel[j], last = true, j
				if x != d || !slices.ContainsFunc(covered, func(c passCheck) bool { return c.line == r.Line }) {
					onlyCovered = false
				}
				if slices.ContainsFunc(rules[:j], func(s Rule) bool { return stopRule(s) && requestConds(s) && t.mayTake(x, s) }) {
					onlyCovered = false // the denial before the rewrite would not know about the exception
				}
			}
			if t.fixed && takes && !skips && len(r.Conds) == 0 && endsPass(r) && !chained(rules, j) && !(x == d && j == self) {
				break
			}
		}
		if last < 0 {
			continue
		}
		s := passSet{dir: x, rules: rules[:last+1], use: rel[:last+1]}
		linked := slices.ContainsFunc(s.rules, func(r Rule) bool { return r.F.Chain || r.F.Skip > 0 })
		for j, r := range s.rules {
			ran := x == d && (self < 0 || j < self)
			s.use[j] = s.use[j] || linked || endsPass(r) && r.F.R == 0 && t.mayTake(x, r) && !(ran && t.settled(r))
		}
		pl.sets = append(pl.sets, s)
	}
	for _, x := range g.dirs {
		for _, r := range x.Redirects {
			if r.Status >= 300 && r.Status <= 399 {
				continue
			}
			re, _, ok := g.redirectRe(x, r, false)
			if !ok || !t.fixed && (!prefixMayMatch(re, false, t.lit) || t.tailSafe(r.From)) {
				continue
			}
			if rx, err := rxCompile(re); err == nil && t.fixed && !rx.MatchString(t.path) {
				continue
			}
			pl.alias = append(pl.alias, fmt.Sprintf("%d %s", r.Status, re))
		}
	}
	if len(pl.alias) == 0 && (len(pl.sets) == 0 || onlyCovered) {
		return nil
	}
	return pl
}

// rulePlan is passPlan for rule i of directory d; nil where nothing needs repeating.
func (g *gen) rulePlan(d *Dir, rules []Rule, i int) *passPlan {
	r := rules[i]
	if r.Subst == "-" || r.F.End || endsPass(r) && !internalLast(r) {
		return nil
	}
	t, ok := ruleTarget(d, r)
	if !ok || g.chainsInto(d, t.path) {
		return nil
	}
	return g.passPlan(d, rules, i, t)
}

// passBlock writes a plan as text; guard is the nginx condition under which the rewrite did not happen.
func (g *gen) passBlock(pl *passPlan, guard string, id func() int) string {
	at, notes, end, brk, uri := g.b.Len(), len(g.notes), g.end, g.canBreak, g.uriVar
	g.canBreak, g.uriVar = false, ""
	for _, s := range pl.sets {
		g.end = g.nextVar("end")
		g.line("set $%s 0;", g.end)
		excl := g.rulesExcl(s.dir)
		ids := make([]int, len(s.rules))
		for j := range s.rules {
			if s.use[j] {
				ids[j] = id()
			}
		}
		for j, r := range s.rules {
			if !s.use[j] {
				continue
			}
			guards := []string{guard, "$" + g.end + " = 1"}
			if j > 0 && s.rules[j-1].F.Chain {
				guards = append(guards, fmt.Sprintf("$hp_r%d != 1", ids[j-1]))
			}
			for k := range s.rules[:j] {
				if s.rules[k].F.Skip >= j-k {
					g.spend(1)
					guards = append(guards, fmt.Sprintf("$hp_r%d = 1", ids[k]))
				}
			}
			p := Rule{File: r.File, Line: r.Line, Pattern: r.Pattern, Negate: r.Negate, Subst: "-", F: Flags{NC: r.F.NC, Chain: r.F.Chain, Skip: r.F.Skip}}
			for _, c := range r.Conds {
				if strings.EqualFold(c.Test, "%{ENV:REDIRECT_STATUS}") {
					c.Test = "200"
				}
				p.Conds = append(p.Conds, c)
			}
			switch {
			case isDeny(r):
				p.F.F, p.F.G, p.F.R = r.F.F, r.F.G, r.F.R
			case r.F.R != 0:
				p.Subst = r.Subst
				p.F.R, p.F.QSA, p.F.QSD, p.F.NE = r.F.R, r.F.QSA, r.F.QSD, r.F.NE
			case endsPass(r):
				p.F.L = true
			}
			g.rule(s.dir, p, ids[j], guards, r.F.Chain || r.F.Skip > 0, excl)
		}
	}
	for _, a := range pl.alias {
		code, re, _ := strings.Cut(a, " ")
		v := g.nextVar("pa")
		g.line("set $%s 0;", v)
		g.line("if ($uri ~ %s) { set $%s 1; }", q(re), v)
		g.line("if (%s) { set $%s 0; }", guard, v)
		g.line("if ($%s = 1) { return %s; }", v, code)
	}
	text := "# the rules once more, by the new address\n" + string(g.b.Bytes()[at:])
	g.b.Truncate(at)
	g.notes, g.end, g.canBreak, g.uriVar = g.notes[:notes], end, brk, uri
	return text
}

// rulesExcl is the condition «not in a subdirectory with rules of its own».
func (g *gen) rulesExcl(d *Dir) []ncond {
	if sub := g.below(d, func(x *Dir) bool { return x.RewriteSet }); len(sub) > 0 {
		return []ncond{reCond("$uri", regionPattern(sub...), true, false)}
	}
	return nil
}

// indexPass writes the second pass for the file a DirectoryIndex of directory d leads to.
func (g *gen) indexPass(d *Dir, names []string) {
	own := g.rulesOf(d)
	pl := &passPlan{}
	for _, n := range names {
		t := passTarget{path: d.Path + "$d/" + n, lit: d.Path, tail: "/" + n, index: true}
		if strings.HasPrefix(n, "/") {
			t.path, t.lit, t.fixed = n, n, true
		}
		p := g.passPlan(own, docRootTargets(g.effRules(own)), -1, t)
		if p == nil {
			continue
		}
		for _, a := range p.alias {
			if !slices.Contains(pl.alias, a) {
				pl.alias = append(pl.alias, a)
			}
		}
		for _, s := range p.sets {
			k := slices.IndexFunc(pl.sets, func(x passSet) bool { return x.dir == s.dir })
			if k < 0 {
				pl.sets = append(pl.sets, s)
				continue
			}
			if len(s.rules) > len(pl.sets[k].rules) {
				s, pl.sets[k] = pl.sets[k], s
			}
			for j, u := range s.use {
				pl.sets[k].use[j] = pl.sets[k].use[j] || u
			}
		}
	}
	if len(pl.sets) == 0 && len(pl.alias) == 0 {
		return
	}
	g.line("%s %d", passMark, len(g.passes))
	g.passes = append(g.passes, g.passBlock(pl, "$hp_rk != 1", func() int { g.n++; return g.n }))
}

// rulesOf returns the directory whose rules apply in d.
func (g *gen) rulesOf(d *Dir) *Dir {
	if d.RewriteSet {
		return d
	}
	if p := g.parent(d, func(x *Dir) bool { return x.RewriteSet }); p != nil {
		return p
	}
	return d
}

// fallbackPass is the second pass for the page of a FallbackResource.
func (g *gen) fallbackPass(d *Dir, page string) string {
	own := g.rulesOf(d)
	p, _, _ := strings.Cut(page, "?")
	pl := g.passPlan(own, docRootTargets(g.effRules(own)), -1, passTarget{path: p, lit: p, fixed: true})
	if pl == nil {
		return ""
	}
	return g.passBlock(pl, "$hp_rk != 1", func() int { g.n++; return g.n })
}
