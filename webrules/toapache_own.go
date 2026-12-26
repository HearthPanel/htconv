// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Reverse translation of ToNginx's own output. ToNginx emulates what Apache does by itself (closed .ht*,
// DirectorySlash, REDIRECT_STATUS, the DirectoryIndex subrequest, cache lifetime by type, <FilesMatch> headers) with
// internal $hp_* variables. Translated back as ordinary set and if, they would give .htaccess the same emulation as
// [E=…] rules, and the next translation to nginx would add its own again: .htaccess → nginx → .htaccess round trips
// grow the text. own recognizes these patterns and restores the Apache directives (or drops what Apache does itself).

// andRule — a rewrite rule that ToNginx wrote using the $hp_rN flag (pattern, then conditions).
type andRule struct {
	line   int
	cItem  int       // the condition that supplies %1…%9 to the action (-1 means none)
	op, re string    // the $uri check (RewriteRule pattern); op "" means no pattern
	items  []andItem // conditions in order
	ns     bool      // the rule does not apply to subrequests ([NS], [R]): $hp_sub
	relPfx string    // base of a relative target in a subdirectory (ToNginx absTarget): Apache's root .htaccess has "/"
	relInt bool      // relPfx of an internal rewrite (not a redirect)
	vary   []string  // request headers of the rule's Vary ($hp_mhN): their conditions go without [NV]
	mh     string    // that $hp_mhN
	flag   bool      // no action of its own: later rules read the flag ([S=N] skips) — it becomes [E=v:1]
}

var httpVarRe = regexp.MustCompile(`\$\{?http_([A-Za-z0-9_]+)\}?`)

// varyHdrKey — a request header name as nginx's $http_… spells it: lower case, «_» for «-».
func varyHdrKey(n string) string {
	return strings.ToLower(strings.ReplaceAll(n, "-", "_"))
}

// varyCovered: every name of the rule's Vary is a request header that one of its conditions reads, and no condition
// reads both a Vary header and another one ([NV] is per condition). Otherwise the Vary does not come from the
// conditions alone, and the rule stays as it is.
func varyCovered(items []andItem, vary []string) bool {
	want := map[string]bool{}
	for _, n := range vary {
		want[varyHdrKey(n)] = true
	}
	seen := map[string]bool{}
	for _, it := range items {
		for _, y := range it.xs {
			in, out := false, false
			for _, a := range y.Args {
				for _, m := range httpVarRe.FindAllStringSubmatch(a, -1) {
					k := strings.ToLower(m[1])
					if want[k] {
						in, seen[k] = true, true
					} else if k != "host" {
						out = true
					}
				}
			}
			if in && out {
				return false
			}
		}
	}
	return len(seen) == len(want)
}

type andItem struct {
	xs  []NDirective // if: a single condition that must be false (neg), or an [OR] chain
	neg bool
}

// hdef — a value of the internal header variable $hp_hN: when the file mask (mask) matches, or always.
type hdef struct {
	mask, val string
	cond      string  // ap_expr expression for the environment variable (without "expr=")
	terms     []gterm // the same condition as a conjunction of if conditions (mask included); nil = always
	bad       bool    // terms cannot be written as ap_expr
}

// gterm — one if condition of ToNginx's output; neg: its negation.
type gterm struct {
	a   []string
	neg bool
}

var hpEnvLit = regexp.MustCompile(`^\^([A-Za-z0-9_.-]*)\$$`)

// envExpr — the condition `$hp_e_X ~ "^lit$"` (or !~) as an ap_expr expression that accounts for REDIRECT_X after an
// internal redirect; false means a different condition.
func envExpr(a []string) (string, bool) {
	if len(a) != 3 || !strings.HasPrefix(a[0], "$hp_e_") || (a[1] != "~" && a[1] != "!~") {
		return "", false
	}
	m := hpEnvLit.FindStringSubmatch(a[2])
	if m == nil {
		return "", false
	}
	n := strings.TrimPrefix(a[0], "$hp_e_")
	// The flag of this pass wins; REDIRECT_X counts only when this pass set none (after [END] the rules do not run
	// again), as ToNginx resets the variable at the start of server but keeps it over rewrite … last. An error page
	// or DirectoryIndex request that sets its own label must not match the label of the request before it.
	e := fmt.Sprintf("%%{ENV:%s} == '%s' || -z %%{ENV:%s} && %%{ENV:REDIRECT_%s} == '%s'", n, m[1], n, n, m[1])
	if m[1] == "" {
		e = fmt.Sprintf("-z %%{ENV:%s} && -z %%{ENV:REDIRECT_%s}", n, n)
	}
	if a[1] == "~" {
		return "(" + e + ")", true
	}
	return "!(" + e + ")", true
}

var (
	hpRefRe   = regexp.MustCompile(`\$\{?(hp_[A-Za-z0-9_]+)\}?`)
	hpRuleRe  = regexp.MustCompile(`^hp_(?:r|fc)(\d+)$`)
	hpHdrRe   = regexp.MustCompile(`^hp_h\d+(?:_e|_t\d+)?$`)
	hpExtRe   = regexp.MustCompile(`^\\\.\(\?:([A-Za-z0-9|]+)\)\$$`)
	hpHtDeny  = `/\.ht[^/]*$`
	hpMaskPre = "^/(?:.*/)?"
)

// ownDrop — variables that emulate what Apache does by itself: their set is dropped; an if whose condition reads a
// variable from ownCondDrop is dropped entirely.
var ownDrop = map[string]bool{
	"hp_dsu": true, "hp_dsl": true, "hp_dsk": true, "hp_lk": true, "hp_dsx": true, "hp_rs": true, "hp_seen": true,
	"hp_cw": true, "hp_sub": true, "hp_sub_t": true, "hp_exr": true, "hp_ru": true, "hp_rune": true, "hp_exp": true,
	"hp_alias": true, "hp_hu": true,
}

// hp_hu: the target of an internal rewrite whose headers ToNginx recomputes ($hp_hN_tK); Apache does it by itself.
var ownCondDrop = map[string]bool{
	"hp_dsk": true, "hp_dsl": true, "hp_lk": true, "hp_seen": true, "hp_sub_t": true, "hp_cw": true, "hp_alias": true,
	"hp_hu": true,
}

func setVar(x NDirective) (name, val string, ok bool) {
	if x.Name != "set" || len(x.Args) != 2 || !strings.HasPrefix(x.Args[0], "$") {
		return "", "", false
	}
	return strings.Trim(x.Args[0][1:], "{}"), x.Args[1], true
}

func dropVar(n string) bool {
	return ownDrop[n] || strings.HasPrefix(n, "hp_xf") || hpHdrRe.MatchString(n) || hpGuardRe.MatchString(n) ||
		hpExrGuardRe.MatchString(n)
}

// hpExrGuardRe — the guards of the redirect expiry ($hp_exr, ToNginx's rd.gate «exr»): Apache's mod_expires sets the
// lifetime of a redirect by itself
var hpExrGuardRe = regexp.MustCompile(`^hp_exr\d+$`)

var hpOkRe = regexp.MustCompile(`^hp_ho\d+$`)

var hpGuardRe = regexp.MustCompile(`^hp_hg\d+(?:_e)?$`)

// guardOf — the condition "$hp_hgN = 1" of a header variable: ok when it reads a guard; "" when the guard's
// conditions cannot be written as ap_expr.
func (c *acv) guardOf(a []string) (string, bool) {
	if len(a) != 3 || a[1] != "=" || a[2] != "1" || !strings.HasPrefix(a[0], "$") {
		return "", false
	}
	t, ok := c.hguard[a[0][1:]]
	if !ok {
		return "", false
	}
	if len(t) == 0 {
		return "", true
	}
	var es []string
	for _, g := range t {
		e, _ := c.guardTerm(g.a, g.neg)
		es = append(es, e)
	}
	return strings.Join(es, " && "), true
}

// guardTerm — one condition of a guard chain as ap_expr; neg: the chain resets the guard when it holds, so the
// header needs its negation. Environment variables of the translation ($hp_env_NAME, $hp_e_NAME) compare by value.
func (c *acv) guardTerm(a []string, neg bool) (string, bool) {
	if len(a) == 3 && (a[1] == "=" || a[1] == "!=") && !strings.ContainsAny(a[2], "'\"$") {
		eq := (a[1] == "=") != neg
		op, join := "==", " || "
		if !eq {
			op, join = "!=", " && "
		}
		switch {
		case strings.HasPrefix(a[0], "$hp_env_"):
			return fmt.Sprintf("%%{ENV:%s} %s '%s'", a[0][1:], op, a[2]), true
		case strings.HasPrefix(a[0], "$hp_e_"):
			n := strings.TrimPrefix(a[0], "$hp_e_")
			return fmt.Sprintf("(%%{ENV:%s} %s '%s'%s%%{ENV:REDIRECT_%s} %s '%s')", n, op, a[2], join, n, op, a[2]), true
		}
		return "", false
	}
	if len(a) == 3 && strings.HasPrefix(a[0], "$hp_e_") && neg {
		b := append([]string{}, a...)
		b[1] = map[string]string{"~": "!~", "!~": "~"}[a[1]]
		return envExpr(b)
	}
	if e, ok := envExpr(a); ok {
		return e, true
	}
	return c.condTerm(a, neg)
}

// exclusive — the values of a header variable as pieces that hold one at a time: nginx keeps the last value that
// matched, Apache's Header add would send every matching one. Value i holds when its condition holds and no later
// one does; "not (A && B)" splits into "not A" and "A && not B", so every piece stays a conjunction (Header expr= is
// read back only as "&&"). ok is false when a condition is not expressible or the pieces grow too many.
func (c *acv) exclusive(defs []hdef) (vals []string, pieces [][]gterm, ok bool) {
	for i, d := range defs {
		if d.bad {
			return nil, nil, false
		}
		cur := [][]gterm{d.terms}
		for _, l := range defs[i+1:] {
			if termsDisjoint(d.terms, l.terms) {
				continue
			}
			var neg [][]gterm
			for k, t := range l.terms {
				neg = append(neg, append(append([]gterm{}, l.terms[:k]...), gterm{a: t.a, neg: !t.neg}))
			}
			var next [][]gterm
			for _, p := range cur {
				for _, q := range neg {
					if r, live := joinTerms(p, q); live {
						next = append(next, r)
					}
				}
			}
			cur = next
			if len(cur) > 16 {
				return nil, nil, false
			}
		}
		for _, p := range cur {
			vals, pieces = append(vals, d.val), append(pieces, p)
		}
	}
	return vals, pieces, true
}

// termsDisjoint — two conjunctions that never hold together: each has a positive $uri regex, and the two regexes
// match different paths (see uriDisjoint). Then a later value needs no negation in exclusive().
func termsDisjoint(p, q []gterm) bool {
	for _, a := range p {
		for _, b := range q {
			if ra, ok := posURI(a); ok {
				if rb, ok := posURI(b); ok && uriDisjoint(ra, rb) {
					return true
				}
			}
		}
	}
	return false
}

// posURI — the regex of a term that holds when $uri matches it (case folded for ~*).
func posURI(t gterm) (string, bool) {
	if len(t.a) != 3 || t.a[0] != "$uri" {
		return "", false
	}
	switch op := t.a[1]; {
	case (op == "~" || op == "~*") && !t.neg, (op == "!~" || op == "!~*") && t.neg:
		if strings.HasSuffix(op, "*") {
			return "(?i)" + t.a[2], true
		}
		return t.a[2], true
	}
	return "", false
}

var (
	reLitPrefix = regexp.MustCompile(`^(?:\(\?i\))?\^((?:[A-Za-z0-9_/-]|\\\.)*)`)
	reExtSuffix = regexp.MustCompile(`\\\.\((?:\?:)?([A-Za-z0-9|?]+)\)\$\)*$`)
)

// uriDisjoint — two regexes without top-level alternation that cannot match the same path: their literal prefixes
// after ^ diverge, or both end in \.(ext|…)$ with no common extension (the extensions hold no dot, so the path's
// ending names one of them).
func uriDisjoint(a, b string) bool {
	if topAlt(a) || topAlt(b) {
		return false
	}
	fold := strings.HasPrefix(a, "(?i)") || strings.HasPrefix(b, "(?i)") ||
		strings.Contains(a, "(?i)") || strings.Contains(b, "(?i)")
	if pa, pb := reLitPrefix.FindStringSubmatch(a), reLitPrefix.FindStringSubmatch(b); pa != nil && pb != nil {
		x, y := strings.ReplaceAll(pa[1], `\.`, "."), strings.ReplaceAll(pb[1], `\.`, ".")
		if strings.HasPrefix(a, "(?i)") || strings.HasPrefix(b, "(?i)") {
			x, y = strings.ToLower(x), strings.ToLower(y)
		}
		if !strings.HasPrefix(x, y) && !strings.HasPrefix(y, x) {
			return true
		}
	}
	ea, eb := reExtSuffix.FindStringSubmatch(a), reExtSuffix.FindStringSubmatch(b)
	if ea == nil || eb == nil {
		return false
	}
	xa, ok1 := expandExts(ea[1], fold)
	xb, ok2 := expandExts(eb[1], fold)
	if !ok1 || !ok2 {
		return false
	}
	for e := range xa {
		if xb[e] {
			return false
		}
	}
	return true
}

// expandExts — "jpe?g|svgz?|png" as the set of literal extensions; only a single optional character is understood.
func expandExts(alts string, fold bool) (map[string]bool, bool) {
	out := map[string]bool{}
	for _, alt := range strings.Split(alts, "|") {
		words := []string{""}
		for i := 0; i < len(alt); i++ {
			ch := alt[i]
			if ch == '?' {
				return nil, false
			}
			if i+1 < len(alt) && alt[i+1] == '?' {
				var more []string
				for _, w := range words {
					more = append(more, w, w+string(ch))
				}
				if words = more; len(words) > 64 {
					return nil, false
				}
				i++
				continue
			}
			for k := range words {
				words[k] += string(ch)
			}
		}
		for _, w := range words {
			if w == "" {
				return nil, false
			}
			if fold {
				w = strings.ToLower(w)
			}
			out[w] = true
		}
	}
	if len(out) > 64 {
		return nil, false
	}
	return out, true
}

// topAlt — the regex has an alternation outside groups and character classes.
func topAlt(re string) bool {
	depth, class := 0, false
	for i := 0; i < len(re); i++ {
		switch c := re[i]; {
		case c == '\\':
			i++
		case class:
			if c == ']' {
				class = false
			}
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			return true
		}
	}
	return false
}

// joinTerms — the conjunction of two lists without repeats; live is false when it holds a condition and its negation.
func joinTerms(p, q []gterm) ([]gterm, bool) {
	out := append([]gterm{}, p...)
	for _, t := range q {
		dup := false
		for _, u := range out {
			if slices.Equal(u.a, t.a) {
				if u.neg != t.neg {
					return nil, false
				}
				dup = true
			}
		}
		if !dup {
			out = append(out, t)
		}
	}
	return out, true
}

// ifArgs — the if condition without parentheses: ["$uri", "~", "re"].
func ifArgs(x NDirective) []string {
	args := append([]string{}, x.Args...)
	if len(args) == 0 {
		return nil
	}
	args[0] = strings.TrimPrefix(args[0], "(")
	last := len(args) - 1
	args[last] = strings.TrimSuffix(args[last], ")")
	if args[0] == "" {
		args = args[1:]
	}
	if len(args) > 0 && args[len(args)-1] == "" {
		args = args[:len(args)-1]
	}
	return args
}

func condRefs(x NDirective) map[string]bool {
	m := map[string]bool{}
	for _, a := range x.Args {
		for _, r := range hpRefRe.FindAllStringSubmatch(a, -1) {
			m[r[1]] = true
		}
	}
	return m
}

// own — the ToApache pre-pass: see the file description.
func (c *acv) own(ds []NDirective) []NDirective {
	ds = dropOwnChecks(ds)
	c.hdefs = map[string][]hdef{}
	c.hbad = map[string]bool{}
	c.hguard = map[string][]gterm{}
	c.hdead = map[string]bool{}
	c.ecodes = map[string][]string{}
	c.aliasRe = map[string]bool{}
	for _, x := range ds {
		if x.Name == "if" && len(x.Block) == 1 && isSetTo(x.Block[0], "hp_alias", "1") {
			if a := ifArgs(x); len(a) == 3 && a[0] == "$uri" && a[1] == "~" {
				c.aliasRe[a[2]] = true
			}
		}
	}
	ds = dropAuthSets(c.ownAuth(ds))
	ds = foldRechecks(c.ownAccess(ds))
	ds = c.ownIndex(ds)
	ds = c.ownExpires(ds)
	ds = c.ownMaxAge(ds)
	ds = c.ownEnvHdr(ds)
	ds = c.ownFilter(ds, true)
	c.mhVary = mhVaryVars(ds, c.hok, c.vmaps)
	return c.ownMhVary(c.ownRules(ds))
}

var (
	hpMhRe     = regexp.MustCompile(`^hp_mh\d+$`)
	varyNameRe = regexp.MustCompile(`%\{HTTP:([A-Za-z0-9_-]+)\}`)
)

// mhVaryVar resolves the variable of «add_header Vary $X always» to the $hp_mhN behind it: X itself, the okHeader map
// $hp_hoK over it, or varyDedup's map $hp_mhN_v (default $hp_mhN) behind either.
func mhVaryVar(x NDirective, hok map[string]string, vmaps map[string]*vmap) string {
	if x.Name != "add_header" || len(x.Args) != 3 || !strings.EqualFold(x.Args[0], "Vary") || x.Args[2] != "always" ||
		!pureVarRe.MatchString(x.Args[1]) {
		return ""
	}
	n := strings.Trim(x.Args[1][1:], "{}")
	if v, ok := hok[n]; ok {
		if !pureVarRe.MatchString(v) {
			return ""
		}
		n = strings.Trim(v[1:], "{}")
	}
	if b, ok := strings.CutSuffix(n, "_v"); ok && hpMhRe.MatchString(b) {
		if m := vmaps[n]; m == nil || m.def != "$"+b {
			return ""
		}
		n = b
	}
	if hpMhRe.MatchString(n) {
		return n
	}
	return ""
}

// mhVaryVars — the $hp_mhN variables that ToNginx's Vary of a fired rule (matchSet, varyDedup) reads and nothing else:
// besides its own set lines only an «add_header Vary» and the varyDedup maps mention it.
func mhVaryVars(ds []NDirective, hok map[string]string, vmaps map[string]*vmap) map[string]bool {
	out := map[string]bool{}
	for _, x := range ds {
		if n := mhVaryVar(x, hok, vmaps); n != "" {
			out[n] = true
		}
	}
	var walk func([]NDirective)
	walk = func(list []NDirective) {
		for _, x := range list {
			if mhVaryVar(x, hok, vmaps) != "" {
				continue
			}
			args := x.Args
			if n, _, ok := setVar(x); ok && hpMhRe.MatchString(n) {
				args = args[1:]
			}
			for _, a := range args {
				for _, m := range hpRefRe.FindAllStringSubmatch(a, -1) {
					delete(out, m[1])
				}
			}
			walk(x.Block)
		}
	}
	walk(ds)
	return out
}

// ownMhVary drops what is left of a Vary folded back into its rule (andSeq): the empty start value and the
// add_header. The varyDedup maps then have no reader, and Apache merges repeated Vary names by itself.
func (c *acv) ownMhVary(ds []NDirective) []NDirective {
	if len(c.mhDone) == 0 {
		return ds
	}
	var out []NDirective
	for _, x := range ds {
		if n, v, ok := setVar(x); ok && v == "" && c.mhDone[n] {
			continue
		}
		if n := mhVaryVar(x, c.hok, c.vmaps); n != "" && c.mhDone[n] {
			continue
		}
		out = append(out, x)
	}
	return out
}

var accessVarRe = regexp.MustCompile(`^hp_(?:a|lm)\d+$`)

// ownAccess restores a denial from ToNginx's access gates (gen.access, LimitExcept «lm»): `set $hp_aN 1;`,
// `if (cond) { set $hp_aN 0; }` for each exception, `if ($hp_aN = 1) { return 403; }` becomes
// <If "not cond && …"> Require all denied </If>, which ToNginx reads back as the same gate. Apache checks access before
// mod_rewrite, as the original Require did; the literal translation went through an environment variable per gate
// and doubled the variables of the next round.
func (c *acv) ownAccess(ds []NDirective) []NDirective {
	var out []NDirective
	for i := 0; i < len(ds); i++ {
		n, v, ok := setVar(ds[i])
		if !ok || v != "1" || !accessVarRe.MatchString(n) {
			out = append(out, ds[i])
			continue
		}
		var terms []string
		k := i + 1
		for ; k < len(ds); k++ {
			x := ds[k]
			if x.Name != "if" || len(x.Block) != 1 || !isSetTo(x.Block[0], n, "0") {
				break
			}
			t, ok := c.guardTerm(ifArgs(x), true)
			if !ok {
				terms = nil
				break
			}
			terms = append(terms, t)
		}
		if k >= len(ds) || len(terms) == 0 || ds[k].Name != "if" || len(ds[k].Block) != 1 ||
			!slices.Equal(ifArgs(ds[k]), []string{"$" + n, "=", "1"}) ||
			ds[k].Block[0].Name != "return" || !slices.Equal(ds[k].Block[0].Args, []string{"403"}) {
			out = append(out, ds[i])
			continue
		}
		head := "<If " + aqq(strings.Join(terms, " && ")) + ">"
		if j := slices.Index(c.deny, head); j >= 0 && j+1 < len(c.deny) && c.deny[j+1] == "    Require all denied" {
			// the same gate again («access by the new address» after a rewrite): Apache evaluates <If> anew after the
			// internal redirect, the first block covers it
			i = k
			continue
		}
		c.deny = append(c.deny, fmt.Sprintf("# %s:%d", c.o.File, ds[i].Line), head, "    Require all denied", "</If>")
		i = k
	}
	return out
}

var (
	ixVarRe  = regexp.MustCompile(`^hp_ix\d+$`)
	ixfVarRe = regexp.MustCompile(`^hp_ixf\d+$`)
	ixdVarRe = regexp.MustCompile(`^hp_ixd\d+$`)
	ixrVarRe = regexp.MustCompile(`^hp_ixr(\d+)$`)
)

// ownIndex restores DirectoryIndex from ToNginx's emulation (gen.indexes): `set $hp_ixA ""; set $hp_ixfB "";` the
// gate $hp_ixdC (the directory's URL and -d), `if (-f …) { set $hp_ixfB … }` for each name (last listed first), the
// gate $hp_ixrD, the index file's cache expiry (indexExpiry, variables …_iD), `rewrite ^ $hp_ixfB last` and the 403
// without a listing. Apache looks for the index file itself, so the block becomes
// <If "directory URL"> DirectoryIndex names </If>, which ToNginx reads back (Dir.IfIndex).
func (c *acv) ownIndex(ds []NDirective) []NDirective {
	var out []NDirective
	for i := 0; i < len(ds); i++ {
		if k, lines, ok := c.indexBlock(ds[i:]); ok {
			c.other = append(c.other, lines...)
			i += k - 1
			continue
		}
		out = append(out, ds[i])
	}
	return out
}

// indexBlock parses one ToNginx DirectoryIndex block at the start of seq: the number of directives and the lines.
func (c *acv) indexBlock(seq []NDirective) (int, []string, bool) {
	at := func(j int) NDirective {
		if j < len(seq) {
			return seq[j]
		}
		return NDirective{}
	}
	blockSet := func(x NDirective) (string, string, bool) {
		if x.Name != "if" || len(x.Block) != 1 {
			return "", "", false
		}
		return setVar(x.Block[0])
	}
	dir, v, ok := setVar(at(0))
	if !ok || !ixVarRe.MatchString(dir) || v != "" {
		return 0, nil, false
	}
	file, v, ok := setVar(at(1))
	if !ok || !ixfVarRe.MatchString(file) || v != "" {
		return 0, nil, false
	}
	gate, v, ok := setVar(at(2))
	if !ok || !ixdVarRe.MatchString(gate) || v != "1" {
		return 0, nil, false
	}
	j := 3
	var conds []string
	isDir := false
	for ; ; j++ {
		x := at(j)
		n, v, ok := blockSet(x)
		if !ok || n != gate || v != "0" {
			break
		}
		a := ifArgs(x)
		if len(a) == 2 && a[0] == "!-d" && a[1] == "$request_filename" {
			isDir = true
			continue
		}
		e, ok := c.condTerm(a, true)
		if !ok {
			return 0, nil, false
		}
		conds = append(conds, e)
	}
	if !isDir || len(conds) == 0 {
		return 0, nil, false
	}
	if n, v, ok := blockSet(at(j)); !ok || n != dir || v != "$uri" || !slices.Equal(ifArgs(at(j)), []string{"$" + gate, "=", "1"}) {
		return 0, nil, false
	}
	j++
	var names []string
	for ; ; j++ {
		x := at(j)
		n, v, ok := blockSet(x)
		a := ifArgs(x)
		if !ok || n != file || len(a) != 2 || a[0] != "-f" {
			break
		}
		name, rel := strings.CutPrefix(v, "${"+dir+"}")
		if !rel && !strings.HasPrefix(v, "/") || a[1] != "$document_root"+v || name == "" {
			return 0, nil, false
		}
		names = append([]string{name}, names...)
	}
	if len(names) == 0 {
		return 0, nil, false
	}
	ready, v, ok := setVar(at(j))
	m := ixrVarRe.FindStringSubmatch(ready)
	if !ok || m == nil || v != "1" {
		return 0, nil, false
	}
	j++
	for _, want := range [][]string{{"$" + dir, "=", ""}, {"$" + file, "!~", "^/"}} {
		if n, v, ok := blockSet(at(j)); !ok || n != ready || v != "0" || !slices.Equal(ifArgs(at(j)), want) {
			return 0, nil, false
		}
		j++
	}
	// the index file's cache expiry and the $hp_lk resets before the rewrite: Apache does both itself
	sfx := regexp.MustCompile(`_i` + m[1] + `\b`)
	for ; j < len(seq); j++ {
		x := at(j)
		n, v, ok := setVar(x)
		if !ok {
			n, v, ok = blockSet(x)
		}
		if ok && (sfx.MatchString(n) || sfx.MatchString(v) || n == "hp_lk") {
			continue
		}
		if x.Name == "if" && slices.Equal(ifArgs(x), []string{"$hp_lk", "=", "1"}) {
			continue
		}
		break
	}
	x := at(j)
	if x.Name != "if" || len(x.Block) != 1 || !slices.Equal(ifArgs(x), []string{"$" + ready, "=", "1"}) ||
		x.Block[0].Name != "rewrite" || !slices.Equal(x.Block[0].Args, []string{"^", "$" + file, "last"}) {
		return 0, nil, false
	}
	j++
	in := []string{"    DirectoryIndex " + strings.Join(names, " ")}
	if x := at(j); x.Name == "if" && len(x.Block) == 1 && x.Block[0].Name == "return" &&
		slices.Equal(x.Block[0].Args, []string{"403"}) && slices.Equal(ifArgs(x), []string{"$" + dir, "!=", ""}) {
		j++
		in = append(in, "    Options -Indexes") // that 403: the server may allow listings
	}
	return j, slices.Concat([]string{"<If " + aqq(strings.Join(conds, " && ")) + ">"}, in, []string{"</If>"}), true
}

type hmaxv struct{ act, sec, val string }

type hstatv struct {
	val   string
	codes []string
}

// maxAgeKeyRe — the only key of a ToNginx map for «Header merge|add|append Cache-Control … expr=%{resp:Cache-Control}
// == 'max-age=N'»: a successful status and the lifetime N from mod_expires emulation.
var maxAgeKeyRe = regexp.MustCompile(`^~\^\(\?:2\.\.\|304\):(\d+)s\$$`)

// ownMaxAge takes the maps "map $status:$hp_exp $hp_hN { default ""; "~^(?:2..|304):Ns$" value; }" out of the
// directives; add_header Cache-Control $hp_hN then becomes the Header with the max-age condition again. The comment
// ToNginx writes before the map names the action (merge, add, append).
func (c *acv) ownMaxAge(ds []NDirective) []NDirective {
	c.hmax = map[string]hmaxv{}
	c.hstat = map[string][]hstatv{}
	var out []NDirective
	for _, x := range ds {
		if v, ok := okMap(x); ok {
			if c.hok == nil {
				c.hok = map[string]string{}
			}
			c.hok[strings.TrimPrefix(x.Args[1], "$")] = v
			continue
		}
		if vs, ok := statusMap(x); ok {
			c.hstat[strings.TrimPrefix(x.Args[1], "$")] = vs
			continue
		}
		if m, ok := plainMap(x); ok {
			if c.vmaps == nil {
				c.vmaps = map[string]*vmap{}
			}
			c.vmaps[strings.TrimPrefix(x.Args[1], "$")] = m
			continue
		}
		if x.Name == "map" && len(x.Args) == 2 && x.Args[0] == "$status:$hp_exp" && len(x.Block) == 2 &&
			x.Block[0].Name == "default" && len(x.Block[0].Args) == 1 && x.Block[0].Args[0] == "" && len(x.Block[1].Args) == 1 {
			n := strings.TrimPrefix(x.Args[1], "$")
			if m := maxAgeKeyRe.FindStringSubmatch(x.Block[1].Name); m != nil && hpHdrRe.MatchString(n) {
				c.hmax[n] = hmaxv{act: "merge", sec: m[1], val: x.Block[1].Args[0]}
				continue
			}
		}
		out = append(out, x)
	}
	return out
}

// envHdrv is «Header set NAME VALUE env=VAR» that ToNginx spelled out through a value variable (envHdr in tonginx.go).
type envHdrv struct{ env, val string }

var hpEhRe = regexp.MustCompile(`^hp_eh\d+$`)

// ownEnvHdr restores «Header set NAME VALUE env=VAR» from ToNginx's envHdr: the value variable $hp_ehN is empty
// (`set $hp_ehN "";` at the top and in «if ($hp_lk = 1)» before rewrite … last, where Apache loses VAR) until a rule
// that sets VAR (`if ($hp_rK = 1) { set $hp_e_VAR …; }`) gives it VALUE on the next lines; add_header NAME $hp_ehN
// (through the okHeader map $hp_hoM for a plain Header) sends it. The literal translation carried each value in an
// environment variable of its own, set by a RewriteRule of its own, and grew with every round. VAR then gets no
// REDIRECT_ restore (lkReset): the header must not follow it through an internal redirect, and nothing else reads it.
func (c *acv) ownEnvHdr(ds []NDirective) []NDirective {
	cands := map[string]bool{}
	hdrVar := func(x NDirective) string {
		if x.Name != "add_header" || len(x.Args) != 3 || x.Args[2] != "always" || !pureVarRe.MatchString(x.Args[1]) {
			return ""
		}
		n := x.Args[1][1:]
		if v, ok := c.hok[n]; ok {
			n = strings.TrimPrefix(v, "$")
			if !pureVarRe.MatchString(v) {
				return ""
			}
		}
		if hpEhRe.MatchString(n) {
			return n
		}
		return ""
	}
	for _, x := range ds {
		if e := hdrVar(x); e != "" {
			cands[e] = true
		}
	}
	if len(cands) == 0 || (!c.o.HeaderInheritMerge && locHeaders(ds)) {
		// a location's own add_header cancels the server ones: the header would need expr=, which env= excludes
		return ds
	}
	type ehUse struct{ env, val string }
	bad := map[string]bool{}
	uses := map[string][]ehUse{}
	follow := map[int][]string{} // line index of a rule's «set $hp_e_VAR» → the hp_eh variables set right after it
	envOf := map[int]string{}
	drop := map[int]bool{}
	rSet := func(x NDirective) (r, n, v string, ok bool) {
		a := ifArgs(x)
		if x.Name != "if" || len(x.Block) != 1 || len(a) != 3 || a[1] != "=" || a[2] != "1" || !strings.HasPrefix(a[0], "$hp_r") {
			return "", "", "", false
		}
		n, v, ok = setVar(x.Block[0])
		return a[0], n, v, ok
	}
	for i, x := range ds {
		if n, v, ok := setVar(x); ok && cands[n] && v == "" {
			drop[i] = true
			continue
		}
		if a := ifArgs(x); x.Name == "if" && slices.Equal(a, []string{"$hp_lk", "=", "1"}) {
			continue // the resets there are checked below
		}
		r, n, _, ok := rSet(x)
		if !ok {
			continue
		}
		if e, ok := strings.CutPrefix(n, "hp_e_"); ok && e != "" {
			envOf[i] = e
			for k := i + 1; k < len(ds); k++ {
				r2, n2, v2, ok := rSet(ds[k])
				if !ok || r2 != r || !hpEhRe.MatchString(n2) {
					break
				}
				follow[i] = append(follow[i], n2)
				if cands[n2] {
					uses[n2] = append(uses[n2], ehUse{e, v2})
					drop[k] = true
				}
			}
		}
		if cands[n] && !drop[i] {
			bad[n] = true // a value set without the rule's environment variable right before it
		}
	}
	// every other mention of a candidate (or of its okHeader map variable) stops the fold
	okVar := map[string]bool{}
	for o, v := range c.hok {
		if cands[strings.TrimPrefix(v, "$")] {
			okVar[o] = true
		}
	}
	var walk func(ds []NDirective, top bool)
	walk = func(ds []NDirective, top bool) {
		for i, x := range ds {
			if top && (drop[i] || hdrVar(x) != "") {
				continue
			}
			if a := ifArgs(x); top && x.Name == "if" && slices.Equal(a, []string{"$hp_lk", "=", "1"}) {
				for _, y := range x.Block {
					if n, v, ok := setVar(y); ok && cands[n] && v == "" {
						continue
					}
					walk([]NDirective{y}, false)
				}
				continue
			}
			for _, a := range append([]string{x.Name}, x.Args...) {
				for _, m := range hpRefRe.FindAllStringSubmatch(a, -1) {
					if cands[m[1]] {
						bad[m[1]] = true
					}
					if okVar[m[1]] {
						bad[strings.TrimPrefix(c.hok[m[1]], "$")] = true
					}
				}
			}
			walk(x.Block, false)
		}
	}
	walk(ds, true)
	// one environment variable and one constant value per header variable
	byEnv := map[string][]string{}
	for e := range cands {
		us := uses[e]
		if len(us) == 0 {
			bad[e] = true
		}
		for _, u := range us {
			if u.env != us[0].env || u.val != us[0].val || u.val == "" || strings.Contains(u.val, "$") {
				bad[e] = true
			}
		}
		if !bad[e] {
			byEnv[us[0].env] = append(byEnv[us[0].env], e)
		}
	}
	// each rule that sets VAR sets all its header variables, and VAR is only ever set: the rule's own
	// [E=VAR:…] stays, the header reads it through env=
	envBad := map[string]bool{}
	for i, e := range envOf {
		if len(byEnv[e]) == 0 {
			continue
		}
		got := slices.Clone(follow[i])
		slices.Sort(got)
		want := slices.Clone(byEnv[e])
		slices.Sort(want)
		var gotC []string
		for _, n := range got {
			if cands[n] && !bad[n] {
				gotC = append(gotC, n)
			}
		}
		if !slices.Equal(gotC, want) {
			envBad[e] = true
		}
	}
	var reads func(ds []NDirective, top bool)
	reads = func(ds []NDirective, top bool) {
		for i, x := range ds {
			if n, v, ok := setVar(x); ok && strings.HasPrefix(n, "hp_e_") && len(byEnv[n[5:]]) > 0 && !(top && v == "") {
				envBad[n[5:]] = true
			}
			if _, ok := envOf[i]; top && ok {
				continue
			}
			args := x.Args
			if x.Name == "set" && len(args) == 2 {
				args = args[1:]
			}
			for _, a := range append([]string{x.Name}, args...) {
				for _, m := range hpRefRe.FindAllStringSubmatch(a, -1) {
					if e, ok := strings.CutPrefix(m[1], "hp_e_"); ok && len(byEnv[e]) > 0 {
						envBad[e] = true
					}
				}
			}
			reads(x.Block, false)
		}
	}
	reads(ds, true)
	fold := map[string]bool{}
	for env, es := range byEnv {
		if envBad[env] {
			continue
		}
		for _, e := range es {
			fold[e] = true
			if c.envHdr == nil {
				c.envHdr = map[string]envHdrv{}
			}
			c.envHdr[e] = envHdrv{env: env, val: uses[e][0].val}
		}
		c.lkReset[env] = true
	}
	if len(fold) == 0 {
		return ds
	}
	var out []NDirective
	for i, x := range ds {
		if n, _, ok := setVar(x); ok && fold[n] && drop[i] {
			continue
		}
		if _, n, _, ok := rSet(x); ok && fold[n] && drop[i] {
			continue
		}
		if a := ifArgs(x); x.Name == "if" && slices.Equal(a, []string{"$hp_lk", "=", "1"}) {
			var b []NDirective
			for _, y := range x.Block {
				if n, v, ok := setVar(y); ok && fold[n] && v == "" {
					continue
				}
				b = append(b, y)
			}
			if len(b) == 0 {
				continue
			}
			x.Block = b
		}
		out = append(out, x)
	}
	return out
}

// locHeaders reports whether a location sets headers of its own (headers() then puts expr= on the server ones).
func locHeaders(ds []NDirective) bool {
	var has func(ds []NDirective) bool
	has = func(ds []NDirective) bool {
		for _, x := range ds {
			switch x.Name {
			case "add_header", "more_set_headers", "more_clear_headers", "fastcgi_hide_header", "proxy_hide_header":
				return true
			}
			if has(x.Block) {
				return true
			}
		}
		return false
	}
	for _, x := range ds {
		if x.Name == "location" && !phpHandler(x) && has(x.Block) {
			return true
		}
		if x.Name != "location" && locHeaders(x.Block) {
			return true
		}
	}
	return false
}

// statusMap reads ToNginx's «map $status $hp_hN { default ""; 404 value; … }» (Header always … by status code):
// values in order with their codes.
func statusMap(x NDirective) ([]hstatv, bool) {
	if x.Name != "map" || len(x.Args) != 2 || x.Args[0] != "$status" || !hpHdrRe.MatchString(strings.TrimPrefix(x.Args[1], "$")) {
		return nil, false
	}
	var vs []hstatv
	for _, b := range x.Block {
		switch {
		case b.Name == "default" && len(b.Args) == 1 && b.Args[0] == "":
		case len(b.Args) == 1 && len(b.Name) == 3 && strings.Trim(b.Name, "0123456789") == "" && b.Args[0] != "" &&
			!strings.Contains(b.Args[0], "$"):
			i := slices.IndexFunc(vs, func(v hstatv) bool { return v.val == b.Args[0] })
			if i < 0 {
				vs = append(vs, hstatv{val: b.Args[0]})
				i = len(vs) - 1
			}
			vs[i].codes = append(vs[i].codes, b.Name)
		default:
			return nil, false
		}
	}
	return vs, len(vs) > 0
}

// ownFilter drops the internal emulation set / if (recursively, inside if and location).
func (c *acv) ownFilter(ds []NDirective, top bool) []NDirective {
	var out []NDirective
	for _, x := range ds {
		if n, v, ok := setVar(x); ok {
			switch {
			case hpGuardRe.MatchString(n) && v == "1" && top:
				// set $hp_hgN 1; if (!condition) { set $hp_hgN 0; } …; if ($hp_hgN = 1) { set $hp_hM …; }
				c.hguard[n] = []gterm{}
				delete(c.hdead, n)
			case hpGuardRe.MatchString(n) && v == "0" && top && c.hguard[n] != nil:
				c.hdead[n] = true
			case n == "hp_dsl" && v == "2" && top:
				c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), "DirectorySlash Off")
			case n == "hp_dsl" && v == "2":
				c.note(x.Line, "DirectorySlash Off for a subdirectory: move “DirectorySlash Off” to that directory’s .htaccess")
			case hpHdrRe.MatchString(n) && top:
				if v == "" {
					c.hdefs[n] = nil
				} else {
					c.hdefs[n] = append(c.hdefs[n], hdef{val: v})
				}
			case strings.HasPrefix(n, "hp_e_") && v == "" && top:
				// in Apache the environment variable is empty at the start of a pass anyway
			case dropVar(n):
			default:
				out = append(out, x)
			}
			continue
		}
		if top && c.ownRedirect(x) {
			continue
		}
		switch x.Name {
		case "if":
			a := ifArgs(x)
			if len(a) == 3 && a[0] == "$uri" && a[1] == "~" && a[2] == hpHtDeny && len(x.Block) == 1 && x.Block[0].Name == "return" {
				// in Apache, .ht* is closed by the main configuration (<Files ".ht*">)
				continue
			}
			refs := condRefs(x)
			drop := false
			for n := range refs {
				if ownCondDrop[n] || hpExrGuardRe.MatchString(n) {
					drop = true
				}
			}
			if drop {
				continue
			}
			if len(x.Block) == 1 && top {
				if n, v, ok := setVar(x.Block[0]); ok && v == "0" && c.hguard[n] != nil {
					if _, ok := c.guardTerm(a, true); ok {
						c.hguard[n] = append(c.hguard[n], gterm{a: a, neg: true})
					} else {
						c.hguard[n] = nil
					}
					continue
				}
				if n, _, ok := setVar(x.Block[0]); ok && hpHdrRe.MatchString(n) && len(a) == 3 && c.hdead[strings.TrimPrefix(a[0], "$")] {
					continue
				}
				if n, v, ok := setVar(x.Block[0]); ok && hpHdrRe.MatchString(n) {
					one := []gterm{{a: a}}
					_, ok1 := c.guardTerm(a, false)
					if g, ok := c.guardOf(a); ok {
						if g == "" {
							c.hbad[n] = true
						} else {
							c.hdefs[n] = append(c.hdefs[n], hdef{cond: g, val: v, terms: c.hguard[a[0][1:]]})
						}
					} else if m, ok := maskCond(a); ok {
						c.hdefs[n] = append(c.hdefs[n], hdef{mask: m, val: v, terms: one, bad: !ok1})
					} else if e, ok := envExpr(a); ok {
						c.hdefs[n] = append(c.hdefs[n], hdef{cond: e, val: v, terms: one, bad: !ok1})
					} else if e, ok := c.condTerm(a, false); ok {
						c.hdefs[n] = append(c.hdefs[n], hdef{cond: e, val: v, terms: one})
					} else {
						c.hbad[n] = true
					}
					continue
				}
			}
			if k := len(x.Block) - 1; k > 0 && x.Block[k].Name == "return" && len(x.Block[k].Args) == 1 {
				c.errCopies(x.Block[:k], x.Block[k].Args[0])
			}
			body := c.ownFilter(x.Block, false)
			if len(body) == 0 && len(x.Block) > 0 {
				continue
			}
			x.Block = body
			c.ownTargets(x.Block)
			out = append(out, x)
		case "location":
			if code, ok := strings.CutPrefix(strings.Join(x.Args, " "), "@hp_error"); ok {
				c.errCopies(x.Block, code)
			}
			x.Block = c.ownFilter(x.Block, false)
			out = append(out, x)
		default:
			c.ownTargets([]NDirective{x})
			out = append(out, x)
		}
	}
	return out
}

// errCopies notes "set $hp_hN $hp_hN_e" in a block that ends with error code code (return, @hp_errorNNN).
func (c *acv) errCopies(b []NDirective, code string) {
	if len(code) != 3 || strings.Trim(code, "0123456789") != "" {
		return
	}
	for _, d := range b {
		if n, v, ok := setVar(d); ok && hpHdrRe.MatchString(n) && strings.Trim(strings.TrimPrefix(v, "$"), "{}") == n+"_e" {
			c.ecodes[n] = append(c.ecodes[n], code)
		}
	}
}

// ownRedirect — translates ToNginx's Redirect / RedirectMatch (regex marked in $hp_alias) back to mod_alias.
func (c *acv) ownRedirect(x NDirective) bool {
	re, code, rem := "", 0, ""
	switch {
	case x.Name == "rewrite" && len(x.Args) == 3 && (x.Args[2] == "permanent" || x.Args[2] == "redirect"):
		re, rem = x.Args[0], strings.TrimSuffix(x.Args[1], "?")
		code = 302
		if x.Args[2] == "permanent" {
			code = 301
		}
	case x.Name == "if" && len(x.Block) == 1 && x.Block[0].Name == "return":
		a := ifArgs(x)
		if len(a) != 3 || a[0] != "$uri" || a[1] != "~" {
			return false
		}
		re = a[2]
		b := x.Block[0].Args
		n, err := strconv.Atoi(b[0])
		if err != nil || len(b) > 2 {
			return false
		}
		code = n
		if len(b) == 2 {
			rem = strings.TrimSuffix(b[1], "${is_args}${args}")
		}
	default:
		return false
	}
	if !c.aliasRe[re] {
		return false
	}
	rem = strings.TrimPrefix(rem, "${scheme}://${http_host}")
	if strings.Contains(strings.ReplaceAll(regexp.MustCompile(`\$[0-9]`).ReplaceAllString(rem, ""), "$$", ""), "$") {
		return false
	}
	line := fmt.Sprintf("Redirect %d", code)
	from, ok := "", false
	for _, suf := range []string{"(/.*)?$", "(.*)$"} {
		if lit, cut := strings.CutSuffix(strings.TrimPrefix(re, "^"), suf); cut && strings.HasPrefix(re, "^") {
			if u := unquoteMeta(lit); u != "" && (suf == "(/.*)?$" || strings.HasSuffix(u, "/")) {
				if r2, cut2 := strings.CutSuffix(rem, "$1"); cut2 || rem == "" {
					from, rem, ok = u, r2, true
				}
			}
		}
	}
	if ok {
		line += " " + aq(from)
	} else {
		line = fmt.Sprintf("RedirectMatch %d %s", code, aq(re))
	}
	if rem != "" {
		line += " " + aq(rem)
	}
	c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line), line)
	return true
}

// unquoteMeta — the string from which regexp.QuoteMeta would produce s; "" if there is no such string.
func unquoteMeta(s string) string {
	u := regexp.MustCompile(`\\(.)`).ReplaceAllString(s, "$1")
	if regexp.QuoteMeta(u) != s {
		return ""
	}
	return u
}

// escMark — an extra rewrite argument from ownTargets: the target ends with the path that Apache escapes by itself
// (no [NE]).
const escMark = "\x00hp_esc"

// ownTargets — $hp_ru / $hp_rune (the path as in the request, with the query string) in a redirect target: in Apache
// this is %{REQUEST_URI}, to which Apache appends the query string by itself.
func (c *acv) ownTargets(ds []NDirective) {
	for i := range ds {
		x := &ds[i]
		switch x.Name {
		case "rewrite":
			if len(x.Args) >= 2 {
				a := append([]string{}, x.Args...)
				for _, v := range []string{"${hp_ru}?", "${hp_rune}?"} {
					if strings.HasSuffix(a[1], v) {
						a[1] = strings.TrimSuffix(a[1], v) + "${uri}"
						if v == "${hp_ru}?" && len(a) <= 3 {
							// $hp_ru is the escaped path (the source rule had no [NE]): the reverse rule needs none
							a = append(a, escMark)
						}
					}
				}
				x.Args = a
			}
		case "return":
			if len(x.Args) == 2 && (x.Args[0] == "301" || x.Args[0] == "302") {
				// return 301 "…${hp_ru}" is the redirect to %{REQUEST_URI}: as the rewrite form above
				for _, v := range []string{"${hp_ru}", "${hp_rune}"} {
					if strings.HasSuffix(x.Args[1], v) {
						flag := "redirect"
						if x.Args[0] == "301" {
							flag = "permanent"
						}
						a := []string{"^/", strings.TrimSuffix(x.Args[1], v) + "${uri}", flag}
						if v == "${hp_ru}" {
							a = append(a, escMark)
						}
						x.Name, x.Args = "rewrite", a
						break
					}
				}
				if x.Name == "rewrite" {
					continue
				}
			}
			if len(x.Args) == 2 {
				a := append([]string{}, x.Args...)
				a[1] = strings.NewReplacer("${hp_ru}", "${request_uri}", "${hp_rune}", "${request_uri}").Replace(a[1])
				x.Args = a
			}
		}
	}
}

// maskCond — the condition "$uri ~ ToNginx file mask" → a <FilesMatch> regex.
func maskCond(a []string) (string, bool) {
	if len(a) != 3 || a[0] != "$uri" || (a[1] != "~" && a[1] != "~*") {
		return "", false
	}
	m, ok := maskOf(a[2])
	if !ok {
		return "", false
	}
	if a[1] == "~*" {
		m = "(?i)" + m
	}
	return m, true
}

// maskOf — a root filesPattern regex ("^/(?:.*/)?…") back to a <FilesMatch> regex (file name).
func maskOf(re string) (string, bool) {
	if !strings.HasPrefix(re, hpMaskPre) {
		return "", false
	}
	rest := re[len(hpMaskPre):]
	const rx = "(?=[^/]*$)[^/]*?(?:"
	if strings.HasPrefix(rest, rx) && strings.HasSuffix(rest, ")") {
		return strings.ReplaceAll(rest[len(rx):len(rest)-1], "(?<=/)", "^"), true
	}
	if strings.HasSuffix(rest, "$") && !strings.HasPrefix(rest, "(?") {
		return "^" + rest, true // <Files> with a glob pattern (globRegex)
	}
	return "", false
}

// ---------- cache lifetime ----------

type expEntry struct {
	mask, typ, val string // typ: space-separated types (two for js); val: "access plus N seconds" or off
	ext            string // "|"-separated extensions for by-type entries
	cond           string // ap_expr of an "off" entry by a condition other than the file name (<If>)
	env            string // ap_expr of a lifetime by a translation flag ($hp_e_X, e.g. the location label): set by
	// RewriteRule [E=] after <If> sections merge, so it goes as Header Cache-Control, like ToApache's location expires
	sec int64 // the lifetime of an env entry in seconds
	// with cond and typ: a type's lifetime within a subdirectory, <If cond> ExpiresByType </If>
}

var hpExpGuardRe = regexp.MustCompile(`^hp_ex\d+$`)

// apacheSameMime — extensions whose type in Apache's mime.types (httpd's own and Debian's /etc/mime.types) is the
// same as nginx's: no AddType for them, ToNginx would only note it as not needed.
var apacheSameMime = map[string]string{
	"css": "text/css", "gif": "image/gif", "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png",
	"pdf": "application/pdf", "html": "text/html", "htm": "text/html", "txt": "text/plain", "flv": "video/x-flv",
	"zip": "application/zip", "mp4": "video/mp4", "svg": "image/svg+xml", "webp": "image/webp",
}

// ownExpires — the server-level lifetime calculation "set $hp_exp off; … expires $hp_exp;" back to mod_expires.
func (c *acv) ownExpires(ds []NDirective) []NDirective {
	e, mod := -1, false
	for i, x := range ds {
		a := x.Args
		m := len(a) == 2 && a[0] == "modified"
		if m {
			a = a[1:]
		}
		if x.Name == "expires" && len(a) == 1 && strings.Trim(a[0], "${}") == "hp_exp" {
			e, mod = i, m
		}
	}
	// «expires modified $hp_exp»: every lifetime of the variable counts from the file change
	exp := func(v string) string {
		if mod && v != "off" {
			v = "modified " + v
		}
		return expApache(v)
	}
	if e < 0 {
		return ds
	}
	s := -1
	for i := e - 1; i >= 0; i-- {
		if n, v, ok := setVar(ds[i]); ok && n == "hp_exp" && v == "off" {
			s = i
			break
		}
	}
	if s < 0 {
		return ds
	}
	def := ""
	var ents []expEntry
	bad := false
	var keep []NDirective // other directives in between: translated as usual
	// set $hp_exN 1; if (!condition) { set $hp_exN 0; } …; if ($hp_exN = 1) { set $hp_exp off; } — ToNginx's
	// "Header set Cache-Control" with an expr of several comparisons; nil = a condition not expressible
	guards := map[string][]string{}
	raw := map[string][][]string{} // the guards' nginx conditions, to recognize a type's lifetime in a subdirectory
	for _, x := range ds[s+1 : e] {
		if n, v, ok := setVar(x); ok && n == "hp_exp" {
			if def = exp(v); def == "" {
				bad = true
			}
			continue
		} else if ok && hpExpGuardRe.MatchString(n) && v == "1" {
			guards[n] = []string{}
			continue
		}
		if x.Name != "if" || len(x.Block) != 1 {
			keep = append(keep, x)
			continue
		}
		a := ifArgs(x)
		n, v, ok := setVar(x.Block[0])
		if g, tracked := guards[n]; ok && tracked && v == "0" {
			if t, ok := c.guardTerm(a, true); ok && g != nil {
				guards[n] = append(g, t)
				raw[n] = append(raw[n], a)
			} else {
				guards[n] = nil
			}
			continue
		}
		if !ok || n != "hp_exp" {
			keep = append(keep, x)
			continue
		}
		if len(a) == 0 {
			bad = true
			continue
		}
		val := exp(v)
		var ent expEntry
		if m, ok := maskCond(a); ok {
			ent.mask = m
		} else if len(a) == 3 && a[0] == "$uri" && a[1] == "~*" && hpExtRe.MatchString(a[2]) {
			ext := hpExtRe.FindStringSubmatch(a[2])[1]
			ent.mask = `(?i)\.(?:` + ext + `)$`
			ent.typ, ent.ext = typeByExt(ext), ext
		} else if g := guards[strings.TrimPrefix(a[0], "$")]; len(a) == 3 && a[1] == "=" && a[2] == "1" && len(g) > 0 {
			// "off" from Header set Cache-Control, or a type's lifetime within a subdirectory (ToNginx re-applies
			// ExpiresByType under the subdirectory's ExpiresDefault)
			ent.cond = strings.Join(g, " && ")
			// ToNginx's ExpiresByType inside <If> (or of the subdirectory): one path condition and one extension
			// back to <If "path"> ExpiresByType </If> — a type's lifetime, not one for every response of the
			// extension, so it needs no redirect gate on the next round
			if r := raw[strings.TrimPrefix(a[0], "$")]; len(r) == 2 && val != "off" {
				for j, y := range r {
					if len(y) == 3 && y[0] == "$uri" && y[1] == "!~*" && hpExtRe.MatchString(y[2]) {
						ext := hpExtRe.FindStringSubmatch(y[2])[1]
						if t := typeByExt(ext); t != "" && len(r[1-j]) == 3 && r[1-j][0] == "$uri" {
							ent.cond, ent.typ, ent.ext = g[1-j], t, ext
						}
					}
				}
			}
		} else if t, ok := envExpr(a); ok {
			n, err := strconv.ParseInt(strings.TrimSuffix(v, "s"), 10, 64)
			if mod || err != nil || n <= 0 || !strings.HasSuffix(v, "s") {
				bad = true
				continue
			}
			ent.env, ent.sec = t, n
		} else if t, ok := c.condTerm(a, false); ok && len(a) == 3 && a[0] == "$uri" {
			// a lifetime or "off" by path, e.g. a subdirectory: if ($uri ~ "^/dir(?:/|$)") { set $hp_exp "3600s"; }
			ent.cond = t
		} else {
			bad = true
			continue
		}
		if val == "" {
			bad = true
			continue
		}
		ent.val = val
		if len(ents) > 0 && ents[len(ents)-1] == ent {
			continue
		}
		ents = append(ents, ent)
	}
	// <If> sections merge after <FilesMatch> (and among themselves in order): an entry by condition keeps its nginx
	// meaning only if no <FilesMatch> lifetime follows it
	for i, x := range ents {
		for _, y := range ents[i+1:] {
			// a lifetime <If> also turns ExpiresActive back on, so a later <FilesMatch> "off" would lose too
			if x.cond != "" && y.cond == "" && y.env == "" && (y.val != "off" || x.val != "off") {
				bad = true
			}
			// Header Cache-Control wins over any mod_expires lifetime, so nothing may follow it
			if x.env != "" && y.env == "" {
				bad = true
			}
		}
	}
	if bad {
		c.note(ds[e].Line, "cache expiry for subdirectories and complex expiry conditions are not converted: set ExpiresByType / ExpiresDefault in those directories’ .htaccess by hand")
	}
	lines := []string{fmt.Sprintf("# %s:%d", c.o.File, ds[s].Line), "ExpiresActive On"}
	if def != "" && def != "off" {
		lines = append(lines, "ExpiresDefault "+aq(def))
	}
	// extensions of the server's own types {}: their AddType comes from there
	own := map[string]bool{}
	for e := range c.keptExt {
		own[e] = true
	}
	for _, x := range ds {
		if x.Name == "types" {
			for _, t := range x.Block {
				for _, e := range t.Args {
					own[e] = true
				}
			}
		}
	}
	// nginx serves these extensions with its own mime.types; Apache's table depends on the distro (.rss:
	// application/x-rss+xml, .ico: image/vnd.microsoft.icon) and then ExpiresByType misses.
	added := map[string]bool{}
	addType := func(t, exts string) {
		if strings.Contains(t, " ") {
			return
		}
		var add []string
		for _, e := range strings.Split(exts, "|") {
			if nginxMime[e] == t && !own[e] && !added[e] && apacheSameMime[e] != t {
				add = append(add, "."+e)
				added[e] = true
			}
		}
		if len(add) > 0 {
			lines = append(lines, "AddType "+t+" "+strings.Join(add, " "))
		}
	}
	for _, x := range ents {
		if x.cond != "" && x.typ != "" {
			addType(x.typ, x.ext)
		}
	}
	// In Apache a type beats ExpiresDefault of any <FilesMatch> section: ExpiresByType only if no <FilesMatch>
	// with its own lifetime follows it (in nginx that one would override the type's lifetime).
	for i, x := range ents {
		if x.typ == "" || x.val == "off" || x.cond != "" {
			continue
		}
		ok := true
		for _, y := range ents[i+1:] {
			if y.val != "off" && y.env == "" && (y.ext == "" || extOverlap(x.ext, y.ext)) {
				ok = false
			}
		}
		if ok {
			addType(x.typ, x.ext)
			for _, t := range strings.Fields(x.typ) {
				lines = append(lines, "ExpiresByType "+t+" "+aq(x.val))
			}
			ents[i].mask = ""
		}
	}
	for _, x := range ents {
		if x.env != "" {
			e := "expr=" + x.env
			lines = append(lines, "Header unset Cache-Control "+aq(e),
				"Header always set Cache-Control "+aq("max-age="+strconv.FormatInt(x.sec, 10))+" "+aq(andExpr(e, okStatus)),
				"Header unset Expires "+aq(e))
			continue
		}
		if x.cond != "" {
			// "ExpiresActive On": an earlier "off" by condition must not keep the lifetime off
			in := []string{"    ExpiresActive On", "    ExpiresDefault " + aq(x.val)}
			if x.typ != "" {
				in = in[:1]
				for _, t := range strings.Fields(x.typ) {
					in = append(in, "    ExpiresByType "+t+" "+aq(x.val))
				}
			}
			if x.val == "off" {
				in = []string{"    ExpiresActive Off"}
			}
			lines = append(append(append(lines, "<If "+aqq(x.cond)+">"), in...), "</If>")
			continue
		}
		if x.mask == "" {
			continue
		}
		in := "    ExpiresDefault " + aq(x.val)
		if x.val == "off" {
			in = "    ExpiresActive Off"
		}
		lines = append(lines, "<FilesMatch "+aqq(x.mask)+">", in, "</FilesMatch>")
	}
	c.other = append(c.other, lines...)
	return slices.Concat(ds[:s], keep, ds[e+1:])
}

// expApache — a $hp_exp value ("3600s", "modified 3600s", off) in mod_expires format; "" if it cannot be parsed.
func expApache(v string) string {
	if v == "off" {
		return "off"
	}
	base := "access"
	if strings.HasPrefix(v, "modified ") {
		base, v = "modification", strings.TrimPrefix(v, "modified ")
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(v, "s"), 10, 64)
	if err != nil || !strings.HasSuffix(v, "s") {
		return ""
	}
	return fmt.Sprintf("%s plus %d seconds", base, n)
}

// typeByExt — file types (space-separated) for which ToNginx writes exactly this extension list; "" if none.
// js|mjs has two (text/javascript and application/javascript): Apache serves either, depending on mime.types.
func typeByExt(ext string) string {
	var keys []string
	for t := range mimeTypes {
		keys = append(keys, t)
	}
	sort.Strings(keys)
	var found []string
	for _, t := range keys {
		e, ok := mimeExt(t)
		if !ok {
			continue
		}
		if t == "text/html" {
			e += "|php"
		}
		if e == ext {
			found = append(found, t)
		}
	}
	return strings.Join(found, " ")
}

// extOverlap — whether two "a|b" lists share an extension.
func extOverlap(a, b string) bool {
	for _, x := range strings.Split(a, "|") {
		for _, y := range strings.Split(b, "|") {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

// aqq — a quoted regex without escaping backslashes: Apache strips "\" only before a quote.
func aqq(s string) string {
	return `"` + escQuotes(s) + `"`
}

// ---------- rules with the $hp_rN flag ----------

// ownRules folds rules of the form "set $hp_rN 0; if ($uri ~ …) { set $hp_rN 1; } if (…) { set $hp_rN 0; } … if
// ($hp_rN = 1) { action }" back into a single rule with RewriteCond (see hp_and in stmt). If other rules read the flag
// or the pattern is not recognized, the rule is translated as is (through environment variables).
func (c *acv) ownRules(ds []NDirective) []NDirective {
	ds = ownFrontAlias(ds)
	ds = c.ownRelTarget(ds)
	var out []NDirective
	for i := 0; i < len(ds); i++ {
		x := ds[i]
		if n, v, ok := setVar(x); ok && (v == "0" || v == "1") {
			if m := hpRuleRe.FindStringSubmatch(n); m != nil {
				r, pass, body, k, ok := c.andSeq(ds[i:], n)
				if ok && (r.flag && flagReads(ds, i, i+k, n) || !r.flag && !usedOutside(ds, i, i+k, n)) && !c.mapReads(n) {
					if r.relPfx != "" {
						c.relNote(x.Line, r.relPfx, r.relInt)
					}
					out = append(out, pass...)
					if r.mh != "" {
						if c.mhDone == nil {
							c.mhDone = map[string]bool{}
						}
						c.mhDone[r.mh] = true
					}
					c.ands = append(c.ands, r)
					out = append(out, NDirective{Name: "hp_and", Args: []string{strconv.Itoa(len(c.ands) - 1)}, Line: x.Line, Block: body})
					i += k - 1
					continue
				}
			}
		}
		out = append(out, x)
	}
	return out
}

func (c *acv) relNote(line int, pfx string, internal bool) {
	if internal {
		c.note(line, "the rewrite target starts with a variable: if its value turns out to be a relative path, Apache prefixes it with “/”, not %s as in the source rules", pfx)
		return
	}
	c.note(line, "the redirect target starts with a variable: if its value turns out to be a relative path, Apache prefixes it with “/”, not %s as in the source rules", pfx)
}

var hpPfxRe = regexp.MustCompile(`^hp_p\d+$`)

// ownRelTarget — a rule without conditions (or with one, «if (cond) { … }») whose target starts with a variable
// (ToNginx absTarget): the lines `set $hp_pK base; set $hp_tN target; if ($hp_tN ~ "^/") {…} …` and then
// `rewrite RE "${hp_pK}target" …` or `return 30x "${hp_pK}target"`. Apache adds the base by itself: the lines go, the target loses the prefix. The rules
// with the $hp_rN flag do the same in andSeq.
func (c *acv) ownRelTarget(ds []NDirective) []NDirective {
	refs := func(x NDirective, vs ...string) int {
		n := 0
		var walk func(NDirective)
		walk = func(x NDirective) {
			for _, a := range x.Args {
				for _, m := range hpRefRe.FindAllStringSubmatch(a, -1) {
					if slices.Contains(vs, m[1]) {
						n++
					}
				}
			}
			for _, b := range x.Block {
				walk(b)
			}
		}
		walk(x)
		return n
	}
	for i := 0; i < len(ds); i++ {
		pv, _, ok := setVar(ds[i])
		if !ok || !hpPfxRe.MatchString(pv) {
			continue
		}
		j, pfx, internal, ok := ownPrefix(ds[i:], pv)
		if !ok {
			continue
		}
		tv, _, _ := setVar(ds[i+1])
		r := -1
		for m := i + j; m < len(ds) && r < 0; m++ {
			if refs(ds[m], pv, tv) > 0 {
				r = m
			}
		}
		if r < 0 {
			continue
		}
		x := ds[r]
		wrap := x.Name == "if" && len(x.Block) == 1
		if wrap {
			// a rule with one condition: «if (cond) { rewrite … }»
			x = x.Block[0]
		}
		redirect := x.Name == "return" && len(x.Args) == 2 && slices.Contains([]string{"301", "302", "303", "307", "308"}, x.Args[0]) ||
			x.Name == "rewrite" && len(x.Args) == 3 && (x.Args[2] == "permanent" || x.Args[2] == "redirect")
		rewrite := x.Name == "rewrite" && (len(x.Args) == 2 || len(x.Args) == 3 && (x.Args[2] == "last" || x.Args[2] == "break"))
		if !(internal && rewrite || !internal && redirect) || !strings.HasPrefix(x.Args[1], "${"+pv+"}") || refs(ds[r], pv, tv) != 1 {
			continue
		}
		other := 0
		for m, y := range ds {
			if m < i || m >= i+j && m != r {
				other += refs(y, pv, tv)
			}
		}
		if other > 0 {
			continue
		}
		y := x
		y.Args = slices.Clone(x.Args)
		y.Args[1] = strings.TrimPrefix(x.Args[1], "${"+pv+"}")
		if wrap {
			w := ds[r]
			w.Block = []NDirective{y}
			y = w
		}
		if pfx != "/" {
			c.relNote(x.Line, pfx, internal)
		}
		out := append(slices.Clone(ds[:i]), ds[i+j:r]...)
		out = append(append(out, y), ds[r+1:]...)
		ds = out
		i--
	}
	return ds
}

// ownFrontAlias turns ToNginx's short form of the last internal rule next to Redirect ("set $V $hp_alias; if (cond)
// { set $V 1; } … if ($V = 0) { rewrite … last; }", $V = $hp_fcN or $hp_rN) into the usual flag form "set $V 1; if
// (cond) { set $V 0; } … if ($V = 1) { … }" for andSeq. $hp_alias only stops the rule after a Redirect hit, which
// mod_alias does in Apache by itself.
func ownFrontAlias(ds []NDirective) []NDirective {
	out := append([]NDirective{}, ds...)
	for i, x := range out {
		n, val, ok := setVar(x)
		if !ok || val != "$hp_alias" || !hpRuleRe.MatchString(n) {
			continue
		}
		flip := func(x NDirective, from, to string) (NDirective, bool) {
			a := ifArgs(x)
			if x.Name != "if" || len(a) != 3 || strings.Trim(a[0], "${}") != n || a[1] != "=" || a[2] != from {
				return x, false
			}
			y := x
			y.Args = append([]string{}, x.Args...)
			for j := range y.Args {
				if y.Args[j] == from || y.Args[j] == from+")" {
					y.Args[j] = strings.Replace(y.Args[j], from, to, 1)
				}
			}
			if slices.Equal(ifArgs(y), []string{a[0], "=", to}) {
				return y, true
			}
			return x, false
		}
		var conds, rule []int
		for j := i + 1; j < len(out); j++ {
			y := out[j]
			if y.Name == "if" && len(y.Block) == 1 && isSetTo(y.Block[0], n, "1") {
				conds = append(conds, j)
			} else if _, ok := flip(y, "0", "1"); ok {
				rule = append(rule, j)
			}
		}
		if len(conds) == 0 || len(rule) == 0 {
			continue
		}
		out[i].Args = []string{"$" + n, "1"}
		for _, j := range conds {
			y := out[j]
			y.Block = []NDirective{y.Block[0]}
			y.Block[0].Args = []string{"$" + n, "0"}
			out[j] = y
		}
		for _, j := range rule {
			out[j], _ = flip(out[j], "0", "1")
		}
	}
	return out
}

// usedOutside — whether flag v (or its $v_…) is read outside lines [from, to).
func usedOutside(ds []NDirective, from, to int, v string) bool {
	var walk func([]NDirective) bool
	walk = func(list []NDirective) bool {
		for _, x := range list {
			for _, a := range x.Args {
				for _, m := range hpRefRe.FindAllStringSubmatch(a, -1) {
					if m[1] == v || strings.HasPrefix(m[1], v+"_") {
						return true
					}
				}
			}
			if walk(x.Block) {
				return true
			}
		}
		return false
	}
	return walk(ds[:from]) || walk(ds[to:])
}

// flagReads: nothing before ds[from:to] mentions flag v, and after it v is only read as «if ($v = 1)» (an unset
// environment variable is not «1» either, so the flag needs no [E=v:0]).
func flagReads(ds []NDirective, from, to int, v string) bool {
	refs := func(a string) bool { return refsVar(a, v) }
	var walk func([]NDirective, bool) bool
	walk = func(list []NDirective, read bool) bool {
		for _, x := range list {
			a := ifArgs(x)
			isRead := x.Name == "if" && len(a) == 3 && strings.Trim(a[0], "${}") == v && a[1] == "=" && a[2] == "1"
			if !(read && isRead) && slices.ContainsFunc(x.Args, refs) || !walk(x.Block, read) {
				return false
			}
		}
		return true
	}
	return walk(ds[:from], false) && walk(ds[to:], true)
}

// refsVar: text a refers to flag variable v or one of its own ($v_1, $v_tK), not just to a name that contains it
// ($hp_e_hp_r1 or $hp_r10 for hp_r1).
func refsVar(a, v string) bool {
	for _, m := range hpRefRe.FindAllStringSubmatch(a, -1) {
		if m[1] == v || strings.HasPrefix(m[1], v+"_") {
			return true
		}
	}
	return false
}

func isSetTo(x NDirective, name, val string) bool {
	n, v, ok := setVar(x)
	return ok && n == name && v == val
}

// andSeq parses the rule with flag v from the start of seq. pass holds internal condition lines ($v_tK) that are
// translated as usual, before the rule; k is how many lines the rule takes.
func (c *acv) andSeq(seq []NDirective, v string) (r andRule, pass, body []NDirective, k int, ok bool) {
	r.line = seq[0].Line
	r.cItem = -1
	k = 1
	saves := map[string]string{}
	csaves := map[string]string{}
	pvars := map[string]bool{}
	_, init, _ := setVar(seq[0])
	if init == "0" {
		// set $v_N ""; — a group of the pattern that may not match ((.*)|$), used in a target with a variable prefix
		for k < len(seq) && func() bool {
			n, val, ok := setVar(seq[k])
			return ok && val == "" && regexp.MustCompile(`^`+v+`_[0-9]$`).MatchString(n)
		}() {
			k++
		}
		if k >= len(seq) || seq[k].Name != "if" || len(seq[k].Block) == 0 || !isSetTo(seq[k].Block[0], v, "1") {
			return r, nil, nil, 0, false
		}
		a := ifArgs(seq[k])
		if len(a) != 3 || a[0] != "$uri" {
			return r, nil, nil, 0, false
		}
		r.op, r.re = a[1], a[2]
		for _, s := range seq[k].Block[1:] {
			n, val, ok := setVar(s)
			if !ok || !strings.HasPrefix(n, v+"_") || !regexp.MustCompile(`^\$[0-9]$`).MatchString(val) {
				return r, nil, nil, 0, false
			}
			saves[n] = val
		}
		k++
	}
	isFlag := func(x NDirective) bool {
		a := ifArgs(x)
		return x.Name == "if" && len(a) == 3 && strings.Trim(a[0], "${}") == v && a[1] == "=" && a[2] == "1"
	}
	// set $v_tK "value"; — the test string of a condition that is not a single variable (ToNginx cond setup): it goes
	// back into the condition itself. ToNginx sets each one once and unconditionally, right before its condition.
	tRe := regexp.MustCompile(`^` + v + `_t\d+$`)
	tvals := map[string]string{}
	setT := func(x NDirective) (dup, ok bool) {
		tn, tv, ok := setVar(x)
		if !ok || !tRe.MatchString(tn) {
			return false, false
		}
		_, dup = tvals[tn]
		tvals[tn] = tv
		return dup, true
	}
loop:
	for k < len(seq) {
		x := seq[k]
		n, _, isSet := setVar(x)
		if dup, ok := setT(x); ok {
			if dup {
				return r, nil, nil, 0, false
			}
			k++
			continue
		}
		switch {
		case isSet && c.mhVary[n] && func() bool { _, val, _ := setVar(x); return val == "" }() && k+1 < len(seq) &&
			isFlag(seq[k+1]) && len(seq[k+1].Block) == 1:
			// set $hp_mhN ""; if ($v = 1) { set $hp_mhN "Names"; } — the Vary that mod_rewrite adds for the request
			// headers of the conditions when the rule fires (ToNginx matchSet): the conditions go back without [NV]
			bn, bv, ok := setVar(seq[k+1].Block[0])
			if !ok || bn != n || bv == "" || r.vary != nil {
				return r, nil, nil, 0, false
			}
			for _, h := range strings.Split(bv, ",") {
				r.vary = append(r.vary, strings.TrimSpace(h))
			}
			r.mh = n
			k += 2
			continue
		case isSet && n == "hp_qsa":
			pass = append(pass, x)
		case x.Name == "if" && len(x.Block) == 1 && func() bool {
			bn, _, ok := setVar(x.Block[0])
			return ok && bn == "hp_qsa"
		}():
			pass = append(pass, x)
		case x.Name == "if" && len(x.Block) == 1 && func() bool {
			bn, _, ok := setVar(x.Block[0])
			return ok && strings.HasPrefix(bn, v+"_t")
		}():
			return r, nil, nil, 0, false
		case x.Name == "if" && len(ifArgs(x)) == 3 && strings.Trim(ifArgs(x)[0], "${}") == v && ifArgs(x)[2] == "1a":
			// rules do not run after Redirect (ToNginx aliasMark): that is how Apache behaves anyway
		case x.Name == "if" && len(x.Block) == 1 && isSetTo(x.Block[0], v, "0"):
			a := ifArgs(x)
			if len(a) == 3 && strings.Trim(a[0], "${}") == "hp_sub" && a[1] == "=" && a[2] == "1" {
				r.ns = true
			} else {
				r.items = append(r.items, andItem{xs: []NDirective{x}, neg: true})
			}
		case isSet && regexp.MustCompile(`^hp_p\d+$`).MatchString(n):
			// prefix of a relative redirect target (ToNginx absTarget): Apache adds it by itself
			j, pfx, internal, ok := ownPrefix(seq[k:], n)
			if !ok {
				return r, nil, nil, 0, false
			}
			if pfx != "/" {
				r.relPfx, r.relInt = pfx, internal
			}
			pvars[n] = true
			k += j
			continue
		case isSet && strings.HasPrefix(n, v+"_g"):
			var grp []NDirective
			k++
			for k < len(seq) {
				if dup, ok := setT(seq[k]); ok {
					if dup {
						return r, nil, nil, 0, false
					}
					k++
					continue
				}
				if seq[k].Name != "if" || len(seq[k].Block) == 0 || !isSetTo(seq[k].Block[0], n, "1") {
					break
				}
				y := seq[k]
				if len(y.Block) > 1 {
					// condition %N: $v_cN = $N of this condition. In an [OR] group every condition that matches saves
					// them, and ToNginx writes the group in reverse, so the last write is Apache's first match.
					for _, b := range y.Block[1:] {
						bn, bv, ok := setVar(b)
						if !ok || !strings.HasPrefix(bn, v+"_c") || !regexp.MustCompile(`^\$[0-9]$`).MatchString(bv) ||
							strings.TrimPrefix(bn, v+"_c") != bv[1:] || r.cItem >= 0 && r.cItem != len(r.items) {
							return r, nil, nil, 0, false
						}
						csaves[bn] = bv[1:]
					}
					r.cItem = len(r.items)
					y.Block = y.Block[:1]
				}
				grp = append(grp, y)
				k++
			}
			if k >= len(seq) || len(grp) == 0 || !isSetTo(seq[k].Block0(), v, "0") {
				return r, nil, nil, 0, false
			}
			a := ifArgs(seq[k])
			if len(a) != 3 || strings.Trim(a[0], "${}") != n || a[1] != "=" || a[2] != "0" {
				return r, nil, nil, 0, false
			}
			r.items = append(r.items, andItem{xs: grp})
		case isFlag(x):
			k++
			if len(x.Block) == 1 {
				if bn, _, ok := setVar(x.Block[0]); ok && strings.HasPrefix(bn, "hp_e_") {
					body = append(body, x.Block[0])
					continue
				}
			}
			body = append(body, x.Block...)
			break loop
		default:
			break loop
		}
		k++
	}
	if len(body) == 0 {
		// set $v 0; if ($uri ~ re) { set $v 1; } if (…) { set $v 0; } … with no action: a flag later rules read
		// (ToNginx's [S=N] skips) — one rule that sets it, [E=v:1]
		if init != "0" || r.op == "" || len(saves)+len(pvars)+len(pass) > 0 || r.cItem >= 0 || r.vary != nil {
			return r, nil, nil, 0, false
		}
		r.flag = true
		body = []NDirective{{Name: "set", Args: []string{"$" + v, "1"}, Line: seq[0].Line}}
	}
	if !andTests(r.items, tvals, saves, v) {
		return r, nil, nil, 0, false
	}
	if r.vary != nil && !varyCovered(r.items, r.vary) {
		return r, nil, nil, 0, false
	}
	for _, x := range pass {
		if strings.Contains(strings.Join(x.Args, " "), v+"_t") || strings.Contains(fmt.Sprint(x.Block), v+"_t") {
			return r, nil, nil, 0, false
		}
	}
	// $v_N — rule pattern groups: in the action they are $N of the $uri regex, if it becomes the RewriteRule pattern.
	rep := map[string]string{}
	for n, val := range saves {
		rep["${"+n+"}"] = val
	}
	for n, val := range csaves {
		rep["${"+n+"}"] = "${hp_pc" + val + "}" // %N: see avar
	}
	for i := range body {
		a := append([]string{}, body[i].Args...)
		for j := range a {
			for pv := range pvars {
				if (body[i].Name == "rewrite" && j == 1 || body[i].Name == "return" && j == 1) && strings.HasPrefix(a[j], "${"+pv+"}") {
					a[j] = strings.TrimPrefix(a[j], "${"+pv+"}")
				}
			}
			for from, to := range rep {
				a[j] = strings.ReplaceAll(a[j], from, to)
			}
			if !r.flag && refsVar(a[j], v) || hpRefRe.MatchString(a[j]) && regexp.MustCompile(`\$\{?hp_[pt]\d+\b`).MatchString(a[j]) {
				return r, nil, nil, 0, false
			}
		}
		body[i].Args = a
	}
	if len(saves) > 0 {
		if _, ok := uriRule(r.re); !ok || r.op != "~" {
			return r, nil, nil, 0, false
		}
	}
	return r, pass, body, k, true
}

// andTests puts the test strings of $v_tK back into the conditions: if ($v_tK ~ re) → if ("value" ~ re). In the value
// ${v_N} (a group of the rule pattern) becomes ${hp_prN} — $N of RewriteCond, see avar. A value with other flag
// variables (%N of an earlier condition, ${v_cN}) is not folded: false.
func andTests(items []andItem, tvals, saves map[string]string, v string) bool {
	for i := range items {
		xs := slices.Clone(items[i].xs)
		for j, y := range xs {
			a := ifArgs(y)
			if len(a) != 3 || !strings.HasPrefix(a[0], "$") {
				continue
			}
			val, ok := tvals[strings.Trim(a[0], "${}")]
			if !ok {
				continue
			}
			for n, g := range saves {
				val = strings.ReplaceAll(val, "${"+n+"}", "${hp_pr"+g[1:]+"}")
			}
			if strings.Contains(val, v) || regexp.MustCompile(`\$\{?hp_[pt]\d+\b`).MatchString(val) {
				return false
			}
			y.Args = []string{"(", val, a[1], a[2], ")"}
			xs[j] = y
		}
		for _, y := range xs {
			if strings.Contains(strings.Join(y.Args, " "), v+"_t") {
				return false
			}
		}
		items[i].xs = xs
	}
	return true
}

// ownPrefix — ToNginx absTarget lines: `set $hp_pK "${scheme}://${http_host}/DIR/"; set $hp_tN target; if
// ($hp_tN ~ "^/") {…} [if ($hp_tN ~* "^scheme://") {…}]`, for an internal rewrite `set $hp_pK "/DIR/"; …` with the
// first check only. Returns the number of lines, the base "/DIR/" and whether the form is the internal one.
func ownPrefix(seq []NDirective, pv string) (int, string, bool, bool) {
	_, val, _ := setVar(seq[0])
	pfx, ok := strings.CutPrefix(val, "${scheme}://${http_host}")
	internal := !ok
	if internal {
		pfx = val
	}
	if !strings.HasPrefix(pfx, "/") || !strings.HasSuffix(pfx, "/") || strings.ContainsAny(pfx, "$\\\"") || len(seq) < 3 {
		return 0, "", false, false
	}
	tv, _, ok := setVar(seq[1])
	if !ok || !regexp.MustCompile(`^hp_t\d+$`).MatchString(tv) {
		return 0, "", false, false
	}
	end := 4
	if internal {
		end = 3
	}
	j := 2
	for j < len(seq) && j < end && seq[j].Name == "if" && len(seq[j].Block) == 1 {
		a := ifArgs(seq[j])
		bn, _, ok := setVar(seq[j].Block[0])
		if len(a) != 3 || strings.Trim(a[0], "${}") != tv || !ok || bn != pv {
			break
		}
		j++
	}
	if j < 3 {
		return 0, "", false, false
	}
	return j, pfx, internal, true
}

// Block0 — the first directive of the block (empty if there is no block).
func (x NDirective) Block0() NDirective {
	if len(x.Block) == 0 {
		return NDirective{}
	}
	return x.Block[0]
}

// negateConds — negation of ifCond conditions: "and" → "or" of negations, and vice versa.
func negateConds(a []acond) ([]acond, bool) {
	flip := func(p string) string {
		if strings.HasPrefix(p, "!") {
			return p[1:]
		}
		return "!" + p
	}
	ors := 0
	for _, x := range a[:len(a)-1] {
		for _, f := range x.flags {
			if f == "OR" {
				ors++
			}
		}
	}
	allOr := ors == len(a)-1 && len(a) > 1
	if ors != 0 && !allOr {
		return nil, false
	}
	out := make([]acond, len(a))
	for i, x := range a {
		var fl []string
		for _, f := range x.flags {
			if f != "OR" {
				fl = append(fl, f)
			}
		}
		if !allOr && i < len(a)-1 {
			fl = append(fl, "OR")
		}
		out[i] = acond{test: x.test, pat: flip(x.pat), flags: fl}
	}
	return out, true
}

// andEmit — an andRule rule: RewriteCond conditions and the action with the pattern from the $uri check.
func (c *acv) andEmit(x NDirective, gate []acond) {
	c.inAnd = true
	defer func() { c.inAnd = false }()
	idx, _ := strconv.Atoi(x.Args[0])
	r := c.ands[idx]
	var conds []acond
	pat := ""
	if r.op != "" {
		nc, neg := strings.HasSuffix(r.op, "*"), strings.HasPrefix(r.op, "!")
		if p, ok := uriRule(r.re); ok && !nc && !neg {
			pat = p
		} else {
			a := acond{test: "%{REQUEST_URI}", pat: r.re}
			if neg {
				a.pat = "!" + r.re
			}
			if nc {
				a.flags = []string{"NC"}
			}
			conds = append(conds, a)
		}
	}
	cIdx := -1
	for ii, it := range r.items {
		if ii == r.cItem {
			// the conditions after the one with %N must not overwrite its groups; inside an [OR] group the
			// order goes back to the source one (see andSeq)
			cIdx = len(conds) + len(it.xs) - 1
			if len(it.xs) > 1 {
				it.xs = slices.Clone(it.xs)
				slices.Reverse(it.xs)
			}
		}
		var list []acond
		for _, y := range it.xs {
			a, err := c.ifCond(y)
			if err != nil {
				c.note(y.Line, "if: %v", err)
				c.lostRefusal(r.line, x.Block)
				return
			}
			if it.neg {
				var ok bool
				if a, ok = negateConds(a); !ok {
					c.note(y.Line, "the rule’s condition cannot be written with RewriteCond — the rule is not converted")
					c.lostRefusal(r.line, x.Block)
					return
				}
			} else if len(a) != 1 {
				c.note(y.Line, "an [OR] condition cannot be written as one RewriteCond line — the rule is not converted")
				c.lostRefusal(r.line, x.Block)
				return
			}
			list = append(list, a...)
		}
		if !it.neg {
			for j := range list[:len(list)-1] {
				list[j].flags = append(list[j].flags, "OR")
			}
		}
		conds = append(conds, list...)
	}
	for i := range conds {
		for _, m := range varyNameRe.FindAllStringSubmatch(conds[i].test, -1) {
			for _, n := range r.vary {
				if varyHdrKey(n) != varyHdrKey(m[1]) {
					continue
				}
				conds[i].vary = true
				if conds[i].test == m[0] {
					// the name as the source spelled it: mod_rewrite puts it into Vary as written
					conds[i].test = "%{HTTP:" + n + "}"
				}
			}
		}
	}
	if cIdx >= 0 {
		for _, a := range conds[cIdx+1:] {
			if a.regex() {
				c.note(r.line, "%%N backreferences: another expression follows the condition with groups — the rule is not converted")
				c.lostRefusal(r.line, x.Block)
				return
			}
		}
	}
	if r.ns {
		c.extra = []string{"NS"}
	}
	c.andPat = pat
	defer func() { c.extra, c.andPat = nil, "" }()
	first := true
	for _, b := range x.Block {
		line := 0
		if first {
			line, first = r.line, false
		}
		b.Line = line
		switch b.Name {
		case "rewrite":
			if pat != "" && len(b.Args) >= 2 && b.Args[0] == "^" {
				b.Args = append([]string{r.re}, b.Args[1:]...)
			}
			c.rewrite(b, gate, conds)
		case "return":
			c.ret(b, gate, conds, 0, "")
		case "set":
			c.set(b, gate, conds, 0, "")
		case "break":
			p := pat
			if p == "" {
				p = "^"
			}
			c.brk(b.Line, append(append([]acond{}, gate...), conds...), p)
		default:
			c.note(r.line, "directive %s inside if is not converted", b.Name)
		}
	}
}

// ownHeader — add_header Name $hp_hN: variable values by file mask → Header in <FilesMatch>.
func (c *acv) ownHeader(x NDirective, pre, act, expr string) bool {
	if len(x.Args) < 2 {
		return false
	}
	n := strings.Trim(strings.TrimPrefix(x.Args[1], "$"), "{}")
	if !hpHdrRe.MatchString(n) || !strings.HasPrefix(x.Args[1], "$") {
		return false
	}
	manual := func() bool {
		c.note(x.Line, "add_header %s: a conditional value is not converted — set the Header in <FilesMatch> by hand", x.Args[0])
		return true
	}
	if c.hbad[n] {
		return manual()
	}
	defs, ok := c.hresolve(c.hdefs[n])
	if !ok {
		return manual()
	}
	// ToNginx's error page values ($hp_hN_e, copied into $hp_hN before return 403 and in @hp_errorNNN): the status
	// keeps them apart, since r->status survives the ErrorDocument redirect.
	if codes := c.ecodes[n]; len(codes) > 0 && len(x.Args) > 2 && x.Args[2] == "always" {
		if _, has := c.hdefs[n+"_e"]; has && !c.hbad[n+"_e"] {
			if edefs, ok := c.hresolve(c.hdefs[n+"_e"]); ok {
				re := "/^(" + strings.Join(slices.Compact(slices.Sorted(slices.Values(codes))), "|") + ")$/"
				var all []hdef
				for _, d := range defs {
					d.cond = andCond("%{REQUEST_STATUS} !~ "+re, d.cond)
					all = append(all, d)
				}
				for _, d := range edefs {
					d.cond = andCond("%{REQUEST_STATUS} =~ "+re, d.cond)
					all = append(all, d)
				}
				defs = all
			}
		}
	}
	for _, d := range defs {
		val, err := c.hval(d.val)
		if err != nil {
			c.note(x.Line, "add_header %s: %v", x.Args[0], err)
			continue
		}
		s := pre + act + " " + x.Args[0] + " " + aq(val)
		switch {
		case d.cond != "" && expr != "":
			s += " " + aq("expr=("+strings.TrimPrefix(expr, "expr=")+") && ("+d.cond+")")
		case d.cond != "":
			s += " " + aq("expr="+d.cond)
		case expr != "":
			s += " " + aq(expr)
		}
		c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line))
		if d.mask == "" {
			c.other = append(c.other, s)
		} else {
			c.other = append(c.other, "<FilesMatch "+aqq(d.mask)+">", "    "+s, "</FilesMatch>")
		}
	}
	return true
}

func andCond(a, b string) string {
	if b == "" {
		return a
	}
	return a + " && " + b
}

// hresolve — the values of one $hp_hN variable as Header lines: several conditional values become exclusive
// conditions (nginx keeps the last value that matched).
func (c *acv) hresolve(defs []hdef) ([]hdef, bool) {
	if len(defs) <= 1 {
		return defs, true
	}
	same, always := true, false
	for _, d := range defs {
		same = same && d.val == defs[0].val
		always = always || d.terms == nil
	}
	if same && always {
		return []hdef{{val: defs[0].val}}, true
	}
	vals, pieces, ok := c.exclusive(defs)
	if !ok {
		return nil, false
	}
	var out []hdef
	for i, p := range pieces {
		var es []string
		for _, t := range p {
			e, _ := c.guardTerm(t.a, t.neg)
			es = append(es, e)
		}
		out = append(out, hdef{val: vals[i], cond: strings.Join(es, " && ")})
	}
	return out, true
}

// ownAuth — ToNginx password protection ($hp_auth / $hp_authf variables per directory) back to AuthType: the root goes
// into the root .htaccess, a subdirectory into its own .htaccess (Split) or into <If> by URI. Order is kept: deeper
// comes later, since in Apache a later section replaces the Require of an earlier one.
func (c *acv) ownAuth(ds []NDirective) []NDirective {
	start := -1
	for i := 0; i+1 < len(ds); i++ {
		if isSetTo(ds[i], "hp_auth", "off") {
			if n, _, ok := setVar(ds[i+1]); ok && n == "hp_authf" {
				start = i
				break
			}
		}
	}
	if start < 0 {
		return ds
	}
	type ent struct {
		dir, realm, file string
		line             int
		expr             string // protection under an <If> condition (ToNginx $hp_hgN flag): ap_expr expression
	}
	var ents []ent
	pair := func(b []NDirective) (realm, file string, ok bool) {
		if len(b) == 1 && isSetTo(b[0], "hp_auth", "off") {
			return "", "", true
		}
		if len(b) != 2 {
			return "", "", false
		}
		n1, v1, ok1 := setVar(b[0])
		n2, v2, ok2 := setVar(b[1])
		if !ok1 || !ok2 || n1 != "hp_auth" || n2 != "hp_authf" || v1 == "off" {
			return "", "", false
		}
		return v1, v2, true
	}
	dirRe := regexp.MustCompile(`^\^(/[^()|?*+\[\]{}$^]*)\(\?:/\|\$\)$`)
	end := -1
	for j := start + 2; j < len(ds); j++ {
		x := ds[j]
		if x.Name == "auth_basic" && len(x.Args) == 1 && x.Args[0] == "$hp_auth" && j+1 < len(ds) &&
			ds[j+1].Name == "auth_basic_user_file" && len(ds[j+1].Args) == 1 && ds[j+1].Args[0] == "$hp_authf" {
			end = j + 1
			break
		}
		if n, _, _ := setVar(x); x.Name == "set" && !strings.HasPrefix(n, "hp_hg") {
			k := j + 1
			if !isSetTo(x, "hp_auth", "off") {
				k = j + 2
			}
			if k > len(ds) {
				return ds
			}
			r, f, ok := pair(ds[j:k])
			if !ok {
				return ds
			}
			ents = append(ents, ent{dir: "/", realm: r, file: f, line: x.Line})
			j = k - 1
			continue
		}
		if n, v, ok := setVar(x); ok && strings.HasPrefix(n, "hp_hg") && v == "1" {
			// set $hp_hgN 1; if (!condition) { set $hp_hgN 0; } …; if ($hp_hgN = 1) { set $hp_auth …; }
			var terms []string
			k := j + 1
			for ; k < len(ds) && ds[k].Name == "if" && len(ds[k].Block) == 1 && isSetTo(ds[k].Block[0], n, "0"); k++ {
				t, ok := c.condTerm(ifArgs(ds[k]), true)
				if !ok {
					return ds
				}
				terms = append(terms, t)
			}
			fa := ifArgs(ds[min(k, len(ds)-1)])
			if k >= len(ds) || len(terms) == 0 || len(fa) != 3 || fa[0] != "$"+n || fa[1] != "=" || fa[2] != "1" {
				return ds
			}
			r, f, ok := pair(ds[k].Block)
			if !ok {
				return ds
			}
			ents = append(ents, ent{realm: r, file: f, line: x.Line, expr: strings.Join(terms, " && ")})
			j = k
			continue
		}
		a := ifArgs(x)
		if x.Name != "if" || len(a) != 3 {
			return ds
		}
		m := dirRe.FindStringSubmatch(a[2])
		if a[0] != "$uri" || a[1] != "~" || m == nil {
			t, ok := c.condTerm(a, false)
			if !ok {
				return ds
			}
			r, f, ok := pair(x.Block)
			if !ok {
				return ds
			}
			ents = append(ents, ent{realm: r, file: f, line: x.Line, expr: t})
			continue
		}
		r, f, ok := pair(x.Block)
		if !ok {
			return ds
		}
		d := unquoteMeta(m[1])
		if d == "" {
			return ds
		}
		ents = append(ents, ent{dir: d, realm: r, file: f, line: x.Line})
	}
	if end < 0 {
		return ds
	}
	protected, inIf := false, false
	for _, e := range ents {
		protected = protected || e.realm != ""
		inIf = inIf || e.expr != "" || (e.dir != "/" && !c.o.Split)
	}
	if protected && inIf {
		// like a location <If> with a password: DirectoryIndex subrequests to missing files go without one
		c.authAny = true
	}
	for _, e := range ents {
		lines := []string{"AuthType None", "Require all granted"}
		if e.realm != "" {
			lines = []string{"AuthType Basic", "AuthName " + aq(e.realm), "AuthUserFile " + aq(e.file), "Require valid-user"}
			c.note(e.line, "AuthUserFile %s is a path on the old server: copy the password file and fix the path (the htpasswd format is shared)", e.file)
		}
		from := fmt.Sprintf("# %s:%d", c.o.File, e.line)
		switch {
		case e.expr != "":
			if c.ifBody == nil {
				c.ifBody = map[string][]string{}
				c.ifExpr = map[string]string{}
			}
			name := fmt.Sprintf("hp_auth:%d", e.line)
			c.ifOrder = append(c.ifOrder, name)
			c.ifExpr[name] = e.expr
			c.ifBody[name] = append([]string{"    " + from}, indent(lines)...)
		case e.dir == "/":
			c.other = append(c.other, from)
			c.other = append(c.other, lines...)
		case c.o.Split:
			if c.files == nil {
				c.files = map[string][]string{}
			}
			f := strings.TrimPrefix(e.dir, "/") + "/.htaccess"
			c.files[f] = append(c.files[f], from)
			c.files[f] = append(c.files[f], lines...)
		default:
			if c.ifBody == nil {
				c.ifBody = map[string][]string{}
				c.ifExpr = map[string]string{}
			}
			name := fmt.Sprintf("hp_auth:%d", e.line)
			c.ifOrder = append(c.ifOrder, name)
			c.ifExpr[name] = "%{REQUEST_URI} =~ m#" + regionPattern(e.dir) + "#"
			c.ifBody[name] = append([]string{"    " + from}, indent(lines)...)
		}
	}
	out := append([]NDirective{}, ds[:start]...)
	return append(out, ds[end+1:]...)
}

// condTerm — an nginx condition (conditional protection and headers) `$var ~ "re"` as an ap_expr condition; neg writes the inverse (the flag reset condition).
func (c *acv) condTerm(a []string, neg bool) (string, bool) {
	if len(a) != 3 || !nvarRe.MatchString(a[0]) || len(nvarRe.FindString(a[0])) != len(a[0]) ||
		strings.ContainsAny(a[2], "#\"") {
		return "", false
	}
	v, err := c.aval(a[0], 0, 0)
	if err != nil {
		return "", false
	}
	op := a[1]
	not := strings.HasPrefix(op, "!")
	op = strings.TrimPrefix(op, "!")
	if op != "~" && op != "~*" {
		return "", false
	}
	if neg {
		not = !not
	}
	e := v + " =~ m#" + a[2] + "#"
	if not {
		e = v + " !~ m#" + a[2] + "#"
	}
	if op == "~*" {
		e += "i"
	}
	return e, true
}

func indent(a []string) []string {
	out := make([]string, len(a))
	for i, s := range a {
		out[i] = "    " + s
	}
	return out
}

// okMap reads ToNginx's «map $upstream_status:$status $hp_hN { ["~:304$" "";] "~^:(?:2..[|304])$" V; "~^:" "";
// default V; }» (okHeader: Apache's plain Header) and returns V.
func okMap(x NDirective) (string, bool) {
	if x.Name != "map" || len(x.Args) != 2 || x.Args[0] != "$upstream_status:$status" || !hpOkRe.MatchString(strings.TrimPrefix(x.Args[1], "$")) {
		return "", false
	}
	bs := x.Block
	if len(bs) == 4 && bs[0].Name == "~:304$" && len(bs[0].Args) == 1 && bs[0].Args[0] == "" {
		bs = bs[1:]
	}
	if len(bs) != 3 || (bs[0].Name != "~^:(?:2..)$" && bs[0].Name != "~^:(?:2..|304)$") || len(bs[0].Args) != 1 ||
		bs[1].Name != "~^:" || len(bs[1].Args) != 1 || bs[1].Args[0] != "" ||
		bs[2].Name != "default" || len(bs[2].Args) != 1 || bs[2].Args[0] != bs[0].Args[0] || bs[0].Args[0] == "" {
		return "", false
	}
	return bs[0].Args[0], true
}
