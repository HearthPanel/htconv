// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Maps by the response type — map $sent_http_content_type $x { … } with «add_header Name $x» or «expires $x», as in
// h5bp's server configs. nginx picks the value as the response goes out; Apache's Header expr= sees the same type as
// %{CONTENT_TYPE} at that moment, and mod_expires keys its lifetimes by type, so both come back without rewrite rules.

// ctMap — the map behind val when val is exactly one variable of a map by $sent_http_content_type.
func (c *acv) ctMap(val string) *vmap {
	if !strings.HasPrefix(val, "$") || nvarRe.FindString(val) != val {
		return nil
	}
	m := c.vmaps[strings.Trim(val[1:], "{}")]
	if m == nil || strings.Trim(m.src, "${}") != "sent_http_content_type" {
		return nil
	}
	return m
}

// ctOrder — the keys in nginx's order of trying: exact keys first, then the regexes as written; keys at the end with
// the default's value are dropped (no key after them to shadow, the default gives the same).
func ctOrder(m *vmap, canon func(string) string) []vkey {
	var ex, res []vkey
	for _, k := range m.keys {
		if k.re {
			res = append(res, k)
		} else {
			ex = append(ex, k)
		}
	}
	ks := append(ex, res...)
	for len(ks) > 0 && canon(ks[len(ks)-1].val) == canon(m.def) {
		ks = ks[:len(ks)-1]
	}
	return ks
}

// ctMatch — the key's test in Go (exact keys: case-insensitively, as nginx lowercases them); false if the regex is not
// RE2.
func ctMatch(k vkey) (func(string) bool, bool) {
	if !k.re {
		lk := strings.ToLower(k.key)
		return func(s string) bool { return strings.ToLower(s) == lk }, true
	}
	p := k.key
	if k.nc {
		p = "(?i)" + p
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, false
	}
	return re.MatchString, true
}

// ctTest — %{CONTENT_TYPE} =~ (neg: !~) one regex for all the keys, so that ToNginx reads it back as one condition.
func ctTest(ks []vkey, neg bool) (string, bool) {
	allNC := true
	for _, k := range ks {
		allNC = allNC && k.nc
	}
	var parts []string
	for _, k := range ks {
		p := k.key
		if !k.re {
			p = "^" + regexp.QuoteMeta(k.key) + "$"
		}
		switch {
		case k.nc && !allNC:
			p = "(?i:" + p + ")"
		case len(ks) > 1:
			p = "(?:" + p + ")"
		}
		parts = append(parts, p)
	}
	re := strings.Join(parts, "|")
	if strings.Contains(re, `"`) {
		return "", false
	}
	op := "=~"
	if neg {
		op = "!~"
	}
	for _, d := range []string{"#", "|", "!", "%", ",", ";"} {
		if !strings.Contains(re, d) {
			s := "%{CONTENT_TYPE} " + op + " m" + d + re + d
			if allNC {
				s += "i"
			}
			return s, true
		}
	}
	return "", false
}

// ctBranch — the responses that get val: the type matches one of pos (none: the default) and none of neg.
type ctBranch struct {
	val      string
	pos, neg []vkey
	cond     string // ap_expr without "expr="; empty: every response
}

// ctBranches — the map as branches that exclude each other (first match, as in nginx): a run of keys with the same
// value is one branch, the keys before it its exclusions. An exact key before it is left out when none of the run's
// keys could match its text. canon gives a value's canonical form (expires: the lifetime in seconds), which is also
// the branch's val.
func (c *acv) ctBranches(m *vmap, canon func(string) string) ([]ctBranch, bool) {
	ks := ctOrder(m, canon)
	var bs []ctBranch
	for i := 0; i < len(ks); {
		j := i + 1
		for j < len(ks) && canon(ks[j].val) == canon(ks[i].val) {
			j++
		}
		var neg []vkey
		for _, e := range ks[:i] {
			c.spend(100)
			if !e.re && !slices.ContainsFunc(ks[i:j], func(p vkey) bool {
				f, ok := ctMatch(p)
				return !ok || p.re && !p.nc || f(e.key)
			}) {
				continue
			}
			neg = append(neg, e)
		}
		bs = append(bs, ctBranch{val: canon(ks[i].val), pos: ks[i:j], neg: neg})
		i = j
	}
	bs = append(bs, ctBranch{val: canon(m.def), neg: ks})
	for i, b := range bs {
		var parts []string
		for _, p := range []struct {
			ks  []vkey
			neg bool
		}{{b.pos, false}, {b.neg, true}} {
			if len(p.ks) == 0 {
				continue
			}
			s, ok := ctTest(p.ks, p.neg)
			if !ok {
				return nil, false
			}
			c.grow(len(s))
			parts = append(parts, s)
		}
		bs[i].cond = strings.Join(parts, " && ")
	}
	return bs, true
}

// ctHeader — «add_header Name $map» with a map by the response type and literal values: a Header line for each branch
// with a value (nginx sends no header with an empty one). pre, act, e — as header() would write the line.
func (c *acv) ctHeader(x NDirective, pre, act, e string) bool {
	m := c.ctMap(x.Args[1])
	if m == nil || strings.Contains(m.def, "$") || slices.ContainsFunc(m.keys, func(k vkey) bool { return strings.Contains(k.val, "$") }) {
		return false
	}
	bs, ok := c.ctBranches(m, func(v string) string { return v })
	if !ok {
		return false
	}
	c.other = append(c.other, fmt.Sprintf("# %s:%d", c.o.File, x.Line))
	for _, b := range bs {
		if b.val == "" {
			continue
		}
		s := pre + act + " " + x.Args[0] + " " + aq(strings.ReplaceAll(b.val, "%", "%%"))
		ex := e
		if b.cond != "" {
			ex = andExpr(e, "expr="+b.cond)
		}
		if ex != "" {
			s += " " + aq(ex)
		}
		c.grow(len(s))
		c.other = append(c.other, s)
	}
	return true
}

// ctTypeRe — a key that, unescaped, reads as one type (image/svg\+xml, application/manifest\+json): mod_expires gets
// that type too, not only the types of nginx's table.
var ctTypeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)

func ctLiteral(k vkey) string {
	if !k.re {
		return strings.ToLower(k.key)
	}
	var b strings.Builder
	for i := 0; i < len(k.key); i++ {
		ch := k.key[i]
		switch {
		case ch == '\\' && i+1 < len(k.key) && !isAlnum(k.key[i+1]):
			i++
			b.WriteByte(k.key[i])
		case strings.IndexByte(`\^$*+?()[]{}|`, ch) >= 0:
			return ""
		default:
			b.WriteByte(ch)
		}
	}
	return strings.ToLower(b.String())
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// ctExpires — server-level «expires $map» with a map by the response type: ExpiresDefault and ExpiresByType for the
// lifetimes (by nginx's type table and the types a key spells out, with AddType where Apache's table may differ, as in
// ownExpires); epoch through Header on %{CONTENT_TYPE}, which runs after mod_expires and is exact for any type. A
// negative lifetime is written as epoch: an Expires in the past either way, and Cache-Control: no-cache.
func (c *acv) ctExpires(x NDirective, a string, mod bool) bool {
	m := c.ctMap(a)
	if m == nil {
		return false
	}
	cv := map[string]string{}
	for _, v := range append([]string{m.def}, func() (vs []string) {
		for _, k := range m.keys {
			vs = append(vs, k.val)
		}
		return
	}()...) {
		switch {
		case v == "off", v == "epoch":
			cv[v] = v
		case v == "max":
			cv[v] = "315360000"
		case v == "" || strings.HasPrefix(v, "@") || strings.Contains(v, "$"):
			return false
		default:
			n, err := nginxTime(strings.TrimPrefix(v, "+"))
			if err != nil {
				return false
			}
			if n < 0 || strings.HasPrefix(v, "-") {
				cv[v] = "epoch"
			} else {
				cv[v] = strconv.FormatInt(n, 10)
			}
		}
	}
	canon := func(v string) string { return cv[v] }
	ks := ctOrder(m, canon)
	var tests []func(string) bool
	for _, k := range ks {
		f, ok := ctMatch(k)
		if !ok {
			return false
		}
		tests = append(tests, f)
	}
	value := func(t string) string {
		for i, f := range tests {
			if f(t) {
				return canon(ks[i].val)
			}
		}
		return canon(m.def)
	}
	bs, ok := c.ctBranches(m, canon)
	if !ok {
		return false
	}
	// the types to look at: nginx's table with the server's own types {}, and the types the keys spell out
	ext := map[string]string{}
	for e, t := range nginxMime {
		ext[e] = t
	}
	own := map[string]bool{}
	for e := range c.keptExt {
		own[e] = true
	}
	for _, d := range c.srvDirs {
		if d.Name == "types" {
			for _, t := range d.Block {
				for _, e := range t.Args {
					ext[e], own[e] = t.Name, true
				}
			}
		}
	}
	exts := map[string][]string{}
	for e, t := range ext {
		exts[t] = append(exts[t], e)
	}
	for _, k := range ks {
		if t := ctLiteral(k); ctTypeRe.MatchString(t) && exts[t] == nil {
			exts[t] = []string{}
		}
	}
	def := canon(m.def)
	base := "access"
	if mod {
		base = "modification"
	}
	lines := []string{fmt.Sprintf("# %s:%d", c.o.File, x.Line), "ExpiresActive On"}
	if def != "off" && def != "epoch" {
		lines = append(lines, fmt.Sprintf(`ExpiresDefault "%s plus %s seconds"`, base, def))
	}
	var addTypes []string
	for _, t := range slices.Sorted(maps.Keys(exts)) {
		v := value(t)
		if v == def || v == "off" || v == "epoch" {
			continue
		}
		lines = append(lines, fmt.Sprintf(`ExpiresByType %s "%s plus %s seconds"`, t, base, v))
		var add []string
		for _, e := range slices.Sorted(slices.Values(exts[t])) {
			if !own[e] && apacheSameMime[e] != t {
				add = append(add, "."+e)
			}
		}
		if len(add) > 0 {
			addTypes = append(addTypes, "AddType "+t+" "+strings.Join(add, " "))
		}
	}
	lines = append(lines, addTypes...)
	for _, b := range bs {
		if b.val != "epoch" {
			continue
		}
		ex := ""
		if b.cond != "" {
			ex = " " + aq("expr="+b.cond)
		}
		lines = append(lines, `Header set Expires "Thu, 01 Jan 1970 00:00:01 GMT"`+ex, "Header set Cache-Control no-cache"+ex)
	}
	c.other = append(c.other, lines...)
	c.serverExpires = true
	// The key "" (no type) needs nothing: nginx's type is empty on a 304 (the not-modified filter clears it before
	// expires runs), so «"" off» of h5bp keeps the default off 304s, which would otherwise get it whatever the type
	// (text/html under «default 1y» too). Apache sends a 304 the headers of the 200 (RFC 9110, 15.4.5), by its type;
	// with max-age a cache refreshes the stored response the same way (Date of the 304). A file of an unknown
	// extension has no type in Apache and gets ExpiresDefault — nginx gives it default_type and the default as well.
	off, tmpl := false, false
	for _, k := range ks {
		v := canon(k.val)
		off = off || v == "off" && def != "off" && def != "epoch" && k.key != ""
		tmpl = tmpl || v != def && v != "off" && v != "epoch" && k.re && !ctTypeRe.MatchString(ctLiteral(k))
	}
	if off {
		c.note(x.Line, "expires $%s: off for individual types is not converted — mod_expires has no per-type "+
			"“off”, so such responses get the default lifetime", strings.Trim(a[1:], "{}"))
	}
	if tmpl {
		c.note(x.Line, "expires $%s: the map's pattern keys became ExpiresByType by nginx's type table — a response "+
			"with another matching type (from the application, say) does not get this key's lifetime", strings.Trim(a[1:], "{}"))
	}
	return true
}
