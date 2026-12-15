package webrules

import (
	"regexp"
	"slices"
	"strings"
)

// vmap — an nginx map with a plain source, literal or regex keys and values without captures, such as the blocks
// ToNginx writes for RewriteMap (map "${hp_rN_1}" $hp_map_m { … }). Apache has no map in .htaccess, so the map becomes
// rules right before the rule that uses it: the default first, then one rule per key, each overwriting the variable.
// nginx tries exact keys first (case-insensitively), then regexes in order with the first match winning; written in
// reverse order — regexes from the last to the first, exact keys last — the last rule that matches decides the same way.
type vmap struct {
	line int
	src  string
	def  string
	keys []vkey
	gen  int // setGen at the last rules written; -1: none yet
}

// capRefRe — a capture of a regex key ($1, ${2}) in a map value: Apache conditions cannot hand it on, so such a map is
// not taken
var (
	capRefRe = regexp.MustCompile(`\$\{?[0-9]`)
	varRefRe = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)
)

// bigMapKeys — above this many keys the rules of a map get a note: each request goes through all of them
const bigMapKeys = 200

type vkey struct {
	key, val string
	re, nc   bool
}

func plainMap(x NDirective) (*vmap, bool) {
	if x.Name != "map" || len(x.Args) != 2 || !strings.HasPrefix(x.Args[1], "$") || strings.HasPrefix(x.Args[1], "$hp_h") {
		return nil, false
	}
	m := &vmap{line: x.Line, src: x.Args[0], gen: -1}
	for _, b := range x.Block {
		switch {
		case b.Name == "volatile" && len(b.Args) == 0:
		case b.Name == "default" && len(b.Args) == 1:
			m.def = b.Args[0]
		case b.Name == "hostnames" || b.Name == "include" || len(b.Args) != 1 || len(b.Block) > 0:
			return nil, false
		case strings.HasPrefix(b.Name, "~*"):
			m.keys = append(m.keys, vkey{key: b.Name[2:], val: b.Args[0], re: true, nc: true})
		case strings.HasPrefix(b.Name, "~"):
			m.keys = append(m.keys, vkey{key: b.Name[1:], val: b.Args[0], re: true})
		default:
			m.keys = append(m.keys, vkey{key: strings.TrimPrefix(b.Name, `\`), val: b.Args[0], nc: true})
		}
	}
	for _, k := range m.keys {
		if capRefRe.MatchString(k.val) {
			return nil, false
		}
	}
	return m, true
}

// mapUse writes the map's rules (again if a set came since the last time: its source may have changed) and gives
// the variable that holds the result.
func (c *acv) mapUse(name string, m *vmap) (string, error) {
	ref := "%{ENV:" + name + "}"
	if m.gen >= 0 && !c.srcChanged(m) {
		return ref, nil
	}
	src, err := c.aval(m.src, 0, m.line)
	if err != nil {
		return "", err
	}
	val := func(s string) (string, error) {
		v, err := c.aval(s, 0, m.line)
		if err != nil {
			return "", err
		}
		// the literal rules are written only when the value needs them
		if strings.Contains(v, ",") {
			v = strings.ReplaceAll(v, ",", c.literal("hp_comma", ","))
		}
		if strings.Contains(v, "]") {
			v = strings.ReplaceAll(v, "]", c.literal("hp_rbracket", "]"))
		}
		return v, nil
	}
	d, err := val(m.def)
	if err != nil {
		return "", err
	}
	type rule struct {
		cond acond
		v    string
	}
	var rs []rule
	order := slices.Clone(m.keys)
	slices.SortStableFunc(order, func(a, b vkey) int {
		switch {
		case a.re && !b.re:
			return -1
		case !a.re && b.re:
			return 1
		}
		return 0
	})
	var res, ex []vkey
	for _, k := range order {
		if k.re {
			res = append(res, k)
		} else {
			ex = append(ex, k)
		}
	}
	slices.Reverse(res)
	for _, k := range append(res, ex...) {
		v, err := val(k.val)
		if err != nil {
			return "", err
		}
		x := acond{test: src, pat: k.key}
		if !k.re {
			x.pat = "=" + k.key
			if k.key == "" {
				x.pat = "^$"
			}
		}
		if k.nc {
			x.flags = []string{"NC"}
		}
		rs = append(rs, rule{x, v})
	}
	if len(m.keys) > bigMapKeys {
		c.noteOnce(m.line, "bigmap:"+name, "map $%s на %d %s: в .htaccess это %d %s, и Apache проверяет их все на каждом запросе; "+
			"для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)",
			name, len(m.keys), ruPlural(len(m.keys), "ключ", "ключа", "ключей"), len(m.keys)+1, ruPlural(len(m.keys)+1, "правило", "правила", "правил"))
	}
	c.emit(m.line, nil, "^", "-", []string{"E=" + name + ":" + d})
	for _, r := range rs {
		c.emit(0, []acond{r.cond}, "^", "-", []string{"E=" + name + ":" + r.v})
	}
	m.gen = c.setGen
	return ref, nil
}

// srcChanged — whether a variable of the map's source was set after its rules were last written.
func (c *acv) srcChanged(m *vmap) bool {
	for _, r := range varRefRe.FindAllStringSubmatch(m.src, -1) {
		if c.setAt[r[1]] > m.gen {
			return true
		}
	}
	return false
}

// mapReads — whether a map's source reads flag v or its $v_… (the rule then keeps its variables, see ownRules).
func (c *acv) mapReads(v string) bool {
	for _, m := range c.vmaps {
		for _, r := range hpRefRe.FindAllStringSubmatch(m.src, -1) {
			if r[1] == v || strings.HasPrefix(r[1], v+"_") {
				return true
			}
		}
	}
	return false
}

// ruPlural picks the Russian form for n: one (1, 21, 101), few (2–4, 22–24) or many (5–20, 25…).
func ruPlural(n int, one, few, many string) string {
	switch n10, n100 := n%10, n%100; {
	case n10 == 1 && n100 != 11:
		return one
	case n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14):
		return few
	}
	return many
}
