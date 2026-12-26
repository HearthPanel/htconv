// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp"
	"strings"
)

// Kinds of RewriteMap tables that are translated (Map.Kind).
const (
	MapTxt = "txt" // RewriteMap name txt:/path: a text file; for a repeated key the first line wins
	MapDbm = "dbm" // RewriteMap name dbm:/path: the text source for httxt2dbm is given; for a repeated key the last wins
)

// MapEntry is a line of a RewriteMap table: key, value and line number in the file.
type MapEntry struct {
	Key, Value string
	Line       int
}

// Map is a RewriteMap table given to the converter as a separate file (Options.Maps). Entries already account for
// repeated keys, in file order.
type Map struct {
	File    string // table file name for notes
	Kind    string // MapTxt or MapDbm
	Entries []MapEntry
}

// ParseMap reads a RewriteMap table the same way as mod_rewrite (txt) or httxt2dbm (dbm): empty lines and lines
// starting with "#" or a space are skipped; the key is the first word, the value the second, the rest is
// ignored; a line without a value is skipped. A binary DBM file is not read: its text source is needed.
func ParseMap(file, kind, data string) (*Map, error) {
	if kind != MapTxt && kind != MapDbm {
		return nil, fmt.Errorf("table %s: kind %q is not converted, expected %s or %s", file, kind, MapTxt, MapDbm)
	}
	if strings.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("table %s: a binary file — give the text source httxt2dbm built it from", file)
	}
	m := &Map{File: printable(file), Kind: kind}
	at := map[string]int{}
	for i, l := range strings.Split(data, "\n") {
		l = strings.TrimSuffix(l, "\r")
		if l == "" || l[0] == '#' || isSpace(l[0]) {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		e := MapEntry{Key: f[0], Value: f[1], Line: i + 1}
		if j, ok := at[e.Key]; ok {
			if kind == MapDbm {
				m.Entries[j] = e
			}
			continue
		}
		at[e.Key] = len(m.Entries)
		m.Entries = append(m.Entries, e)
	}
	return m, nil
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r' }

// lookup returns the value for a key as Apache does: an exact, case-sensitive match.
func (m *Map) lookup(key string) (string, bool) {
	for _, e := range m.Entries {
		if e.Key == key {
			return e.Value, true
		}
	}
	return "", false
}

// mapRegexMax is how many keys with letters (or long ones) may go into map as regexes: nginx compares string keys
// case-insensitively, and long ones hit map_hash_bucket_size. Regexes are checked one by one, so they are slow in
// a big table; then the keys are strings and a note about case is added.
const mapRegexMax = 1000

// mapHashKeyMax: a longer string key doesn't fit a map hash bucket with the default map_hash_bucket_size.
const mapHashKeyMax = 40

var mapSpecial = map[string]bool{"default": true, "hostnames": true, "include": true, "volatile": true}

// mapRef parses "${name:key|default}" at the start of s: the reference length and its parts. Braces are counted with
// nesting, ":" and "|" only outside nested "${…}" and "%{…}", as in mod_rewrite.
func mapRef(s string) (n int, name, key, def string, hasDef bool, err string) {
	depth := 0
	colon, bar := -1, -1
	for i := 2; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
		case s[i] == '{' && (s[i-1] == '$' || s[i-1] == '%'):
			depth++
		case s[i] == '}' && depth > 0:
			depth--
		case s[i] == '}':
			if colon < 0 {
				return 0, "", "", "", false, "“${…}” has no “:” — a RewriteMap reference is written as ${name:key}"
			}
			name, key = s[2:colon], s[colon+1:i]
			if bar >= 0 {
				key, def, hasDef = s[colon+1:bar], s[bar+1:i], true
			}
			return i + 1, name, key, def, hasDef, ""
		case depth == 0 && s[i] == ':' && colon < 0:
			colon = i
		case depth == 0 && s[i] == '|' && colon >= 0 && bar < 0:
			bar = i
		}
	}
	return 0, "", "", "", false, "unclosed ${"
}

// mapValue translates "${name:key|default}" to nginx: with a constant key, straight from the table, otherwise a variable
// of an (http-level) map block built from the table.
func (g *gen) mapValue(name, key, def string, hasDef bool, res resolver, hashEsc bool) (string, bool, string) {
	m := g.o.Maps[name]
	if m == nil {
		return "", false, fmt.Sprintf("RewriteMap «%s» is not converted: there is no table — give the converter its file (txt: or the text source of dbm:); the int:, rnd:, prg:, dbd: kinds are not converted", name)
	}
	k, kdyn, err := g.value(key, res, false)
	if err != "" {
		return "", false, err
	}
	d := ""
	ddyn := false
	if hasDef {
		if d, ddyn, err = g.value(def, res, hashEsc); err != "" {
			return "", false, err
		}
	}
	if !kdyn {
		if v, ok := m.lookup(k); ok && k != "" {
			if strings.Contains(v, "$") {
				return "", false, "a “$” sign in a value of table " + m.File + " cannot be written in an nginx string"
			}
			return escHash(v, hashEsc), false, ""
		}
		return d, ddyn, ""
	}
	id := fmt.Sprintf("%s\x00%s\x00%s\x00%v", name, k, d, hashEsc)
	if v, ok := g.mapVars[id]; ok {
		return "${" + v + "}", true, ""
	}
	if g.mapVars == nil {
		g.mapVars = map[string]string{}
		g.mapNamed = map[string]bool{}
	}
	base := "hp_map_" + regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(name, "_")
	v := base
	for n := 2; g.mapNamed[strings.ToLower(v)]; n++ { // nginx does not tell the case of variable names apart
		v = fmt.Sprintf("%s_%d", base, n)
	}
	g.mapNamed[strings.ToLower(v)] = true
	g.mapVars[id] = v
	g.mapBlocks = append(g.mapBlocks, g.mapBlock(m, name, k, v, d, hashEsc))
	return "${" + v + "}", true, ""
}

func escHash(s string, on bool) string {
	if on {
		return strings.ReplaceAll(s, "#", "%23")
	}
	return s
}

// mapBlock builds a map block from a table. volatile: one variable is read in different rules with different $1 / %1,
// and caching the value per request would give the first one. Keys without letters are strings (case doesn't matter);
// with letters, long, or with "$" they are regexes ~^…\z without groups (they keep the rule's $1), while the table is
// no larger than mapRegexMax.
func (g *gen) mapBlock(m *Map, name, key, v, def string, hashEsc bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# RewriteMap %s (%s, %s)\nmap %s $%s {\n    volatile;\n    default %s;\n", printable(name), m.Kind, m.File, q(key), v, q(def))
	regex := len(m.Entries) <= mapRegexMax
	caseNote, longNote := false, false
	seen := map[string]bool{}
	for _, e := range m.Entries {
		if strings.Contains(e.Value, "$") {
			g.note(m.File, e.Line, "key %q skipped: a “$” sign in an nginx value cannot be written", e.Key)
			continue
		}
		val := q(escHash(e.Value, hashEsc))
		hasLetter := strings.IndexFunc(e.Key, func(r rune) bool { return r < 128 && (r|0x20) >= 'a' && (r|0x20) <= 'z' }) >= 0
		if regex && (hasLetter || len(e.Key) > mapHashKeyMax || strings.Contains(e.Key, "$")) {
			fmt.Fprintf(&b, "    %s %s;\n", q("~^"+regexp.QuoteMeta(e.Key)+`\z`), val)
			continue
		}
		lk := strings.ToLower(e.Key)
		if seen[lk] {
			g.note(m.File, e.Line, "key %q skipped: in nginx it equals a key above that differs only in case", e.Key)
			continue
		}
		seen[lk] = true
		caseNote = caseNote || hasLetter
		longNote = longNote || len(e.Key) > mapHashKeyMax
		k := e.Key
		if mapSpecial[k] || k[0] == '~' || k[0] == '\\' {
			k = `\` + k
		}
		fmt.Fprintf(&b, "    %s %s;\n", q(k), val)
	}
	b.WriteString("}\n")
	if caseNote {
		g.note(m.File, 0, "the table has more than %d keys, so they are plain strings: nginx compares them case-insensitively, Apache case-sensitively", mapRegexMax)
	}
	if longNote {
		g.note(m.File, 0, "some keys are longer than %d characters: if nginx -t reports “could not build map_hash”, raise map_hash_bucket_size at the http level", mapHashKeyMax)
	}
	return b.String()
}

// mapsHeaderGen replaces mapsHeader when there are no RewriteMap tables, only other map blocks.
const mapsHeaderGen = "# map blocks of the http level (outside server). In HearthPanel paste the output into “Custom directives”\n" +
	"# as is: the panel moves them to the http level itself. In your own nginx move them into http { … }.\n"

// mapsHeader is the explanation before the map blocks at the start of the output.
const mapsHeader = "# RewriteMap tables are map blocks of the http level (outside server). In HearthPanel paste the output into “Custom directives”\n" +
	"# as is: the panel moves them to the http level itself. In your own nginx move them into http { … }.\n"

// MapsHeaders are the explanations ToNginx puts before the map blocks: a panel that moves the maps to the http level
// itself (hp-migrate import) removes them from the text.
var MapsHeaders = []string{mapsHeader, mapsHeaderGen}
