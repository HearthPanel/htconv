// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strconv"
	"strings"
	"testing"
)

func TestParseMap(t *testing.T) {
	data := "# a comment\n\nabc low\r\nXyZ mixed extra\n  indent x\nnov\nabc again\n"
	m, err := ParseMap("map.txt", MapTxt, data)
	if err != nil {
		t.Fatal(err)
	}
	want := []MapEntry{{"abc", "low", 3}, {"XyZ", "mixed", 4}}
	if len(m.Entries) != len(want) {
		t.Fatalf("entries: %+v", m.Entries)
	}
	for i, e := range want {
		if m.Entries[i] != e {
			t.Errorf("entry %d: %+v, want %+v", i, m.Entries[i], e)
		}
	}
	// dbm (httxt2dbm): for a repeated key the last line wins
	d, _ := ParseMap("map.src", MapDbm, data)
	if v, _ := d.lookup("abc"); v != "again" {
		t.Errorf("dbm: abc → %q", v)
	}
	if _, err := ParseMap("map.dbm", MapDbm, "a\x00b"); err == nil || !strings.Contains(err.Error(), "httxt2dbm") {
		t.Errorf("binary dbm: %v", err)
	}
	if _, err := ParseMap("x", "rnd", ""); err == nil {
		t.Error("rnd: no error")
	}
}

func testMap(t *testing.T, data string) map[string]*Map {
	t.Helper()
	m, err := ParseMap("map.txt", MapTxt, data)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*Map{"m": m}
}

func TestMapRule(t *testing.T) {
	r := conv(t, Options{Maps: testMap(t, "abc low\n12 num\ndefault special\n~x tilde\np /target\n")}, "/", `RewriteEngine On
RewriteRule ^k/(.*)$ /r/${m:$1|none}?m=${m:$1|none} [R,L]
RewriteRule ^j/(.*)$ /r?m=${m:$1|none} [R,L]
RewriteRule ^n/(.*)$ ${m:$1|/fallback} [R,L]`)
	if !strings.HasPrefix(r.Text, mapsHeader) {
		t.Errorf("no explanation at the start:\n%s", r.Text)
	}
	// the key is the rule's saved group, not $1: a matching regex map key resets the nginx groups
	has(t, r, `map "${hp_r1_1}" $hp_map_m {`, "    volatile;\n", `    default "none";`,
		`    "~^abc\\z" "low";`, // a key with letters is a regex: case-sensitive, as in Apache
		`    "12" "num";`,
		`    "~^default\\z" "special";`,
		`    "~^~x\\z" "tilde";`,
		`if ($uri ~ "^/k/(.*)$") { set $hp_r1 1; set $hp_r1_1 $1; }`,
		`if ($hp_r1 = 1) { rewrite "^" "${scheme}://${http_host}/r/${hp_map_m}?m=${hp_map_m}?" redirect; }`,
		`map "${hp_r2_1}" $hp_map_m_2 {`,
		// the target starts with the map value: root-relative or directory-relative is decided per request
		`set $hp_r3_1 "";`, `set $hp_t2 "${hp_map_m_3}";`, `if ($hp_t2 ~ "^/") {`)
	// the same key and default value in one rule produce one block
	if n := strings.Count(r.Text, "map \"${hp_r1_1}\""); n != 1 {
		t.Errorf("map blocks: %d\n%s", n, r.Text)
	}
}

func TestMapConstKeyAndCond(t *testing.T) {
	r := conv(t, Options{Maps: testMap(t, "abc low\n")}, "/", `RewriteEngine On
RewriteCond ${m:%{HTTP_HOST}} ^low$
RewriteRule ^(.*)$ /x/$1 [L]
RewriteRule ^s$ /${m:abc}/${m:zz|d} [L]`)
	has(t, r, `map "${http_host}" $hp_map_m {`, `    default "";`, `if ($hp_map_m ~ "^low$")`, `"/low/d" last;`)
}

func TestMapHashKeys(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= mapRegexMax; i++ {
		b.WriteString("k" + strings.Repeat("0", i%3) + string(rune('a'+i%26)) + strconv.Itoa(i) + " v\n")
	}
	b.WriteString("ABC upper\nabc lower\ndefault d\n$x dollar\nkey v$1\n")
	r := conv(t, Options{Maps: testMap(t, b.String())}, "/", `RewriteEngine On
RewriteRule ^(.*)$ /${m:$1} [L]`)
	has(t, r, `    "ABC" "upper";`, `    "\\default" "d";`, `    "$x" "dollar";`)
	hasNot(t, r, `"lower"`, `"v$1"`)
	for _, n := range []string{"case-insensitively", "differs only in case", "a “$” sign in an nginx value"} {
		hasNote(t, r, n)
	}
}

func TestMapNoTable(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^m/(.*)$ /${map:$1} [L]
RewriteRule ^n/(.*)$ /${nocolon} [L]`)
	hasNot(t, r, "rewrite")
	hasNote(t, r, "RewriteMap «map» is not converted: there is no table")
	hasNote(t, r, "has no “:”")
}

func TestMapDirectiveNoNote(t *testing.T) {
	// RewriteMap itself is never "not translated": the table comes from --map, a rule without one gets “there is no table”
	src := "RewriteEngine On\nRewriteMap m \"txt:/etc/apache2/m.txt\"\nRewriteRule ^k/(.*)$ /r/${m:$1|none} [L]"
	for _, o := range []Options{{Maps: testMap(t, "a b\n")}, {}} {
		for _, n := range conv(t, o, "/", src).Notes {
			if strings.HasPrefix(n.Text, "RewriteMap ") && !strings.HasPrefix(n.Text, "RewriteMap «") {
				t.Errorf("unexpected note: %s", n.Text)
			}
		}
	}
	hasNote(t, conv(t, Options{}, "/", src), "RewriteMap «m» is not converted: there is no table")
}
