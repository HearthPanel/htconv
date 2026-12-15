// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/HearthPanel/htconv/webrules/i18n/catalog"
)

// The catalog must match the core sources: run "go generate" in this package after changing a message.
func TestCatalogUpToDate(t *testing.T) {
	msgs, err := catalog.Extract("..")
	if err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile("messages.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, catalog.JSON(msgs)) {
		t.Fatal("messages.json is out of date: run go generate in the i18n package")
	}
}

var goVerb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

func verbs(s string) []string {
	var v []string
	for _, m := range goVerb.FindAllString(s, -1) {
		if m != "%%" {
			v = append(v, m)
		}
	}
	return v
}

// Every language: every core message translated (Russian is the source) with the same values, no stray keys; the
// command line messages have the same keys and the same Go verbs as the English ones.
func TestDictionaries(t *testing.T) {
	en := Get(Fallback)
	if en == nil {
		t.Fatal("no en.json")
	}
	for _, lang := range Langs() {
		d := Get(lang)
		if d.Name == "" {
			t.Errorf("%s: no name", lang)
		}
		var ck []string
		for k := range d.CLI {
			ck = append(ck, k)
		}
		var ek []string
		for k := range en.CLI {
			ek = append(ek, k)
		}
		sort.Strings(ck)
		sort.Strings(ek)
		if strings.Join(ck, " ") != strings.Join(ek, " ") {
			t.Errorf("%s: cli keys differ from en:\n%v\n%v", lang, ck, ek)
		}
		for k, v := range d.CLI {
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: cli %s empty", lang, k)
			}
			if a, b := strings.Join(verbs(v), " "), strings.Join(verbs(en.CLI[k]), " "); a != b {
				t.Errorf("%s: cli %s verbs %q, en %q", lang, k, a, b)
			}
		}
		if lang == Source {
			if len(d.Notes) != 0 {
				t.Errorf("%s is the source language: notes must be empty", lang)
			}
			continue
		}
		keys := map[string]bool{}
		for _, m := range Catalog() {
			keys[m.Key] = true
			v := d.Notes[m.Key]
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: not translated %s %q", lang, m.Key, m.Src)
				continue
			}
			used := Placeholders(v)
			n := VerbCount(m.Src)
			if len(used) > n || len(used) < n-PluralSelectors(v) {
				t.Errorf("%s: %s uses %d values, the source has %d: %q", lang, m.Key, len(used), n, v)
			}
			for i := range used {
				if i >= n {
					t.Errorf("%s: %s: {%d} out of range", lang, m.Key, i)
				}
			}
		}
		for k := range d.Notes {
			if !keys[k] {
				t.Errorf("%s: key %s is not in the catalog", lang, k)
			}
		}
	}
}

func TestText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"AddType text/html .html .htm — типы и обработчики задаёт сервер назначения: проверьте вручную",
			"AddType text/html .html .htm — types and handlers are set by the destination server: check manually"},
		{"map $hp_map0 на 250 ключей: в .htaccess это 250 правил, и Apache проверяет их все на каждом запросе; для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)",
			"map $hp_map0 with 250 keys: in .htaccess this is 250 rules, and Apache checks all of them on every request; for a large table RewriteMap in the virtual host configuration is faster (it cannot be declared in .htaccess)"},
		{"map $hp_x на 201 ключ: в .htaccess это 202 правила, и Apache проверяет их все на каждом запросе; для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)",
			"map $hp_x with 201 keys: in .htaccess this is 202 rules, and Apache checks all of them on every request; for a large table RewriteMap in the virtual host configuration is faster (it cannot be declared in .htaccess)"},
		{"map $hp_x на 1 ключ: в .htaccess это 2 правила, и Apache проверяет их все на каждом запросе; для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)",
			"map $hp_x with 1 key: in .htaccess this is 2 rules, and Apache checks all of them on every request; for a large table RewriteMap in the virtual host configuration is faster (it cannot be declared in .htaccess)"},
		{"no cyrillic", "no cyrillic"},
	} {
		got, ok := Text(c.in, "en")
		if got != c.want || !ok {
			t.Errorf("Text(%q)\n got %q %v\nwant %q", c.in, got, ok, c.want)
		}
	}
	if got, ok := Text("RewriteCond %{REQUEST_FILENAME} -l не переводится", "en"); !ok || regexp.MustCompile(`[а-я]`).MatchString(got) {
		t.Errorf("templated note: %q %v", got, ok)
	}
	if got, ok := Text("что-то совсем новое", "en"); ok || got != "что-то совсем новое" {
		t.Errorf("unknown text: %q %v", got, ok)
	}
	if got, _ := Text("ключей", "ru"); got != "ключей" {
		t.Errorf("source language changed the text: %q", got)
	}
	// a language without a dictionary falls back to English
	if got, _ := Text("ключей", "xx"); got != "keys" {
		t.Errorf("fallback: %q", got)
	}
}

func TestOutput(t *testing.T) {
	in := "location / {\n    # ключей\n    return 403;\n}\n"
	if got := Output(in, "en"); got != "location / {\n    # keys\n    return 403;\n}\n" {
		t.Errorf("Output: %q", got)
	}
	if got := Output(in, "ru"); got != in {
		t.Errorf("Output ru: %q", got)
	}
}

func TestFromLocale(t *testing.T) {
	for in, want := range map[string]string{"ru_RU.UTF-8": "ru", "en_US": "en", "de": "de", "C": "", "POSIX": "", "C.UTF-8": "", "": "", "sr@latin": "sr"} {
		if got := FromLocale(in); got != want {
			t.Errorf("FromLocale(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCLI(t *testing.T) {
	if CLI("ru", "note") != "заметка:" || CLI("en", "note") != "note:" || CLI("xx", "note") != "note:" || CLI("en", "nope") != "nope" {
		t.Error("CLI lookup")
	}
}

// The small reader must load every embedded file exactly as encoding/json does.
func TestMiniJSON(t *testing.T) {
	ents, _ := files.ReadDir(".")
	for _, e := range ents {
		b, _ := files.ReadFile(e.Name())
		var want, got any
		if err := json.Unmarshal(b, &want); err != nil {
			t.Fatal(err)
		}
		got, err := parseJSON(b)
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if !reflect.DeepEqual(normJSON(want), normJSON(got)) {
			t.Errorf("%s: differs from encoding/json", e.Name())
		}
	}
	v, err := parseJSON([]byte(`{"a": "x\"\\\/\né😀", "b": [], "c": {}}`))
	if err != nil || v.(map[string]any)["a"] != "x\"\\/\né😀" {
		t.Errorf("escapes: %v %#v", err, v)
	}
	for _, bad := range []string{`{"a": 1}`, `{"a": "x"`, `["x",]`, `"a\q"`, `{} x`, `{"a" "b"}`} {
		if _, err := parseJSON([]byte(bad)); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	if _, err := decodeDict([]byte(`{"name": "X", "extra": {}}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func normJSON(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normJSON(e)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = normJSON(e)
		}
		return out
	}
	return v
}

func TestPluralForm(t *testing.T) {
	for _, c := range []struct {
		forms []string
		n     string
		want  string
	}{
		{[]string{"key", "keys"}, "1", "key"}, {[]string{"key", "keys"}, "201", "keys"}, {[]string{"key", "keys"}, "0", "keys"},
		{[]string{"a", "b", "c"}, "21", "a"}, {[]string{"a", "b", "c"}, "11", "c"}, {[]string{"a", "b", "c"}, "23", "b"},
		{[]string{"a", "b", "c"}, "112", "c"}, {[]string{"a", "b", "c"}, "x", "c"},
	} {
		if got := pluralForm(c.forms, c.n); got != c.want {
			t.Errorf("%v %s: %s, want %s", c.forms, c.n, got, c.want)
		}
	}
}
