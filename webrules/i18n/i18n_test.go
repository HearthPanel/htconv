// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/HearthPanel/htconv/webrules/i18n/catalog"
)

// The catalog must match the core sources: run "go generate" in this package after changing a message.
func TestCatalogUpToDate(t *testing.T) {
	have, err := os.ReadFile("messages.json")
	if err != nil {
		t.Fatal(err)
	}
	var prev []catalog.Message
	if err := json.Unmarshal(have, &prev); err != nil {
		t.Fatal(err)
	}
	msgs, err := catalog.Extract(prev, "..")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, catalog.JSON(msgs)) {
		t.Fatal("messages.json is out of date: run go generate in the i18n package")
	}
}

// Every language translates every core message; see Bundle.Check.
func TestDictionaries(t *testing.T) {
	for _, e := range std.Check() {
		t.Error(e)
	}
}

func TestText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"AddType text/html .html: already in nginx mime.types — the line is not needed",
			"AddType text/html .html: уже есть в mime.types nginx — строка не нужна"},
		{"map $hp_map0 with 250 keys: in .htaccess this is 251 rules, and Apache checks all of them on every request; for a large table RewriteMap in the virtual host configuration is faster (it cannot be declared in .htaccess)",
			"map $hp_map0 на 250 ключей: в .htaccess это 251 правило, и Apache проверяет их все на каждом запросе; для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)"},
		{"map $hp_x with 201 keys: in .htaccess this is 202 rules, and Apache checks all of them on every request; for a large table RewriteMap in the virtual host configuration is faster (it cannot be declared in .htaccess)",
			"map $hp_x на 201 ключ: в .htaccess это 202 правила, и Apache проверяет их все на каждом запросе; для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)"},
		{"map $hp_x with 1 key: in .htaccess this is 2 rules, and Apache checks all of them on every request; for a large table RewriteMap in the virtual host configuration is faster (it cannot be declared in .htaccess)",
			"map $hp_x на 1 ключ: в .htaccess это 2 правила, и Apache проверяет их все на каждом запросе; для большой таблицы быстрее RewriteMap в настройках виртуального хоста (в .htaccess его объявлять нельзя)"},
		{"RewriteRule: -F (subrequest) converted as -f", "RewriteRule: -F (подзапрос) переведён как -f"},
	} {
		got, ok := Text(c.in, "ru")
		if got != c.want || !ok {
			t.Errorf("Text(%q)\n got %q %v\nwant %q", c.in, got, ok, c.want)
		}
		if got, ok := Text(c.in, Source); got != c.in || !ok {
			t.Errorf("source language changed the text: %q", got)
		}
	}
	if got, ok := Text("something entirely new", "ru"); ok || got != "something entirely new" {
		t.Errorf("unknown text: %q %v", got, ok)
	}
	// a language without a dictionary keeps the source text
	if got, ok := Text("-F (subrequest) converted as -f", "xx"); got != "-F (subrequest) converted as -f" || !ok {
		t.Errorf("no dictionary: %q %v", got, ok)
	}
	// punctuation alone is no message: "a: b" stays and is not reported as translated
	if got, ok := Text("foo: bar", "ru"); got != "foo: bar" || ok {
		t.Errorf("no message: %q %v", got, ok)
	}
}

func TestOutput(t *testing.T) {
	in := "location / {\n    # -F (subrequest) converted as -f\n    # ($1)\n    return 403;\n}\n"
	if got := Output(in, "ru"); got != "location / {\n    # -F (подзапрос) переведён как -f\n    # ($1)\n    return 403;\n}\n" {
		t.Errorf("Output: %q", got)
	}
	if got := Output(in, "en"); got != in {
		t.Errorf("Output en: %q", got)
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

// A line of a quoted nginx value that looks like a comment stays as it is: the translation could close the quote.
func TestOutputInsideQuotes(t *testing.T) {
	const msg = "# a b: Apache matches file extensions one at a time, so the double \" \"; location /z/ { } #\" \" matches no file — the line does nothing"
	for _, in := range []string{
		"add_header X-A \"v\n" + msg + "\n#\";\n",
		"add_header X-A 'v\\'\n" + msg + "\n#';\n",
		"if ($a = \"b\") { return 403; }\nadd_header X ${a}\"b 'c\n" + msg + "\n';\n}\n",
	} {
		if got := Output(in, "ru"); got != in {
			t.Errorf("%q\n→ %q", in, got)
		}
	}
	// a comment after such a value, a quote inside a word or a comment, and .htaccess
	const plain = "# -F (subrequest) converted as -f\n"
	for _, in := range []string{"add_header X \"a\nb\";\n# it's\nset $a it's;\n", "# it's\nHeader set X \"it's\"\nHeader set Y a'b\nRewriteRule 'a\n"} {
		if got := Output(in+plain, "ru"); !strings.HasPrefix(got, in) || strings.HasSuffix(got, plain) {
			t.Errorf("the comment is not translated:\n%s", got)
		}
	}
}

// Many ": " in a name take bounded time.
func TestTextManySeparators(t *testing.T) {
	var b strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&b, "p%d: ", i)
	}
	b.WriteString("the PHP handler is set by the target server")
	start := time.Now()
	Text(b.String(), "ru")
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("%v", d)
	}
}
