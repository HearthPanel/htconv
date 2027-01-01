// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// wordsOf writes what NWords reads as one line: words in «», strings in “”, comments as #, then the error if any.
func wordsOf(text string, loose bool) string {
	var b strings.Builder
	for r := NewNWords(text, loose); ; {
		t, err := r.Next()
		switch {
		case errors.Is(err, ErrNNoSpace):
			return b.String() + "!space"
		case err != nil:
			return b.String() + "!unfinished"
		}
		switch t.Kind {
		case NEnd:
			return strings.TrimSpace(b.String())
		case NSemi, NOpen, NClose:
			b.WriteString(text[t.Pos:t.End] + " ")
		case NComment:
			b.WriteString("# ")
		default:
			if text[t.Pos:t.End] != t.Raw && !t.Quoted || t.Quoted && text[t.Pos+1:t.End-1] != t.Raw {
				return b.String() + "!a word is not where it says"
			}
			if t.Quoted {
				b.WriteString("“" + t.Raw + "” ")
			} else {
				b.WriteString("«" + t.Raw + "» ")
			}
		}
	}
}

// What nginx reads and what the converter reads instead where it is more forgiving.
func TestNginxWords(t *testing.T) {
	for _, c := range []struct{ text, nginx, loose string }{
		{"", "", ""},
		{"a b;", "«a» «b» ;", ""},
		{"a\tb\r\nc ;", "«a» «b» «c» ;", ""},
		{"a{b;}c;", "«a» { «b» ; } «c» ;", ""},
		{"a { b; } ; }", "«a» { «b» ; } ; }", ""},
		// a comment starts only where a word could
		{"a b; # c; d\ne;", "«a» «b» ; # «e» ;", ""},
		{"#x", "#", ""},
		{"a#b c#d;#e", "«a#b» «c#d» ; #", ""},
		// a quote opens a string only at the start of a word
		{`a "b c" 'd e';`, "«a» “b c” “d e” ;", ""},
		{`a b"c d"e;`, `«a» «b"c» «d"e» ;`, ""},
		{`a "b;{}#" ;`, "«a» “b;{}#” ;", ""},
		{`a "b'c" 'd"e';`, `«a» “b'c” “d"e” ;`, ""},
		{"a \"b\nc\";", "«a» “b\nc” ;", ""},
		{`a "";`, "«a» “” ;", ""},
		// "\" takes the next character into the word
		{`a "b\"c" 'd\'e' "f\\";`, `«a» “b\"c” “d\'e” “f\\” ;`, ""},
		{`a b\ c d\;e f\{ g\" h\#;`, `«a» «b\ c» «d\;e» «f\{» «g\"» «h\#» ;`, ""},
		{`\.php$ \d+;`, `«\.php$» «\d+» ;`, ""},
		// "{" after "$" is a part of the word
		{"a ${b}c $d{e;}", "«a» «${b}c» «$d» { «e» ; }", ""},
		{"a ${{b;", "«a» «${{b» ;", ""},
		{"a $ {b;}", "«a» «$» { «b» ; }", ""},
		// a string ends a word: nginx wants a space, ";", "{" or ")" after it
		{`a "b"{c;}`, "«a» “b” { «c» ; }", ""},
		{`if ($a = "b") {}`, "«if» «($a» «=» “b” «)» { }", ""},
		{`a "b";`, "«a» “b” ;", ""},
		{`a "b"c;`, "«a» !space", "«a» “b” «c» ;"},
		{`a "b"'c';`, "«a» !space", "«a» “b” “c” ;"},
		{`a "b"#c`, "«a» !space", "«a» “b” #"},
		{`a "b"}`, "«a» !space", "«a» “b” }"},
		// a text that ends inside a word or a string
		{`a "b`, "«a» !unfinished", "«a» !unfinished"},
		{`a "b\`, "«a» !unfinished", "«a» !unfinished"},
		{`a "b\"`, "«a» !unfinished", "«a» !unfinished"},
		{"a b", "«a» !unfinished", "«a» «b»"},
		{`a b\`, "«a» !unfinished", `«a» «b\»`},
		{"a b ", "«a» «b»", ""},
		// "{" and "}" in an unquoted regular expression
		{`a ^/b{2}$ c{1,3} d{4,} {}`, "«a» «^/b» { «2}$» «c» { «1,3}» «d» { «4,}» { }", "«a» «^/b{2}$» «c{1,3}» «d{4,}» { }"},
		{"a b{} c{x} d{,} {2};", "«a» «b» { } «c» { «x}» «d» { «,}» { «2}» ;", "«a» «b» { } «c» { «x» } «d{,}» { «2» } ;"},
		{"a b}c;", "«a» «b}c» ;", "«a» «b» } «c» ;"},
		{"a b};", "«a» «b}» ;", "«a» «b» } ;"},
		{"a ${b{c}}d;", "«a» «${b» { «c}}d» ;", "«a» «${b{c}}d» ;"},
		// nginx accepts these too, and the loose reading takes them otherwise: ParseNginx reads them as nginx does, see
		// TestParseNginxAsNginx.
		{`a \${}b;`, `«a» «\$» { } «b» ;`, `«a» «\${}b» ;`},
		{"a ${b c{}d;", "«a» «${b» «c» { } «d» ;", "«a» «${b» «c» { } «d» ;"},
		{"a ${bc{}d;", "«a» «${bc» { } «d» ;", "«a» «${bc{}d» ;"},
	} {
		if got := wordsOf(c.text, false); got != c.nginx {
			t.Errorf("%q as nginx reads it:\n got  %s\n want %s", c.text, got, c.nginx)
		}
		want := c.loose
		if want == "" {
			want = c.nginx
		}
		if got := wordsOf(c.text, true); got != want {
			t.Errorf("%q as the converter reads it:\n got  %s\n want %s", c.text, got, want)
		}
	}
}

// nginx turns \t \r \n of a word into the characters; the converter leaves them as written.
func TestNginxWordUnescaped(t *testing.T) {
	for raw, want := range map[string][2]string{
		`a`:           {`a`, `a`},
		`a\"b\'c\\d`:  {`a"b'c\d`, `a"b'c\d`},
		`\.php$`:      {`\.php$`, `\.php$`},
		`a\tb\rc\nd`:  {"a\tb\rc\nd", `a\tb\rc\nd`},
		`a\\tb`:       {`a\tb`, `a\tb`},
		`a\\\tb`:      {"a\\\tb", `a\\tb`},
		`a\`:          {`a\`, `a\`},
		`\\\\`:        {`\\`, `\\`},
		`[^/\\\]`:     {`[^/\\]`, `[^/\\]`},
		"a\\\nb":      {"a\\\nb", "a\\\nb"},
		`\$\{\;\ \d+`: {`\$\{\;\ \d+`, `\$\{\;\ \d+`},
	} {
		tok := NToken{Kind: NWord, Raw: raw}
		if got := tok.Word(); got != want[0] {
			t.Errorf("%q for nginx: got %q, want %q", raw, got, want[0])
		}
		if got := tok.Text(); got != want[1] {
			t.Errorf("%q for the converter: got %q, want %q", raw, got, want[1])
		}
	}
}

// A token knows the line it starts on, whatever stood before it: a string of several lines, a comment, a "\" at the end
// of a line inside a word.
func TestNginxWordLines(t *testing.T) {
	text := "a \"b\nc\" d; # e\n\nf g\\\nh 'i\\\nj'\n{\n}\r\nk;"
	want := "a:1 b\nc:1 d:2 ;:2 #:2 f:4 g\\\nh:4 i\\\nj:5 {:7 }:8 k:9 ;:9 end:9"
	for _, loose := range []bool{false, true} {
		var got []string
		r := NewNWords(text, loose)
		for {
			tok, err := r.Next()
			if err != nil {
				t.Fatalf("loose %v: %v", loose, err)
			}
			if tok.Kind == NEnd {
				got = append(got, "end:"+strconv.Itoa(r.Line()))
				break
			}
			name := tok.Raw
			if tok.Kind == NComment {
				name = "#"
			} else if tok.Kind != NWord {
				name = text[tok.Pos:tok.End]
			}
			got = append(got, name+":"+strconv.Itoa(tok.Line))
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("loose %v:\n got  %q\n want %q", loose, s, want)
		}
	}
	ds, err := ParseNginx("a b\\\nc;\nd;")
	if err != nil || len(ds) != 2 || ds[1].Line != 3 {
		t.Errorf("a directive after a “\\” at the end of a line: %+v, %v", ds, err)
	}
}

// The error of an unfinished string names the line where the string starts for the converter and the line where the
// text ends for the one who reads as nginx.
func TestNginxWordErrorLines(t *testing.T) {
	text := "a;\nb \"c\nd"
	r := NewNWords(text, false)
	for {
		tok, err := r.Next()
		if err == nil {
			continue
		}
		if !errors.Is(err, ErrNUnfinished) || tok.Line != 2 || r.Line() != 3 {
			t.Errorf("got %v, the string from line %d, the text read to line %d", err, tok.Line, r.Line())
		}
		break
	}
	if _, err := ParseNginx(text); err == nil || err.Error() != "line 2: unclosed quote" {
		t.Errorf("ParseNginx: %v", err)
	}
}

// treeOf writes directives as one line: words in «», a block in { }.
func treeOf(ds []NDirective) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString("«" + strings.Join(append([]string{d.Name}, d.Args...), "» «") + "»")
		if d.HasBlock {
			b.WriteString(" { " + treeOf(d.Block) + "} ")
		} else {
			b.WriteString("; ")
		}
	}
	return b.String()
}

// asNginx builds the directives from the words as nginx reads them, apart from ParseNginx; ok is false for a text nginx
// refuses (and past the converter's limit of nested blocks).
func asNginx(text string) (list []NDirective, ok bool) {
	type frame struct {
		head NDirective
		list []NDirective
	}
	var stack []frame
	var cur *NDirective
	for r := NewNWords(text, false); ; {
		tok, err := r.Next()
		if err != nil {
			return nil, false
		}
		switch tok.Kind {
		case NComment:
		case NEnd:
			return list, cur == nil && len(stack) == 0
		case NSemi:
			if cur == nil {
				return nil, false
			}
			list, cur = append(list, *cur), nil
		case NOpen:
			if cur == nil || len(stack) >= maxDepth {
				return nil, false
			}
			cur.HasBlock = true
			stack, list, cur = append(stack, frame{*cur, list}), nil, nil
		case NClose:
			if cur != nil || len(stack) == 0 {
				return nil, false
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			f.head.Block = list
			list = append(f.list, f.head)
		default:
			if cur == nil {
				cur = &NDirective{Name: tok.Text(), Line: tok.Line}
			} else {
				cur.Args = append(cur.Args, tok.Text())
			}
		}
	}
}

// A text nginx accepts is read by the converter exactly as nginx reads it; the loose reading is only for a text nginx
// refuses.
func TestParseNginxAsNginx(t *testing.T) {
	for _, c := range []struct {
		text, want string
		nginx      bool // nginx accepts the text
	}{
		{`a \${}b;`, `«a» «\$» { } «b»; `, true},
		{"a ${bc{}d;", "«a» «${bc» { } «d»; ", true},
		{"rewrite ^/a}b$ /c last;", "«rewrite» «^/a}b$» «/c» «last»; ", true},
		{"location /a}b/ { deny all; }", "«location» «/a}b/» { «deny» «all»; } ", true},
		{`location ~ "^/a{2}$" { deny all; }`, "«location» «~» «^/a{2}$» { «deny» «all»; } ", true},
		{`add_header X "a\tb";`, `«add_header» «X» «a\tb»; `, true},
		// nginx refuses these, and they are read as before
		{`location ~ ^/a{2}$ { deny all; }`, "«location» «~» «^/a{2}$» { «deny» «all»; } ", false},
		{`rewrite ^/(\d{4})/ /y last;`, `«rewrite» «^/(\d{4})/» «/y» «last»; `, false},
		{`a "b"c;`, "«a» «b» «c»; ", false},
		{"a;; b;", "«a»; «b»; ", false},
		{"a b", "line 1: directive a without “;”", false},
		{"a { b; ", "unclosed block “{”", false},
		{"a b; }", "line 1: unexpected “}”", false},
		{`a "b`, "line 1: unclosed quote", false},
		{"a}b; }", "line 1: unexpected “}”", false},
		// The braces of a quantifier happen to pair with a stray "}" at the end: nginx reads a block here, so does the converter.
		{"rewrite ^/(\\d{4})/ /y last;\n}", "«rewrite» «^/(\\d» { «4})/» «/y» «last»; } ", true},
	} {
		ds, err := ParseNginx(c.text)
		got := treeOf(ds)
		if err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%q:\n got  %s\n want %s", c.text, got, c.want)
		}
		if _, ok := asNginx(c.text); ok != c.nginx {
			t.Errorf("%q: nginx accepts it: %v, want %v", c.text, ok, c.nginx)
		}
	}
	// Every text of up to four of these characters, and each of them inside a few directives.
	const alphabet = "a\"'\\{};$# \n\r\t)2,"
	loose := func(text string) ([]NDirective, error) { return (&nparser{w: NewNWords(text, true)}).block(false) }
	accepted, n := 0, 0
	check := func(text string) {
		n++
		got, err := ParseNginx(text)
		if want, ok := asNginx(text); ok {
			if accepted++; err != nil || !reflect.DeepEqual(got, want) && len(got)+len(want) > 0 {
				t.Fatalf("nginx accepts %q:\n got  %s %v\n want %s", text, treeOf(got), err, treeOf(want))
			}
			return
		}
		if want, werr := loose(text); !reflect.DeepEqual(got, want) || (err == nil) != (werr == nil) || err != nil && err.Error() != werr.Error() {
			t.Fatalf("nginx refuses %q:\n got  %s %v\n want %s %v", text, treeOf(got), err, treeOf(want), werr)
		}
	}
	buf := make([]byte, 4)
	var rec func(d int)
	rec = func(d int) {
		check(string(buf[:d]))
		check("location ~ ^/x" + string(buf[:d]) + " { deny all; }\nif ($a ~ b" + string(buf[:d]) + ") { return 403; }")
		if d == len(buf) {
			return
		}
		for i := 0; i < len(alphabet); i++ {
			buf[d] = alphabet[i]
			rec(d + 1)
		}
	}
	rec(0)
	if accepted < n/20 {
		t.Errorf("nginx accepts %d of %d texts: the check has lost its point", accepted, n)
	}
}
