// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	lsNote   = "LiteSpeed reads this block, so its denials are converted"
	lostNote = "restricts access and is not converted"
)

func lsConvert(t *testing.T, path, text string) Result {
	t.Helper()
	ds, err := ParseApache(text)
	if err != nil {
		t.Fatal(err)
	}
	return ToNginx([]*Dir{LoadApache(path, ".htaccess", ds)}, Options{})
}

// LiteSpeed reads <IfModule LiteSpeed>, Apache does not, and the converter cannot tell which server the file is from. A
// denial of such a block used to be left out without a word, and the address it closed was open after the move.
func TestLiteSpeedDenialsAreKept(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       []string
		not        []string
	}{
		{"the rule of the LiteSpeed Cache plugin",
			"<IfModule LiteSpeed>\nRewriteEngine on\nCacheLookup on\nRewriteRule .* - [E=Cache-Control:no-autoflush]\n" +
				"RewriteRule litespeed/debug/.*\\.log$ - [F,L]\n</IfModule>\n",
			[]string{`if ($uri ~ "^/.*?litespeed/debug/.*\\.log$") { return 403; }`}, []string{"no-autoflush", "CacheLookup"}},
		{"a rule with conditions",
			"<IfModule LiteSpeed>\nRewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} bad [NC]\nRewriteRule .* - [F,L]\n</IfModule>\n",
			[]string{`if ($http_user_agent ~* "bad") { return 403; }`}, nil},
		{"gone", "<IfModule litespeed>\nRewriteEngine On\nRewriteRule ^old - [G]\n</IfModule>\n",
			[]string{`if ($uri ~ "^/old") { return 410; }`}, nil},
		{"a rule that answers 404", "<IfModule LiteSpeed>\nRewriteEngine On\nRewriteRule ^old - [R=404]\n</IfModule>\n",
			[]string{`return 404;`}, nil},
		{"redirects that answer 4xx",
			"<IfModule Litespeed>\nRedirect 403 /private\nRedirectMatch 404 \\.bak$\nRedirect 301 /a /b\n</IfModule>\n",
			[]string{`if ($uri ~ "^/private(/.*)?$") { return 403; }`, `if ($uri ~ "\\.bak$") { return 404; }`}, []string{"301"}},
		{"files", "<IfModule LiteSpeed>\n<Files x.txt>\nDeny from all\n</Files>\nHeader set X-A b\n</IfModule>\n",
			[]string{`if ($uri ~ "^/(?:.*/)?x\\.txt$") { return 403; }`}, []string{"X-A"}},
		{"the whole folder", "<IfModule LiteSpeed>\nRequire all denied\n</IfModule>\n", []string{"deny all;"}, nil},
		{"a block of a known module inside",
			"<IfModule LiteSpeed>\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^s - [F]\nRewriteRule ^a$ /b [L]\n</IfModule>\n</IfModule>\n",
			[]string{`if ($uri ~ "^/s") { return 403; }`}, []string{"/b"}},
		{"the same block inside",
			"<IfModule LiteSpeed>\n<IfModule LiteSpeed>\nRewriteEngine On\nRewriteRule ^s - [F]\n</IfModule>\n" +
				"<IfModule !LiteSpeed>\nRedirect 403 /t\n</IfModule>\n</IfModule>\n",
			[]string{`if ($uri ~ "^/s") { return 403; }`}, []string{"/t"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := lsConvert(t, "/", c.text)
			has(t, r, c.want...)
			hasNot(t, r, c.not...)
			hasNote(t, r, lsNote)
			noNote(t, r, lostNote)
			if n := strings.Count(strings.Join(noteTexts(r), "\n"), lsNote); n != 1 {
				t.Errorf("the note is written %d times", n)
			}
		})
	}
}

// A block with nothing to refuse gives nothing, as before: the cache settings of LiteSpeed have no place in nginx.
func TestLiteSpeedBlockWithoutDenials(t *testing.T) {
	empty := lsConvert(t, "/", "")
	for _, text := range []string{
		"<IfModule LiteSpeed>\nRewriteEngine on\nCacheLookup on\nRewriteRule .* - [E=Cache-Control:no-autoflush]\n</IfModule>\n",
		"<IfModule LiteSpeed>\nErrorDocument 403 /e.html\nOptions -Indexes\nRewriteEngine On\nRewriteRule ^a$ /b [R=301,L]\n</IfModule>\n",
		"<IfModule LiteSpeed>\n<IfModule mod_headers.c>\nHeader set X-A b\n</IfModule>\n</IfModule>\n",
	} {
		r := lsConvert(t, "/", text)
		if r.Text != empty.Text || len(r.Notes) != 0 {
			t.Errorf("%q:\n%s\nnotes %q", text, r.Text, noteTexts(r))
		}
	}
}

// A denial that depends on the lines that are left out is not carried over by half: the note tells to move it by hand.
func TestLiteSpeedDenialThatDependsOnOtherRules(t *testing.T) {
	for name, rules := range map[string]string{
		"after a rule that ends the pass":       "RewriteRule ^open - [L]\nRewriteRule .* - [F]\n",
		"after a rule that changes the address": "RewriteRule ^a/(.*)$ /b/$1\nRewriteRule ^b/secret - [F]\n",
		"after a rule that skips rules":         "RewriteRule ^open - [S=1]\nRewriteRule .* - [F]\n",
		"after a chained rule":                  "RewriteRule ^shop - [C]\nRewriteRule secret - [F]\n",
		"after a redirect":                      "RewriteRule ^a$ /b [R=301]\nRewriteRule .* - [F]\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := lsConvert(t, "/", "<IfModule LiteSpeed>\nRewriteEngine On\n"+rules+"</IfModule>\n")
			hasNot(t, r, "return 403; }\n# .htaccess", "/b")
			hasNote(t, r, lostNote)
			noNote(t, r, lsNote)
		})
	}
	// with an access directive beside it the folder is closed as for any module the converter does not know
	r := lsConvert(t, "/a/", "<IfModule LiteSpeed>\nRequire all denied\nRewriteEngine On\nRewriteRule ^open - [L]\nRewriteRule .* - [F]\n</IfModule>\n")
	has(t, r, `if ($uri ~ "^/a(?:/|$)") { return 403; }`)
	hasNote(t, r, lostNote)
}

// A rule or a redirect that refuses visitors inside a block of another module the converter does not know is named in
// a note too: it used to be left out without a word. Nothing is closed for it, as a rule refuses an address, not the folder.
func TestUnknownModuleRuleDenials(t *testing.T) {
	empty := lsConvert(t, "/a/", "")
	for _, text := range []string{
		"<IfModule mod_security.c>\nRewriteEngine On\nRewriteRule ^secret - [F]\n</IfModule>\n",
		"<IfModule mod_foo.c>\nRedirect 403 /a/private\n</IfModule>\n",
		"<IfModule mod_foo.c>\n<IfModule mod_rewrite.c>\nRewriteRule ^old - [G]\n</IfModule>\n</IfModule>\n",
	} {
		r := lsConvert(t, "/a/", text)
		if r.Text != empty.Text {
			t.Errorf("%q:\n%s", text, r.Text)
		}
		hasNote(t, r, lostNote)
	}
	for _, text := range []string{
		"<IfModule mod_foo.c>\nRewriteEngine On\nRewriteRule ^a$ /b [R=301,L]\n</IfModule>\n", // nothing is refused
		"<IfModule !mod_rewrite.c>\nRedirect 403 /a/private\n</IfModule>\n",                   // the module is here: the block is not read
	} {
		r := lsConvert(t, "/a/", text)
		if r.Text != empty.Text || len(r.Notes) != 0 {
			t.Errorf("%q:\n%s\nnotes %q", text, r.Text, noteTexts(r))
		}
	}
	// a block for the servers that are not LiteSpeed is read as before
	r := lsConvert(t, "/", "<IfModule !LiteSpeed>\nRewriteEngine On\nRewriteRule ^secret - [F]\n</IfModule>\n")
	has(t, r, `if ($uri ~ "^/secret") { return 403; }`)
	noNote(t, r, lsNote)
}

// Nested LiteSpeed blocks are read once per level, like the blocks of any other module.
func TestLiteSpeedDepth(t *testing.T) {
	nested := func(n int) string {
		return strings.Repeat("<IfModule LiteSpeed>\n", n) + "RewriteEngine On\nRewriteRule ^s - [F]\n" + strings.Repeat("</IfModule>\n", n)
	}
	one := lsConvert(t, "/", nested(1))
	done := make(chan Result, 1)
	go func() {
		ds, err := ParseApache(nested(maxDepth))
		if err != nil {
			t.Error(err)
		}
		done <- ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	}()
	select {
	case deep := <-done:
		// the rule is the same however deep it is; the line number in the comment above it is not
		line := regexp.MustCompile(`(?m)^# \.htaccess:\d+$`)
		if got, want := line.ReplaceAllString(deep.Text, ""), line.ReplaceAllString(one.Text, ""); got != want {
			t.Errorf("%d levels:\n%s\none level:\n%s", maxDepth, deep.Text, one.Text)
		}
		if got, want := noteTexts(deep), noteTexts(one); !slices.Equal(got, want) {
			t.Errorf("%d levels: notes %q, one level: %q", maxDepth, got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%d nested <IfModule LiteSpeed> blocks were not read in 5 seconds", maxDepth)
	}
}

// A condition that reads a variable set by a rule that is left out: the denial is not converted by half.
func TestLiteSpeedDenialByLostVariable(t *testing.T) {
	r := lsConvert(t, "/", "<IfModule LiteSpeed>\nRewriteEngine On\nRewriteRule ^a - [E=closed:1]\nRewriteCond %{ENV:closed} 1\nRewriteRule .* - [F]\n</IfModule>\n")
	hasNote(t, r, lostNote)
	noNote(t, r, lsNote)
	r = lsConvert(t, "/", "<IfModule LiteSpeed>\nSetEnvIf User-Agent bad stop_it\nOrder Allow,Deny\nAllow from all\nDeny from env=stop_it\n</IfModule>\n")
	hasNote(t, r, "Deny from env=stop_it is not converted")
}

// Apache since 2.2 has no mod_access and no mod_auth: what stands in their blocks has not closed anything for long, so the
// folder stays open, and a note says so.
func TestModulesThatAreGone(t *testing.T) {
	for _, text := range []string{
		"<IfModule mod_access.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n",
		"<IfModule mod_auth.c>\nAuthType Basic\nAuthName x\nAuthUserFile /p\nRequire valid-user\n</IfModule>\n",
		"<IfModule mod_access.c>\nRedirect 403 /a\n</IfModule>\n",
	} {
		r := lsConvert(t, "/sub/", text)
		if r.Text != lsConvert(t, "/sub/", "").Text {
			t.Errorf("%q closes something:\n%s", text, r.Text)
		}
		hasNote(t, r, lostNote)
	}
}
