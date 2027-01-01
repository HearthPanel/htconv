// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A .htaccess under 1 MB must not take gigabytes of memory or minutes: products of rules are bounded, and the site whose
// rules pass the limit is closed.
func TestToNginxLimits(t *testing.T) {
	rep := func(n int, f string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(strings.ReplaceAll(f, "#", fmt.Sprint(i)))
		}
		return b.String()
	}
	const on = "RewriteEngine On\n"
	long := strings.Repeat("a", 8000)
	pass := "AuthType Basic\nAuthUserFile /f\nRequire valid-user\nAuthName " + long + "\n"
	wide := strings.Repeat("a{1000}", 1100) // a million steps in one expression
	for name, c := range map[string]struct {
		root, sub string
		subs      int
	}{
		"targets × headers":    {on + rep(20000, "RewriteRule a /b# [END]\n"), rep(20000, "Header add A b\n"), 1},
		"denials × rewrites":   {on + rep(20000, "RewriteRule a /$1 [L]\nRewriteRule b - [F]\n"), "", 0},
		"vary":                 {"Header append Vary " + long + "\n" + on + rep(8000, "RewriteCond %{HTTP_ACCEPT} a\nRewriteRule a b\n"), "", 0},
		"password name":        {pass + on + rep(20000, "RewriteRule a /b [END]\n"), "", 0},
		"error pages":          {rep(20000, "Header set X-# a\n") + rep(20000, "ErrorDocument 404 /a#\n"), "", 0},
		"internal rules":       {on + rep(40000, "RewriteRule a /b [L]\n"), "", 0},
		"many different rules": {on + rep(2500, "RewriteRule ^a#/(.*)$ /b#/$1 [L]\n"), "", 0},
		"chained":              {on + rep(20000, "RewriteRule a s/b\n"), "Require ip 192.0.2.1\n" + rep(10000, "<Files a#>\nRequire all denied\n</Files>\n"), 1},
		"skip":                 {on + rep(25000, "RewriteRule a - [S=25000]\n"), "", 0},
		"env headers":          {on + rep(15000, "RewriteRule a - [E=v:1]\n") + rep(15000, "Header set A b env=v\n"), "", 0},
		"grants":               {rep(8000, "<Files a#>\nRequire all denied\n</Files>\n") + rep(8000, "<Files b#>\nRequire all granted\n</Files>\n"), "", 0},
		"base":                 {on + "RewriteBase /" + long + "\n" + rep(30000, "RewriteRule a b\n"), "", 0},
		"inherit":              {on + rep(20000, "RewriteRule a - [F]\n"), on + "RewriteOptions Inherit\nRewriteRule x - [F]\n", 400},
		"directories × rules":  {on + rep(30000, "RewriteRule a /b# [R]\n"), on + "RewriteRule x - [F]\n", 400},
		"directories × access": {rep(30000, "Require all denied\n"), "Require all granted\n", 400},
		"expires":              {"ExpiresActive On\n" + rep(10000, "<Files a#>\nExpiresDefault \"access plus 1 day\"\n</Files>\n"), "ExpiresActive On\nExpiresDefault \"access plus 2 days\"\n", 400},
		"types × returns":      {rep(8000, "Header set A# b \"expr=%{CONTENT_TYPE} =~ m#a##\"\n") + on + rep(8000, "RewriteRule a# - [F]\n"), "", 0},
		"extensions":           {"<FilesMatch \"" + strings.Repeat("(a|b)?", 1200) + "\">\n" + rep(60, "RemoveType "+strings.Repeat(".a ", 2700)+"\n") + "</FilesMatch>\n", "", 0},
		"expiry in <If>":       {"ExpiresActive On\n" + rep(60, "ExpiresByType text/x# A1\n") + rep(15000, "<If \"%{HTTP_HOST} == 'a'\">\nExpiresActive On\n</If>\n"), "", 0},
		"types × directories":  {"ExpiresActive On\n" + rep(38000, "ExpiresByType a#/b A1\n"), "ExpiresActive Off\n", 300},
		"file conditions":      {on + rep(20000, "RewriteCond b !-f\n") + rep(19000, "RewriteCond a !-f\n") + rep(19000, "RewriteCond a !-d\n") + "RewriteRule a - [F]\n", "", 0},
		"parentheses":          {rep(120, "Header set X-A 1 \"expr="+strings.Repeat("(", 3900)+"1"+strings.Repeat(")", 3900)+"\"\n"), "", 0},
		"large expressions":    {on + rep(120, "RewriteRule ^x#"+wide+"$ - [F]\n") + rep(120, "RewriteCond %{REQUEST_URI} ^y#"+wide+"\nRewriteRule b /c# [L]\n"), on + "RewriteRule x - [F]\n", 3},
		"large names of files": {rep(300, "<FilesMatch \"^x#"+wide+"$\">\nRequire all denied\n</FilesMatch>\n") + "<If \"%{CONTENT_TYPE} =~ m#^t" + wide + "#\">\nHeader set A b\n</If>\n", "Require all granted\n", 3},
		"headers of a target":  {"<FilesMatch .>\n" + rep(40000, "Header set a# b\n") + "</FilesMatch>\n" + on + rep(2000, "RewriteRule ^r#$ /t# [L]\n"), "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			load := func(dir, text string) *Dir {
				ds, err := ParseApache(text)
				if err != nil {
					t.Fatal(err)
				}
				return LoadApache(dir, strings.TrimPrefix(dir, "/")+".htaccess", ds)
			}
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			from := time.Now()
			dirs := []*Dir{load("/", c.root)}
			for i := range c.subs {
				dirs = append(dirs, load(fmt.Sprintf("/s%s/", strings.Repeat("x", i%3)+fmt.Sprint(i)), c.sub))
			}
			r := ToNginx(dirs, Options{})
			took := time.Since(from)
			runtime.ReadMemStats(&m1)
			t.Logf("%v, %d MB allocated, %d KB of text, closed %v", took.Round(time.Millisecond), (m1.TotalAlloc-m0.TotalAlloc)>>20, len(r.Text)>>10, r.Text == tooBigText)
			if mb := (m1.TotalAlloc - m0.TotalAlloc) >> 20; took > 60*time.Second || mb > 1500 || len(r.Text) > 2*maxOut {
				t.Errorf("no limit")
			}
		})
	}
}

func TestParseApacheLimits(t *testing.T) {
	for _, s := range []string{"Header set X " + strings.Repeat("a", maxLine), strings.Repeat("a", 5000) + strings.Repeat("\\\n", 200000)} {
		if _, err := ParseApache(s); s[0] == 'H' && err == nil {
			t.Error("a line longer than Apache reads is accepted")
		}
	}
	// the text of the file goes to the administrator's terminal
	_, err := ParseApache("</x\x1b[2A\x1b[Kall sites are done\u202e" + strings.Repeat("b", 1000))
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\u202e") || len(err.Error()) > 300 {
		t.Errorf("%q", err)
	}
}

// A denial with a condition that cannot be converted works without it, unless it is about the whole site.
func TestDenialWithoutItsCondition(t *testing.T) {
	const c = "RewriteEngine On\nRewriteCond %{SSL:X} =a [OR]\nRewriteCond %{QUERY_STRING} b\nRewriteCond %{REMOTE_ADDR} !^10\\.\n"
	r := conv(t, Options{}, "/", c+"RewriteRule ^internal/ - [F]")
	has(t, r, `if ($uri ~ "^/internal/") { set $hp_r1 1; }`, `if ($remote_addr ~ "^10\\.") { set $hp_r1 0; }`, "return 403;")
	hasNot(t, r, "$args")
	hasNot(t, conv(t, Options{}, "/", c+"RewriteRule ^ - [F]"), `"^10`)
	has(t, conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond expr \"! -R '10.0.0.0/8'\"\nRewriteRule ^a - [F]"), `if ($remote_addr ~ "^(?:10\\.)") { set $hp_r1 0; }`)
	has(t, conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond expr \"%{REMOTE_ADDR} -ipmatch '192.0.2.1'\"\nRewriteRule ^ - [F]"), `$remote_addr ~ "^(?:192\\.0\\.2\\.1$)"`)
}

// The password of a rewrite's target is set only when the rewrite fires: another address keeps its own.
func TestPasswordOfTarget(t *testing.T) {
	sec := func(n string) string {
		return "AuthType Basic\nAuthName " + n + "\nAuthUserFile /" + n + "\nRequire valid-user\n"
	}
	load := func(p, s string) *Dir {
		ds, err := ParseApache(s)
		if err != nil {
			t.Fatal(err)
		}
		return LoadApache(p, ".htaccess", ds)
	}
	r := ToNginx([]*Dir{load("/", sec("root")+"RewriteEngine On\nRewriteRule ^old$ /sub/x [END]\nRewriteCond %{QUERY_STRING} a\nRewriteRule \"^o l(.*)$\" /sub/y [END]\n"),
		load("/sub/", sec("sub"))}, Options{})
	has(t, r, `if ($uri ~ "^/old$") { set $hp_auth "sub"; set $hp_authf "/sub"; }`, `if ($uri !~ "^/o l(.*)$") { set $hp_at 0; }`,
		`if ($hp_at = 1) { set $hp_auth "sub"; set $hp_authf "/sub"; }`)
	for _, l := range strings.Split(r.Text, "\n") {
		if strings.HasPrefix(l, `set $hp_auth "sub"`) || strings.HasPrefix(l, "if ($args") && strings.Contains(l, "hp_auth") {
			t.Errorf("set for every address: %s", l)
		}
	}
	hasNot(t, toA(t, r.Text, ApacheOptions{}), "hp_auth", "hp_at")
}

// The parentheses around an expression are taken off in one pass.
func TestUnparen(t *testing.T) {
	const n = 150000
	from := time.Now()
	if s := unparen(strings.Repeat("( ", n) + "a (b)" + strings.Repeat(" )", n)); s != "a (b)" {
		t.Errorf("%.40q", s)
	}
	if took := time.Since(from); took > 5*time.Second {
		t.Errorf("%v", took)
	}
	for _, c := range [][2]string{{"(a) && (b)", "(a) && (b)"}, {"((a) && (b))", "(a) && (b)"}, {"(a", "(a"}, {"a)", "a)"}, {"()", ""}} {
		if s := unparen(c[0]); s != c[1] {
			t.Errorf("%q: %q", c[0], s)
		}
	}
}

// An expression is tried by the passes up to a size; a larger one is not built, and its rule is still converted.
func TestLargeExpression(t *testing.T) {
	for _, c := range []struct {
		re    string
		steps int // about
		ok    bool
	}{
		{`^/(?:.*/)?wp-config\.php(?:/|$)`, 30, true},
		{`\.(?i:jpe?g|png|gif|webp|avif|svg|ico|css|js|woff2?)$`, 60, true},
		{`^[a-z0-9_-]{1,255}/[a-z0-9_-]{1,255}\.html$`, 1100, true},
		{"(?i)" + strings.Repeat("bot|crawler|spider|", 400) + "x", 8000, true}, // a long list of names is not large
		{strings.Repeat("a{1000}", 49), 49000, true},
		{strings.Repeat("a{1000}", 51), 51000, false},
		{strings.Repeat(`\pL{1000}`, 900), 900000, false},
		{strings.Repeat("[^/]{1,1000}", 600), 600000, false},
		{"(?:(?:a|b){30}){30}x{1000}" + strings.Repeat("(?:c{10}){100}", 60), 63000, false},
	} {
		tree, err := syntax.Parse(c.re, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		prog, err := syntax.Compile(tree.Simplify())
		if err != nil {
			t.Fatal(err)
		}
		// The count is of the program Go builds, within a quarter.
		if n := rxSteps(tree); n < len(prog.Inst)*3/4 || n > len(prog.Inst)*5/4+8 {
			t.Errorf("%.40q: counted %d steps, the program has %d", c.re, n, len(prog.Inst))
		}
		re, err := rxCompile(c.re)
		if c.ok != (err == nil) || c.ok != (re != nil) || !c.ok && err != errRxSize {
			t.Errorf("%.40q: %v", c.re, err)
		}
		if _, again := rxCompile(c.re); again != err {
			t.Errorf("%.40q: the second time %v", c.re, again)
		}
	}
	// The rule with the large expression is converted all the same: nginx reads the expression itself.
	big := strings.Repeat("a{1000}", 60)
	ds, err := ParseApache("RewriteEngine On\nRewriteRule ^old/" + big + "$ - [F]\n<FilesMatch \"^" + big + "\\.bak$\">\nRequire all denied\n</FilesMatch>\n")
	if err != nil {
		t.Fatal(err)
	}
	r := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	if strings.Count(r.Text, big) < 2 || strings.Count(r.Text, "return 403;") < 2 || r.Text == tooBigText {
		t.Errorf("the rules with a large expression:\n%.600s", r.Text)
	}
}
