// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// TestParseIfConj: "and", "not" and "not (... or ...)" reduce to one set of conditions; a positive "or" does not.
func TestParseIfConj(t *testing.T) {
	cs, err := parseIfConj(`%{REQUEST_URI} =~ m#^/adm# && ! (%{QUERY_STRING} =~ /pub/ || %{HTTP_HOST} == 'x.test')`)
	if err != nil || len(cs) != 3 {
		t.Fatalf("%v %+v", err, cs)
	}
	if cs[0].Neg || !cs[1].Neg || !cs[2].Neg {
		t.Errorf("negations: %+v", cs)
	}
	if cs, err := parseIfConj(`!(!(%{HTTPS} == 'on'))`); err != nil || len(cs) != 1 || cs[0].Neg {
		t.Errorf("double negation: %v %+v", err, cs)
	}
	for _, bad := range []string{
		`%{REQUEST_URI} =~ /a/ || %{REQUEST_URI} =~ /b/`,
		`!(%{REQUEST_URI} =~ /a/ && %{QUERY_STRING} =~ /b/)`,
		`%{REQUEST_URI} =~ /a/ &&`,
		`(%{REQUEST_URI} =~ /a/`,
	} {
		if _, err := parseIfConj(bad); err == nil {
			t.Errorf("want an error: %s", bad)
		}
	}
}

const ifAuthHt = "AuthType Basic\nAuthName \"Zone\"\nAuthUserFile /etc/htp\n" +
	"<If \"%{REQUEST_URI} =~ m#^/adm# && ! (%{QUERY_STRING} =~ /pub/ || %{HTTP_HOST} == 'x.test')\">\nRequire valid-user\n</If>\n" +
	"<If \"%{REQUEST_URI} =~ m#^/adm/open#\">\nRequire all granted\n</If>\n"

// TestIfAuthToNginx: Require inside <If> becomes a flag over all conditions after the directory entries, and back to <If>.
func TestIfAuthToNginx(t *testing.T) {
	r := conv(t, Options{}, "/", ifAuthHt)
	has(t, r,
		"set $hp_auth off;", `set $hp_authf "/etc/htp";`,
		`if ($uri !~ "^/adm") { set $hp_hg1 0; }`,
		`if ($args ~ "pub") { set $hp_hg1 0; }`,
		`if ($hp_hg1 = 1) { set $hp_auth "Zone"; set $hp_authf "/etc/htp"; }`,
		`if ($uri ~ "^/adm/open") { set $hp_auth off; }`,
		"auth_basic $hp_auth;")
	if noteWith(r, "without Require valid-user") != 0 {
		t.Errorf("unexpected note: %+v", r.Notes)
	}
	a := toA(t, r.Text, ApacheOptions{})
	for _, w := range []string{
		`<If "%{REQUEST_URI} =~ m#^/adm# && %{QUERY_STRING} !~ m#pub# && %{HTTP:Host} !~ m#^x\.test$#">`,
		"AuthName Zone", "Require valid-user",
		`<If "%{REQUEST_URI} =~ m#^/adm/open#">`, "AuthType None",
	} {
		if !strings.Contains(a.Text, w) {
			t.Errorf("no %q in\n%s", w, a.Text)
		}
	}
	if strings.Contains(a.Text, "hp_auth") {
		t.Errorf("internal variables in the output:\n%s", a.Text)
	}
}

// TestIfElseAfterOr: <ElseIf> after a multi-condition <If> is not translated, since the negation of "and" is "or".
func TestIfElseAfterOr(t *testing.T) {
	r := conv(t, Options{}, "/", "<If \"%{REQUEST_URI} =~ /a/ && %{QUERY_STRING} =~ /b/\">\nHeader set X-A 1\n</If>\n"+
		"<ElseIf \"%{REQUEST_URI} =~ /c/\">\nHeader set X-C 1\n</ElseIf>\n")
	has(t, r, "X-A")
	hasNot(t, r, "X-C")
	hasNote(t, r, "the condition of the previous branch is not converted")
}

// TestDirAuthRoundTrip: ToApache recognizes ToNginx directory protection: <If> on the URL or the directory's .htaccess.
func TestDirAuthRoundTrip(t *testing.T) {
	r := conv(t, Options{},
		"/sub", "AuthType Basic\nAuthName \"Closed area\"\nAuthUserFile /home/u/.htpasswd\nRequire valid-user",
		"/sub/open", "Require all granted")
	a := toA(t, r.Text, ApacheOptions{})
	for _, w := range []string{`<If "%{REQUEST_URI} =~ m#^/sub(?:/|$)#">`, `AuthName "Closed area"`, "AuthType None"} {
		if !strings.Contains(a.Text, w) {
			t.Errorf("no %q in\n%s", w, a.Text)
		}
	}
	s := toA(t, r.Text, ApacheOptions{Split: true})
	if !strings.Contains(s.Files["sub/.htaccess"], "Require valid-user") || !strings.Contains(s.Files["sub/open/.htaccess"], "AuthType None") {
		t.Errorf("Split: %+v", s.Files)
	}
}

// TestErrorPageHeaders: error page with headers: a conditional header uses the same variable as the site; without
// merge (plain), unconditional ones are "always" too; back: ErrorDocument and Header with an expression.
func TestErrorPageHeaders(t *testing.T) {
	ht := "ErrorDocument 404 /notfound.html\nHeader always set X-Frame-Options SAMEORIGIN\n" +
		"<If \"%{QUERY_STRING} =~ /dbg/\">\nHeader always set X-Dbg 1\n</If>\n"
	r := conv(t, Options{NginxTarget: NginxPlain}, "/", ht)
	has(t, r, `location @hp_error404 { add_header X-Frame-Options "SAMEORIGIN" always; add_header X-Dbg $hp_h1 always; try_files "/notfound.html" =404; }`)
	if strings.Count(r.Text, "$hp_h2") != 0 {
		t.Errorf("a second variable for the same header:\n%s", r.Text)
	}
	a := toA(t, r.Text, ApacheOptions{})
	for _, w := range []string{"ErrorDocument 404 /notfound.html", "Header always set X-Frame-Options SAMEORIGIN",
		`Header always add X-Dbg 1 "expr=%{QUERY_STRING} =~ m#dbg#"`} {
		if !strings.Contains(a.Text, w) {
			t.Errorf("no %q in\n%s", w, a.Text)
		}
	}
	if strings.Contains(a.Text, "hp_") {
		t.Errorf("internal variables in the output:\n%s", a.Text)
	}
}

func TestUnclosedQuote(t *testing.T) {
	args, err := splitArgs(`ErrorDocument 404 "The requested file was not found.`, false)
	if err != nil || len(args) != 3 || args[2] != "The requested file was not found." {
		t.Fatalf("%q %v", args, err)
	}
}

func TestPathInfoLocation(t *testing.T) {
	src := "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ index.php/$1 [L,QSA]\nErrorDocument 403 /index.php/error/403\n"
	pa, err := ParseApache(src)
	if err != nil {
		t.Fatal(err)
	}
	ds := []*Dir{LoadApache("/", ".htaccess", pa)}
	r := ToNginx(ds, Options{PHPPass: "unix:/run/php/x.sock"})
	if !strings.HasPrefix(r.Text, "# /index.php/path") || strings.Count(r.Text, "location ^~ /index.php/ {") != 1 ||
		strings.Count(r.Text, "location = /index.php {") != 1 ||
		!strings.Contains(r.Text, "fastcgi_pass unix:/run/php/x.sock;") {
		t.Fatalf("%s", r.Text)
	}
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "PATH_INFO") {
			t.Fatalf("note: %s", n.Text)
		}
	}
	if r := ToNginx(ds, Options{}); strings.Contains(r.Text, "fastcgi_pass") {
		t.Fatalf("no PHPPass: %s", r.Text)
	}
	nd, err := ParseNginx(r.Text)
	if err != nil {
		t.Fatal(err)
	}
	back := ToApache(nd, ApacheOptions{BuiltinRegex: []string{`\.php$`}})
	if strings.Contains(back.Text, "hp_path_info") {
		t.Fatalf("%s", back.Text)
	}
}
