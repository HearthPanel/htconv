// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

const rwOn = "RewriteEngine On\n"

// TestAccessAfterRewrite: what is closed stays closed under the address of an internal rewrite.
func TestAccessAfterRewrite(t *testing.T) {
	closed := func(r Result, cond string) {
		t.Helper()
		i := strings.Index(r.Text, "set $hp_rk 1;")
		if i < 0 {
			t.Fatalf("no check after the rewrite:\n%s", r.Text)
		}
		rest := r.Text[i:]
		j, k := strings.Index(rest, cond), strings.Index(rest, "if ($hp_rk = 1) { break; }")
		if j < 0 || k < j {
			t.Errorf("no %q between the rewrite and break:\n%s", cond, r.Text)
		}
		for _, once := range []string{"auth_basic $hp_auth;", "auth_basic_user_file ", "deny all;"} {
			if strings.Count(r.Text, once) > 1 {
				t.Errorf("%s stands twice:\n%s", once, r.Text)
			}
		}
	}
	const toApp = rwOn + "RewriteCond %{REQUEST_URI} !^/app/\nRewriteRule ^(.*)$ /app/$1 [L]\n"
	r := conv(t, Options{}, "/", toApp, "/app/private", "Require all denied")
	closed(r, `if ($uri ~ "^/app/private(?:/|$)") { return 403; }`)
	r = conv(t, Options{}, "/", strings.Replace(toApp, "[L]", "[END]", 1), "/app/private", "Require all denied")
	closed(r, `if ($uri ~ "^/app/private(?:/|$)") { return 403; }`)
	r = conv(t, Options{}, "/", toApp, "/app/admin", basicAuth+"Require valid-user")
	closed(r, `if ($uri ~ "^/app/admin(?:/|$)") { set $hp_auth "X"; set $hp_authf "/p"; }`)
	closed(r, `if ($hp_auth = off) { set $hp_authf $hp_authof; set $hp_auth $hp_autho; }`)
	r = conv(t, Options{}, "/admin", "DirectoryIndex index.php\n<Files index.php>\nRequire ip 10.0.0.1\n</Files>")
	closed(r, `if ($uri !~ "^/admin/(?:.*/)?index\\.php(?:/|$)") { set $hp_a`)
	r = conv(t, Options{}, "/", "FallbackResource /in/a.php", "/in", "<Files a.php>\nRequire all denied\n</Files>")
	closed(r, `a\\.php(?:/|$)") { return 403; }`)

	// nothing to check: the target is known to be open, or its file name was checked
	for _, src := range [][]string{
		{"/", rwOn + "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]\n<FilesMatch \"^(wp-config\\.php|.*\\.sql)$\">\nRequire all denied\n</FilesMatch>", "/wp-admin", "Require all denied"},
		{"/", rwOn + "RewriteRule ^(.*)$ public/$1 [L]\n<FilesMatch \"\\.sql$\">\nRequire all denied\n</FilesMatch>"},
		{"/a", "DirectoryIndex index.php\n<Files x.php>\nRequire all denied\n</Files>"},
	} {
		if r := conv(t, Options{}, src...); strings.Contains(r.Text, "hp_rk") || strings.Contains(r.Text, recheckMark) {
			t.Errorf("a needless check:\n%s", r.Text)
		}
	}
}

// TestRecheckRoundTrip: on the way back to Apache the denial still holds for the new address.
func TestRecheckRoundTrip(t *testing.T) {
	r := conv(t, Options{}, "/", rwOn+"RewriteRule ^x/(.*)$ /app/$1 [L]\n", "/app/private", "Require all denied")
	has(t, toA(t, r.Text, ApacheOptions{}), "RewriteCond %{ENV:hp_uri} ^/app/private(?:/|$)\nRewriteRule ^ - [F]")
	// a password and a denial with exceptions go back as <If>, which Apache checks after a rewrite by itself
	n1, n3, n5, _ := roundTrip(t, "/", rwOn+"RewriteCond %{REQUEST_URI} !^/app/\nRewriteRule ^(.*)$ /app/$1 [L]\n", "/app/admin", basicAuth+"Require valid-user", "/app/in", "Require ip 10.0.0.1")
	a := toA(t, n1.Text, ApacheOptions{})
	if strings.Contains(a.Text, "hp_") || !strings.Contains(n1.Text, "hp_rk") || !strings.Contains(n3.Text, "hp_rk") || n3.Text != n5.Text {
		t.Errorf("%s\n---\n%s\n---\n%s\n---\n%s", n1.Text, a.Text, n3.Text, n5.Text)
	}
}

// TestTargetDots: values that may bring «..» into a path are checked, ordinary targets are left alone.
func TestTargetDots(t *testing.T) {
	for _, c := range []struct {
		rule  string
		guard bool
	}{
		{"RewriteRule ^leak$ /s/%{QUERY_STRING}? [L]", true},
		{"RewriteRule ^leak$ /s/%{HTTP:X-A} [L]", true},
		{"RewriteCond %{QUERY_STRING} f=(.*)\nRewriteRule ^leak$ /s/%1 [L]", true},
		{"RewriteRule ^x(.*)$ /s/$1 [L]", true},
		{"RewriteRule ^(.*)x$ /s/$1 [L]", true},
		{"RewriteRule ^(.*)\\.html$ /s/$1/ [L]", true},
		{"RewriteRule ^a/(.*)$ /s/.$1 [L]", true},
		{"RewriteRule ^l$ /s [E=P:%{QUERY_STRING}]\nRewriteRule ^m$ /s/%{ENV:P} [L]", true},
		{"RewriteRule ^(.*)$ /s/$1 [L]", false},
		{"RewriteRule ^a/([^/]+)/(.*)$ /s/$2/$1 [L]", false},
		{"RewriteRule ^(.*)\\.html$ /s/$1.php [L]", false},
		{"RewriteRule ^([0-9]+)-([a-z]+)$ /s/$1-$2.jpg [L]", false},
		{"RewriteCond %{HTTP_HOST} ^(.+)\\.x\\.test$\nRewriteRule ^(.*)$ /s/%1/$1 [L]", false},
		{"RewriteRule ^(.*)$ /index.php?q=$1&%{QUERY_STRING} [L]", false},
	} {
		r := conv(t, Options{}, "/", rwOn+c.rule)
		if strings.Contains(r.Text, `~ "^1/(?:.*/)?\\.\\.(?:/|$)") { return 400; }`) != c.guard {
			t.Errorf("%s: guard %v expected\n%s", c.rule, c.guard, r.Text)
		}
	}
}

// TestControlCharacters: a decoded part of the address in a redirect or a header needs the check, other output does not.
func TestControlCharacters(t *testing.T) {
	for _, c := range []struct {
		src  string
		want bool
	}{
		{rwOn + "RewriteRule ^p/([^/]+)$ https://shop.test/p/$1 [R=308,L]", true},
		{rwOn + "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI}/ [R=301,L]", true},
		{rwOn + "RewriteRule ^l/([^/]+)$ /index.php?l=$1 [CO=lang:$1:shop.test,L]", true},
		{rwOn + "RewriteRule ^l/([^/]+)$ - [E=L:$1]\nHeader set X-L %{L}e", true},
		{"RedirectMatch 308 ^/a/([^/]+)$ https://x.test/$1", true},
		{rwOn + "RewriteRule ^a$ /b [R=301,L]", false},
		{rwOn + "RewriteRule ^(.*)$ /index.php?q=$1 [L]", false},
	} {
		if r := conv(t, Options{}, "/", c.src); strings.Contains(r.Text, ctlLine) != c.want {
			t.Errorf("%s: %v expected\n%s", c.src, c.want, r.Text)
		}
	}
}

// TestLineBreakOnly: for the dot of a denial only the line break is refused, the other control characters go through the rules
// as in Apache; the check does not get into .htaccess when the text is converted back.
func TestLineBreakOnly(t *testing.T) {
	r := conv(t, Options{}, "/", rwOn+"RewriteRule ^private/.+\\.sql$ - [F]")
	if !strings.Contains(r.Text, lineBreakLine) || strings.Contains(r.Text, ctlLine) {
		t.Fatalf("only the line break must be refused:\n%s", r.Text)
	}
	for u, want := range map[string]int{
		"/a%01b": 0, "/a%0Db": 0, "/a%7Fb": 0, "/a%0Ab": 400,
		"/private/a%01b.sql": 403, "/private/a%0Db.sql": 403, "/private/a%0Ab.sql": 400,
	} {
		if a := nginxRun(t, r.Text, req{uri: u}); a.status != want {
			t.Errorf("%s: %d, expected %d", u, a.status, want)
		}
	}
	for _, line := range []string{lineBreakLine, ctlLine} {
		if b := toA(t, line+"\nif ($uri ~ \"^/private/\") { return 403; }", ApacheOptions{}); strings.Contains(b.Text, "400") || !strings.Contains(b.Text, "private") {
			t.Errorf("%s must be dropped, the rule kept:\n%s", line, b.Text)
		}
	}
	// a redirect with a part of the address keeps the full check, with a denial beside it too
	r = conv(t, Options{}, "/", rwOn+"RewriteRule ^private/.+\\.sql$ - [F]\nRewriteRule ^p/([^/]+)$ https://shop.test/p/$1 [R=308,L]")
	if a := nginxRun(t, r.Text, req{uri: "/p/a%0Db"}); a.status != 400 || strings.Contains(r.Text, lineBreakLine) {
		t.Errorf("full check expected, got %d:\n%s", a.status, r.Text)
	}
}

// TestScriptsOff: where Apache did not run PHP, nginx does not either.
func TestScriptsOff(t *testing.T) {
	const deny = `if ($uri ~* "\\.(?:php\\d*|phtml|phar)(?:/|$)") {`
	for _, src := range []string{
		"php_flag engine off", "<IfModule mod_php.c>\nphp_flag engine off\n</IfModule>", "SetHandler none", "RemoveHandler .php .phtml",
		"<Files *>\nSetHandler default-handler\n</Files>", "AddHandler cgi-script .php .pl", "AddType text/plain .php", "RemoveType .php",
		"<If \"-R '10.1.1.1'\">\nSetHandler none\n</If>",
	} {
		r := conv(t, Options{}, "/up", src)
		if !strings.Contains(r.Text, deny) && !strings.Contains(r.Text, strings.Replace(deny, "~*", "!~*", 1)) {
			t.Errorf("%s\n%s\n%v", src, r.Text, r.Notes)
		}
		hasNote(t, r, "turns PHP off here")
	}
	for _, src := range []string{"php_flag engine on", "AddHandler application/x-httpd-php83 .php", "SetHandler \"proxy:unix:/run/a.sock|fcgi://localhost\"", "AddType image/webp .webp", "RemoveHandler .cgi"} {
		if r := conv(t, Options{}, "/up", src); strings.Contains(r.Text, "phtml") {
			t.Errorf("%s\n%s", src, r.Text)
		}
	}
	r := conv(t, Options{}, "/", "AddType application/x-httpd-php .inc .html .php")
	has(t, r, `(?:\\.(?i:inc)$)`)
	hasNot(t, r, "x-httpd-php")
	hasNote(t, r, "files .html could be run as PHP")
	const skip = `~ "^(?!.*\\.(?:php\\d*|phtml|phar)(?:/|$))/api/`
	has(t, conv(t, Options{}, "/", rwOn+"RewriteRule ^api/ - [T=application/json]"), skip)
	has(t, conv(t, Options{}, "/", "<If \"%{REQUEST_URI} =~ m#^/api/#\">\nForceType application/json\n</If>"), skip)
}

func TestIndexesOff(t *testing.T) {
	r := conv(t, Options{}, "/", "Options +Indexes", "/up", "Options -Indexes")
	has(t, r, "autoindex on;", `location ~ "^(?=/up(?:/|$)).*/$" { autoindex off; }`)
	hasNot(t, conv(t, Options{}, "/", "Options +Indexes\nOptions -Indexes"), "autoindex")
	r = conv(t, Options{}, "/", "Options +Indexes", "/up", "Options FollowSymLinks")
	has(t, r, "{ autoindex off; }")
}

// TestSiteTextIsNotRewritten: an expression of the site that looks like a generated value stays as it is.
func TestSiteTextIsNotRewritten(t *testing.T) {
	r := conv(t, Options{}, "/", "<If \"%{QUERY_STRING} =~ /modified 5s/\">\nExpiresActive On\nExpiresDefault \"modification plus 5 seconds\"\n</If>")
	has(t, r, `"modified 5s"`)
}
