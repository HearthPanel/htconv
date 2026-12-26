// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// before reports that line a comes before line b.
func before(t *testing.T, r Result, a, b string) {
	t.Helper()
	i, j := strings.Index(r.Text, a), strings.Index(r.Text, b)
	if i < 0 || j < 0 || i > j {
		t.Errorf("%q must come before %q:\n%s", a, b, r.Text)
	}
}

// `break` ends the rewrite phase of nginx, not its access phase: [END] comes after the denials.
func TestToApacheBreakKeepsAccess(t *testing.T) {
	r := toA(t, `location /files/ { allow 203.0.113.5; deny all; rewrite ^/files/(.*)$ /storage/$1 break; }`, ApacheOptions{})
	has(t, r, "RewriteCond %{REMOTE_ADDR} !^(?:203\\.0\\.113\\.5$)\nRewriteRule ^files/(.*)$ - [F]")
	before(t, r, "RewriteRule ^files/(.*)$ - [F]", "RewriteRule ^files/(.*)$ /storage/$1 [END]")

	r = toA(t, `location /api/ { limit_except GET { deny all; } if ($arg_x) { break; } }`, ApacheOptions{})
	before(t, r, "RewriteCond %{REQUEST_METHOD} !^(?:GET|HEAD)$", "[END]")

	// the server's list applies in a location without its own
	r = toA(t, `deny 192.0.2.1; location /a/ { break; }`, ApacheOptions{})
	before(t, r, `RewriteCond %{REMOTE_ADDR} ^(?:192\.0\.2\.1$)`, "[END]")

	// a server-level break leaves the locations at work
	r = toA(t, `if ($uri ~ "^/a") { break; } return 301 /new; location /a/b/ { deny all; }`, ApacheOptions{})
	hasNot(t, r, "END")
	has(t, r, "[E=HP_BRK:1]", "RewriteCond %{ENV:HP_BRK} !=1\nRewriteRule ^ /new [R=301", "RewriteCond %{ENV:HP_LOC} =loc1\nRewriteRule ^ - [F]")
	r = toA(t, `rewrite ^/a/(.*)$ /b/$1 break; location /b/ { deny all; }`, ApacheOptions{})
	has(t, r, "RewriteRule ^a/(.*)$ /b/$1 [L,E=HP_SRV:1]", "REDIRECT_HP_SRV")
	// nothing after it: the plain form
	has(t, toA(t, `if ($uri ~ "^/a") { break; } return 301 /new;`, ApacheOptions{}), "RewriteRule ^ - [END]")
}

func TestToApacheReturnText(t *testing.T) {
	r := toA(t, `location ~ /\.git { return 403 "no"; }
location /old/ { return 410 "gone"; }
if ($http_user_agent ~ bad) { return 429 "slow down"; }`, ApacheOptions{})
	has(t, r, "RewriteRule (?:^|/)\\.git - [F]", "RewriteRule ^ - [G]", "RewriteRule ^ - [R=429]")
	if n := notesText(r); !strings.Contains(n, "the text is not") {
		t.Error(n)
	}
}

// An address that cannot be written loses its access; the denial stays.
func TestToApacheAccessAddresses(t *testing.T) {
	r := toA(t, `location /admin/ { allow 2001:db8:10::/48; allow 198.51.100.0/22; allow unix:; deny all; }`, ApacheOptions{})
	has(t, r, `RewriteCond expr "! -R '2001:db8:10::/48'"`, "RewriteCond %{REMOTE_ADDR} !^(?:198", "RewriteRule ^ - [F]")
	if n := notesText(r); !strings.Contains(n, "allow unix:") {
		t.Error(n)
	}
	r = toA(t, `deny 2001:db8::/32; deny 192.0.2.0/25; allow all;`, ApacheOptions{})
	has(t, r, `RewriteCond expr "-R '2001:db8::/32'"`, `RewriteCond %{REMOTE_ADDR} ^(?:192\.0\.2\.`)
	r = toA(t, `location / { limit_except GET { allow 2001:db8::/32; deny all; } }`, ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_METHOD} !^(?:GET|HEAD)$\nRewriteCond expr \"! -R '2001:db8::/32'\"\nRewriteRule ^ - [F]")
	r = toA(t, `location / { limit_except GET { auth_basic "x"; auth_basic_user_file /f; } }`, ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_METHOD} !^(?:GET|HEAD)$\nRewriteRule ^ - [F]")
}

func TestToApacheHost(t *testing.T) {
	r := toA(t, `if ($host != a.example.com) { return 403; }
if ($host ~ "^(www|old)\.example\.com$") { return 403; }
if ($http_host = b.example.com) { return 403; }`, ApacheOptions{})
	has(t, r, `RewriteCond %{HTTP_HOST} !^a\.example\.com\.?(?::\d+)?$ [NC]`,
		`RewriteCond %{HTTP_HOST} ^(www|old)\.example\.com\.?(?::\d+)?$ [NC]`, "RewriteCond %{HTTP:Host} =b.example.com")
}

// The rule of .htaccess sees the address without its first "/".
func TestToApacheFirstSlash(t *testing.T) {
	for _, re := range []string{`(/\.git|/\.env)`, `.*/private/`, `[^a]secret`, `.git/`, `x?/y`, `a*/b`, `\W\.env`} {
		r := toA(t, `location ~ "`+re+`" { deny all; }`, ApacheOptions{})
		has(t, r, "RewriteCond %{REQUEST_URI} "+re+"\nRewriteRule ^ - [E=HP_LOC:loc1]")
	}
	for _, re := range []string{`\.(jpg|png)$`, `.*\.php$`, `(a|b)/c`, `wp-.+/x`, `[a-z]+/x`} {
		if !slashFree(re) {
			t.Errorf("%s needs no condition", re)
		}
	}
	// $1 of such a regex comes from the condition
	has(t, toA(t, `location ~ "(.+)\.old$" { return 301 $1; }`, ApacheOptions{}),
		"RewriteCond %{REQUEST_URI} (.+)\\.old$\nRewriteRule ^ %1 [R=301")
	// "=" and "!" at the start are operators of RewriteCond
	has(t, toA(t, `if ($arg_a ~ "=x") { return 403; } if ($arg_a !~ "!x") { return 403; }`, ApacheOptions{}), " (?:=x)\n", " !(?:!x)\n")
}

// Apache runs /x.php for /x.php/a.
func TestToApachePathAfterScript(t *testing.T) {
	r := toA(t, `location = /wp-login.php { allow 203.0.113.5; deny all; }
location ~ "^/uploads/.*\.php$" { deny all; }
location = /adminer.php { auth_basic "x"; auth_basic_user_file /f; fastcgi_pass a; }
location = /index.php { expires 1h; fastcgi_pass a; }
if ($uri ~ "/x\.php$") { return 403; }`, ApacheOptions{})
	has(t, r, `RewriteRule ^wp-login\.php(?:/|$) - `, `^uploads/.*\.php(?:/|$) - `, `m#^/adminer\.php(?:/|$)#`, `RewriteRule ^index\.php$ - `,
		`RewriteCond %{REQUEST_URI} /x\.php(?:/|$)`)
}

// nginx sends the scripts of such a location as files.
func TestToApacheNoPHP(t *testing.T) {
	const rule = "RewriteCond %{ENV:HP_LOC} =loc1\nRewriteRule " + scriptPattern + " - [NC,F]"
	for _, s := range []string{`location ^~ /uploads/ { try_files $uri =404; expires 30d; }`, `location ~ ^/(files|uploads)/ { expires 30d; }
location ~ \.php$ { fastcgi_pass a; }`} {
		has(t, toA(t, s, ApacheOptions{}), rule)
	}
	for _, s := range []string{`location ~ \.(jpg|png)$ { expires 30d; }`, `location /a/ { expires 30d; }`, `location ^~ /a/ { deny all; }`,
		`location ^~ /a/ { location ~ \.php$ { fastcgi_pass a; } }`, `location ^~ /a/ { return 301 /b; }`,
		`location ~ \.php$ { fastcgi_pass a; }
location ~ ^/files/ { expires 1h; }`} {
		hasNot(t, toA(t, s, ApacheOptions{}), "phtml")
	}
}

// The last Require wins: denials come after the password sections, .ht files stay closed.
func TestToApacheDenialsLast(t *testing.T) {
	ds, err := ParseApache("AuthType Basic\nAuthName x\nAuthUserFile /f\nRequire valid-user\n<FilesMatch \"\\.yml$\">\nRequire all denied\n</FilesMatch>\n")
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := ParseApache("Require all granted\n<FilesMatch \"\\.(ini|yml)$\">\nRequire all denied\n</FilesMatch>\n")
	n := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds), LoadApache("/docs", "docs/.htaccess", sub)}, Options{})
	r := toA(t, n.Text, ApacheOptions{})
	if i, j := strings.LastIndex(r.Text, "AuthType None"), strings.LastIndex(r.Text, "Require all denied"); i < 0 || j < i {
		t.Errorf("a denial is written before the password sections:\n%s\n---\n%s", n.Text, r.Text)
	}
	r = toA(t, `auth_basic "x"; auth_basic_user_file /f; location /open/ { auth_basic off; } location /t/ { return 200 "text"; }`, ApacheOptions{})
	has(t, r, `<If "`+htIfExpr+`">`)
	if strings.Contains(r.Text, `m#^/t/#`) {
		t.Errorf("the password is lifted for a return that is not converted:\n%s", r.Text)
	}
}

// /x.php/a.css runs /x.php in Apache: a location for files takes neither the password nor the address list off it.
func TestToApacheScriptTailKeepsAccess(t *testing.T) {
	const cond = `RewriteCond %{REQUEST_URI} !\.(?:php\d?|phtml|phar)/ [NC]`
	const not = ` && %{REQUEST_URI} !~ m#\.(?:php\d?|phtml|phar)/#i`
	r := toA(t, `auth_basic "S"; auth_basic_user_file /etc/pw; location ~* \.(css|js)$ { auth_basic off; }`, ApacheOptions{})
	has(t, r, `<If "%{REQUEST_URI} =~ m#\.(css|js)$#i`+not+"\">\n    # nginx:1\n    Require all granted")

	r = toA(t, `allow 203.0.113.5; deny all; location ~* \.(css|js)$ { allow all; }`, ApacheOptions{})
	has(t, r, cond+"\nRewriteRule \\.(css|js)$ - [NC,E=HP_LOC:loc1]")

	// the password of another location
	r = toA(t, `location ~ \.css$ { expires 1d; } location /admin/ { auth_basic "A"; auth_basic_user_file /etc/pw; }`, ApacheOptions{})
	has(t, r, `!(%{REQUEST_URI} =~ m#\.css$#`+not+`)">`)

	// a prefix, when the scripts have a location of their own
	src := `auth_basic "S"; auth_basic_user_file /etc/pw; location /pub/ { auth_basic off; }`
	has(t, toA(t, src, ApacheOptions{BuiltinRegex: []string{`\.php$`}}), `m#^/pub/#`+not)
	hasNot(t, toA(t, src, ApacheOptions{}), "phtml")

	// a denial and a location with its own handler stay as they were; so does a site without restrictions
	r = toA(t, `deny 192.0.2.1; location ~ \.css$ { deny all; } location ~ /api/ { allow all; fastcgi_pass x; }`, ApacheOptions{})
	hasNot(t, r, cond)
	hasNot(t, toA(t, `location ~ \.css$ { expires 1d; } location ^~ /p/ { deny all; }`, ApacheOptions{}), cond)
}
