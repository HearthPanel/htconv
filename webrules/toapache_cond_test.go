// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// After a server-level rewrite without a flag $uri is the new path, however the next directives read it.
func TestToApacheURIAfterRewrite(t *testing.T) {
	const rw = "rewrite ^/files/(.*)$ /$1;"
	const deny = "RewriteCond %{ENV:hp_uri} ^/private/\nRewriteRule ^ - "
	for _, x := range []struct{ src, want string }{
		{rw + ` if ($uri ~ ^/private/) { return 403; }`, deny + "[F]"}, // on the same line
		{rw + "\nif ($document_uri ~ ^/private/) { return 403; }", deny + "[F]"},
		{rw + "\nif (${uri} ~ ^/private/) { return 403; }", deny + "[F]"},
		{rw + "\nset $p $uri;\nif ($p ~ ^/private/) { return 403; }", "[E=p:%{ENV:hp_uri}]"},
		{"map $uri $closed { default 0; ~^/private/ 1; }\n" + rw + "\nif ($closed) { return 403; }", deny + "[E=closed:1]"},
	} {
		r := toA(t, x.src, ApacheOptions{})
		has(t, r, "E=hp_uri:/$1]", x.want)
	}
	// nobody reads it, or a location does, on the next pass
	r := toA(t, "map $uri $closed { default 0; ~^/private/ 1; }\n"+rw+"\nif ($args) { return 403; }\nlocation /a/ { if ($closed) { return 403; } }", ApacheOptions{})
	hasNot(t, r, "hp_uri")
	r = toA(t, "map $uri $closed { default 0; ~^/private/ 1; }\n"+rw+"\nif ($closed) { return 403; }\nlocation /a/ { if ($closed) { return 403; } }", ApacheOptions{})
	has(t, r, deny+"[E=closed:1]", "RewriteCond %{REQUEST_URI} ^/private/\nRewriteRule ^ - [E=closed:1]")
}

// mod_rewrite does not expand variables in a pattern: a comparison with a variable goes through ap_expr.
func TestToApacheCompareVariables(t *testing.T) {
	r := toA(t, `set $token abc; if ($http_x_token != $token) { return 403; }`, ApacheOptions{})
	has(t, r, `RewriteCond expr "'%{HTTP:X-Token}' != '%{ENV:token}'" [NV]`+"\nRewriteRule ^ - [F]")
	r = toA(t, `if ($http_a = 'x\\y"$http_b') { return 403; }`, ApacheOptions{})
	has(t, r, `RewriteCond expr "'%{HTTP:A}' == 'x\134y\042%{HTTP:B}'" [NV]`)
	// without variables the text is compared as it is
	r = toA(t, `if ($http_a = 'x\\y%1') { return 403; }`, ApacheOptions{})
	has(t, r, `RewriteCond %{HTTP:A} =x\y%1 [NV]`)
}

// The password of a named location is asked for the addresses try_files sends there.
func TestToApacheNamedPassword(t *testing.T) {
	const loc = ` location @app { auth_basic "Staff"; auth_basic_user_file /etc/pw; rewrite ^ /index.php break; }`
	r := toA(t, `location / { try_files $uri @app; }`+loc, ApacheOptions{})
	has(t, r, `<If "!(-f %{REQUEST_FILENAME}) && %{REQUEST_URI} =~ m#^/#">`+"\n    # nginx:1\n    AuthType Basic\n    AuthName Staff\n    AuthUserFile /etc/pw\n    Require valid-user")
	r = toA(t, `try_files $uri $uri/ @app;`+loc, ApacheOptions{})
	has(t, r, `<If "!(-f %{REQUEST_FILENAME}) && !(-d %{REQUEST_FILENAME})">`)
	hasNote(t, r, "for the addresses without a file")
	r = toA(t, `try_files $uri @app; location @app { auth_basic off; rewrite ^ /index.php break; }`, ApacheOptions{})
	hasNot(t, r, `<If "`)
}

// The whole host name of the referer is compared, not its beginning.
func TestToApacheRefererHost(t *testing.T) {
	r := toA(t, `valid_referers server_names; if ($invalid_referer) { return 403; }`, ApacheOptions{})
	has(t, r, `^https?://([^/:#]+)(?:[/:][^#]*)?#\1(?::[0-9]+)?$`)
}

// Between the lines of ToNginx's cache expiry only its own lines are folded: a denial there stays.
func TestToApacheExpiresKeepsDenials(t *testing.T) {
	r := toA(t, `set $hp_exp off;
if ($uri ~ "\.(env|sql)$") { return 403; }
location /backup/ { deny all; }
deny 192.0.2.1;
if ($uri ~* "\.(?:css)$") { set $hp_exp 60s; }
expires $hp_exp;`, ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_URI} \\.(env|sql)$\nRewriteRule ^ - [F]", "=loc1\nRewriteRule ^ - [F]", `^(?:192\.0\.2\.1$)`, `text/css "access plus 60 seconds"`)
	toA(t, `set $hp_exp off; if () { set $hp_exp 1s; } expires $hp_exp;`, ApacheOptions{}) // no panic
}

// nginx lists no folder unless told to, the target Apache may.
func TestToApacheAutoindexOff(t *testing.T) {
	has(t, toA(t, `autoindex off;`, ApacheOptions{}), "Options -Indexes")
}

// Only add_header of a location cancels the server's headers.
func TestToApacheHeaderInheritance(t *testing.T) {
	src := `add_header X-Frame-Options DENY always; location /a/ { fastcgi_hide_header X-Powered-By; more_set_headers "A: b"; } location /b/ { add_header B c; }`
	r := toA(t, src, ApacheOptions{})
	has(t, r, `Header always add X-Frame-Options DENY "expr=!(%{ENV:HP_SUBLOC} == 'loc2'`, "Header always unset X-Powered-By", "Header always set A b")
	hasNot(t, r, "!(%{ENV:HP_SUBLOC} == 'loc1'")
}

// What of the PHP location is lost, or was narrower on nginx, is in the notes.
func TestToApachePHPHandlerNotes(t *testing.T) {
	const few = "nginx ran only these scripts"
	r := toA(t, `location ~ ^/(wp-login|xmlrpc)\.php$ { include snippets/office.conf; include fastcgi_params; fastcgi_pass x; }
location ~ \.php$ { include snippets/fastcgi-php.conf; fastcgi_param PHP_ADMIN_VALUE "open_basedir=/x"; fastcgi_pass x; }`, ApacheOptions{})
	hasNote(t, r, "the included file snippets/office.conf was not read")
	hasNote(t, r, "PHP settings of PHP_ADMIN_VALUE")
	noNote(t, r, "fastcgi-php.conf")
	noNote(t, r, few)

	src := `location / { try_files $uri /index.php?$args; } location ~ ^/index\.php(/|$) { fastcgi_pass x; }`
	hasNote(t, toA(t, src, ApacheOptions{}), few)
	noNote(t, toA(t, src, ApacheOptions{BuiltinRegex: []string{`\.php$`}}), few)
	noNote(t, toA(t, `location ~ [^/]\.php(/|$) { fastcgi_pass x; }`, ApacheOptions{}), few)
}

// Rewrite rules of the root do not reach a folder that has its own.
func TestToApacheSubfolderNote(t *testing.T) {
	const s = "repeat them there"
	hasNote(t, toA(t, `deny 192.0.2.1;`, ApacheOptions{}), s)
	hasNote(t, toA(t, `location ~ /\.git { return 404; }`, ApacheOptions{}), s)
	noNote(t, toA(t, `rewrite ^/a$ /b last; return 301 /x;`, ApacheOptions{}), s)
}

// A rule that could not be converted says that the refusal in it is lost: the note about the condition alone does not.
func TestToApacheLostRefusal(t *testing.T) {
	notes := func(src string) string {
		var s string
		for _, n := range toA(t, src, ApacheOptions{}).Notes {
			s += n.Text + "\n"
		}
		return s
	}
	const lost = "the refusal 403 of this rule is lost"
	if n := notes(`if ($upstream_status ~ "x") { return 403; }`); !strings.Contains(n, lost) {
		t.Errorf("no word about the refusal: %s", n)
	}
	if n := notes(`if ($upstream_status ~ "x") { return 302 /a; }`); strings.Contains(n, "is lost") {
		t.Errorf("a redirect is not a refusal: %s", n)
	}
	own := conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{QUERY_STRING} (^|&)k=([^&]*)\nRewriteCond %2 !=ok\nRewriteRule ^a/ - [F]\n")
	if n := notes(own.Text); !strings.Contains(n, lost) {
		t.Errorf("a rule of our own form: %s", n)
	}
}
