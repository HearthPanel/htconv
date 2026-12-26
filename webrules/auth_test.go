// SPDX-License-Identifier: Apache-2.0

package webrules

import "testing"

func TestAuthToNginx(t *testing.T) {
	r := conv(t, Options{},
		"/", "RewriteEngine On",
		"/sub", "AuthType Basic\nAuthName \"Closed area\"\nAuthUserFile /home/u/.htpasswd\nRequire valid-user",
		"/sub/open", "Require all granted")
	has(t, r,
		"set $hp_auth off;",
		`if ($uri ~ "^/sub(?:/|$)") { set $hp_auth "Closed area"; set $hp_authf "/home/u/.htpasswd"; }`,
		`if ($uri ~ "^/sub/open(?:/|$)") { set $hp_auth off; }`,
		"auth_basic $hp_auth;", "auth_basic_user_file $hp_authf;")
	hasNote(t, r, "is a path on the old server")
}

// A password file the panel already placed on the target: its path, no note about the old server.
func TestAuthToNginxPlacedFile(t *testing.T) {
	r := conv(t, Options{AuthFiles: map[string]string{"/home/u/.htpasswd": "/home/n/conf/web/d/hp-migrate-0.htpasswd"}},
		"/sub", "AuthType Basic\nAuthName \"Closed area\"\nAuthUserFile /home/u/.htpasswd\nRequire valid-user")
	has(t, r, `set $hp_authf "/home/n/conf/web/d/hp-migrate-0.htpasswd";`,
		`if ($uri ~ "^/sub(?:/|$)") { set $hp_auth "Closed area"; set $hp_authf "/home/n/conf/web/d/hp-migrate-0.htpasswd"; }`)
	hasNot(t, r, "/home/u/.htpasswd")
	noNote(t, r, "is a path on the old server")
}

// The rules of a site that works on this server: a password file in its own directory is not one of the old server.
func TestAuthToNginxOwnFile(t *testing.T) {
	const old = "is a path on the old server"
	at := func(file string) Result {
		return conv(t, Options{OwnRoot: "/srv/www/shop"},
			"/sub", "AuthType Basic\nAuthName X\nAuthUserFile "+file+"\nRequire valid-user")
	}
	own := at("/srv/www/shop/data/.htpasswd")
	has(t, own, `set $hp_authf "/srv/www/shop/data/.htpasswd";`)
	noNote(t, own, old)
	noNote(t, own, "server-level auth_basic")
	for _, f := range []string{"/home/u/.htpasswd", "/srv/www/shop-2/.htpasswd", "/srv/www/shop/../x/.htpasswd"} {
		hasNote(t, at(f), old)
	}
}

func TestAuthToNginxPanel(t *testing.T) {
	r := conv(t, Options{PanelAuth: true},
		"/sub", "AuthType Basic\nAuthName X\nAuthUserFile /p\nRequire valid-user")
	hasNot(t, r, "auth_basic")
	hasNote(t, r, "enable it in the site settings")
}

func TestAuthToNginxDigest(t *testing.T) {
	r := conv(t, Options{},
		"/", "AuthType Digest\nAuthName X\nAuthUserFile /p\nRequire valid-user")
	hasNot(t, r, "auth_basic")
	hasNote(t, r, "AuthType digest is not converted")
}

// nginx answers return and deny all before it asks for a password.
func TestToApacheAuthTerminal(t *testing.T) {
	r := toA(t, `auth_basic "Site";
auth_basic_user_file /etc/pw;
location ~* \.(ini|sql)$ { return 403; }
location /sub/ { deny all; }
location / { try_files $uri $uri/ /index.php?$args; }`, ApacheOptions{BuiltinRegex: []string{`\.php$`}})
	has(t, r, "Require all granted", "Require all denied",
		`<If "%{IS_SUBREQ} == 'true' && !(-e %{REQUEST_FILENAME})">`)
}
