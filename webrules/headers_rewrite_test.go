// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"testing"
)

// TestHeadersAfterRewrite: an address that is rewritten inside the site gets the headers and the cache expiry of the file it leads
// to, as in Apache: the same as a direct request for that file.
func TestHeadersAfterRewrite(t *testing.T) {
	const (
		rw   = "RewriteEngine On\n"
		hdrs = "Header set X-All 1\n<FilesMatch \"\\.css$\">\nHeader set X-Css 1\nHeader append Cache-Control immutable\n</FilesMatch>\n" +
			"<FilesMatch \"\\.php$\">\nHeader set X-Php 1\n</FilesMatch>\n" +
			"ExpiresActive On\nExpiresDefault \"access plus 1 day\"\nExpiresByType text/css \"access plus 1 year\"\n"
		ver = "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.+)\\.(\\w+)\\.(css|js)$ $1.$3 [L]\n"
	)
	hv := regexp.MustCompile(`^hp_(?:h\d+|exp)$`)
	for _, c := range []struct {
		name  string
		files []string
		from  string
		to    string
	}{
		{"version in the name", []string{"/", hdrs + rw + ver}, "/a/test.12345.css", "/a/test.css"},
		{"with a denial before", []string{"/", hdrs + rw + "RewriteRule (^|/)\\.git - [F]\nRewriteRule ^a/priv - [F]\n" + ver}, "/a/test.12345.css", "/a/test.css"},
		{"expiry only", []string{"/", "ExpiresActive On\nExpiresByType text/css \"access plus 1 year\"\n" + rw + ver}, "/a/test.12345.css", "/a/test.css"},
		{"WordPress in folders", []string{"/", hdrs + rw + "RewriteRule ^([_0-9a-zA-Z-]+/)?(wp-(content|admin|includes).*) $2 [L]\n" +
			"RewriteRule ^([_0-9a-zA-Z-]+/)?(.*\\.php)$ $2 [L]\nRewriteRule . index.php [L]"}, "/shop/wp-content/a.css", "/wp-content/a.css"},
		{"WordPress front controller", []string{"/", hdrs + rw + "RewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\n" +
			"RewriteRule . /index.php [L]"}, "/post.css", "/index.php"},
		{"Laravel", []string{"/", hdrs + rw + "RewriteCond %{REQUEST_URI} !^/public/\nRewriteRule ^(.*)$ public/$1 [L]"}, "/a.css", "/public/a.css"},
		{"Laravel with its own rules in public", []string{"/", hdrs + rw + "RewriteRule ^(.*)$ public/$1 [L]", "/public/", rw + "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]"},
			"/a.css", "/public/a.css"},
		{"without [L]", []string{"/", hdrs + rw + "RewriteCond %{REQUEST_URI} !^/public/\nRewriteRule ^(.*)$ public/$1", "/public/", "Header set X-Pub 1"}, "/a.css", "/public/a.css"},
		{"folder with its own headers", []string{"/", hdrs + rw + "RewriteRule ^s/(.*)$ /static/$1 [L]", "/static/", "<FilesMatch \"\\.css$\">\nHeader set X-Static 1\n</FilesMatch>"},
			"/s/a.css", "/static/a.css"},
		{"group of a condition", []string{"/", hdrs + rw + "RewriteCond %{QUERY_STRING} ^f=(.+)$\nRewriteRule ^get$ /files/%1 [L]"}, "/get?f=a.css", "/files/a.css"},
		{"several conditions", []string{"/", hdrs + rw + "RewriteCond %{HTTP_HOST} site [OR]\nRewriteCond %{HTTP_HOST} x\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^c/(.*)$ /css/$1 [L]"},
			"/c/a.css", "/css/a.css"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := conv(t, Options{}, c.files...)
			files := []string{c.to}
			got, want := nginxRun(t, r.Text, req{uri: c.from, files: files}), nginxRun(t, r.Text, req{uri: c.to, files: files})
			if got.status != 0 || got.uri != c.to || want.uri != c.to {
				t.Fatalf("%d %s, direct %s\n%s", got.status, got.uri, want.uri, r.Text)
			}
			for v, x := range want.vars {
				if hv.MatchString(v) && got.vars[v] != x {
					t.Errorf("$%s: %q, a direct request gives %q", v, got.vars[v], x)
				}
			}
			if t.Failed() {
				t.Log(r.Text)
			}
		})
	}
}

// A second pass over the rules does not lose the password of the target.
func TestPasswordWithSecondPass(t *testing.T) {
	r := conv(t, Options{AuthFiles: map[string]string{"/p": "/n"}}, "/", "RewriteEngine On\nRewriteCond %{REMOTE_ADDR} ^198\\.51\\.100\\.\nRewriteRule ^admin/ - [F]\nRewriteRule ^manage$ /admin/index.php [L]",
		"/admin/", "AuthType Basic\nAuthName x\nAuthUserFile /p\nRequire valid-user")
	if a := nginxRun(t, r.Text, req{uri: "/manage"}); a.status != 0 || a.auth == "off" {
		t.Errorf("%+v\n%s", a, r.Text)
	}
	if a := nginxRun(t, r.Text, req{uri: "/manage", ip: "198.51.100.1"}); a.status != 403 {
		t.Errorf("%+v", a)
	}
}
