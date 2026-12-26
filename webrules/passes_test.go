// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// TestApacheDenials runs the converted rules for requests that Apache refuses (or lets in): the second pass over the rules after
// an internal rewrite, access rules of two modules, values nginx keeps in another form.
func TestApacheDenials(t *testing.T) {
	type rq struct {
		r    req
		want string // deny, auth, open
	}
	D := func(u string) rq { return rq{req{uri: u}, "deny"} }
	A := func(u string) rq { return rq{req{uri: u}, "auth"} }
	O := func(u string) rq { return rq{req{uri: u}, "open"} }
	RW := "RewriteEngine On\n"
	AU := "AuthType Basic\nAuthName \"x\"\nAuthUserFile /p\nRequire valid-user\n"
	pf := Options{AuthFiles: map[string]string{"/p": "/n"}}
	F := func(s ...string) []string { return s }
	for _, c := range []struct {
		name  string
		o     Options
		files []string
		rq    []rq
	}{
		{"nested If password", pf, F("/", AU+"<If \"%{REQUEST_URI} =~ m#^/public#\">\nRequire all granted\n<If \"%{REQUEST_URI} =~ m#^/public/admin#\">\nRequire valid-user\n</If>\n</If>"), []rq{A("/x"), O("/public/a"), A("/public/admin/a")}},
		{"module that is not converted", Options{}, F("/b/", "<IfModule mod_auth_digest.c>\nAuthType Digest\nAuthName a\nRequire valid-user\n</IfModule>"), []rq{D("/b/x")}},
		{"unknown module", Options{}, F("/b/", "<IfModule mod_foo.c>\nRequire all denied\n</IfModule>"), []rq{D("/b/x")}},
		{"rule inside Files keeps the rules of the parent", Options{}, F("/", RW+`RewriteRule \.(sql|bak|log)$ - [F]`, "/uploads/", "<FilesMatch \"\\.php$\">\nRewriteRule ^ - [F]\n</FilesMatch>"), []rq{D("/uploads/dump.sql"), D("/uploads/x.php")}},
		{"Allow does not lift Require", Options{}, F("/storage/", "Require all denied", "/storage/cache/", "Order allow,deny\nAllow from all"), []rq{D("/storage/cache/s.txt")}},
		{"Allow of Files does not lift Require", Options{}, F("/", "Require all denied\n<Files x.log>\nAllow from all\n</Files>"), []rq{D("/x.log")}},
		{"line break in the address", Options{}, F("/", RW+"RewriteCond %{REMOTE_ADDR} !^10\\.\nRewriteRule ^(.*)$ - [F]\nRewriteRule . /index.php [L]"), []rq{D("/x%0ay?a=1"), D("/x")}},
		{"script with a path after it", Options{PHPPass: "unix:/x"}, F("/", "<Files api.php>\nRequire ip 10.0.0.0/8\n</Files>\n"+RW+"RewriteRule ^api/(.*)$ api.php/$1 [L]"), []rq{D("/api.php/users"), D("/api.php"), D("/api/users")}},
		{".ht file after a rewrite", Options{}, F("/", RW+"RewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule ^(.+)/$ $1 [L]"), []rq{D("/.htpasswd/"), D("/a/.htpasswd/")}},
		{".ht file from the query string", Options{}, F("/", RW+"RewriteCond %{QUERY_STRING} ^f=(.+)$\nRewriteRule ^get$ /files/%1 [L]"), []rq{D("/get?f=.htpasswd")}},
		{"RedirectMatch 403 and a rewrite without [L]", Options{}, F("/", "RedirectMatch 403 ^/private/\n"+RW+"RewriteRule ^(.*)$ public/$1"), []rq{D("/private/r.pdf")}},
		{"%{REQUEST_URI} after a rewrite without [L]", Options{}, F("/", RW+"RewriteRule ^(.*)$ app/$1\nRewriteCond %{REQUEST_URI} ^/private\nRewriteRule ^ - [F]"), []rq{D("/private/x")}},
		{"unchecked user name", Options{}, F("/", RW+"RewriteCond %{REMOTE_USER} !^admin$\nRewriteRule ^admin/ - [F]"), []rq{D("/admin/x"), {req{uri: "/admin/x", user: "admin"}, "deny"}}},
		{"RedirectMatch 404 by the new address", Options{}, F("/", "RedirectMatch 404 ^/static/private/\n"+RW+"RewriteRule ^v[0-9]+/(.*)$ /static/$1 [L]"), []rq{D("/v1/private/b.sql"), O("/v1/a.css")}},
		{"index file closed by a rule", Options{}, F("/", RW+"RewriteCond %{REMOTE_ADDR} !^10\\.\nRewriteRule ^admin/.*\\.php$ - [F]", "/admin/", "DirectoryIndex index.php"), []rq{{req{uri: "/admin/", files: []string{"/admin/index.php"}}, "deny"}}},
		{"rewrite without [L] into a closed folder", pf, F("/admin/", AU, "/", RW+"RewriteRule ^manage$ /admin/index.php"), []rq{A("/manage")}},
		{"rewrite without [L] to a denied script", Options{}, F("/", RW+"RewriteRule ^uploads/.*\\.php$ - [F]\nRewriteRule ^files/(.*)$ uploads/$1"), []rq{D("/files/shell.php"), O("/files/a.png")}},
		{"REDIRECT_STATUS of the second pass", Options{}, F("/", RW+"RewriteRule ^static/private/ - [F]\nRewriteCond %{ENV:REDIRECT_STATUS} ^$\nRewriteRule ^v[0-9]+/(.*)$ /static/$1 [L]"), []rq{D("/v1/private/k"), O("/v1/a")}},
		{"chain", Options{}, F("/", RW+"RewriteRule ^static/private/ - [F]\nRewriteRule ^v[0-9]+/ - [C]\nRewriteRule ^v[0-9]+/(.*)$ /static/$1 [L]"), []rq{D("/v1/private/k"), O("/v1/a")}},
		{"target from groups only", Options{}, F("/", RW+"RewriteRule ^(config|includes)/ - [F]\nRewriteRule ^(en|de)/(.*)$ $2 [L,QSA]"), []rq{D("/en/config/db.yml"), O("/en/a")}},
		{"dot segment in the target", Options{}, F("/", RW+"RewriteRule ^static/private/ - [F]\nRewriteRule ^v[0-9]+/(.*)$ ./static/$1 [L]"), []rq{D("/v1/private/k"), O("/v1/a")}},
		{"rules of the target folder", Options{}, F("/", RW+"RewriteRule ^(ru|en)/(.*)$ /$2 [L]", "/uploads/", RW+"RewriteRule \\.php$ - [F]"), []rq{D("/en/uploads/shell.php"), O("/en/uploads/a.png")}},
		{"rules of the root after those of a folder", Options{}, F("/", RW+"RewriteRule ^private/ - [F]", "/blog/", RW+"RewriteRule ^x/(.*)$ /private/$1 [L]"), []rq{D("/blog/x/a")}},
		{"R=404 by the new address", Options{}, F("/", RW+"RewriteRule ^static/private/ - [R=404,L]\nRewriteRule ^v[0-9]+/(.*)$ /static/$1 [L]"), []rq{D("/v1/private/b.sql"), O("/v1/a")}},
		{"login redirect by the new address", Options{}, F("/", RW+"RewriteCond %{HTTP_COOKIE} !s=1\nRewriteRule ^static/private/ /login.php [R=302,L]\nRewriteRule ^v[0-9]+/(.*)$ /static/$1 [L]"), []rq{D("/v1/private/b.sql")}},
		{"denial by the visitor address", Options{}, F("/", RW+"RewriteCond %{REMOTE_ADDR} !^203\\.0\\.113\\.7$\nRewriteRule ^admin/ - [F]\nRewriteRule ^manage/(.*)$ admin/$1 [L]"), []rq{D("/manage/x"), {req{uri: "/manage/x", ip: "203.0.113.7"}, "open"}}},
		{"one of several denials", Options{}, F("/", RW+"RewriteRule \\.(bak|sql)$ - [F]\nRewriteRule ^panel/(.*)$ /admin/$1 [L]\nRewriteCond %{REMOTE_ADDR} !^10\\.0\\.0\\.\nRewriteRule ^admin/ - [F]"), []rq{D("/panel/index.php"), {req{uri: "/panel/index.php", ip: "10.0.0.1"}, "open"}}},
		{"exception before a redirect", Options{}, F("/", RW+"RewriteRule ^panel/(.*)$ /admin/$1 [L]\nRewriteCond %{REMOTE_ADDR} ^10\\.0\\.0\\.\nRewriteRule ^admin/ - [L]\nRewriteRule ^admin/ /login.php [R=302,L]"), []rq{D("/panel/x"), {req{uri: "/panel/x", ip: "10.0.0.1"}, "open"}}},
		{"realm off", pf, F("/s/", "AuthType Basic\nAuthName off\nAuthUserFile /p\nRequire valid-user"), []rq{A("/s/x")}},
		{"%{TIME}", Options{}, F("/", RW+"RewriteCond %{TIME} >20261201000000\nRewriteRule ^offer/ - [F]"), []rq{{req{uri: "/offer/p", vars: map[string]string{"time_iso8601": "2026-12-26T10:00:00+02:00"}}, "deny"}}},
		{"Redirect 403 and a line break", Options{}, F("/", "Redirect 403 /admin"), []rq{D("/admin/%0Ausers"), D("/admin")}},
		{"%{HTTPS} is off", Options{}, F("/account/", "<If \"%{HTTPS} == 'off'\">\nRequire all denied\n</If>"), []rq{D("/account/"), {req{uri: "/account/", vars: map[string]string{"https": "on"}}, "open"}}},
		{"later denial", Options{}, F("/", RW+"RewriteCond %{REQUEST_FILENAME} -d\nRewriteRule ^(.*)$ private/list.php?d=$1 [L]\nRewriteRule ^private/ - [F]"), []rq{{req{uri: "/x/", files: []string{"/x/a", "/private/list.php"}}, "deny"}}},
		{"exception for folders", Options{}, F("/", RW+"RewriteCond %{REQUEST_FILENAME} -d\nRewriteRule ^ - [L]\nRewriteCond %{REMOTE_ADDR} !^10\\.\nRewriteRule ^admin\\.php$ - [F]\nRewriteRule ^admin$ admin.php [L]"), []rq{D("/admin")}},
		{"denial by a file", Options{}, F("/", RW+"RewriteCond %{DOCUMENT_ROOT}/.open !-f\nRewriteRule ^private/ - [F]\nRewriteRule ^report$ /private/report.pdf [L]"), []rq{D("/report"), {req{uri: "/report", files: []string{"/.open"}}, "open"}}},
		{"denial that was skipped", Options{}, F("/", RW+"RewriteRule ^pub/ - [S=1]\nRewriteCond %{REMOTE_ADDR} !^10\\.0\\.0\\.\nRewriteRule ^ - [F]\nRewriteRule ^pub/report$ /private/report.pdf [L]"), []rq{D("/pub/report")}},
		{"exception for some visitors", Options{}, F("/", RW+"RewriteCond %{REMOTE_ADDR} ^10\\.\nRewriteRule ^priv/ - [L]\nRewriteRule ^priv/ - [F]\nRewriteRule ^p/(.*)$ /priv/$1 [L]"), []rq{D("/p/x"), {req{uri: "/p/x", ip: "10.1.1.1"}, "open"}}},
		{"front controller", Options{}, F("/", RW+"RewriteRule (^|/)\\.git - [F]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]"), []rq{D("/.git/config"), O("/a/b")}},
		{"checked user name", pf, F("/", AU+RW+"RewriteCond %{REMOTE_USER} !^admin$\nRewriteRule ^admin/ - [F]"), []rq{{req{uri: "/admin/x", user: "bob"}, "deny"}, {req{uri: "/admin/x", user: "admin"}, "auth"}}},
		{"password of the parent and Allow", pf, F("/", AU, "/pub/", "Order allow,deny\nAllow from all"), []rq{A("/pub/x")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := conv(t, c.o, c.files...)
			for _, q := range c.rq {
				a := nginxRun(t, res.Text, q.r)
				if got := a.status == 0; q.want == "deny" && got || q.want != "deny" && (!got || (a.auth == "off") != (q.want == "open")) {
					t.Errorf("%s (%s): %s expected, got %d %s, password %q\n%s", q.r.uri, q.r.ip, q.want, a.status, a.uri, a.auth, res.Text)
				}
			}
		})
	}
}

// Rules the first pass has settled are not repeated: the usual sites keep their short output.
func TestNoSecondPass(t *testing.T) {
	const rw = "RewriteEngine On\n"
	for _, s := range []string{
		"RewriteRule (^|/)\\.(git|env) - [F]\nRewriteRule ^(.*)$ public/$1 [L]",
		"RewriteRule \\.(sql|bak)$ - [F]\nRewriteRule ^files/(.*)$ /uploads/$1 [L]",
		"RewriteCond %{HTTP_USER_AGENT} bot\nRewriteRule ^ - [F]\nRewriteRule ^a/(.*)$ /b/$1 [L]",
		"RewriteRule ^wp-includes/ - [F]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]",
		"RewriteRule ^old$ /new [R=301,L]\nRewriteRule ^(en|de)/(.*)$ /page.php?l=$1&p=$2 [L]",
	} {
		if r := conv(t, Options{}, "/", rw+s); strings.Contains(r.Text, "once more") {
			t.Errorf("%s\n%s", s, r.Text)
		}
	}
}

// 200 branches of one <If> are converted, the rest are not: each carries the conditions of all before it.
func TestManyBranches(t *testing.T) {
	const b = "%{HTTP_HOST} == 'a'\">\nRequire all denied\n"
	r := conv(t, Options{}, "/a/", "<If \""+b+"</If>\n"+strings.Repeat("<ElseIf \""+b+"</ElseIf>\n", 3000))
	if len(r.Text) > maxOut || nginxRun(t, r.Text, req{uri: "/a/x"}).status != 403 {
		t.Errorf("%d bytes", len(r.Text))
	}
}
