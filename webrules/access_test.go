// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

const basicAuth = "AuthType Basic\nAuthName X\nAuthUserFile /p\n"

// TestAccessStaysClosed: what Apache refuses, nginx refuses too, whatever way it is written.
func TestAccessStaysClosed(t *testing.T) {
	const sub = `if ($uri ~ "^/sub(?:/|$)") { return 403; }`
	for _, c := range []struct{ dir, src, want, note string }{
		{"/", "<FilesMatch \"\\.sql$\">\nRequire all denied\n</FilesMatch> # backups", `(?:\\.sql$)") { return 403; }`, ""},
		{"/", "<Files \"a.sql\"> # backups\nRequire all denied\n</Files>", `a\\.sql$") { return 403; }`, ""},
		{"/", "<If \"%{REQUEST_URI} =~ m#^/a/# || %{REQUEST_URI} =~ m#^/b/#\">\nRequire all denied\n</If>", `if ($uri ~ "^/b/") { return 403; }`, ""},
		{"/sub", "<If \"-R '10.0.0.0/8'\">\nRequire all denied\n</If>", sub, "closed to everyone until"},
		{"/", "<If \"-R '10.0.0.0/8'\">\nRequire all denied\n</If>", "", "does NOT work"},
		{"/sub", "<IfDefine X>\nRequire ip 10.1\n</IfDefine>", sub, "closed to everyone until"},
		{"/", "<If \"%{REQUEST_URI} =~ m#^/a/#\">\n<Files x.txt>\nRequire all denied\n</Files>\n</If>", `x\\.txt$") { set`, ""},
		{"/sub", "<RequireAny>\nRequire ip 10.0.0.0/8\nRequire ip 192.0.2.0/24\n</RequireAny>", `^(?:10\\.|192\\.0\\.2\\.)`, ""},
		{"/sub", "Require ip 10.0.0.0/8\nRequire ip 192.0.2.7", `^(?:10\\.|192\\.0\\.2\\.7$)`, ""},
		{"/", "<RequireAll>\nRequire all granted\nRequire not ip 192.0.2.7\n</RequireAll>", `if ($remote_addr ~ "^(?:192\\.0\\.2\\.7$)") { return 403; }`, ""},
		{"/sub", "<RequireAll>\nRequire all granted\n<Limit GET>\n</Limit>\n</RequireAll>", sub, "closed to everyone"},
		{"/sub", "Require local", `^(?:127\\.|::1$)`, ""},
		{"/sub", "Require host example.org", sub, "those it let in are refused"},
		{"/", "Require group staff", "deny all;", "those it let in are refused"},
		{"/", "Order allow,deny", "deny all;", ""},
		{"/", "<FilesMatch \"\\.(inc|sql)$\">\nOrder allow,deny\n</FilesMatch>", `(?:\\.(inc|sql)$)") { return 403; }`, ""},
		{"/", "Order allow,deny\nDeny from 192.0.2.7\nAllow from all", `if ($remote_addr ~ "^(?:192\\.0\\.2\\.7$)") { return 403; }`, ""},
		{"/sub", "SSLRequireSSL\nOrder deny,allow\nAllow from 10.0.0.0/8\nDeny from all", `if ($remote_addr ~ "^(?:10\\.)") { set $hp_a2 0; }`, ""},
		{"/", "<Files \"žluť.txt\">\nRequire all denied\n</Files>", `žluť\\.txt$") { return 403; }`, ""},
		{"/sub", "Require ip 198.51.100.0/22", `198\\.51\\.(?:100|101|102|103)\\.`, ""},
		{"/sub", "Require ip 2001:db8::/32 10.1.2.3", `if ($remote_addr ~ "^(?:10\\.1\\.2\\.3$)") { set $hp_a1 0; }`, "these visitors are refused"},
		{"/sub", "Require ip 2001:db8::/32", sub, "these visitors are refused"},
		{"/sub", "AuthType Digest\nAuthName X\nAuthUserFile /p\nRequire valid-user", sub, "AuthType digest is not converted"},
		{"/sub", "Require valid-user", sub, "closed to everyone"},
		{"/", basicAuth + "Require user admin b.c", `if ($remote_user !~ "^(?:|admin|b\\.c)$") { return 403; }`, ""},
		{"/", basicAuth + "Require user admin", `set $hp_auth "X"`, ""},
		{"/", basicAuth + "<Limit GET POST>\nRequire valid-user\n</Limit>", `set $hp_auth "X"`, "applied to all methods"},
		{"/", basicAuth + "<Limit PUT>\nRequire valid-user\n</Limit>", `if ($request_method ~ "^(?:PUT)$") { return 403; }`, "closed to everyone"},
		{"/", "<Files wp-login.php>\n" + basicAuth + "Require valid-user\n</Files>", `if ($uri ~ "^/(?:.*/)?wp-login\\.php(?:/|$)") { set $hp_auth "X"; set $hp_authf "/p"; }`, ""},
		{"/", "<Files wp-login.php>\nAuthType Digest\nRequire valid-user\n</Files>", `wp-login\\.php(?:/|$)") { return 403; }`, "closed to everyone"},
		{"/", "<If \"%{ENV:STAGE} == '1'\">\n" + basicAuth + "Require valid-user\n</If>", `set $hp_auth "X"`, "without its condition"},
		{"/sub", "<If \"%{ENV:STAGE} == '1'\">\nRequire all denied\n</If>", sub, "without its condition"},
	} {
		r := conv(t, Options{}, c.dir, c.src)
		has(t, r, c.want)
		if c.note != "" {
			hasNote(t, r, c.note)
		}
		noNote(t, r, "does not protect anything either")
		if t.Failed() {
			t.Fatalf("%s: %s\n%s\n%v", c.dir, c.src, r.Text, r.Notes)
		}
	}
}

// TestAccessStaysOpen: a rule that lets everybody in closes nothing.
func TestAccessStaysOpen(t *testing.T) {
	for _, src := range []string{
		"Order allow,deny\nAllow from all", "Order deny,allow\nAllow from all\nDeny from all", "Order deny,allow",
		"Require all granted\nRequire ip 10.0.0.1", "<RequireAny>\nRequire all granted\nRequire host x.test\n</RequireAny>",
		"<Limit GET POST>\nOrder allow,deny\nAllow from all\n</Limit>", "<IfDefine X>\nRequire all granted\n</IfDefine>",
		"<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>", "<RequireAll>\nRequire all granted\nRequire not env bad\n</RequireAll>",
	} {
		r := conv(t, Options{}, "/", src)
		if strings.TrimSpace(r.Text) != htDeny {
			t.Errorf("%s\n%s", src, r.Text)
		}
	}
}

// TestSubdirectoryAccess: only Require or Allow / Deny of the subdirectory itself replace the parent's denial.
func TestSubdirectoryAccess(t *testing.T) {
	for _, src := range []string{"<Files a.txt>\nRequire all denied\n</Files>", "SSLRequireSSL"} {
		r := conv(t, Options{}, "/p", "Require all denied", "/p/in", src)
		has(t, r, `if ($uri ~ "^/p(?:/|$)") { return 403; }`)
	}
	r := conv(t, Options{}, "/p", "Require all denied", "/p/in", "<Files a.txt>\nRequire all granted\n</Files>")
	has(t, r, `if ($uri ~ "^/p/in/(?:.*/)?a\\.txt$") { set $hp_a1 0; }`)
	r = conv(t, Options{}, "/", basicAuth, "/adm", "Require valid-user")
	has(t, r, `if ($uri ~ "^/adm(?:/|$)") { set $hp_auth "X"; set $hp_authf "/p"; }`)
	noNote(t, r, "AuthType without")
}

func TestIPPatternMasks(t *testing.T) {
	for _, n := range []string{"10.0.0.0/8", "198.51.100.0/22", "203.0.113.64/26", "128.0.0.0/1", "0.0.0.0/0", "192.0.2.5/32", "10.16.0.0/255.240.0.0"} {
		re, ok := ipPattern([]string{n})
		if !ok {
			t.Fatal(n)
		}
		rx := regexp.MustCompile(re)
		p, err := netip.ParsePrefix(strings.Replace(n, "255.240.0.0", "12", 1))
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range []string{"10.0.0.1", "10.15.255.255", "10.16.0.0", "10.31.9.9", "10.32.0.0", "100.1.1.1", "198.51.99.255", "198.51.100.0", "198.51.103.255",
			"198.51.104.0", "203.0.113.63", "203.0.113.64", "203.0.113.127", "203.0.113.128", "127.9.9.9", "192.0.2.5", "192.0.2.50", "1.92.0.2"} {
			if rx.MatchString(a) != p.Contains(netip.MustParseAddr(a)) {
				t.Errorf("%s and %s: %s", n, a, re)
			}
		}
	}
	for _, n := range []string{"example.org", "2001:db8::/32", "10.0.0.0/33", "10.0.0.256", "10.0.0.0/255.0.255.0", "1.2.3.4.5"} {
		if re, ok := ipPattern([]string{n}); ok {
			t.Errorf("%s: %s", n, re)
		}
	}
}

// TestNestedBlocksAreFast: the check of a block that is not converted does not repeat for every level.
func TestNestedBlocksAreFast(t *testing.T) {
	src := strings.Repeat("<If \"-R 'x' || -R 'y'\">\n", 60) + "Require all denied\n" + strings.Repeat("</If>\n", 60)
	has(t, conv(t, Options{}, "/sub", src), "return 403;")
	if _, err := ParseApache(strings.Repeat("<If \"%{A}==''\">\n", 1000) + strings.Repeat("</If>\n", 1000)); err == nil {
		t.Error("no limit of the depth")
	}
}
