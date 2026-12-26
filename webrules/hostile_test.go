// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// nginxTokens splits a text as nginx does (ngx_conf_read_token) and calls each for the words of every directive.
func nginxTokens(t *testing.T, s string, each func(words []string)) bool {
	t.Helper()
	var words []string
	depth := 0
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
	for i := 0; ; {
		for i < len(s) && space(s[i]) {
			i++
		}
		if i >= len(s) {
			return len(words) == 0 && depth == 0
		}
		switch c := s[i]; c {
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case ';', '{':
			if len(words) == 0 {
				return false
			}
			each(words)
			words = nil
			if c == '{' {
				depth++
			}
			i++
			continue
		case '}':
			if depth--; len(words) > 0 || depth < 0 {
				return false
			}
			i++
			continue
		}
		quote := byte(0)
		if s[i] == '"' || s[i] == '\'' {
			quote = s[i]
			i++
		}
		from, variable := i, false
		for ; i < len(s); i++ {
			c := s[i]
			if c == '{' && variable {
				continue
			}
			variable = c == '$'
			if c == '\\' {
				i++
			} else if quote != 0 && c == quote || quote == 0 && (space(c) || c == ';' || c == '{') {
				break
			}
		}
		if i > len(s) || i == len(s) {
			return false
		}
		words = append(words, s[from:i])
		if quote != 0 {
			if i++; i < len(s) && !space(s[i]) && !strings.ContainsRune(";{)", rune(s[i])) {
				return false
			}
		}
	}
}

// Whatever stands in a value of .htaccess or in a folder name, it adds no directive to the nginx text and does not break it.
func TestValuesStayWords(t *testing.T) {
	payloads := []string{
		"a; hpinj 1; b", `"a"; hpinj 1; set $z "b"`, `"a"; hpinj 1; "b`, "a 1; hpinj 1; b", "a} hpinj 1; {", "a{ hpinj 1; }", `a\"; hpinj 1; \"`, `a\\\"; hpinj 1; \"`, `a\\`, `a\`, "#a; hpinj 1;",
		"a'; hpinj 1; '", "${a", "$a; hpinj 1;", "a){ hpinj 1; } if (b", "a/b; hpinj 1;", "text/html; hpinj 1;", "1.2.3.4; hpinj 1", "::1; hpinj 1",
	}
	lines := []string{
		`Header always set "@" "v"`, `Header set "@" "v"`, `Header add "@" "v"`, `Header append "@" "v"`, `Header unset "@"`, `Header merge "@" "v" env=X`,
		`Header set X-A "@"`, `Header always set X-A "@" "expr=%{REQUEST_STATUS} == 404"`, `Header always set "@" "v" "expr=%{REQUEST_STATUS} == 404"`,
		"SetEnvIf Host b 'X=@'\nHeader set X-A %{X}e", `Header set X-A "%{@}i"`, `Header set X-A "%{@}e"`, "SetEnvIf Host b \"X=@\"\nHeader set X-A %{X}e", "SetEnvIf \"@\" b X\nHeader set X-A v env=X",
		"SetEnvIf Host b \"@\"\nHeader set X-A v \"env=@\"", "SetEnvIf Host \"@\" X\nHeader set X-A v env=X",
		`Require ip "@"`, `Require ip ::1 "@"`, "Order deny,allow\nDeny from all\nAllow from ::1 \"@\"", `<Files "@">` + "\nRequire all denied\n</Files>",
		`<FilesMatch "@">` + "\nRequire all denied\n</FilesMatch>", `<FilesMatch "@">` + "\nHeader set X-A v\n</FilesMatch>",
		`ErrorDocument 404 "@"`, `ErrorDocument 404 "/@"`, `ErrorDocument 404 "https://a/@"`, `DirectoryIndex "@"`, `DirectoryIndex a.html "/@"`,
		`Redirect 301 "/@" https://a/`, `Redirect 301 /a "https://a/@"`, `RedirectMatch 301 "@" https://a/`, `RedirectMatch 301 ^/a "https://a/@"`,
		`FallbackResource "/@"`, `AddType "@" abc`, `AddType a/b "@"`, `AddType a/b html "@"`, `AddDefaultCharset "@"`, `AddCharset "@" html css`,
		`AddOutputFilterByType DEFLATE "@" text/css`, `AddEncoding "@" gz`, `AddEncoding gzip "@"`, "ExpiresActive On\nExpiresByType \"@\" A5",
		"ExpiresActive On\nExpiresDefault \"@\"", `<If "%{REQUEST_URI} =~ m#a#">` + "\nForceType \"@\"\n</If>", "AuthType Basic\nAuthName \"@\"\nAuthUserFile \"/@\"\nRequire valid-user",
		"DirectorySlash Off", "Options +Indexes", "LimitRequestBody 5",
	}
	rw := []string{
		`RewriteRule "@" /b`, `RewriteRule "@" /b [L]`, `RewriteRule ^a$ "/@" [L]`, `RewriteRule ^a$ "https://a/@" [R=301,L]`, `RewriteRule ^a$ - "[E=X:@]"`,
		"RewriteRule ^a$ - \"[E=@:1]\"\nHeader set X-A \"%{@}e\"", "RewriteRule ^a$ - \"[E=X:@]\"\nHeader set X-A \"%{X}e\"", `RewriteRule ^a$ - "[T=@]"`, `RewriteRule ^a$ - "[CO=@:b:c]"`, `RewriteRule ^a$ - "[@]"`, `RewriteRule ^a$ - "[R=@]"`,
		"RewriteCond %{HTTP_HOST} \"@\"\nRewriteRule ^ /b [L]", "RewriteCond \"@\" b\nRewriteRule ^ /b [L]", "RewriteCond \"%{HTTP:@}\" b\nRewriteRule ^ /b [L]", "RewriteCond \"%{HTTP_@}\" b\nRewriteRule ^ /b [L]",
		"RewriteCond \"%{ENV:@}\" b\nRewriteRule ^ /b [L]", "RewriteCond %{HTTP_HOST} \"=@\"\nRewriteRule ^ /b [L]", "RewriteCond %{HTTP_HOST} \">@\"\nRewriteRule ^ /b [L]",
		"RewriteCond %{DOCUMENT_ROOT}/@ -f\nRewriteRule ^ /b [L]", "RewriteBase \"/@\"\nRewriteRule ^a$ b [L]", "RewriteCond %{HTTP_HOST} ^(.*)$\nRewriteRule ^a$ \"/%1@\" [L]",
	}
	for _, l := range rw {
		lines = append(lines, "RewriteEngine On\n"+l)
	}
	check := func(name string, o Options, args ...string) {
		t.Helper()
		var dirs []*Dir
		for i := 0; i < len(args); i += 3 {
			ds, err := ParseApache(args[i+2])
			if err != nil {
				return
			}
			dirs = append(dirs, LoadApache(args[i], args[i+1], ds))
		}
		r := ToNginx(dirs, o)
		if !nginxTokens(t, r.Text, func(w []string) {
			if strings.HasPrefix(w[0], "hpinj") {
				t.Errorf("%s: a value became a directive %q:\n%s", name, w, r.Text)
			}
		}) {
			t.Errorf("%s: nginx does not read the text:\n%s", name, r.Text)
		}
		for _, l := range strings.Split(r.Text, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "hpinj") {
				t.Errorf("%s: a line of its own %q:\n%s", name, l, r.Text)
			}
		}
	}
	for _, target := range []string{NginxHeadersMore, NginxMerge, NginxPlain} {
		o := Options{NginxTarget: target}
		for _, l := range lines {
			for _, p := range payloads {
				text := strings.ReplaceAll(l, "@", p)
				check(text, o, "/", ".htaccess", text)
				check("in a folder: "+text, o, "/", ".htaccess", "ErrorDocument 404 /e.html\nDirectorySlash On", "/a/", "a/.htaccess", text)
			}
			for _, name := range []string{"x\nhpinj 1;\n#", "x\rhpinj 1;", `x"; hpinj 1; "`, "x; hpinj 1; {", `x\`, "x\n}\nhpinj 1;", "$x", "x\n# y\nhpinj 1;"} {
				check("folder "+name+": "+l, o, "/", ".htaccess", "RewriteEngine On\nRewriteRule ^b$ /c [L]\nHeader set X-A v", "/"+name+"/", name+"/.htaccess", strings.ReplaceAll(l, "@", "ab"))
			}
		}
	}
}

func TestAddressesOnly(t *testing.T) {
	r := conv(t, Options{}, "/", "Require ip ::1 10.0.0.0/9 host.example 2001:db8::/32")
	has(t, r, "allow ::1;", "allow 10.0.0.0/9;", "allow 2001:db8::/32;", "deny all;")
	hasNot(t, r, "host.example;")
	hasNote(t, r, "ip host.example")
}

// An internal target never leads above its folder: nginx takes it as is.
func TestTargetsDoNotClimb(t *testing.T) {
	r := conv(t, Options{}, "/", "FallbackResource /a/../../../b/config.php")
	has(t, r, `"/b/config.php" last;`)
	r = conv(t, Options{}, "/", "FallbackResource /a/..")
	has(t, r, `"/" last;`)
	r = conv(t, Options{}, "/", "ErrorDocument 404 /.x/../../../e.html")
	has(t, r, `error_page 404 "/e.html";`)
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^x$ /a/..?b=/../c [L]\nRewriteRule ^y$ /a/../b/ [L]")
	has(t, r, `"/?b=/../c?" last;`, `"/b/" last;`)

	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^x/(.*)$ /a/$1/../../b [L]\nRewriteRule ^y$ https://a.test/../b [R=301,L]")
	hasNot(t, r, "$1/..")
	hasNote(t, r, "“..” after a variable")
	has(t, r, "a.test/../b")
	r = conv(t, Options{}, "/sub/", "DirectoryIndex ../../x.php index.php")
	hasNot(t, r, "x.php")
	hasNote(t, r, "names with “..”")
}
