// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// A line break inside a quoted nginx value must not start a directive of .htaccess.
func TestToApacheLineBreaks(t *testing.T) {
	const evil = "\nSetHandler x\r\n#"
	for _, src := range []string{
		`add_header X-A "a` + evil + `" always;`,
		`more_set_headers "X-A: a` + evil + `";`,
		`index "a.php` + evil + `";`,
		`error_page 404 "/a` + evil + `";`,
		`auth_basic "a` + evil + `"; auth_basic_user_file "/etc/pw` + evil + `";`,
		`location /p/ { auth_basic "a` + evil + `"; auth_basic_user_file /etc/pw; charset "a` + evil + `"; }`,
		`if ($uri ~ "^/a` + evil + `") { return 403; }`,
		`rewrite ^/a$ "/b` + evil + `" last;`,
		`set $x "a` + evil + `"; add_header X-A $x;`,
		`types { "text/x` + evil + `" "e` + evil + `"; }`,
		`error_page 404 @e; location @e { return 404 "<p>` + evil + `"; }`,
		`charset "a` + evil + `";`,
		"set $hp_exp off;\nif ($uri ~* \"\\.(?:css)$\") { set $hp_exp \"1s" + evil + "\"; }\nexpires $hp_exp;",
	} {
		for _, o := range []ApacheOptions{{}, {Split: true}} {
			r := toA(t, src, o)
			for _, text := range append([]string{r.Text}, mapValues(r.Files)...) {
				for _, l := range strings.Split(text, "\n") {
					if strings.HasPrefix(strings.TrimSpace(l), "SetHandler") {
						t.Errorf("%s\n→ a directive of its own:\n%s", src, text)
					}
				}
			}
			hasNote(t, r, "a line break inside a value became a space")
		}
	}
	r := toA(t, "add_header Content-Security-Policy \"default-src 'self';\n    img-src *\" always;", ApacheOptions{File: "a\nSetHandler x"})
	has(t, r, `Header always add Content-Security-Policy "default-src 'self'; img-src *"`, "# a SetHandler x:1\n")
}

func mapValues(m map[string]string) (out []string) {
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// A backslash at the end of a value neither swallows the next line nor the closing quote.
func TestToApacheBackslashEnd(t *testing.T) {
	r := toA(t, `add_header X-A 'a\\'; add_header X-B 'a b\\'; add_header X-C 'a \\" SetHandler';`, ApacheOptions{})
	has(t, r, "X-A a\\ \"expr=", `X-B "a b\\"`, `X-C "a \\\" SetHandler"`)
	r = toA(t, `types { text/x 'a\\'; } index a 'b\\'; charset utf-8;`, ApacheOptions{})
	has(t, r, "AddType text/x .a\\ \n", "DirectoryIndex a b\\ \n")
}

// The name of a variable goes into the flags of a RewriteRule: nothing but a name is taken.
func TestToApacheSetName(t *testing.T) {
	r := toA(t, `set $x,H=application/x-httpd-php,E=y 1; if ($uri ~ ^/a) { set $z,S=50 1; } set ${ok} 1; if ($ok) { return 403; }`, ApacheOptions{})
	hasNot(t, r, "H=", "S=50")
	has(t, r, "[E=ok:1]", "[F]")
	hasNote(t, r, "not a variable name")
}

// In nginx a type is a header, in Apache it can be a handler that runs the file.
func TestToApacheScriptTypes(t *testing.T) {
	r := toA(t, "types { application/x-httpd-php jpg; text/x-abc abc; }\nlocation /a/ { types { } default_type application/x-httpd-php; }\n"+
		"location /b/ { types { application/x-httpd-cgi txt; } }\n# htconv: AddType application/x-httpd-php .png\n", ApacheOptions{})
	hasNot(t, r, "httpd-php", "httpd-cgi", "ForceType")
	has(t, r, "AddType text/x-abc .abc")
	hasNote(t, r, "Apache may take it for a handler")
}

// nginx asks for the password with an empty realm too.
func TestToApacheEmptyRealm(t *testing.T) {
	for _, src := range []string{`auth_basic ""; auth_basic_user_file /etc/pw;`, `location /a/ { auth_basic ""; auth_basic_user_file /etc/pw; }`} {
		has(t, toA(t, src, ApacheOptions{}), "AuthName Restricted", "Require valid-user")
	}
}
