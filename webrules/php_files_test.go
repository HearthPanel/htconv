// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// A handler with the address of an application is not PHP.
func TestAppFilesClosed(t *testing.T) {
	for _, h := range []string{"proxy:http://127.0.0.1:9000/", "proxy:unix:/run/php-app.sock|http://localhost/", "proxy:ws://127.0.0.1:9000/", "proxy:ajp://127.0.0.1:8009/"} {
		r := conv(t, Options{}, "/", "<Files \"run\">\nSetHandler \""+h+"\"\n</Files>")
		has(t, r, "run$", "return 403")
		hasNote(t, r, "requests for run went to an application")
		for _, n := range r.Notes {
			if strings.Contains(n.Text, "as PHP") {
				t.Errorf("%s: %s", h, n.Text)
			}
		}
		r = conv(t, Options{}, "/", "SetHandler \""+h+"\"")
		hasNot(t, r, "htaccess:")
		hasNote(t, r, "requests went to an application")
	}
	for _, h := range []string{"proxy:fcgi://127.0.0.1:9000", "proxy:unix:/run/a.sock|fcgi://localhost"} {
		hasNote(t, conv(t, Options{}, "/", "<Files \"run\">\nSetHandler \""+h+"\"\n</Files>"), "run was run as PHP")
	}
}

// Files that SetHandler or ForceType ran as PHP do not show their source in nginx.
func TestPHPFilesClosed(t *testing.T) {
	for _, h := range []string{"SetHandler application/x-httpd-ea-php83", "ForceType application/x-httpd-php", "SetHandler \"proxy:unix:/run/a.sock|fcgi://localhost\""} {
		for files, want := range map[string]string{
			"<FilesMatch \"\\.(inc|tpl)$\">": "inc|tpl", "<Files \"*.inc\">": "inc", "<Files \"run\">": "run", "<FilesMatch \"^(run|api)$\">": "run|api",
			"<FilesMatch \"\\.(php|inc)$\">": "(?i:inc)",
		} {
			end := "</Files>"
			if files[6] == 'M' {
				end = "</FilesMatch>"
			}
			r := conv(t, Options{}, "/", files+"\n"+h+"\n"+end)
			has(t, r, want, "return 403")
			hasNote(t, r, "run as PHP: in nginx")
		}
	}
	const h = "SetHandler application/x-httpd-ea-php83\n"
	for _, src := range []string{"<FilesMatch \"\\.(php|phtml)$\">\n" + h + "</FilesMatch>", "<Files index.php>\n" + h + "</Files>",
		"<FilesMatch \"\\.ph(p[2-6]?|tml)$\">\n" + h + "</FilesMatch>", h} {
		hasNot(t, conv(t, Options{}, "/", src), "htaccess:")
	}
	page := conv(t, Options{}, "/", "<Files page.html>\n"+h+"</Files>")
	hasNot(t, page, "htaccess:")
	hasNote(t, page, "it will be shown to visitors")
	hasNote(t, conv(t, Options{}, "/", h), "it will be shown to visitors")
}
