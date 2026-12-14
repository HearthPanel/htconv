// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

func notesText(r Result) string {
	var b strings.Builder
	for _, n := range r.Notes {
		b.WriteString(n.Text + "\n")
	}
	return b.String()
}

// TestExprCond: RewriteCond expr: constant true/false with negation, and a single variable comparison (httpd-tests).
func TestExprCond(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\n"+
		"RewriteCond expr \"false\"\nRewriteRule ^a - [G]\n"+
		"RewriteCond expr \"!true\"\nRewriteRule ^b - [G]\n"+
		"RewriteCond expr \"true\"\nRewriteRule ^c /d [R=303]\n"+
		"RewriteCond expr \"!false\"\nRewriteRule ^e /d [R=303]\n"+
		"RewriteCond expr \"%{HTTP_HOST} == 'x.test'\"\nRewriteRule ^f /g [L]\n")
	if strings.Contains(r.Text, "410") {
		t.Errorf("false и !true не срабатывают:\n%s", r.Text)
	}
	has(t, r, `if ($uri ~ "^/c") { return 303`, `if ($uri ~ "^/e") { return 303`, `$http_host ~ "^x\\.test$"`)
	if n := notesText(r); strings.Contains(n, "expr") {
		t.Errorf("заметки: %s", n)
	}
}

// TestCookieFlag: [CO] is built as in mod_rewrite: default path "/", lifetime as Max-Age, SameSite unless 0/false.
func TestCookieFlag(t *testing.T) {
	for in, want := range map[string]string{
		"N:V:example.com": "N=V; path=/; domain=example.com",
		"N:V:example.com:60:/p:secure:httponly:Lax": "N=V; path=/p; domain=example.com; Max-Age=3600; secure; HttpOnly; SameSite=Lax",
		"N:V:example.com:0:/:true:0:false":          "N=V; path=/; domain=example.com; secure",
		";N;V;a.test;1;/x;;HttpOnly":                "N=V; path=/x; domain=a.test; Max-Age=60", // empty field skipped: HttpOnly in the secure slot
	} {
		if got, ok := cookieFlag(in); !ok || got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	if _, ok := cookieFlag("N:V"); ok {
		t.Error("без домена cookie не ставится")
	}
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^c/(.*) /x [CO=N:$1:example.com]\n")
	has(t, r, "add_header Set-Cookie $hp_mh", `set $hp_mh`, `"N=${hp_r1_1}; path=/; domain=example.com"`)
}

// TestVaryAndQSL: Vary on condition headers (except Host and [NV]) for an internal rewrite; [QSL] with a single "?"
// gives no note.
func TestVaryAndQSL(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\n"+
		"RewriteCond %{HTTP_USER_AGENT} bot [OR]\nRewriteCond %{HTTP:Accept} json\nRewriteRule ^a$ /b [L]\n"+
		"RewriteCond %{HTTP_HOST} x\nRewriteCond %{HTTP_REFERER} y [NV]\nRewriteRule ^c$ /d [L]\n"+
		"RewriteRule ^q/(.*)$ /i.php$1?x=1 [QSA,QSL]\n")
	has(t, r, `"User-Agent, Accept"`, `"~^:(?:2..|304)$" $hp_mh`, "add_header Vary $hp_ho")
	if strings.Count(r.Text, "add_header Vary") != 1 {
		t.Errorf("Vary только у первого правила:\n%s", r.Text)
	}
	if n := notesText(r); strings.Contains(n, "QSL") {
		t.Errorf("заметки: %s", n)
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^q/(.*)$ /i.php?a=$1 [QSL]\n")
	if !strings.Contains(notesText(r), "[QSL]") {
		t.Errorf("нужна заметка о QSL: %s", notesText(r))
	}
}

// TestNote403: the note about the Apache 2.4.57+/2.4.60+ 403 appears only with $N in the target path and without B/UnsafeAllow3F.
func TestNote403(t *testing.T) {
	for ht, want := range map[string]int{
		"RewriteRule ^(.*)$ index.php/$1 [L]\n":                           1,
		"RewriteRule ^a/(.*)$ /b/$1 [R=301,L]\n":                          1,
		"RewriteRule ^(.*)$ index.php?q=$1 [L]\n":                         0,
		"RewriteRule ^(.*)$ index.php/$1 [B,L]\n":                         0,
		"RewriteRule ^(.*)$ index.php/$1 [L,UnsafeAllow3F]\n":             0,
		"RewriteCond %{REQUEST_URI} (.+)/$\nRewriteRule ^ %1 [L,R=301]\n": 0,
	} {
		r := conv(t, Options{}, "/", "RewriteEngine On\n"+ht)
		if n := noteWith(r, "Apache 2.4.60+ ответит 403"); n != want {
			t.Errorf("%q: заметок %d, ждали %d: %s", ht, n, want, notesText(r))
		}
		if strings.Contains(notesText(r), "[UnsafeAllow3F] не переводится") {
			t.Errorf("%q: флаг UnsafeAllow3F отмечен как непереведённый", ht)
		}
	}
	// Reverse translation: nginx rewrite with $1 in the path.
	res := toA(t, "rewrite ^/old/(.*)$ /new/$1 permanent;\n", ApacheOptions{})
	if noteWith(res, "Apache 2.4.60+ ответит 403") != 1 {
		t.Errorf("нет заметки в обратном переводе: %+v", res.Notes)
	}
}
