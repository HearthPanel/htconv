// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

func noteWith(r Result, part string) int {
	n := 0
	for _, x := range r.Notes {
		if strings.Contains(x.Text, part) {
			n++
		}
	}
	return n
}

// TestDiffNotes: known Apache/nginx differences make it into the report, while typical rule sets produce no notes.
func TestDiffNotes(t *testing.T) {
	// Second pass: in Apache a THE_REQUEST redirect fires on the rewritten URL; the rewrite goes without last (passOn),
	// so the redirect fires in nginx too, and there is no difference to note.
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^old$ new.php [L]\n"+
		"RewriteCond %{THE_REQUEST} \\s/old\\s\nRewriteRule ^new\\.php$ /moved [R=301,L]\n")
	if noteWith(r, "проходит правила каталога заново") != 0 || !strings.Contains(r.Text, `rewrite "^/old$" "/new.php";`) {
		t.Errorf("второй проход не переведён: %+v\n%s", r.Notes, r.Text)
	}
	// A rule before the rewrite takes its target: Apache goes back to it, nginx can't — the note stays.
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{THE_REQUEST} \\s/old\\s\n"+
		"RewriteRule ^new\\.php$ /moved [R=301,L]\nRewriteRule ^old$ new.php [L]\n")
	if noteWith(r, "проходит правила каталога заново") != 1 {
		t.Errorf("нет заметки о втором проходе: %+v", r.Notes)
	}
	// With [END] there is no second pass.
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^old$ new.php [END]\n"+
		"RewriteCond %{THE_REQUEST} \\s/old\\s\nRewriteRule ^new\\.php$ /moved [R=301,L]\n")
	if noteWith(r, "проходит правила каталога заново") != 0 {
		t.Errorf("лишняя заметка при [END]: %+v", r.Notes)
	}
	// WordPress and Laravel: the second pass changes nothing.
	for _, ht := range []string{
		"RewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\n" +
			"RewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n",
		"RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteCond %{REQUEST_URI} (.+)/$\n" +
			"RewriteRule ^ %1 [L,R=301]\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteCond %{REQUEST_FILENAME} !-f\n" +
			"RewriteRule ^ index.php [L]\n",
	} {
		if r := conv(t, Options{}, "/", ht); len(otherNotes(r)) != 0 {
			t.Errorf("лишние заметки: %+v", r.Notes)
		}
	}
	// Cache expiry of the file an internal rewrite points to: a target built from condition backreferences can't be
	// computed in advance, so there is a note; a target from rule backreferences is recomputed with the same regex, no note.
	r = conv(t, Options{}, "/", "RewriteEngine On\nExpiresActive On\nExpiresByType image/jpeg \"access plus 1 month\"\n"+
		"RewriteCond %{HTTP_HOST} ^(\\w+)\nRewriteRule ^p\\.jpg$ img/%1.jpg [L]\n")
	if noteWith(r, "срок кэша файла после внутренней перезаписи (*.jpg)") != 1 {
		t.Errorf("нет заметки о сроке кэша: %+v", r.Notes)
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nExpiresActive On\nExpiresByType image/jpeg \"access plus 1 month\"\n"+
		"RewriteRule ^([0-9])-([a-z]+)\\.jpg$ img/p/$1/$1-$2.jpg [L]\n")
	if noteWith(r, "срок кэша") != 0 || !strings.Contains(r.Text, "set $hp_exp $hp_xfp_t1;") {
		t.Errorf("срок по цели не пересчитан: %+v\n%s", r.Notes, r.Text)
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^([0-9])\\.jpg$ img/$1.jpg [L]\n")
	if noteWith(r, "срок кэша") != 0 {
		t.Errorf("заметка о сроке без mod_expires: %+v", r.Notes)
	}
	// Query string with backreferences, and the 301 for a directory without a trailing "/".
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^static/(.*)$ static.php?resource=$1 [L]\n")
	if noteWith(r, "каталог без «/»") != 1 {
		t.Errorf("нет заметки о строке запроса: %+v", r.Notes)
	}
	r = conv(t, Options{}, "/", "DirectorySlash Off\nRewriteEngine On\nRewriteRule ^static/(.*)$ static.php?resource=$1 [L]\n")
	if noteWith(r, "каталог без «/»") != 0 {
		t.Errorf("заметка при DirectorySlash Off: %+v", r.Notes)
	}
}

func noNote(t *testing.T, r Result, sub string) {
	t.Helper()
	for _, n := range r.Notes {
		if strings.Contains(n.Text, sub) {
			t.Errorf("лишняя заметка с %q: %v", sub, n.Text)
		}
	}
}

func TestSecondPassFalseNotes(t *testing.T) {
	// Drupal: an [OR] group and an unanchored "!core" exclude the target; a relative rewrite to the same path is ignored
	r := conv(t, Options{}, "/", `RewriteEngine on
RewriteCond %{REQUEST_URI} ^(.*)?/(install\.php) [OR]
RewriteCond %{REQUEST_URI} ^(.*)?/(rebuild\.php)
RewriteCond %{REQUEST_URI} !core
RewriteRule ^ %1/core/%2 [L,QSA,R=301]
RewriteRule ^core/install\.php core/install.php?rewrite=ok [QSA,L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^ index.php [L]`)
	noNote(t, r, "проходит правила каталога заново")
	noNote(t, r, "снова применяет")
	// Mage-OS: a rule on the request method before the front controller had the same result on the first pass
	r = conv(t, Options{}, "/", `RewriteEngine on
RewriteCond %{REQUEST_METHOD} ^TRAC[EK]
RewriteRule .* - [L,R=405]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule .* index.php [L]`)
	noNote(t, r, "проходит правила каталога заново")
	// an [OR] group with a true member still fires
	if uriCondFalse(Rule{Conds: []Cond{{Test: "%{REQUEST_URI}", Pattern: "^/a", Or: true}, {Test: "%{REQUEST_URI}", Pattern: "^/b"}}}, "/a/x") {
		t.Error("[OR]: /a/x подходит под первое условие")
	}
	if !uriCondFalse(Rule{Conds: []Cond{{Test: "%{REQUEST_URI}", Pattern: "^/a", Or: true}, {Test: "%{REQUEST_URI}", Pattern: "^/b"}}}, "/c") {
		t.Error("[OR]: /c не подходит ни под одно условие")
	}
}

func TestSelfLoopNote(t *testing.T) {
	// examples from the Apache docs: [L] in .htaccess with a target that the same rule matches again
	r := conv(t, Options{}, "/lp/", "RewriteEngine On\nRewriteRule ^(.*)$ /lp/index.php [L]")
	hasNote(t, r, "снова применяет это же правило")
	r = conv(t, Options{}, "/tr/", "RewriteEngine On\nRewriteCond %{THE_REQUEST} !index\\.php\nRewriteRule ^ /tr/index.php [L]")
	hasNote(t, r, "снова применяет это же правило")
	// a REQUEST_URI condition excludes the target, so there is no loop
	r = conv(t, Options{}, "/pt/", "RewriteEngine On\nRewriteBase /pt/\nRewriteCond %{REQUEST_URI} !=/pt/index.php\nRewriteRule ^(.*)$ index.php [L,PT]")
	noNote(t, r, "снова применяет")
	r = conv(t, Options{}, "/fc/", "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ /fc/index.php [L]")
	noNote(t, r, "снова применяет")
	r = conv(t, Options{}, "/en/", "RewriteEngine On\nRewriteRule ^(.*)$ /en/index.php [END]")
	noNote(t, r, "снова применяет")
}

func TestUriCondFalse(t *testing.T) {
	c := func(pat string, nc bool) Rule {
		return Rule{Conds: []Cond{{Test: "%{REQUEST_URI}", Pattern: pat, Negate: true, NoCase: nc}}}
	}
	if !uriCondFalse(c("=/a/index.php", false), "/a/index.php") {
		t.Error("!= на совпадающий адрес должно быть ложно")
	}
	if uriCondFalse(c("=/a/index.php", false), "/a/x.php") {
		t.Error("!= на другой адрес истинно")
	}
	if !uriCondFalse(c("^/A/", true), "/a/index.php") {
		t.Error("!^/A/ [NC] на /a/… должно быть ложно")
	}
}

func TestBackrefQueryNotes(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^search/(.*)$ /e.php?q=$1 [L]")
	hasNote(t, r, "$N в строке запроса цели")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^search/(.*)$ /e.php?q=$1 [B,L]")
	noNote(t, r, "$N в строке запроса цели (здесь")
	noNote(t, r, "не переводится")
	hasNote(t, r, "пробел пишет как %20")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^search/(.*)$ /e.php?q=$1 [BNP,L]")
	noNote(t, r, "$N в строке запроса цели")
	noNote(t, r, "[BNP]")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^search/(.*)$ /e.php?q=$1 [BCTLS,L]")
	hasNote(t, r, "по-своему")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^search/(.*)$ /e.php?q=$1 \"[BNE=/,L]\"")
	noNote(t, r, "по-своему")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^s/(.*)$ /p/$1 [B,L]")
	hasNote(t, r, "флаг [B] не переводится")
}

func TestDocRootTarget(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^md/(.*)$ %{DOCUMENT_ROOT}/dir1/$1 [L]")
	has(t, r, `/dir1/$1`)
	hasNot(t, r, "document_root/dir1")
}

func TestRelativeRedirectNote(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^foo2\\.html$ bar.html [R,L]")
	hasNote(t, r, "без RewriteBase")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteBase /\nRewriteRule ^foo2\\.html$ bar.html [R,L]")
	noNote(t, r, "без RewriteBase")
}

func TestChainPathInfoNote(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^ch/(.*)$ /ch2/$1 [C]\nRewriteRule ^ch2/(.*)$ /e.php?c=$1 [L]")
	hasNote(t, r, "добавьте [DPI]")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^ch/(.*)$ /ch2/$1 [C,DPI]\nRewriteRule ^ch2/(.*)$ /e.php?c=$1 [L]")
	noNote(t, r, "добавьте [DPI]")
}

func TestDenyOnSecondPassNote(t *testing.T) {
	// %N in the target: the denial isn't repeated (the added conditions would change %N), a note instead
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_URI} ^/priv [NC]\nRewriteRule ^ - [F]\n"+
		"RewriteCond %{QUERY_STRING} ^f=(.*)$\nRewriteRule ^p2$ /priv/%1 [L]")
	hasNote(t, r, "запрет строки 3 срабатывает")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_URI} ^/priv [NC]\nRewriteRule ^ - [F]\nRewriteRule ^p2/(.*)$ /pub/$1 [L]")
	noNote(t, r, "запрет строки")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_URI} ^/priv [NC]\nRewriteRule ^ - [F]\nRewriteRule ^p2/(.*)$ /priv/$1 [END]")
	noNote(t, r, "запрет строки")
}

// TestDenyRepeatedForTarget: nginx runs the server rules once, so the denial Apache applies on the second pass is
// repeated for the rewrite target with $N substituted (confusion: /p2/key.txt, /diskroot).
func TestDenyRepeatedForTarget(t *testing.T) {
	deny := "RewriteEngine On\nRewriteCond %{REQUEST_URI} ^/priv [NC]\nRewriteRule ^ - [F]\n"
	r := conv(t, Options{}, "/", deny+"RewriteRule ^p2/(.*)$ /priv/$1 [L]")
	noNote(t, r, "запрет строки")
	has(t, r, "запрет строки 3 и для цели")
	has(t, r, `"/priv/${hp_r`)
	has(t, r, `!~* "^/priv"`)
	// a fixed target: the check is the rule's own pattern
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^diskroot$ /priv/key.txt [L]\n"+
		"RewriteCond %{REQUEST_URI} ^/priv [NC]\nRewriteRule ^ - [F]")
	noNote(t, r, "проходит правила каталога заново")
	has(t, r, `if ($uri ~ "^/diskroot$") { return 403; }`)
	// a target with another literal start can't hit a denial anchored on /priv
	r = conv(t, Options{}, "/", deny+"RewriteRule ^p2/(.*)$ /pub/$1 [L]")
	hasNot(t, r, "и для цели")
	// [END]: no second pass
	r = conv(t, Options{}, "/", deny+"RewriteRule ^p2/(.*)$ /priv/$1 [END]")
	hasNot(t, r, "и для цели")
	// an unanchored denial may match any target with $N
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule \\.bak$ - [F]\nRewriteRule ^s/(.*)$ /static/$1 [L]")
	has(t, r, "запрет строки 2 и для цели")
	if !prefixMayMatch(`^/(?i:CaSe/`, true, "/case") || prefixMayMatch(`^/priv`, false, "/static/") ||
		!prefixMayMatch(`^/pr?iv`, false, "/p") || !prefixMayMatch(`\.bak$`, false, "/static/") {
		t.Error("prefixMayMatch")
	}
}

func TestUnsafeAllow3FNote(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^h/(.*)$ /$1.html [L,UnsafeAllow3F]")
	hasNote(t, r, "[UnsafeAllow3F]")
}

func TestHandlerFlagSkipped(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^h/(.+)$ /upload/$1 [L,H=application/x-httpd-php]")
	hasNote(t, r, "правило пропущено")
	hasNot(t, r, "/upload/")
}
