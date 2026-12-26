// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestExpiresToNginx(t *testing.T) {
	r := conv(t, Options{}, "/", `<IfModule mod_expires.c>
ExpiresActive On
ExpiresByType image/png "access plus 1 month"
ExpiresDefault "access plus 2 days"
ExpiresByType text/css A3600
ExpiresByType text/html M60
</IfModule>`, "/nocache/", `ExpiresActive Off`)
	has(t, r, "set $hp_exp off;", `set $hp_exp "172800s";`, `if ($uri ~* "\\.(?:png)$") { set $hp_exp "2592000s"; }`,
		`set $hp_exp "3600s";`, `set $hp_exp "60s";`, `if ($uri ~ "^/nocache(?:/|$)") { set $hp_exp off; }`, "expires $hp_exp;")
	// The default expiry comes before the types.
	if i, j := idx(r.Text, `"172800s"`), idx(r.Text, `"2592000s"`); i > j {
		t.Errorf("ExpiresDefault after ExpiresByType:\n%s", r.Text)
	}
	if i, j := idx(r.Text, `"60s"`), idx(r.Text, "/nocache"); i > j {
		t.Errorf("subdirectory before the root:\n%s", r.Text)
	}
	hasNote(t, r, "text/html")
	hasNote(t, r, "ExpiresDefault")
	// Mixed bases: nginx has one base per server, so the modification lifetime is translated from access time.
	hasNote(t, r, "expires modified")
	hasNot(t, r, "modified 60s", "expires modified $hp_exp")
}

func TestExpiresModifiedToNginx(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresActive On
ExpiresByType text/html M60
ExpiresDefault "modification plus 1 hour"
RewriteEngine On
RewriteRule ^old$ /new [R=302,L]`, "/off/", `ExpiresActive Off`)
	has(t, r, `set $hp_exp "3600s";`, `set $hp_exp "60s";`, "expires modified $hp_exp;")
	hasNot(t, r, `"modified `, "expires $hp_exp;")
	// Round trip: back to Apache the lifetimes are modification-based again.
	back := toA(t, r.Text, ApacheOptions{})
	if !strings.Contains(back.Text, "M60") && !strings.Contains(back.Text, "modification plus 60 seconds") {
		t.Errorf("back conversion is not from the file modification:\n%s", back.Text)
	}
}

func TestExpiresInactive(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresByType image/gif "access plus 1 year"
ExpiresByType foo/bar "access plus 1 year"`)
	hasNot(t, r, "expires")
	hasNote(t, r, "ExpiresActive On")
	r = conv(t, Options{}, "/", "ExpiresActive On\nExpiresByType foo/bar \"now plus 1 hour\"")
	hasNote(t, r, "foo/bar")
}

func TestParseExpires(t *testing.T) {
	for s, want := range map[string]int64{
		"access plus 1 month 2 days": 2592000 + 2*86400,
		"now plus 1 year":            31536000,
		"access 3 hours":             3 * 3600,
		"A600":                       600,
	} {
		got, mod, err := parseExpires(s)
		if err != nil || got != want || mod {
			t.Errorf("%q: %d %v %v, want %d", s, got, mod, err, want)
		}
	}
	if _, mod, _ := parseExpires("modification plus 5 minutes"); !mod {
		t.Error("modification not recognized")
	}
	for _, s := range []string{"access plus", "later plus 1 day", "access plus 1 fortnight", "access plus x days"} {
		if _, _, err := parseExpires(s); err == nil {
			t.Errorf("%q: want an error", s)
		}
	}
}

func TestModulesToNginx(t *testing.T) {
	r := conv(t, Options{}, "/", `AddDefaultCharset UTF-8
FileETag None
Options +Indexes -MultiViews
SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1
Header set X-UA "%{User-Agent}i 100%%"
Header set X-Time "%t"`, "/sub/", "AddDefaultCharset windows-1251\nOptions Indexes")
	has(t, r, "charset UTF-8;", "etag off;", "autoindex on;", `"~^:(?:2..)$" "${http_user_agent} 100%";`, "add_header X-UA $hp_ho1 always;")
	hasNot(t, r, "windows-1251", "X-Time", "SetEnvIf")
	hasNote(t, r, "%t")
	hasNote(t, r, "AddDefaultCharset in subdirectory")
	has(t, r, `location ~ "^(?=/sub(?:/|$)).*/$" { autoindex on; }`)
	for _, n := range r.Notes {
		if n.Line == 4 {
			t.Errorf("SetEnvIf Authorization gave a note: %v", n)
		}
	}
}

func TestLimitToNginx(t *testing.T) {
	r := conv(t, Options{}, "/", `<LimitExcept GET POST>
Require all denied
</LimitExcept>`, "/ro/", `<Limit POST PUT DELETE>
Order deny,allow
Deny from all
</Limit>
<Limit GET>
Require valid-user
</Limit>`)
	has(t, r, `if ($request_method !~ "^(?:GET|POST|HEAD)$") { return 403; }`,
		`if ($uri !~ "^/ro(?:/|$)") { set $hp_lm`, `if ($request_method !~ "^(?:POST|PUT|DELETE)$") { set $hp_lm`)
	hasNote(t, r, "Require valid-user")
}

func idx(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestGtRegex(t *testing.T) {
	for _, n := range []int64{0, 1, 9, 10, 99, 1024, 1990, 500000} {
		re := regexp.MustCompile("^" + gtRegex(n) + "$")
		for v := int64(0); v < 2*n+30; v++ {
			if got := re.MatchString(strconv.FormatInt(v, 10)); got != (v > n) {
				t.Fatalf("gtRegex(%d) on %d: %v", n, v, got)
			}
		}
	}
}

func TestIfIndexesBodyLimit(t *testing.T) {
	r := conv(t, Options{}, "/", `<If "%{REQUEST_URI} =~ m#^/files/# && !(%{REQUEST_URI} =~ m#\.sql$#i)">
    Options +Indexes
    LimitRequestBody 1024
</If>
<If "%{REQUEST_URI} =~ m#^/files/open/#">
    Options -Indexes
    LimitRequestBody 0
</If>`)
	has(t, r, `location ~ "^(?=.*?(?:^/files/open/)).*/$" { autoindex off; }`,
		`location ~ "^(?=.*?(?:^/files/))(?!.*?(?:(?i:\\.sql$))).*/$" { autoindex on; }`,
		`if ($hp_lb1 = 1) { set $hp_lb 1; }`, `if ($uri ~ "^/files/open/") { set $hp_lb 0; }`,
		`if ($hp_lbk ~ "^(?:1:0*(?:`)
	if strings.Index(r.Text, "autoindex off") > strings.Index(r.Text, "autoindex on") {
		t.Error("the last <If> must come first")
	}
	hasNot(t, r, "not converted")
}

func TestAuthAtTarget(t *testing.T) {
	r := conv(t, Options{}, "/", `AuthType Basic
AuthName site
AuthUserFile /d/htpasswd
Require valid-user
<If "%{REQUEST_URI} !~ m#\.php$#">
    Require all granted
</If>
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule ^ /index.php [L]`)
	has(t, r, `set $hp_auth "site"; set $hp_authf "/d/htpasswd"; rewrite "^/" "/index.php" last;`)
}

// Apache's plain Header (onsuccess): every response of the application (PHP's 404 too), but not a redirect or an
// error the server makes itself, and on 304 only Apache's short list. Back to Header set on the way to Apache.
func TestOnSuccessHeader(t *testing.T) {
	r := conv(t, Options{}, "/", "Header set X-Robots-Tag \"noindex, nofollow\"\nHeader set Cache-Control public\n")
	has(t, r, "map $upstream_status:$status $hp_ho1 {\n    \"~:304$\" \"\";\n    \"~^:(?:2..)$\" \"noindex, nofollow\";\n    \"~^:\" \"\";\n    default \"noindex, nofollow\";\n}",
		"map $upstream_status:$status $hp_ho2 {\n    \"~^:(?:2..|304)$\" \"public\";",
		"add_header X-Robots-Tag $hp_ho1 always;", "add_header Cache-Control $hp_ho2 always;")
	a := toA(t, r.Text, ApacheOptions{})
	for _, w := range []string{"Header set X-Robots-Tag \"noindex, nofollow\"\n", "Header set Cache-Control public\n"} {
		if !strings.Contains(a.Text, w) {
			t.Fatalf("no %q:\n%s", w, a.Text)
		}
	}
	if strings.Contains(a.Text, "REQUEST_STATUS") || strings.Contains(a.Text, "hp_ho") {
		t.Fatalf("unexpected in the reverse conversion:\n%s", a.Text)
	}
}

// Header set Cache-Control over ExpiresDefault: with max-age (no-store, no-cache) the expiry goes off, as Expires means
// nothing next to it; with public it stays, and nginx's max-age=N says what Apache's Expires says.
func TestCacheControlOverExpires(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresActive On
ExpiresDefault "access plus 1 day"
Header set Cache-Control "max-age=60"`)
	if i, j := idx(r.Text, `set $hp_exp "86400s";`), strings.LastIndex(r.Text, "set $hp_exp off;"); j < i {
		t.Errorf("expiry not removed after max-age:\n%s", r.Text)
	}
	r = conv(t, Options{}, "/", `ExpiresActive On
ExpiresDefault "access plus 1 day"
<FilesMatch "\.txt$">
Header set Cache-Control "no-store"
</FilesMatch>
Header set Cache-Control "public" "expr=%{REQUEST_URI} =~ m#^/sub/#"`)
	has(t, r, `\\.txt$)") { set $hp_exp off; }`)
	hasNot(t, r, `if ($uri ~ "^/sub/") { set $hp_exp off; }`)
	for v, want := range map[string]bool{"max-age=60": true, "public, s-maxage=5": true, "No-Cache": true, "public": false, "private, immutable": false} {
		if ccDropsExpires(v) != want {
			t.Errorf("ccDropsExpires(%q) != %v", v, want)
		}
	}
}

func TestNoRepeatedLines(t *testing.T) {
	// Without rewrite rules the variable lines before the rules already hold the values: the body must not repeat them.
	r := conv(t, Options{}, "/", `ExpiresActive On
ExpiresDefault "access plus 1 day"
<FilesMatch "\.txt$">
Header set Cache-Control no-store
</FilesMatch>
<If "%{REQUEST_URI} =~ m#^/sub/#">
Header set Cache-Control public
</If>`)
	for _, l := range strings.Split(r.Text, "\n") {
		if strings.Contains(l, "$hp_h") && strings.HasPrefix(l, "if ") && strings.Count(r.Text, l+"\n") > 1 {
			t.Errorf("line repeats: %s\n%s", l, r.Text)
		}
	}
	// the error page's named location (try_files inside it) does not change $uri for the server-level lines
	r = conv(t, Options{}, "/", `Header merge Cache-Control public
<If "%{REQUEST_URI} =~ m#^/nocache/#">
Header set Cache-Control no-store
</If>
ErrorDocument 404 /404.html`)
	if !strings.Contains(r.Text, "location @hp_error404") || strings.Count(r.Text, "set $hp_h1 \"public\";") != 1 {
		t.Errorf("repeats next to location @hp_error404:\n%s", r.Text)
	}
	got := dropAdjacentDup("if ($uri ~ \"^/n/\") { set $hp_xfp off; }\n# note\nif ($uri ~ \"^/n/\") { set $hp_xfp off; }\nset $a 1;\n")
	if strings.Count(got, "hp_xfp") != 1 || !strings.Contains(got, "# note") {
		t.Errorf("dropAdjacentDup:\n%s", got)
	}
}

func TestVaryNoRepeat(t *testing.T) {
	// mod_rewrite's Vary from a header condition and «Header append Vary» of the same name: Apache sends one line. The
	// rule's value comes from a map (evaluated at send time): lines after «rewrite … last» would not run on that rule.
	for _, fl := range []string{"[QSA]", "[L]"} {
		r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTP:Accept-Encoding} gzip
RewriteCond %{REQUEST_FILENAME}\.gz -f
RewriteRule ^(.*)\.js$ $1.js.gz `+fl+`
<FilesMatch "\.js\.gz$">
Header append Vary Accept-Encoding
</FilesMatch>`)
		if !regexp.MustCompile(`map "\$hp_h\d+" \$hp_mh(\d+)_v \{\n    "~\*[^"]*Accept-Encoding[^"]*" "";\n    default \$hp_mh\d+;\n\}`).MatchString(r.Text) ||
			!regexp.MustCompile(`"~\^:\(\?:2\.\.\|304\)\$" \$hp_mh\d+_v;`).MatchString(r.Text) {
			t.Errorf("%s: no removal of the repeated Vary:\n%s", fl, r.Text)
		}
		if i, j := strings.Index(r.Text, `set $hp_mh`), strings.Index(r.Text, ".ht* files are denied"); i < 0 || i > j {
			t.Errorf("%s: the rule variable is not reset before the rules:\n%s", fl, r.Text)
		}
	}
}

func TestFileTestURL(t *testing.T) {
	// -U is a URL subrequest that runs no handler: true for any URL access allows, missing files included (checked
	// on Apache 2.4); -f/-d/-s test the string as a filesystem path in Apache too, so they keep it as is
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{REQUEST_URI} -U
RewriteRule ^U2/(.*)$ /index.html [R=302]
RewriteCond %{REQUEST_FILENAME} -U
RewriteRule ^U3/(.*)$ /index.html [R=302]
RewriteCond %{REQUEST_URI} -f
RewriteRule ^F2/(.*)$ /index.html [R=302]
RewriteCond %{REQUEST_FILENAME} !-s
RewriteRule ^ns/(.*)$ /index.html [R=302]`)
	has(t, r, `rewrite "^/U2/(.*)$"`, `rewrite "^/U3/(.*)$"`, `-f "${uri}"`)
	if strings.Contains(r.Text, `-e "`) {
		t.Errorf("-U converted as a file check:\n%s", r.Text)
	}
	if !slices.ContainsFunc(r.Notes, func(n Note) bool {
		return strings.Contains(n.Text, "for an empty file the condition is false")
	}) {
		t.Errorf("no note about an empty file for !-s: %v", r.Notes)
	}
}

func TestPrecompressedType(t *testing.T) {
	// h5bp: mod_mime takes the type of file.js.gz from .js once .gz has none (RemoveType gz; .br has no type at all),
	// and AddType js.gz never matches; nginx picks the type by the last extension, so each type gets a location, and
	// %{CONTENT_TYPE} conditions accept the encoding extension after the typed one
	src := `RewriteEngine On
RewriteCond %{HTTP:Accept-Encoding} gzip
RewriteCond %{REQUEST_FILENAME}\.gz -f
RewriteRule \.(css|js)$ %{REQUEST_URI}.gz [L]
RewriteRule ^cache/(.*)$ /cache/$1/index.html.br [L]
<FilesMatch "\.gz$">
RemoveType gz
AddType text/javascript js.gz
</FilesMatch>
AddEncoding gzip .gz
AddEncoding br .br
Header set X-Frame-Options "DENY" "expr=%{CONTENT_TYPE} =~ m#text/html#i"`
	r := conv(t, Options{}, "/", src)
	has(t, r, `location ~* "\\.(?:css)\\.gz$" { types { } default_type text/css; }`,
		`location ~* "\\.(?:js)\\.gz$" { types { } default_type application/javascript; }`,
		`location ~* "\\.(?:html|htm)\\.br$" { types { } default_type text/html; }`,
		// a direct request of another file (/b.txt.gz) gets the type of its extension too, as in mod_mime
		`location ~* "\\.(?:txt)\\.gz$" { types { } default_type text/plain; }`,
		`(?:\\.(?:gz|br))?|/[^./]*)$`)
	if !slices.ContainsFunc(r.Notes, func(n Note) bool { return strings.Contains(n.Text, `double "js.gz"`) }) {
		t.Errorf("no note about AddType js.gz: %v", r.Notes)
	}
	// without RemoveType .gz keeps Apache's own type (application/x-gzip): no location for it
	r = conv(t, Options{}, "/", strings.Replace(src, "RemoveType gz\n", "", 1))
	if strings.Contains(r.Text, `\\.gz$" { types`) || strings.Contains(r.Text, "gz|br") {
		t.Errorf("without RemoveType .gz got the type of the extension before it:\n%s", r.Text)
	}
	if !slices.ContainsFunc(r.Notes, func(n Note) bool { return strings.Contains(n.Text, "without RemoveType gz") }) {
		t.Errorf("no note about .gz without RemoveType: %v", r.Notes)
	}
	// AddType with a double extension outside <FilesMatch> gets the same note and is not lost silently
	r = conv(t, Options{}, "/", "AddType text/css .css.gz\nAddEncoding gzip .gz")
	if !slices.ContainsFunc(r.Notes, func(n Note) bool { return strings.Contains(n.Text, `double "css.gz"`) }) {
		t.Errorf("no note about AddType .css.gz: %v", r.Notes)
	}
}

// TestSubdirExpiresRoundTrip: subdirectory lifetimes survive apache → nginx → apache → nginx: ToApache writes them as
// <If "%{REQUEST_URI} =~ …"> with ExpiresActive On + ExpiresDefault (and a type's lifetime within the subdirectory as
// ExpiresByType inside such an <If>), ToNginx reads those blocks back; the type's lifetime gets no redirect gate
// ($hp_exr), and the next round gives the same nginx.
func TestSubdirExpiresRoundTrip(t *testing.T) {
	n1 := conv(t, Options{}, "/", "ExpiresActive On\nExpiresByType text/css \"access plus 1 week\"\nExpiresDefault \"access plus 1 hour\"",
		"/public_html/", "ExpiresActive On\nExpiresDefault \"access plus 30 days\"",
		"/admin/", `ExpiresDefault "access plus 300 seconds"`)
	a2 := toA(t, n1.Text, ApacheOptions{})
	for _, w := range []string{`<If "%{REQUEST_URI} =~ m#^/public_html(?:/|$)#">`, `ExpiresDefault "access plus 2592000 seconds"`,
		"<If \"%{REQUEST_URI} =~ m#^/admin(?:/|$)#\">\n    ExpiresActive On\n    ExpiresByType text/css \"access plus 604800 seconds\"\n</If>"} {
		if !strings.Contains(a2.Text, w) {
			t.Errorf("no %q in\n%s", w, a2.Text)
		}
	}
	for _, n := range a2.Notes {
		if strings.Contains(n.Text, "expir") || strings.Contains(n.Text, "lifetime") {
			t.Errorf("expiry note: %s", n.Text)
		}
	}
	n3 := conv(t, Options{}, "/", a2.Text)
	has(t, n3, `if ($uri ~ "^/public_html(?:/|$)") { set $hp_exp "2592000s"; }`, `if ($uri ~ "^/admin(?:/|$)") { set $hp_exp "300s"; }`,
		`if ($uri ~ "^/admin(?:/|$)") { set $hp_exr "300s"; }`, `if ($uri ~ "^/public_html(?:/|$)") { set $hp_xfp "2592000s"; }`)
	if !regexp.MustCompile(`(?s)set \$hp_ex1 1;\nif \(\$uri !~ "\^/admin\(\?:/\|\$\)"\) \{ set \$hp_ex1 0; \}\nif \(\$uri !~\* "\\\\\.\(\?:css\)\$"\) \{ set \$hp_ex1 0; \}\nif \(\$hp_ex1 = 1\) \{ set \$hp_exp "604800s"; \}`).MatchString(n3.Text) {
		t.Errorf("no .css expiry in /admin/:\n%s", n3.Text)
	}
	for _, n := range n3.Notes {
		if strings.Contains(n.Text, "<If>") {
			t.Errorf("note: %s", n.Text)
		}
	}
	if regexp.MustCompile(`hp_exr\d`).MatchString(n3.Text) {
		t.Errorf("type expiry in a subdirectory got a redirect check:\n%s", n3.Text)
	}
	a4 := toA(t, n3.Text, ApacheOptions{})
	if len(a4.Notes) > 0 {
		t.Errorf("second-round notes: %v", a4.Notes)
	}
	if n5 := conv(t, Options{}, "/", a4.Text); n5.Text != n3.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// TestIfExpiresTypes: ExpiresDefault inside <If> does not beat the directory's ExpiresByType (Apache merges <If> over
// the directory, the type keeps priority), and ExpiresActive On of the block turns the types on.
func TestIfExpiresTypes(t *testing.T) {
	r := conv(t, Options{}, "/", "ExpiresByType image/png \"access plus 1 month\"\n<If \"%{REQUEST_URI} =~ m#^/st/#\">\nExpiresActive On\nExpiresDefault \"access plus 1 day\"\n</If>\n<If \"%{QUERY_STRING} =~ /nc/\">\nExpiresActive Off\n</If>")
	has(t, r, `if ($uri ~ "^/st/") { set $hp_exp "86400s"; }`, `if ($args ~ "nc") { set $hp_exp off; }`, "expires $hp_exp;")
	if !regexp.MustCompile(`if \(\$hp_ex\d+ = 1\) \{ set \$hp_exp "2592000s"; \}`).MatchString(r.Text) {
		t.Errorf("no type expiry under the block condition:\n%s", r.Text)
	}
	if i, j := idx(r.Text, `"86400s"`), idx(r.Text, `"2592000s"`); i > j {
		t.Errorf("type before the default expiry:\n%s", r.Text)
	}
	hasNot(t, r, "inside <If>")
}
