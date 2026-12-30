// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"strings"
	"testing"
)

// conv translates "directory, .htaccess text" pairs.
func conv(t *testing.T, o Options, files ...string) Result {
	t.Helper()
	var dirs []*Dir
	for i := 0; i < len(files); i += 2 {
		ds, err := ParseApache(files[i+1])
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, LoadApache(files[i], strings.TrimPrefix(files[i], "/")+".htaccess", ds))
	}
	return ToNginx(dirs, o)
}

func has(t *testing.T, r Result, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(r.Text, w) {
			t.Errorf("no %q in the output:\n%s", w, r.Text)
		}
	}
}

func hasNot(t *testing.T, r Result, bad ...string) {
	t.Helper()
	for _, w := range bad {
		if strings.Contains(r.Text, w) {
			t.Errorf("unexpected %q in the output:\n%s", w, r.Text)
		}
	}
}

// htDeny is the .ht* deny that the translation always adds.
const htDeny = "# .ht* files are denied, as in Apache by default\nif ($uri ~ \"/\\\\.ht[^/]*$\") { return 403; }"

// otherNotes — notes without the one every rule set gets (%2F in the path, AllowEncodedSlashes)
func otherNotes(r Result) []Note {
	var out []Note
	for _, n := range r.Notes {
		if !strings.Contains(n.Text, "AllowEncodedSlashes") {
			out = append(out, n)
		}
	}
	return out
}

// %2F in the path: Apache answers 404 before the rules; the translation does not add the check, it notes it once.
func TestEncodedSlashNote(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^a$ /b [L]\n", "/sub/", "RewriteEngine On\nRewriteRule ^c$ /d [L]\n")
	if noteWith(r, "AllowEncodedSlashes") != 1 || strings.Contains(r.Text, "%2F") {
		t.Errorf("one note about %%2F and no check in the output:\n%s\n%+v", r.Text, r.Notes)
	}
	if noteWith(r, `if ($request_uri ~* "^[^?]*%2F") { return 404; }`) != 1 {
		t.Errorf("the note has no example: %+v", r.Notes)
	}
	r = conv(t, Options{}, "/", "Header set X-A 1\n")
	if noteWith(r, "AllowEncodedSlashes") != 0 {
		t.Errorf("no note is needed without rules: %+v", r.Notes)
	}
}

func hasNote(t *testing.T, r Result, sub string) {
	t.Helper()
	for _, n := range r.Notes {
		if strings.Contains(n.Text, sub) {
			return
		}
	}
	t.Errorf("no note with %q: %v", sub, r.Notes)
}

const wordpress = `# Front controller in the WordPress manner (our own text): Authorization goes to PHP, existing files and
# directories are served as they are, every other request goes to /index.php.
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>`

// A group name is a variable of the whole nginx, shared by all the sites: names are removed, the numbers stay.
func TestGroupNames(t *testing.T) {
	for in, want := range map[string]string{
		`^x/(?<a>.*)$`:                      `^x/(.*)$`,
		`(?P<hp_client_addr>\d+)(?'b'z)(c)`: `(\d+)(z)(c)`,
		`(?<!a)b(?<=c)(?:d)(?=e)(?!f)(?>g)`: `(?<!a)b(?<=c)(?:d)(?=e)(?!f)(?>g)`,
		`\(?<a>[(?<b>)](?<c>d)`:             `\(?<a>[(?<b>)](d)`,
		`\\(?<a>b)`:                         `\\(b)`,
		// a reference by name needs the name
		`(?<a>.)\k<a>`:        `(?<a>.)\k<a>`,
		`(?P<a>.)(?P=a)`:      `(?P<a>.)(?P=a)`,
		`(?<a>.)(?&a)\g{1}`:   `(?<a>.)(?&a)\g{1}`,
		`(?<a>.)?(?(<a>)b|c)`: `(?<a>.)?(?(<a>)b|c)`,
		`(?<a>.)\1\g{1}`:      `(.)\1\g{1}`,
	} {
		if got := plainGroups(in); got != want {
			t.Errorf("plainGroups(%q) = %q, want %q", in, got, want)
		}
	}
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{QUERY_STRING} ^a=(?<hp_client_addr>[0-9.]+)$
RewriteRule ^x/(?<args>.*)$ /y?q=$1&a=%1 [L]
RedirectMatch 404 ^/z/(?P<hp_gate_closed>[0-9.]+)$
SetEnvIf User-Agent "(?<hp_mark>bot)" BOT
Header set X-Bot 1 env=BOT
Header set X-A 1 "expr=%{REQUEST_URI} =~ m#^/(?<hp_stub>a)#"
<FilesMatch "^(?'hp_refused'secret)$">
Require all denied
</FilesMatch>
<If "%{HTTP_HOST} =~ /^(?<hp_cdn_name>old)/">
Redirect /b https://example.com/
</If>
`)
	has(t, r, `"^a=([0-9.]+)$"`, `"^/x/(.*)$"`, `"^/z/([0-9.]+)$"`, `(secret)`)
	hasNot(t, r, "(?<h", "(?<a", "(?P<", "(?'")
}

// nginx reads variables in the realm of auth_basic, in charset and in a rewrite target: a "$" of .htaccess is a plain character
// and must not become one, or the site's rules would show the value of any variable of the server.
func TestDollarIsNotAVariable(t *testing.T) {
	const auth = "AuthType Basic\nAuthUserFile /srv/www/shop/data/a\nRequire valid-user\n"
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteBase /$hp_x/\nRewriteRule ^a$ b [R]\nAddDefaultCharset $hp_x\nAddCharset $hp_x .txt\n"+
		"AddType $hp_x .a\nAddType \"text/html; charset=$hp_x\" .b\nAuthName \"Staff $hp_x\"\n"+auth,
		"/sub/", "AuthName $\n"+auth)
	hasNot(t, r, "$hp_x")
	has(t, r, `set $hp_auth "Staff hp_x";`, `set $hp_auth "Restricted";`)
	if n := noteWith(r, "a “$” sign cannot be written"); n != 7 {
		t.Errorf("%d notes about the dollar sign, want 7: %v", n, r.Notes)
	}
}

func TestWordPress(t *testing.T) {
	r := conv(t, Options{}, "/", wordpress)
	has(t, r,
		`if ($uri ~ "^/index\\.php$") { break; }`,
		`if (!-e "${request_filename}") { rewrite "^/.*?." "/index.php" last; }`)
	hasNot(t, r, "hp_r3")
	hasNote(t, r, "HTTP_AUTHORIZATION")
}

func TestWordPressSubdir(t *testing.T) {
	r := conv(t, Options{}, "/blog", strings.Replace(wordpress, "RewriteBase /", "RewriteBase /blog/", 1))
	has(t, r, `"^/blog/index\\.php$"`, `if (!-e "${request_filename}") { rewrite "^/blog/.*?." "/index.php" last; }`)
}

func TestRelativeTargetUsesBase(t *testing.T) {
	r := conv(t, Options{}, "/app", "RewriteEngine On\nRewriteRule ^(.*)$ public/$1 [L]")
	has(t, r, `rewrite "^/app/(.*)$" "/app/public/$1" last;`)
	r = conv(t, Options{}, "/app", "RewriteEngine On\nRewriteBase /x\nRewriteRule ^(.*)$ public/$1 [L]")
	has(t, r, `"/x/public/$1"`)
}

func TestQueryString(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^a$ /x.php?p=1 [L]
RewriteRule ^b$ /x.php?p=1 [QSA,L]
RewriteRule ^c$ /x.php [QSD,L]
RewriteRule ^d$ /x.php [L]`)
	has(t, r,
		`rewrite "^/a$" "/x.php?p=1?" last;`,
		`rewrite "^/b$" "/x.php?p=1" last;`,
		`rewrite "^/c$" "/x.php?" last;`,
		`rewrite "^/d$" "/x.php" last;`)
}

func TestRedirectCodes(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^p$ /n [R=301,L]
RewriteRule ^t$ /n [R,L]
RewriteRule ^s$ /n [R=303,L]
RewriteRule ^k$ /n [R=308,L]
RewriteRule ^f - [F]
RewriteRule ^g - [G]
RewriteRule ^h - [R=404]
RewriteRule ^u$ http://other.example/ [L]
RewriteRule ^q$ /n?a=1 [R=307,QSA,L]
RewriteRule ^w$ /n#top [R=301,L]
RewriteRule ^e$ /n#top [R=301,NE,L]`)
	has(t, r,
		`rewrite "^/p$" "${scheme}://${http_host}/n" permanent;`,
		`rewrite "^/t$" "${scheme}://${http_host}/n" redirect;`,
		`if ($uri ~ "^/s$") { return 303 "${scheme}://${http_host}/n${is_args}${args}"; }`,
		`return 308 "${scheme}://${http_host}/n${is_args}${args}"`,
		`if ($uri ~ "^/f") { return 403; }`,
		`if ($uri ~ "^/g") { return 410; }`,
		`if ($uri ~ "^/h") { return 404; }`,
		`rewrite "^/u$" "http://other.example/" redirect;`,
		`set $hp_qsa "";`, `return 307 "${scheme}://${http_host}/n?a=1${hp_qsa}"`,
		`"${scheme}://${http_host}/n%23top" permanent`,
		`"${scheme}://${http_host}/n#top" permanent`)
	hasNote(t, r, "302")
}

func TestHTTPSAndWWW(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTPS} off [OR]
RewriteCond %{HTTP_HOST} ^www\.(.+)$ [NC]
RewriteRule ^ https://example.com%{REQUEST_URI} [R=301,L,NE]
RewriteCond %{SERVER_PORT} !^443$
RewriteRule (.*) https://%{HTTP_HOST}/$1 [R=301,L]`)
	// one [OR] group and a redirect: one if per condition, no $hp_r1 flag
	has(t, r,
		"if ($https != on) { return 301 \"https://example.com${hp_rune}\"; }\n"+
			"if ($http_host ~* \"^www\\\\.(.+)$\") { return 301 \"https://example.com${hp_rune}\"; }\n",
		`set $hp_rune "${request_uri}";`,
		`"^[^\\x00-\\x08\\x0a-\\x1f\\x7f?]*\\z") { set $hp_rune "${uri}${is_args}${args}"; }`,
		`if ($https != on) { rewrite "^/.*?(.*)" "https://${http_host}/$1" permanent; }`)
}

func TestOrRedirectShort(t *testing.T) {
	// %1 from an [OR] condition needs the saved capture: the general form stays
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTPS} off [OR]
RewriteCond %{HTTP_HOST} ^www\.(.+)$ [NC]
RewriteRule ^ https://%1%{REQUEST_URI} [R=301,L]`)
	has(t, r, "$hp_r1_g0")
	// an internal rewrite under [OR] is not terminal for the other rules' variables: the general form stays
	r = conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTPS} off [OR]
RewriteCond %{HTTP_HOST} ^www\. [NC]
RewriteRule ^ /index.php [L]`)
	has(t, r, "$hp_r1_g0")
}

func TestFrontControllerAlias(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
Redirect 301 /old /new
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]`)
	has(t, r, "set $hp_fc1 $hp_alias;\nif (-e \"${request_filename}\") { set $hp_fc1 1; }\n",
		`if ($hp_fc1 = 0) { rewrite "^/.*?." "/index.php" last; }`)
	hasNot(t, r, "hp_end", "hp_dsk", "hp_r1")
	// not the last rule: the rules after it need $hp_end, the general form stays
	r = conv(t, Options{}, "/", `RewriteEngine On
Redirect 301 /old /new
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
RewriteRule ^x$ /y [R=301,L]`)
	has(t, r, "hp_end1", `if ($hp_r1 = 1a) { set $hp_end1 1; }`)
}

func TestPercentBackrefs(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTP_HOST} ^(.+)\.example\.com$
RewriteCond %{QUERY_STRING} ^id=(\d+)$
RewriteRule ^(.*)$ /sites/%1/$1 [L]`)
	// %1 comes from the last matched condition (QUERY_STRING).
	has(t, r, `set $hp_r1_c1 $1;`, `if ($args ~ "^id=(\\d+)$")`, `"/sites/${hp_r1_c1}/${hp_r1_1}"`)
	hasNot(t, r, `set $hp_r1_c1 $1; } ` /* not from the first condition */ +"\nif ($args")
}

// %N with no condition that captured groups (only negated conditions) is an empty string in Apache: "%28" → "8".
func TestPercentWithoutSource(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{THE_REQUEST} !\s/a-%28b%29/
RewriteRule ^a-\(b\)$ https://example.com/a-%28b%29/ [R=301,NE]`)
	has(t, r, `"https://example.com/a-8b9/"`)
	hasNot(t, r, `hp_r1_c2`)
}

// The substitution starts with %N: whether the path is root-relative depends on the substituted value, as in Apache.
func TestLeadingReference(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{REQUEST_URI} ^(.*)/index\.html$
RewriteRule ^ %1/ [R=301,L]`)
	has(t, r, `set $hp_p1 "${scheme}://${http_host}/";`, `set $hp_t2 "${hp_r1_c1}/";`,
		`if ($hp_t2 ~ "^/") { set $hp_p1 "${scheme}://${http_host}"; }`, `"${hp_p1}${hp_r1_c1}/" permanent;`)
	r = conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^a/(.*)$ /b/$1 [L]`)
	hasNot(t, r, `hp_p`)
}

// An [R] rule on index.html: in Apache it doesn't fire in the DirectoryIndex subrequest; in nginx $hp_sub guards it.
func TestIndexPassGuard(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^index\.html$ / [R=301,L]
RewriteRule ^old$ /new [R=301,L]`)
	has(t, r, `if ($hp_sub_t ~ "^([^?]*/)(?:\\?[^|]*)?\\|\\1[^/]+$") { set $hp_sub 1; }`,
		`if ($hp_sub = 1) { set $hp_r1 0; }`, `rewrite "^/old$" "${scheme}://${http_host}/new" permanent;`)
	hasNot(t, r, `set $hp_r2 0;`)
	r = conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^old$ /new [R=301,L]`)
	hasNot(t, r, `hp_sub`)
}

// DirectorySlash Off: a directory without "/" gives 403 as in Apache, not the nginx 301.
func TestDirectorySlashOff(t *testing.T) {
	r := conv(t, Options{}, "/", "DirectorySlash Off\n")
	has(t, r, `set $hp_ds1 1;`, `if ($uri ~ "/$") { set $hp_ds1 0; }`, `if (!-d $request_filename) { set $hp_ds1 0; }`,
		`if ($hp_ds1 = 1) { return 403; }`)
	if len(r.Notes) != 0 {
		t.Errorf("unexpected notes: %v", r.Notes)
	}
}

// SetEnvIf + Header … env=: the header only for matching URLs.
func TestHeaderEnv(t *testing.T) {
	r := conv(t, Options{}, "/", `SetEnvIf Request_URI "(?i)^/(?:api|login)(?:/|$)" noidx
SetEnvIfNoCase User-Agent "bot" isbot
Header always set X-Robots-Tag "noindex, follow" env=noidx`)
	has(t, r, `set $hp_env_noidx "";`, `if ($uri ~ "(?i)^/(?:api|login)(?:/|$)") { set $hp_env_noidx 1; }`,
		`if ($hp_env_noidx = 1) { set $hp_h`, `add_header X-Robots-Tag $hp_h`)
	hasNote(t, r, "SetEnvIf User-Agent bot isbot: converted only")
}

func TestSetsBeforeRewriteLast(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
SetEnvIf Request_URI "^/api" noidx
Header set X-Robots-Tag "noindex" env=noidx
<FilesMatch "\\.svg$">
Header set Cache-Control "max-age=1"
</FilesMatch>
RewriteRule ^api/?$ /api/index.php [L]`)
	pre := r.Text[:strings.Index(r.Text, `rewrite "`)]
	if !strings.Contains(pre, `{ set $hp_h2 "max-age=1"; }`) || !strings.Contains(pre, "if ($uri !~ \"^/api/?$\") { set $hp_lk 0; }") ||
		!strings.Contains(pre, "if ($hp_lk = 1) { set $hp_h2 $hp_h2_t1; }\n") ||
		!strings.Contains(pre, "set $hp_hu \"/api/index.php\";\n") ||
		!strings.Contains(pre, `if ($hp_hu ~ "^/(?:.*/)?(?=[^/]*$)[^/]*?(?:\\.svg$)") { set $hp_h2_t1 "max-age=1"; }`) {
		t.Fatalf("<FilesMatch> header before rewrite: the value by the original path, before rewrite last by the new address:\n%s", r.Text)
	}
	i := strings.Index(r.Text, `if ($uri ~ "^/api") { set $hp_env_noidx 1; }`)
	j := strings.Index(r.Text, `rewrite "^/api/?$" "/api/index.php" last;`)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("the header set must come before rewrite last:\n%s", r.Text)
	}
	// a target with backreferences is recomputed with the same regex
	r = conv(t, Options{}, "/", "RewriteEngine On\n<FilesMatch \"\\.svg$\">\nHeader set Cache-Control \"max-age=1\"\n</FilesMatch>\nRewriteRule ^(a|b)$ /$1.php [L]")
	has(t, r, "set $hp_hu \"\";\nif ($uri ~ \"^/(a|b)$\") { set $hp_hu \"/$1.php\"; }\n", `if ($hp_lk = 1) { set $hp_h1 $hp_h1_t1; }`)
	// a target with a condition variable (%1) is known only at the rule itself: the headers are computed again after the rewrite
	r = conv(t, Options{}, "/", "RewriteEngine On\n<FilesMatch \"\\.svg$\">\nHeader set Cache-Control \"max-age=1\"\n</FilesMatch>\nRewriteCond %{HTTP_HOST} ^(\\w+)\\.\nRewriteRule ^ /%1.php [L]")
	has(t, r, "rewrite \"^\" \"/${hp_r1_c1}.php\"; }\n# headers by the new address (Apache evaluates them again after the rewrite)\nset $hp_h1 \"\";\n"+
		`if ($uri ~ "^/(?:.*/)?(?=[^/]*$)[^/]*?(?:\\.svg$)") { set $hp_h1 "max-age=1"; }`+"\nif ($hp_rk = 1) { break; }")
	hasNot(t, r, "hp_hu", `if ($hp_lk = 1) { set $hp_h1`)
}

func TestDirectoryWithoutSlash(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^team/(.*[^/])$ https://e.com/team/$1/ [R=301,L]
RewriteRule ^a/(.*)$ b.php?x=$1 [L]
RewriteRule ^ index.php [L]`)
	has(t, r, `if ($request_uri ~ "^[/\\\\]*([^?]*)(\\?.*)?$") { set $hp_dsu "/$1/$2"; }`, `if (!-d $request_filename) { set $hp_dsl 0; }`,
		"set $hp_lk 1;\nif ($uri !~ \"^/a/(.*)$\") { set $hp_lk 0; }\nset $hp_dsk \"${hp_lk}${hp_dsl}\";\nif ($hp_dsk = 11) { return 301 \"$hp_dsu\"; }\nrewrite \"^/a/(.*)$\"",
		"if ($hp_dsk = 11) { return 301 \"$hp_dsu\"; }\nrewrite \"^/\" \"/index.php\" last;\nif ($hp_dsl = 1) { return 301 \"$hp_dsu\"; }")
	if strings.Index(r.Text, `rewrite "^/team/`) > strings.Index(r.Text, `set $hp_lk`) {
		t.Fatalf("the redirect must also apply to a directory without “/”:\n%s", r.Text)
	}
	r = conv(t, Options{}, "/", `DirectorySlash Off
RewriteEngine On
RewriteRule ^ index.php [L]`)
	hasNot(t, r, "hp_dsu")
}

func TestRequestURIWithoutNE(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://example.com%{REQUEST_URI} [R=301,L]`)
	has(t, r, `return 301 "https://example.com${hp_ru}";`, `set $hp_ru "${request_uri}";`,
		`if ($uri ~ "^[A-Za-z0-9/._~!&'()*+,;=:@-]*\\z") { set $hp_ru "${uri}${is_args}${args}"; }`)
	hasNot(t, r, "hp_rune")
}

// DirectorySlash Off: a rewrite of a directory without "/" is served; 403 only after the rules and for "- [L]".
func TestDirectorySlashOffWithRules(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
DirectorySlash Off
RewriteRule ^raw - [L]
RewriteCond %{REQUEST_FILENAME}.html -f
RewriteRule ^ %{REQUEST_URI}.html [L]`)
	has(t, r, `set $hp_dsl 2;`, `if ($hp_dsk = 12) { return 403; }`, `if ($hp_dsl = 2) { return 403; }`)
	hasNot(t, r, "hp_dsu", "hp_ds1")
	if i, j := strings.Index(r.Text, `if ($hp_dsl = 2) { return 403; }`), strings.LastIndex(r.Text, `rewrite "`); i < j {
		t.Fatalf("403 must come after the rules:\n%s", r.Text)
	}
}

func TestConstantConditions(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{ENV:REDIRECT_STATUS} ^$
RewriteRule ^x$ /y [L]
RewriteCond %{ENV:REDIRECT_STATUS} 200
RewriteRule ^z$ - [L]`)
	has(t, r, `if ($hp_rs ~ "^$") { rewrite "^/x$" "/y" last; }`, `if ($hp_rs !~ "200") { set $hp_r2 0; }`,
		`set $hp_rs "";`, `if ($hp_seen = 1) { set $hp_rs $status; }`, `if ($hp_rs = 000) { set $hp_rs 200; }`,
		`if ($hp_sub = 1) { set $hp_rs ""; }`, `set $hp_seen 1;`, `set $hp_sub 0;`)
}

func TestComplexTestString(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{DOCUMENT_ROOT}/cache/%{REQUEST_URI}.html -f
RewriteRule ^(.*)$ /cache/$1.html [L]
RewriteCond %{HTTP_HOST}::%{REQUEST_URI} ^a\.ru::/x
RewriteRule ^ /y [L]`)
	has(t, r,
		`if (-f "${document_root}/cache/${uri}.html") { rewrite "^/(.*)$" "/cache/$1.html" last; }`,
		`set $hp_r2_t0 "${http_host}::${uri}";`,
		`if ($hp_r2_t0 ~ "^a\\.ru::/x") { rewrite "^/" "/y" last; }`)
}

func TestChainAndSkip(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^a - [C]
RewriteRule ^a(b) /x$1 [L]
RewriteRule ^s - [S=2]
RewriteRule ^s1 /one [L]
RewriteRule ^s2 /two [L]
RewriteRule ^s3 /three [L]`)
	has(t, r,
		`if ($hp_r1 != 1) { set $hp_r2 0; }`,
		`if ($hp_r3 = 1) { set $hp_r4 0; }`,
		`if ($hp_r3 = 1) { set $hp_r5 0; }`,
		`rewrite "^/s3" "/three" last;`)
	hasNot(t, r, `if ($hp_r3 = 1) { set $hp_r6 0; }`)
}

func TestNegatedPattern(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule !^(static|media)/ /index.php [L]`)
	has(t, r, `if ($uri !~ "^/(static|media)/") { rewrite "^" "/index.php" last; }`)
}

func TestNoCaseAndAlternation(t *testing.T) {
	r := conv(t, Options{}, "/sub", `RewriteEngine On
RewriteRule ^a|^b$ /x [NC,L]`)
	has(t, r, `"^/sub/.*?(?i:(?:(?<=^/sub/)a|(?<=^/sub/)b$))"`)
}

func TestDollarZero(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^old/(.+)$ /new/$0/$1 [L]`)
	has(t, r, `rewrite "^/(old/(.+)$)" "/new/$1/$2" last;`)
}

func TestSubdirReplacesParent(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^(.*)$ /index.php [L]",
		"/api/", "RewriteEngine On\nRewriteRule ^(.*)$ api.php [L]")
	has(t, r,
		`if ($uri !~ "^/api(?:/|$)") { rewrite "^/(.*)$" "/index.php" last; }`,
		`rewrite "^/api/(.*)$" "/api/api.php" last;`)
}

func TestInherit(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^p$ /parent [L]",
		"/c/", "RewriteOptions Inherit\nRewriteRule ^k$ kid [L]")
	// The inherited rule runs in the /c/ context and after its own rules.
	i, j := strings.Index(r.Text, `"^/c/k$"`), strings.Index(r.Text, `"^/c/p$"`)
	if i < 0 || j < 0 || i > j {
		t.Errorf("Inherit order:\n%s", r.Text)
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^p$ /parent [L]",
		"/c/", "RewriteOptions InheritBefore\nRewriteRule ^k$ kid [L]")
	i, j = strings.Index(r.Text, `"^/c/k$"`), strings.Index(r.Text, `"^/c/p$"`)
	if i < 0 || j < 0 || i < j {
		t.Errorf("InheritBefore order:\n%s", r.Text)
	}
}

func TestEngineOff(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteRule ^a$ /b [L]")
	hasNot(t, r, "rewrite")
	hasNote(t, r, "RewriteEngine is off")
}

func TestUnsupported(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^p/(.*)$ http://back/$1 [P]
RewriteRule ^m/(.*)$ /${map:$1} [L]
RewriteRule ^n$ /x [N]`)
	hasNot(t, r, "rewrite")
	hasNote(t, r, "[P]")
	hasNote(t, r, "RewriteMap")
	hasNote(t, r, "[N]")
}

func TestRedirectDirectives(t *testing.T) {
	r := conv(t, Options{}, "/", `Redirect /old /new
Redirect permanent /dir/ https://ex.com/d/
Redirect 410 /gone
Redirect 303 /see /other
RedirectMatch 301 ^/img/(.*)\.gif$ /pics/$1.png
RedirectMatch ^/q$ /n?x=1`)
	has(t, r,
		`rewrite "^/old(/.*)?$" "${scheme}://${http_host}/new$1" redirect;`,
		`rewrite "^/dir/(.*)$" "https://ex.com/d/$1" permanent;`,
		`if ($uri ~ "^/gone(/.*)?$") { return 410; }`,
		`if ($uri ~ "^/see(/.*)?$") { return 303 "${scheme}://${http_host}/other$1${is_args}${args}"; }`,
		`rewrite "^/img/(.*)\\.gif$" "${scheme}://${http_host}/pics/$1.png" permanent;`,
		`rewrite "^/q$" "${scheme}://${http_host}/n?x=1?" redirect;`)
}

func TestRedirectBeatsInternalRewrite(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule . /index.php [L]
Redirect 301 /old /new`)
	has(t, r,
		`set $hp_alias 0;`,
		`if ($uri ~ "^/old(/.*)?$") { set $hp_alias 1; }`,
		`if ($uri ~ "^/index\\.php$") { set $hp_end1 1; }`,
		`if ($hp_alias = 1) { set $hp_r2 "${hp_r2}a"; }`,
		`if ($hp_r2 = 1a) { set $hp_end1 1; }`,
		`rewrite "^/old(/.*)?$" "${scheme}://${http_host}/new$1" permanent;`)
	hasNot(t, r, "break;")
}

func TestFallbackResource(t *testing.T) {
	r := conv(t, Options{FrontController: "/index.php"}, "/", "FallbackResource /index.php")
	if strings.TrimSpace(r.Text) != htDeny {
		t.Errorf("FallbackResource like the recipe one is not needed:\n%s", r.Text)
	}
	r = conv(t, Options{}, "/", "FallbackResource /index.php", "/admin/", "FallbackResource /admin/index.php", "/static/", "FallbackResource disabled")
	has(t, r,
		`if ($uri !~ "^/admin(?:/|$)") { set $hp_fb`,
		`rewrite ^ "/admin/index.php" last;`,
		`rewrite ^ "/index.php" last;`,
		`if (-e $request_filename) { set $hp_fb`, `"^(?:/admin|/static)(?:/|$)"`)
}

func TestAccess(t *testing.T) {
	r := conv(t, Options{}, "/", `<FilesMatch "\.(env|ini|log)$">
Require all denied
</FilesMatch>
<Files wp-config.php>
Order allow,deny
Deny from all
</Files>`, "/private/", "Require all denied", "/private/pub/", "Require all granted",
		"/adm/", "Require ip 10.0.0.0/8 192.168.1")
	has(t, r,
		`if ($uri ~ "^/(?:.*/)?(?=[^/]*$)[^/]*?(?:\\.(env|ini|log)$)") { return 403; }`,
		`if ($uri ~ "^/(?:.*/)?wp-config\\.php(?:/|$)") { return 403; }`,
		`if ($uri !~ "^/private(?:/|$)") { set $hp_a`,
		`if ($uri ~ "^/private/pub(?:/|$)") { set $hp_a`,
		`if ($remote_addr ~ "^(?:10\\.|192\\.168\\.1\\.)") { set $hp_a`)
	r = conv(t, Options{}, "/", "Require all denied")
	has(t, r, "deny all;")
}

// Matomo misc/.htaccess: <Files "*"> denied, then later <Files> sections grant static files and archive.php.
func TestFilesDenyLaterGrant(t *testing.T) {
	r := conv(t, Options{}, "/", `<Files "*">
Require all denied
</Files>
<Files ~ "\.(gif|js)$">
Require all granted
</Files>
<Files "archive.php">
Require all granted
</Files>`)
	has(t, r,
		`if ($uri !~ "^/(?:.*/)?[^/]*$") { set $hp_a1 0; }`,
		`if ($uri ~ "^/(?:.*/)?(?=[^/]*$)[^/]*?(?:\\.(gif|js)$)") { set $hp_a1 0; }`,
		`if ($uri ~ "^/(?:.*/)?archive\\.php$") { set $hp_a1 0; }`)
	// a grant before the denial is replaced by it
	r = conv(t, Options{}, "/", `<Files "a.php">
Require all granted
</Files>
<Files "*.php">
Require all denied
</Files>`)
	if strings.Contains(r.Text, "a\\.php") {
		t.Errorf("earlier grant must not be an exception:\n%s", r.Text)
	}
}

func TestHeaderEnvFromRewrite(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^(assets|bundles)/ - [ENV=STATIC_A:true]
Header set Cache-Control "max-age=31536000" env=STATIC_A
RewriteRule ^ index.php [L]`)
	has(t, r,
		`set $hp_eh1 "";`,
		`if ($hp_r1 = 1) { set $hp_eh1 "max-age=31536000"; }`,
		`default $hp_eh1;`, "add_header Cache-Control $hp_ho1 always;",
		// the internal redirect to index.php renames the variable to REDIRECT_STATIC_A: no header there
		`if ($hp_lk = 1) { set $hp_eh1 ""; }`+"\n"+`rewrite "^/" "/index.php" last;`)
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "env=STATIC_A") {
			t.Errorf("header must be translated: %s", n.Text)
		}
	}
}

// Header add … env= with the variable from a rule goes the same way as Header set: nginx adds the header in both
// cases. ToApache gives back Header add (nginx does not replace the application's header) and the round keeps it.
func TestHeaderAddEnvFromRewrite(t *testing.T) {
	src := "RewriteEngine On\nRewriteRule ^static/ - [E=ST:1]\nHeader add X-Static \"1\" env=ST\n"
	r := conv(t, Options{}, "/", src)
	has(t, r, `if ($hp_r1 = 1) { set $hp_eh1 "1"; }`, "add_header X-Static $hp_ho1 always;")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "env=ST") {
			t.Errorf("header must be translated: %s", n.Text)
		}
	}
	_, n3, n5, _ := roundTrip(t, "/", src)
	a2 := toA(t, r.Text, ApacheOptions{})
	has(t, a2, "RewriteRule ^static/ - [E=ST:1]", "Header add X-Static 1 env=ST")
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

func TestErrorDocsAndHeaders(t *testing.T) {
	src := `ErrorDocument 404 /404.html
ErrorDocument 500 "Ошибка \"сервера\""
ErrorDocument 410 https://ex.com/gone
Header always set X-Frame-Options "SAMEORIGIN"
Header unset X-Powered-By
Header append Vary Accept-Encoding
Header set X-Dyn "%{REMOTE_ADDR}e"`
	r := conv(t, Options{}, "/", src)
	has(t, r,
		"error_page 404 @hp_error404;", `location @hp_error404 { add_header Vary "Accept-Encoding" always; try_files "/404.html" =404; }`,
		`error_page 500 @hp_error500;`,
		`location @hp_error500 { default_type text/html; return 500 "Ошибка \"сервера\""; }`,
		`error_page 410 "https://ex.com/gone";`,
		`fastcgi_hide_header X-Frame-Options;`,
		`add_header X-Frame-Options "SAMEORIGIN" always;`,
		`fastcgi_hide_header X-Powered-By;`,
		`"~^:(?:2..|304)$" "Accept-Encoding";`)
	r = conv(t, Options{HeadersMore: true}, "/", src)
	has(t, r, `more_set_headers "X-Frame-Options: SAMEORIGIN";`, `more_clear_headers "X-Powered-By";`)
	r = conv(t, Options{}, "/sub/", "ErrorDocument 404 /x.html\nHeader set A b")
	hasNot(t, r, "error_page")
	has(t, r, `if ($uri ~ "^/sub(?:/|$)") { set $hp_h1 "b"; }`, `default $hp_h1;`, "add_header A $hp_ho1 always;")
}

// <FilesMatch> with Header set Cache-Control: the header goes through a variable, the mod_expires expiry is dropped for these files.
func TestFilesHeaderOverExpires(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresActive On
ExpiresByType image/png "access plus 1 year"
<FilesMatch "\.(png|css)$">
Header set Cache-Control "public, max-age=31536000, immutable"
</FilesMatch>`)
	has(t, r, `set $hp_h1 "";`, `if ($uri ~ "^/(?:.*/)?(?=[^/]*$)[^/]*?(?:\\.(png|css)$)") { set $hp_h1 "public, max-age=31536000, immutable"; }`,
		`default $hp_h1;`, "add_header Cache-Control $hp_ho1 always;", `set $hp_exp off; }`+"\nexpires $hp_exp;")
}

func TestOrphanAndPhpNotes(t *testing.T) {
	r := conv(t, Options{}, "/", "php_value upload_max_filesize 64M\nRewriteEngine On\nRewriteCond %{HTTPS} off")
	hasNote(t, r, "RewriteCond without a RewriteRule")
	if len(r.Notes) < 2 {
		t.Errorf("notes: %v", r.Notes)
	}
}

// In mod_rewrite directives `\` before a space doesn't split the word (bot lists: `\bBlack\ Hole\b`).
func TestRewriteEscapedSpace(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTP_USER_AGENT} \bBlack\ Hole\b [NC]
RewriteRule .* - [F,L]`)
	has(t, r, `~* "\\bBlack\\ Hole\\b"`)
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "cannot parse") {
			t.Errorf("note: %v", n)
		}
	}
}

// %N from an [OR] chain: in Apache these are the groups of the first matched condition (the rest are skipped), so the
// chain runs in reverse order and each condition saves its own groups.
func TestOrChainBackrefs(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{REQUEST_URI} ^(.*)?/(install\.php) [OR]
RewriteCond %{REQUEST_URI} ^(.*)?/(rebuild\.php)
RewriteCond %{REQUEST_URI} !core
RewriteRule ^ %1/core/%2 [L,QSA,R=301]`)
	has(t, r, `if ($uri ~ "^(.*)?/(rebuild\\.php)") { set $hp_r1_g0 1; set $hp_r1_c1 $1; set $hp_r1_c2 $2; }
if ($uri ~ "^(.*)?/(install\\.php)") { set $hp_r1_g0 1; set $hp_r1_c1 $1; set $hp_r1_c2 $2; }`)
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "[OR] conditions: Apache takes") {
			t.Errorf("note: %v", n)
		}
	}
}

// ExpiresActive Off inside <FilesMatch> disables the expiry only for these files (Drupal: \.php$), and after all directories.
func TestExpiresOffInFiles(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresActive On
ExpiresDefault "access plus 1 year"
<FilesMatch \.php$>
ExpiresActive Off
</FilesMatch>`)
	has(t, r, `set $hp_exp "31536000s";`, `(?:\\.php$)") { set $hp_exp off; }`+"\nexpires $hp_exp;")
}

// <IfVersion> is evaluated for Apache 2.4 (phpBB: denies in ">= 2.4", old syntax in "< 2.4").
func TestIfVersion(t *testing.T) {
	r := conv(t, Options{}, "/", `<IfVersion < 2.4>
<Files "composer.lock">
Order Allow,Deny
Deny from All
</Files>
</IfVersion>
<IfVersion >= 2.4>
<Files "composer.json">
Require all denied
</Files>
</IfVersion>`)
	has(t, r, `composer\\.json`)
	hasNot(t, r, `composer\\.lock`)
	for _, c := range []struct {
		args []string
		want bool
	}{{[]string{"2.4"}, false}, {[]string{"2.4.66"}, true}, {[]string{"!=", "2.2"}, true}, {[]string{"~", "^2\\.4"}, true},
		{[]string{"/^2\\.2/"}, false}, {[]string{">", "2.4.10"}, true}, {[]string{"<=", "2"}, false}} {
		if got, err := ifVersion(c.args); err != nil || got != c.want {
			t.Errorf("ifVersion(%v) = %v, %v", c.args, got, err)
		}
	}
}

// !-l (not a symlink) is true: Magento, Laravel and others write !-f !-d !-l before index.php.
func TestNotSymlink(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine on
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteCond %{REQUEST_FILENAME} !-l
RewriteRule .* index.php [L]`)
	has(t, r, `if (!-e "${request_filename}") { rewrite "^/" "/index.php" last; }`)
	hasNot(t, r, "-l")
}

// [E=NAME:value] and %{ENV:NAME} in another rule (h5bp: www → non-www with the same scheme).
func TestRewriteEnv(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{HTTPS} =on
RewriteRule ^ - [E=PROTO:https]
RewriteCond %{HTTPS} !=on
RewriteRule ^ - [E=PROTO:http]
RewriteCond %{HTTP_HOST} ^www\.(.+)$ [NC]
RewriteRule ^ %{ENV:PROTO}://%1%{REQUEST_URI} [R=301,L]
RewriteRule ^x - [E=UNUSED:1,E=!PROTO]`)
	has(t, r, `set $hp_e_PROTO "";`, `if ($hp_r1 = 1) { set $hp_e_PROTO "https"; }`,
		`if ($hp_r2 = 1) { set $hp_e_PROTO "http"; }`, `set $hp_t2 "${hp_e_PROTO}://${hp_r3_c1}${uri}";`,
		`if ($hp_t2 ~* "^[a-z][a-z0-9+.-]*://") { set $hp_p1 ""; }`, `if ($hp_r4 = 1) { set $hp_e_PROTO ""; }`)
	hasNote(t, r, "[E=UNUSED:1]")
	hasNot(t, r, "hp_e_UNUSED")
}

// <If>/<ElseIf>/<Else> with a single comparison: Require and Header (Nextcloud, TYPO3).
func TestIfBlocks(t *testing.T) {
	r := conv(t, Options{}, "/", `<If "%{REQUEST_URI} =~ m#/login$#">
    Header onsuccess unset Referrer-Policy
    Header always set Referrer-Policy "same-origin"
</If>
<Else>
    Header onsuccess unset Referrer-Policy
    Header always set Referrer-Policy "no-referrer"
</Else>
<If "%{REQUEST_URI} =~ m#(?i:/composer\.(?:json|lock))$#">
    Require all denied
</If>
<If "%{HTTP_HOST} == 'a.test'">
    Require ip 10.0.0.0/8
</If>
<ElseIf "-z %{HTTPS}">
    Header set X-A 1
</ElseIf>
<Else>
    Header set X-B 1
</Else>
<If "%{QUERY_STRING} =~ /x/">
    RewriteRule ^ - [F]
</If>`)
	// two Header set with the same name give one variable and one add_header (in Apache the last set replaces)
	has(t, r, `if ($uri ~ "/login$") { set $hp_h2 "same-origin"; }`, `if ($uri !~ "/login$") { set $hp_h2 "no-referrer"; }`,
		`if ($uri ~ "(?i:/composer\\.(?:json|lock))$") { return 403; }`,
		`if ($http_host !~ "^a\\.test$") { set $hp_a1 0; }`, `if ($remote_addr ~ "^(?:10\\.)") { set $hp_a1 0; }`)
	hasNot(t, r, "X-A", "X-B")
	hasNote(t, r, "the <ElseIf> block is not converted")
	hasNote(t, r, "the <Else> block is not converted")
	hasNote(t, r, "RewriteRule inside <If> is not converted")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "unset") {
			t.Errorf("unexpected note: %s", n.Text)
		}
	}
	c, err := parseIfExpr(`%{HTTP_HOST} != "x.y"`)
	if err != nil || c.Re != `^x\.y$` || !c.Neg {
		t.Errorf("parseIfExpr: %+v %v", c, err)
	}
	if c, err = parseIfExpr(`%{REQUEST_URI} !~ /A/i`); err != nil || !c.NC || !c.Neg || c.Re != "A" {
		t.Errorf("parseIfExpr: %+v %v", c, err)
	}
}

// mod_expires also sets expiry on 3xx redirects (response type text/html): $hp_exr is computed before the rewrite rules,
// and the expiry is turned off before an internal rewrite and FallbackResource.
func TestExpiresOnRedirect(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresActive On
ExpiresDefault A1209600
ExpiresByType text/html A0
ExpiresByType image/png A60
<FilesMatch \.php$>
ExpiresActive Off
</FilesMatch>
FallbackResource /index.php
RewriteEngine On
RewriteCond %{HTTP_HOST} ^www\.(.+)$ [NC]
RewriteRule ^ http://%1%{REQUEST_URI} [L,R=301]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule ^ index.php [L]`)
	has(t, r, "set $hp_exr off;\nset $hp_exr \"1209600s\";\nset $hp_exr \"0s\";\n",
		`[^/]*?(?:\\.php$)") { set $hp_exr off; }`+"\nset $hp_exp $hp_exr;",
		"if ($hp_lk = 1) { set $hp_exp $hp_xfp_t1; }\nif (!-f \"${request_filename}\") { rewrite \"^/\" \"/index.php\" last; }",
		"set $hp_exp off;\n# .htaccess:8\n")
	// expiry after "rewrite … last" to a constant target uses the new URL, computed in advance
	has(t, r, "set $hp_hu \"/index.php\";\nset $hp_xfp_t1 off;\nset $hp_xfp_t1 \"1209600s\";\n",
		`if ($hp_hu ~ "^/(?:.*/)?(?=[^/]*$)[^/]*?(?:\\.php$)") { set $hp_xfp_t1 off; }`)
	hasNot(t, r, `set $hp_exr "60s"`)
	// a PHP page at its direct URL is a text/html response, as in Apache
	has(t, r, `if ($uri ~* "\\.(?:html|htm|php)$") { set $hp_exp "0s"; }`)
	// without ExpiresDefault and text/html, redirects need no expiry
	r = conv(t, Options{}, "/", "ExpiresActive On\nExpiresByType image/png A60\nRedirect /a /b")
	hasNot(t, r, "hp_exr")
}

// `=""` in RewriteCond is a comparison with the empty string (Symfony public/.htaccess).
func TestCondEmptyString(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{ENV:REDIRECT_STATUS} =""
RewriteRule ^index\.php(?:/(.*)|$) /$1 [R=308,L]`)
	has(t, r, `if ($hp_rs !~ "^$") {`)
	hasNot(t, r, `\"\"`)
}

// ".." in the substitution: Apache normalizes the new URL (Magento static/.htaccess).
func TestDotSegments(t *testing.T) {
	r := conv(t, Options{}, "/static/", `RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule .* ../static.php?resource=$0 [L]`)
	has(t, r, `"/static.php?resource=$1?" last;`)
	for in, want := range map[string]string{
		"/a/../b.php": "/b.php", "/a/./b/": "/a/b/", "/a/../$1": "/$1", "/a/b$1/../c": "/a/b$1/../c", "/../x": "/x", "/a/b.php": "/a/b.php",
	} {
		if got := dotSegments(in); got != want {
			t.Errorf("dotSegments(%q) = %q, want %q", in, got, want)
		}
	}
}

// mod_expires merges from the root down to the directory (Magento): a root expiry without ExpiresActive applies in a subdirectory
// with ExpiresActive On; a subdirectory ExpiresDefault doesn't override the root ExpiresByType; ExpiresDefault in <FilesMatch>.
func TestExpiresMerge(t *testing.T) {
	r := conv(t, Options{}, "/", `ExpiresDefault "access plus 1 year"
ExpiresByType image/png "access plus 1 year"`, "/media/", `ExpiresActive On
ExpiresDefault "access plus 1 week"
<FilesMatch \.(txt|pdf)$>
ExpiresDefault "access plus 0 seconds"
</FilesMatch>`)
	has(t, r, "# .htaccess:2\n", `set $hp_exp "604800s";`, `set $hp_exp "0s";`, `set $hp_exp "31536000s";`)
	// the root itself is not active: expiry only in /media/
	hasNot(t, r, "\nset $hp_exp \"31536000s\";")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "has no effect") || strings.Contains(n.Text, "<Files> is not converted") {
			t.Errorf("unexpected note: %+v", n)
		}
	}
	// order: default expiry, then <FilesMatch>, then the png type
	i, j, k := strings.Index(r.Text, `"604800s"`), strings.Index(r.Text, `"0s"`), strings.Index(r.Text, `\\.(?:png)$`)
	if !(i >= 0 && i < j && j < k) {
		t.Errorf("order %d %d %d", i, j, k)
	}
}

// Apache sends Header always on 403 too (Require, .ht*): header variables come before the denies (Nextcloud).
func TestHeaderVarsBeforeDeny(t *testing.T) {
	r := conv(t, Options{}, "/", `<If "%{REQUEST_URI} =~ m#/login$#">
Header always set Referrer-Policy "same-origin"
</If>
<Else>
Header always set Referrer-Policy "no-referrer"
</Else>
RewriteEngine On
RewriteRule ^ index.php [L]`)
	i := strings.Index(r.Text, `set $hp_h1 "no-referrer"; }`)
	j := strings.Index(r.Text, `return 403;`)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("header variables must come before the .ht* denial:\n%s", r.Text)
	}
}

// The root rewrites everything into a subdirectory with its own rules (Drupal in web/, Laravel in public/): in Apache, after
// the rewrite the subdirectory's rules, denies and headers apply. A server-level rewrite … last in nginx would skip them.
func TestChainIntoSubdirRules(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^(.*)$ web/$1 [L]",
		"/web/", "RewriteEngine On\nHeader set X-Content-Type-Options nosniff\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]",
		"/web/private/", "Require all denied")
	has(t, r, `if ($uri !~ "^/web(?:/|$)") { rewrite "^/(.*)$" "/web/$1"; }`)
	hasNot(t, r, `"/web/$1" last`)
	i := strings.Index(r.Text, `rewrite "^/(.*)$" "/web/$1";`)
	tail := r.Text[i:]
	if !strings.Contains(tail, "# headers by the new address") || !strings.Contains(tail, `if ($uri ~ "^/web/private(?:/|$)") { return 403; }`) ||
		strings.Index(tail, "return 403") > strings.Index(tail, `"/web/index.php" last`) {
		t.Fatalf("after the rewrite into web/: headers and denials by the new address, then the web/ rules:\n%s", r.Text)
	}
	// [END] and a target outside the subdirectory with rules: as before, last
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^(.*)$ web/$1 [END]",
		"/web/", "RewriteEngine On\nRewriteRule ^ index.php [L]")
	has(t, r, `"/web/$1" last`)
	hasNot(t, r, "by the new address")
}

func TestPathInfoTargetNote(t *testing.T) {
	r := conv(t, Options{}, "/", "ErrorDocument 403 /index.php/error/403\nRewriteEngine On\nRewriteRule ^api/(.*)$ api.php/$1 [L]\nRewriteRule ^x$ index.php?p=a/b [L]")
	hasNote(t, r, "ErrorDocument 403: a “script.php/path” address")
	hasNote(t, r, "RewriteRule api.php/$1: a “script.php/path” address")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "index.php?p=a/b") {
			t.Errorf("PATH_INFO note for a request with a parameter: %s", n)
		}
	}
}

func TestDirSlashKeepsRuleQuery(t *testing.T) {
	// Apache: the rule has already replaced the query string, and mod_dir puts it into the Location of the "add /" 301
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^storage/(.*) index.php?route=error/not_found [L]\nRewriteRule ^a/(.*) index.php?x=1 [L,QSA]\nRewriteRule ^b/(.*) index.php [L,QSD]")
	has(t, r, `{ set $hp_dsx "/$1/?route=error/not_found"; }`)
	has(t, r, `{ set $hp_dsx "/$1/?x=1&$2"; }`)
	has(t, r, `{ set $hp_dsx "/$1/"; }`)
	has(t, r, `if ($hp_dsk = 11) { return 301 "$hp_dsx"; }`)
}

func TestExpiresAfterBreak(t *testing.T) {
	// PrestaShop: "- [L]" for existing files becomes break; Apache sets expiry on the served file, the post-rules computation
	// won't run, so the expiry for the original path is computed before the rules
	r := conv(t, Options{}, "/", "ExpiresActive On\nExpiresByType image/jpeg \"access plus 1 month\"\nRewriteEngine On\nRewriteCond %{REQUEST_FILENAME} -f\nRewriteRule ^.*$ - [L]\nRewriteRule ^ index.php [L]")
	has(t, r, `if ($uri ~* "\\.(?:jpg|jpeg|jpe)$") { set $hp_xfp "2592000s"; }`)
	has(t, r, `if ($hp_lk = 1) { set $hp_exp $hp_xfp; }`)
	if strings.Index(r.Text, `set $hp_xfp "2592000s"`) > strings.Index(r.Text, "break;") {
		t.Fatalf("the computation for break comes after break:\n%s", r.Text)
	}
}

func TestChainRedirectStatus(t *testing.T) {
	// Symfony in public/: after the root rewrite Apache runs the public/ rules with REDIRECT_STATUS=200, so the 308 from index.php
	// doesn't fire
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^(.*)$ public/$1 [QSA,L]",
		"/public/", "RewriteEngine On\nRewriteCond %{ENV:REDIRECT_STATUS} =\"\"\nRewriteRule ^index\\.php(?:/(.*)|$) /$1 [R=308,L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]")
	has(t, r, "set $hp_cw 0;", `{ set $hp_cw 1; rewrite "^/(.*)$" "/public/$1"; }`, "if ($hp_cw = 1) { set $hp_rs 200; }")
}

func TestChainDirSlashAndExpires(t *testing.T) {
	// Drupal in web/: a directory without "/" gets a 301 before the rewrite into web/ (with the root headers); the expiry for
	// redirects in the chain block is computed for the new URL instead of being turned off
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^(.*)$ web/$1 [L]",
		"/web/", "ExpiresActive On\nExpiresDefault \"access plus 1 year\"\nHeader always set X-Content-Type-Options nosniff\nRewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule ^ index.php [L]")
	i := strings.Index(r.Text, `{ rewrite "^/(.*)$" "/web/$1"; }`)
	j := strings.LastIndex(r.Text[:max(i, 0)], `if ($hp_dsk = 11) { return 301`)
	if i < 0 || j < 0 {
		t.Fatalf("no directory 301 before the rewrite into web/:\n%s", r.Text)
	}
	blk := r.Text[i:]
	if k := strings.Index(blk, "# access by the new address"); k < 0 || !strings.Contains(blk[:k], "set $hp_exp $hp_exr;") {
		t.Fatalf("redirect expiry not recomputed in the chain block:\n%s", r.Text)
	}
}

func TestNginxTarget(t *testing.T) {
	src := `Header always set X-Frame-Options "SAMEORIGIN"`
	r := conv(t, Options{NginxTarget: NginxHeadersMore}, "/", src)
	has(t, r, `more_set_headers "X-Frame-Options: SAMEORIGIN";`)
	r = conv(t, Options{HeadersMore: true}, "/", src)
	has(t, r, `more_set_headers "X-Frame-Options: SAMEORIGIN";`)
	for _, o := range []Options{{}, {NginxTarget: NginxMerge}, {HeadersMore: true, NginxTarget: NginxMerge}} {
		r = conv(t, o, "/", src)
		has(t, r, `add_header X-Frame-Options "SAMEORIGIN" always;`)
		hasNot(t, r, "more_set_headers")
		if len(r.Notes) != 0 {
			t.Errorf("%+v: unexpected notes %v", o, r.Notes)
		}
	}
	r = conv(t, Options{NginxTarget: NginxPlain}, "/", src+"\nHeader always set X-Content-Type-Options nosniff")
	has(t, r, `add_header X-Frame-Options "SAMEORIGIN" always;`)
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0].Text, "add_header_inherit merge") {
		t.Errorf("plain: want one note about add_header_inherit merge, got %v", r.Notes)
	}
	r = conv(t, Options{NginxTarget: "1.24"}, "/", src)
	if r.Text != "" || len(r.Notes) != 1 {
		t.Errorf("unknown value: %q %v", r.Text, r.Notes)
	}
}

func TestErrorPageContentType(t *testing.T) {
	// Apache's built-in 403 page is text/html: the header with a type condition is present on it for /x.sql too
	r := conv(t, Options{}, "/", `<FilesMatch "\.sql$">
Require all denied
</FilesMatch>
Header always set X-Frame-Options "DENY" "expr=%{CONTENT_TYPE} =~ m#text/html#i"`)
	has(t, r, `set $hp_h1_e "DENY";`, `{ set $hp_h1 $hp_h1_e; return 403; }`, `{ set $hp_h1 $hp_h1_e; return 403; }`)
	if strings.Index(r.Text, `set $hp_h1_e "DENY";`) > strings.Index(r.Text, "return 403") {
		t.Fatalf("the copy for the error page must come before return:\n%s", r.Text)
	}
	// without type conditions, nothing extra
	r = conv(t, Options{}, "/", "<FilesMatch \"\\.sql$\">\nRequire all denied\n</FilesMatch>\nHeader always set X-Frame-Options DENY")
	hasNot(t, r, "_e")
}

// Apache doesn't compress the ErrorDocument response: in nginx the error page has gzip off; Header set with the same name and
// different conditions gives one add_header on the error page too.
func TestErrorDocNoGzip(t *testing.T) {
	r := conv(t, Options{}, "/", "AddOutputFilterByType DEFLATE text/html\nErrorDocument 404 /404.html\nErrorDocument 500 \"oops\"")
	has(t, r, `location @hp_error404 { gzip off; try_files "/404.html" =404; }`,
		`location @hp_error500 { gzip off; default_type text/html; return 500 "oops"; }`)
	r = conv(t, Options{}, "/", "ErrorDocument 404 /404.html")
	hasNot(t, r, "gzip off")
	r = conv(t, Options{}, "/", `ErrorDocument 404 /404.html
Header set Cache-Control "no-cache" "expr=%{CONTENT_TYPE} =~ m#text/cache-manifest#i"
Header set Cache-Control "private" "expr=%{CONTENT_TYPE} =~ m#text/html#i"`)
	loc := regexp.MustCompile(`location @hp_error404 \{[^\n]*`).FindString(r.Text)
	if strings.Count(loc, "add_header Cache-Control") != 1 {
		t.Errorf("more than one Cache-Control on the error page: %s", loc)
	}
}

// TestH5bpTranslations: translations added for the h5bp set: types, charsets, compression, Content-Encoding.
func TestH5bpTranslations(t *testing.T) {
	r := conv(t, Options{}, "/", `AddType application/manifest+json webmanifest
AddCharset utf-8 .css .js
AddDefaultCharset utf-8
AddOutputFilterByType DEFLATE text/css application/javascript
AddEncoding gzip svgz`)
	has(t, r, "include mime.types;\ntypes { application/manifest+json webmanifest; }",
		"charset utf-8;", "charset_types text/plain text/css application/javascript;",
		"gzip_types text/css application/javascript;", "gzip_min_length ",
		"map $uri $hp_ce1 {", `"gzip";`, "add_header Content-Encoding $hp_ce1")
	hasNote(t, r, "include mime.types")
	hasNote(t, r, "nginx always compresses text/html")
}

// TestAddTypeInNginxMime: AddType that nginx mime.types already has gives no types {} but a note, not silence.
func TestAddTypeInNginxMime(t *testing.T) {
	r := conv(t, Options{}, "/", "AddType application/wasm .wasm")
	if strings.Contains(r.Text, "types {") {
		t.Errorf("unexpected types {}: %s", r.Text)
	}
	hasNote(t, r, "AddType application/wasm .wasm: already in nginx mime.types")
}

// TestAddTypeParam: a MIME parameter (Magento pub/.htaccess) — a bare type in types {}, the charset as AddCharset.
func TestAddTypeParam(t *testing.T) {
	r := conv(t, Options{}, "/", "AddType 'text/html; charset=UTF-8' html\nAddType 'text/x-foo; q=1; charset=utf-8' foo")
	if strings.Contains(r.Text, "charset=") {
		t.Errorf("parameter in types {}: %s", r.Text)
	}
	has(t, r, "types { text/x-foo foo; }", "charset utf-8;")
	hasNote(t, r, "AddType text/html .html: already in nginx mime.types")
	hasNote(t, r, `the type parameter "q=1" is not converted`)
}

// TestSlashPatternNote: the leading "/" note only when every alternative starts with "/" (Drupal: "/\.|^\.(?!…)" works).
func TestRespCacheControl(t *testing.T) {
	src := "ExpiresActive On\nExpiresDefault \"access plus 1 hour\"\nExpiresByType text/css \"access plus 1 year\"\n" +
		"Header merge Cache-Control \"public, immutable\" \"expr=%{resp:Cache-Control} == 'max-age=31536000'\"\n"
	r := conv(t, Options{}, "/", src)
	for _, w := range []string{"map $status:$hp_exp $hp_h", `"~^(?:2..|304):31536000s$" "public, immutable";`, "add_header Cache-Control $hp_h"} {
		if !strings.Contains(r.Text, w) {
			t.Errorf("no %q:\n%s", w, r.Text)
		}
	}
	if strings.Contains(r.Text, "set $hp_h") {
		t.Errorf("a map variable cannot be set with set:\n%s", r.Text)
	}
	hasNote(t, r, "the cache lifetime from Expires is checked")
	// without mod_expires the condition stays untranslated
	r = conv(t, Options{}, "/", "Header merge Cache-Control \"public\" \"expr=%{resp:Cache-Control} == 'max-age=60'\"\n")
	hasNote(t, r, "not converted")
}

func TestSlashPatternNote(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule \"/\\.|^\\.(?!well-known/)\" - [F]")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "starts with “/”") {
			t.Errorf("false note: %s", n)
		}
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^/old|^/older /new [L]")
	hasNote(t, r, "the rule never fires in Apache")
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule /old$ /new [L]")
	hasNote(t, r, "only on a “/” inside the path")
}

// TestHeaderContinuation: line continuation with "\" and ";" in a header value.
func TestHeaderContinuation(t *testing.T) {
	r := conv(t, Options{}, "/", "Header set X-A \"a; b\" \\\n  \"expr=%{CONTENT_TYPE} =~ m#text/css#\"")
	has(t, r, `set $hp_h1 "a; b";`, `default $hp_h1;`, "add_header X-A $hp_ho1 always;")
	hasNote(t, r, "%{CONTENT_TYPE} condition")
}

// "Header always … expr=<nginx's add_header codes>" (ToApache's add_header without always) is the plain add_header.
func TestHeaderOkStatus(t *testing.T) {
	r := conv(t, Options{}, "/", `Header always add X-B 2 "expr=%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/"`)
	has(t, r, `add_header X-B "2";`)
	hasNot(t, r, "always")
	r = conv(t, Options{}, "/", `Header always set X-C 3 "expr=(%{REQUEST_URI} =~ m#^/a#) && %{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/"`)
	has(t, r, `if ($uri ~ "^/a") { set $hp_h1 "3"; }`, "add_header X-C $hp_h1;")
	hasNot(t, r, "always")
}

func TestDirectoryIndexSubdir(t *testing.T) {
	r := conv(t, Options{}, "/", "DirectoryIndex index.php", "/t/", "DirectoryIndex foo 0.html /alias/1.html",
		"/t/own/", "DirectoryIndex a.html", "/list/", "Options +Indexes\nDirectoryIndex x.html", "/off/", "DirectoryIndex disabled")
	has(t, r,
		`if ($uri !~ "^/t/(?:.*/)?$") { set $hp_ixd`,
		`if ($uri ~ "^/t/own(?:/|$)") { set $hp_ixd`,
		`if (!-d $request_filename) { set $hp_ixd`,
		`if (-f "$document_root/alias/1.html") { set $hp_ixf`,
		`if (-f "$document_root${hp_ix`, `}0.html") { set $hp_ixf`,
		`rewrite ^ $hp_ixf`,
		`if ($uri !~ "^/list/(?:.*/)?$") {`)
	// the earlier name is checked last, so it wins
	if strings.Index(r.Text, `/alias/1.html") {`) > strings.Index(r.Text, `}0.html") {`) {
		t.Errorf("check order:\n%s", r.Text)
	}
	if n := strings.Count(r.Text, "{ return 403; }"); n != 3 { // .ht*, /t/, /t/own/; not /list/ (autoindex)
		t.Errorf("return 403: %d, want 3:\n%s", n, r.Text)
	}
	hasNote(t, r, "DirectoryIndex index.php: directory index files")
	hasNote(t, r, "DirectoryIndex disabled in /off/")
}

func TestHeaderOrderCollapse(t *testing.T) {
	r := conv(t, Options{}, "/", "Header set X-A one", "/s/", `Header append X-B "v 1"
Header set X-B "v 2"
Header append X-B "v 3"
Header add X-B "v 4"
Header set X-C "c 1"
Header unset X-C
Header merge X-D d
Header unset X-D
Header add X-D d
Header merge X-D d
Header append X-E e1
Header add X-E e2`)
	has(t, r, `"v 2, v 3";`, `"v 4";`, "set $hp_h", "add_header X-D", `"e1";`, `"e2";`)
	hasNot(t, r, `"v 1"`, `"c 1"`, `"d, d"`)
	hasNote(t, r, "Header unset X-C")
	if hs, ok := collapseHeaders([]Header{{Action: "set", Name: "X", Value: "1"}, {Action: "set", Name: "X", Value: "2", Env: "E"}}); ok || len(hs) != 2 {
		t.Errorf("different conditions folded together: %v", hs)
	}
}

func TestSetEnvIfChainAndValue(t *testing.T) {
	r := conv(t, Options{}, "/", `BrowserMatchNoCase ^curl/ RELAY=1
SetEnvIf RELAY 1 ONE=yes
SetEnvIf Remote_Host example ONE=no
Header always set X-One %{ONE}e env=ONE
Header always set X-Two two env=RELAY`)
	has(t, r, `set $hp_env_relay "";`, `set $hp_envv_relay "";`, `if ($http_user_agent ~* "^curl/") { set $hp_env_relay 1; set $hp_envv_relay "1"; }`,
		`if ($hp_envv_relay ~ "1") { set $hp_env_one 1; set $hp_envv_one "yes"; }`, `"${hp_envv_one}"`)
	// The relay's lines come before the chained variable's.
	if i, j := idx(r.Text, "set $hp_env_relay 1"), idx(r.Text, "set $hp_env_one 1"); i > j {
		t.Errorf("chain out of order:\n%s", r.Text)
	}
	hasNote(t, r, "Remote_Host example is not converted")
	hasNot(t, r, "the variable is not set via SetEnvIf")
}

// The output must not depend on map iteration order: the initial values of captured groups go by group number.
func TestCaptureResetOrderStable(t *testing.T) {
	src := "RewriteEngine On\n" +
		"RewriteCond $0#%{REQUEST_URI} ([^#]*)#(.*)\\1$\n" +
		"RewriteRule ^.*$ - [E=CWD:%2]\n" +
		"RewriteCond %{REQUEST_FILENAME} !-f\n" +
		"RewriteCond %{QUERY_STRING} !^nocache\n" +
		"RewriteRule ^(.+)\\.(\\d+)\\.(js|css)$ %{ENV:CWD}$1.$3 [L]\n"
	first := conv(t, Options{}, "/", src).Text
	if i, j := strings.Index(first, `_1 "";`), strings.Index(first, `_3 "";`); i < 0 || j < 0 || i > j {
		t.Fatalf("group reset not in number order:\n%s", first)
	}
	for k := 0; k < 30; k++ {
		if got := conv(t, Options{}, "/", src).Text; got != first {
			t.Fatalf("output changes from run to run:\n%s\n---\n%s", first, got)
		}
	}
}

func TestDirSlashOffCheckOnlyWhenOff(t *testing.T) {
	for _, off := range []bool{false, true} {
		src := "RewriteEngine On\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . index.php [L]\n"
		if off {
			src = "DirectorySlash Off\n" + src
		}
		ds, err := ParseApache(src)
		if err != nil {
			t.Fatal(err)
		}
		r := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
		if got := strings.Contains(r.Text, "$hp_dsk = 12"); got != off {
			t.Errorf("DirectorySlash Off=%v: «$hp_dsk = 12» %v\n%s", off, got, r.Text)
		}
	}
}

// [T=type] on «pattern - [T=…]»: a location with its own type; back to Apache it becomes ForceType inside <If>.
func TestTypeFlagLocation(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule \.css\.gz$ - [T=text/css,E=no-gzip:1]
RewriteRule \.js\.gz$ - [T=text/javascript,NC]`)
	has(t, r,
		`location ~ "^/.*?\\.css\\.gz$" { types { } default_type text/css; }`,
		`location ~* "^/.*?\\.js\\.gz$" { types { } default_type text/javascript; }`)
	a := toA(t, r.Text, ApacheOptions{})
	has(t, a, "ForceType text/css")
	hasNot(t, a, "default_type")
	// with conditions the flag is not translated, the rule is
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{HTTP_HOST} =a\nRewriteRule \\.gz$ - [T=text/plain]")
	hasNot(t, r, "default_type")
	hasNote(t, r, "flag [T=text/plain] is not converted")
}

// <Files> deny in a subdirectory whose own name matches the glob: the directory without «/» is denied too (Apache
// checks <Files> against the last path segment before mod_dir answers 301).
func TestFilesDenyCoversDirName(t *testing.T) {
	r := conv(t, Options{}, "/backups/", "<Files \"*\">\nRequire all denied\n</Files>")
	has(t, r, `if ($uri ~ "(?:^/backups/(?:.*/)?[^/]*$)|^/backups$") { return 403; }`)
}

// A rewrite without [L] into a subdirectory with its own rules: access of the subdirectory is rechecked for the new
// URL (Silverstripe).
func TestChainWithoutLast(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^(.*)$ public/$1",
		"/public/", "<Files ~ \"\\.ya?ml$\">\nRequire all denied\n</Files>\nRewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule .* index.php")
	has(t, r, `{ rewrite "^/(.*)$" "/public/$1"; }`+"\n# access by the new address\n")
}

// A type longer than nginx's fixed hash bucket is left out with a note: with it nginx refuses the whole configuration.
func TestLongTypesLeftOut(t *testing.T) {
	fits := "application/" + strings.Repeat("a", 34)
	long := "application/vnd.oasis.opendocument.presentation"
	r := conv(t, Options{}, "/", "AddOutputFilterByType DEFLATE text/css "+fits+" "+long)
	has(t, r, "gzip_types text/css "+fits+";")
	hasNote(t, r, "left out: "+long)
	r = conv(t, Options{}, "/", "AddOutputFilterByType DEFLATE "+long)
	has(t, r, "gzip on;")
	if strings.Contains(r.Text, "gzip_types") {
		t.Errorf("unexpected gzip_types: %s", r.Text)
	}
	doc := "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	r = conv(t, Options{}, "/", "AddType "+doc+" docx\nAddCharset utf-8 .css .docx")
	has(t, r, "charset_types text/css;")
	hasNote(t, r, "left out: "+doc)
}

// SetOutputFilter DEFLATE compresses every type: gzip_types *.
func TestSetOutputFilterDeflate(t *testing.T) {
	r := conv(t, Options{}, "/", "<IfModule mod_deflate.c>\nSetOutputFilter DEFLATE\n</IfModule>")
	has(t, r, "gzip on;", "gzip_vary on;", "gzip_types *;")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "always compresses text/html") || strings.Contains(n.Text, "enabled on the target server") {
			t.Errorf("unexpected note: %s", n.Text)
		}
	}
}

// The DirectoryIndex «rewrite … last» stops the expiry computation below it: the expiry of the index file is computed
// in advance (Zen Cart admin/: ExpiresDefault and DirectoryIndex index.php).
func TestIndexExpiry(t *testing.T) {
	r := conv(t, Options{}, "/admin/", "DirectoryIndex index.php\nExpiresActive On\nExpiresDefault A300\nExpiresByType text/css A3600")
	has(t, r, `if ($hp_ixf`, `set $hp_xfp_i`, `{ set $hp_exp $hp_xfp_i`)
	if !regexp.MustCompile(`if \(\$hp_ixr(\d+) = 1\) \{ set \$hp_exp \$hp_xfp_i(\d+); \}\nif \(\$hp_ixr\d+ = 1\) \{ rewrite \^ \$hp_ixf\d+ last; \}`).MatchString(r.Text) {
		t.Errorf("no index expiry before the index rewrite:\n%s", r.Text)
	}
}

// TestRewriteChainSameDir: after an internal rewrite with [L] Apache runs the directory rules again, and a later rule
// takes the new URL; a server-level «rewrite … last» would not rerun them, so the rewrite goes without last.
func TestRewriteChainSameDir(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^old/(.*)$ /new/$1 [L]\nRewriteRule ^new/(.*)$ /index.php?p=$1 [L]\n")
	has(t, r, `rewrite "^/old/(.*)$" "/new/$1";`, `rewrite "^/new/(.*)$" "/index.php?p=$1?" last;`)
	// the later rule with «not a file»: the rewritten file may not exist, so it may fire too
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^old/(.*)$ /new/$1 [L]\n"+
		"RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^new/(.*)$ /index.php?p=$1 [L]\n")
	has(t, r, `rewrite "^/old/(.*)$" "/new/$1";`)
	// WordPress: the second pass over /index.php stops at «^index\.php$ - [L]» — last stays
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\n"+
		"RewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n")
	has(t, r, `if (!-e "${request_filename}") { rewrite "^/.*?." "/index.php" last; }`)
}

// Header always … "expr=%{REQUEST_STATUS} == 404" → map on $status; Header merge before Header set in <If> → one
// variable; ExpiresActive Off in <If> → $hp_exp off; the error page evaluates <If> against its own address.
func TestStatusHeaders(t *testing.T) {
	r := conv(t, Options{}, "/", "ExpiresActive On\nExpiresDefault \"access plus 1 hour\"\nHeader merge Cache-Control public\n"+
		"Header always set X-Err nf \"expr=%{REQUEST_STATUS} == 404\"\n<If \"%{REQUEST_URI} =~ m#^/nocache/#\">\n"+
		"ExpiresActive Off\nHeader set Cache-Control no-store\n</If>\nErrorDocument 404 /404.html\n")
	has(t, r, "404 \"nf\";", "add_header X-Err $hp_h2 always;", `set $hp_h1 "public";`,
		`if ($uri ~ "^/nocache/") { set $hp_h1 "no-store"; }`, `if ($uri ~ "^/nocache/") { set $hp_exp off; }`,
		`location @hp_error404 { add_header Cache-Control "public" always; try_files "/404.html" =404; }`)
	hasNot(t, r, "ExpiresActive On inside", "for part of the site")
	// several codes in one expression
	r = conv(t, Options{}, "/", "Header always set X-Gone yes \"expr=%{REQUEST_STATUS} =~ /^(404|410)$/\"\n")
	has(t, r, "404 \"yes\";", "410 \"yes\";")
	// the error page inside the <If> region takes the set value
	r = conv(t, Options{}, "/", "Header merge Cache-Control public\n<If \"%{REQUEST_URI} =~ m#^/e/#\">\nHeader set Cache-Control no-store\n</If>\n"+
		"ErrorDocument 404 /e/404.html\n")
	has(t, r, `location @hp_error404 { add_header Cache-Control "no-store" always;`)
}

// add_header without always (ToApache: okStatusCond) is not repeated on the error page
func TestOkOnlyHeaderNotOnErrorPage(t *testing.T) {
	r := conv(t, Options{}, "/", "Header always set X-A b \"expr=%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/\"\nErrorDocument 404 /404.html\n")
	has(t, r, `add_header X-A "b";`)
	hasNot(t, r, "@hp_error404")
}

func TestHpLocOnly(t *testing.T) {
	for in, want := range map[string]string{
		"%{ENV:HP_SUBLOC} == 'loc1' || -z %{ENV:HP_SUBLOC} && (%{ENV:HP_LOC} == 'loc1' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc1')": "%{ENV:HP_LOC} == 'loc1'",
		"%{ENV:HP_LOC} == 'loc2' || %{ENV:REDIRECT_HP_LOC} == 'loc2' && %{ENV:HP_LOC} != 'loc1'":                                                 "%{ENV:HP_LOC} == 'loc2'",
		"%{REQUEST_URI} =~ m#^/a/#": "%{REQUEST_URI} =~ m#^/a/#",
	} {
		if got := hpLocOnly(in); got != want {
			t.Errorf("hpLocOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

// <S, >S, <=S, >=S compare strings byte by byte (strcmp): the regex gives the same answer on every string.
func TestLexRegex(t *testing.T) {
	for _, p := range []string{"<1", ">6", "<=0700", ">=0700", ">ab", "<ab"} {
		re, ok := lexRegex(p)
		if !ok {
			t.Fatalf("%s: not converted", p)
		}
		rx := regexp.MustCompile(re)
		for _, v := range []string{"", "0", "1", "10", "6", "60", "7", "0659", "0700", "07000", "0701", "a", "ab", "abc", "ac", "b", "Z"} {
			c := strings.Compare(v, strings.TrimLeft(p, "<>="))
			want := map[string]bool{"<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[strings.TrimRight(p, "0123456789ab")]
			if rx.MatchString(v) != want {
				t.Errorf("%s on %q: %v, want %v (%s)", p, v, !want, want, re)
			}
		}
	}
}

// Front controller with PATH_INFO (CodeIgniter): «!-f» and «!-d» become one «!-e», the rule one if without
// $hp_rN, and no directory-slash check (the rule never fires on a directory).
func TestFrontControllerShort(t *testing.T) {
	src := "Options +FollowSymLinks -MultiViews\nRewriteEngine On\nRewriteBase /\n" +
		"RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule ^(.*)$ index\\.php/$1 [L,QSA]\n"
	r := conv(t, Options{PHPPass: "unix:/run/php/site.sock"}, "/", src)
	has(t, r, `if (!-e "${request_filename}") { rewrite "^/(.*)$" "/index.php/$1" last; }`, "location ^~ /index.php/ {")
	hasNot(t, r, "hp_r1", "hp_lk", "hp_dsk")
	// «!-f» alone keeps its meaning: a directory still goes to the rule
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n")
	hasNot(t, r, "!-e")
	// [OR] between them is not merged
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f [OR]\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule ^ index.php [L]\n")
	hasNot(t, r, "!-e")
}

// The «directory without «/»: 301 with the target's query string» note: once per file, none for «not a directory» rules.
func TestDirSlashQueryNoteOnce(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^a$ /x.cgi?op=a&id=$0 [L]\nRewriteRule ^b(.*)$ /x.cgi?op=b&p=$1 [L]\n")
	if n := strings.Count(strings.Join(noteTexts(r), "\n"), "directory without a trailing “/”"); n != 1 {
		t.Errorf("notes: %d, want 1:\n%s", n, strings.Join(noteTexts(r), "\n"))
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule ^b(.*)$ /x.cgi?p=$1 [L]\n")
	if strings.Contains(strings.Join(noteTexts(r), "\n"), "directory without a trailing “/”") {
		t.Errorf("note for a rule that never fires on a directory")
	}
}

func noteTexts(r Result) []string {
	var s []string
	for _, n := range r.Notes {
		s = append(s, n.Text)
	}
	return s
}

// php_value under <IfModule mod_php7.c> (Wordfence's auto_prepend_file, say) is skipped as on PHP-FPM, but the
// note names the settings: they did apply if the old server ran PHP as an Apache module.
func TestPHPModuleBlockNote(t *testing.T) {
	r := conv(t, Options{}, "/", "<IfModule mod_php7.c>\nphp_value auto_prepend_file '/w/waf.php'\n</IfModule>\n"+
		"<IfModule lsapi_module>\nphp_flag display_errors Off\n</IfModule>\n<IfModule mod_php.c>\nHeader set X-A 1\n</IfModule>\n"+
		"<IfModule !mod_php7.c>\nphp_value memory_limit 1G\n</IfModule>\n")
	hasNote(t, r, "<IfModule mod_php7.c> skipped")
	hasNote(t, r, "php_value auto_prepend_file /w/waf.php")
	hasNote(t, r, "<IfModule lsapi_module> skipped")
	noNote(t, r, "<IfModule mod_php.c>")
	hasNote(t, r, "php_value memory_limit 1G — move it")
	hasNot(t, r, "X-A")
}

// Directives without a translation that have a usual nginx counterpart get it in the note, ready to paste.
func TestUntranslatedHints(t *testing.T) {
	r := conv(t, Options{}, "/", "SetEnv APP_ENV production\nSetEnv CI_ENVIRONMENT\nRequestHeader unset Proxy\n"+
		"RequestHeader set X-Forwarded-Proto \"https\"\nRequestHeader append X-A b\n"+
		"Header always edit Set-Cookie ^(.*)$ \"$1; HttpOnly; Secure\"\nCGIPassAuth On\n")
	hasNote(t, r, `fastcgi_param APP_ENV "production";`)
	hasNote(t, r, "CGIPassAuth is not needed")
	hasNote(t, r, `fastcgi_param CI_ENVIRONMENT "";`)
	hasNote(t, r, `fastcgi_param HTTP_PROXY "";`)
	hasNote(t, r, `fastcgi_param HTTP_X_FORWARDED_PROTO "https";`)
	hasNote(t, r, "directive RequestHeader is not converted")
	hasNote(t, r, "session.cookie_secure")
	if strings.Contains(r.Text, "fastcgi_param") {
		t.Errorf("fastcgi_param only in the notes:\n%s", r.Text)
	}
}

// SSLRequireSSL: 403 to plain HTTP before the rules, as «<If "%{HTTPS} != 'on'"> Require all denied»; Require all
// granted of <Files> or of a subdirectory does not lift it, and in <Files> it covers those files only. The round gives
// the same nginx.
func TestSSLRequireSSL(t *testing.T) {
	n1, n3, n5, _ := roundTrip(t, "/sec/", "SSLRequireSSL\n<Files open.txt>\nRequire all granted\n</Files>\n"+
		"RewriteEngine On\nRewriteRule ^a$ b.html [L]\n",
		"/pub/", "<Files x.txt>\nSSLRequireSSL\n</Files>\n")
	has(t, n1, `if ($https ~ "^on$") { set $hp_a`, `if ($uri !~ "^/sec(?:/|$)") { set $hp_a`,
		`if ($uri !~ "^/pub/(?:.*/)?x\\.txt$") { set $hp_a`)
	if strings.Count(n1.Text, "$https") != 2 {
		t.Errorf("one $https check for the directory and for <Files>:\n%s", n1.Text)
	}
	noNote(t, n1, "SSLRequireSSL")
	if i, j := strings.Index(n1.Text, "return 403"), strings.Index(n1.Text, "rewrite "); i < 0 || j < i {
		t.Errorf("the denial is not before the rules:\n%s", n1.Text)
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// ToApache's own service rules (subrequest location reset, HP_SUBLOC) are dropped on the way back without notes, and
// so is the %2F note (the source was nginx); a site's own IS_SUBREQ rule keeps its note.
func TestOwnApacheServiceQuiet(t *testing.T) {
	a := toA(t, "location ~ \\.txt$ { add_header X-T 1; }\nlocation /admin/ { add_header X-A 1; }\nlocation = /x { return 302 /y; }\n", ApacheOptions{})
	if !strings.Contains(a.Text, "%{IS_SUBREQ}") {
		t.Fatalf("no internal subrequest rules:\n%s", a.Text)
	}
	r := conv(t, Options{}, "/", a.Text)
	for _, w := range []string{"never match", "HP_LOC", "HP_PFX", "HP_SUBLOC", "AllowEncodedSlashes"} {
		if noteWith(r, w) != 0 {
			t.Errorf("note %q on internal lines: %+v", w, r.Notes)
		}
	}
	r = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{IS_SUBREQ} =true\nRewriteRule ^ - [E=SUB:1]\nRewriteRule ^a$ /b [L]\n")
	if noteWith(r, "never match") != 1 || noteWith(r, "AllowEncodedSlashes") != 1 {
		t.Errorf("the site rule on IS_SUBREQ must stay with a note: %+v", r.Notes)
	}
}
