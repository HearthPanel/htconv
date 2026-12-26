package webrules

import (
	"strings"
	"testing"
)

// frontRules is a front-controller .htaccess in the Symfony manner (BASE from %{REQUEST_URI}::$1, index.php
// redirect, static files, headers turned on by [E=]): the shape Contao ships
const frontRules = `RewriteEngine On
RewriteRule ^(assets|bundles)/ - [ENV=APP_ASSETS:true]
Header set Cache-Control "max-age=31536000" env=APP_ASSETS
RewriteCond %{QUERY_STRING} ^version=
RewriteRule ^files/ - [ENV=VERSIONED:true]
Header set Cache-Control "public, max-age=31536000" env=VERSIONED
RewriteCond %{REQUEST_URI}::$1 ^(/.+)/(.*)::\2$
RewriteRule ^(.*) - [E=BASE:%1]
RewriteCond %{ENV:REDIRECT_STATUS} ^$
RewriteRule ^index\.php(?:/(.*)|$) %{ENV:BASE}/$1 [R=301,L]
RewriteCond %{REQUEST_FILENAME} -f
RewriteRule ^ - [L]
RewriteRule ^ %{ENV:BASE}/index.php [L]
`

// The front controller in a subdirectory comes back as the same rules (headers by env=, the $1 test, the BASE
// targets) and the second round gives the same nginx: the rules no longer grow with every round
func TestFrontControllerRoundTrip(t *testing.T) {
	n1, n3, n5, late := roundTrip(t, "/", "", "/pub/", frontRules)
	a2 := toA(t, n1.Text, ApacheOptions{})
	// nginx adds the header (add_header), so it comes back as Header add; the next round keeps it
	has(t, a2, "Header add Cache-Control max-age=31536000 env=APP_ASSETS",
		`Header add Cache-Control "public, max-age=31536000" env=VERSIONED`,
		`RewriteCond %{REQUEST_URI}::$1 ^(/.+)/(.*)::\2$`,
		"RewriteRule ^pub/(.*) - [E=BASE:%1]",
		"RewriteRule ^pub/ %{ENV:BASE}/index.php [L,")
	for _, l := range strings.Split(a2.Text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") && strings.Contains(l, "hp_") {
			t.Errorf("own variable in a2: %s", l)
		}
	}
	if strings.Contains(a2.Text, "REDIRECT_APP_ASSETS") || strings.Contains(a2.Text, "REDIRECT_VERSIONED") {
		t.Errorf("header variables restored:\n%s", a2.Text)
	}
	for _, n := range late {
		if strings.Contains(n.Text, "hp_") {
			t.Errorf("second-round note about an own variable: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// An internal target in a subdirectory (relative, or led by a variable; a bare rule and ones with conditions and
// captures) goes back without the variables of the directory prefix and the rule chain
func TestRelativeTargetRoundTrip(t *testing.T) {
	n1, n3, n5, late := roundTrip(t, "/", "", "/b/", "RewriteEngine On\nRewriteRule ^ - [E=BASE:/c]\n"+
		"RewriteRule ^old$ new.php [L]\n"+
		"RewriteCond %{QUERY_STRING} ^p=(\\d+)\nRewriteCond %{HTTP_HOST} ^www\\.\nRewriteRule ^q/(.*)$ query.php?id=%1&n=$1 [L]\n"+
		"RewriteCond %{QUERY_STRING} ^v=\nRewriteRule ^v$ %{ENV:BASE}/v.php [L]\n")
	a2 := toA(t, n1.Text, ApacheOptions{})
	has(t, a2, "RewriteRule ^b/old$ /b/new.php [L", "RewriteRule ^b/q/(.*)$ /b/query.php?id=%1&n=$1 [L",
		"RewriteRule ^b/v$ %{ENV:BASE}/v.php [L")
	if !strings.Contains(notesText(a2), "/b/") {
		t.Errorf("no note about the /b/ prefix for a target from a variable: %v", a2.Notes)
	}
	if strings.Contains(a2.Text, "hp_p") || strings.Contains(a2.Text, "hp_t") {
		t.Errorf("prefix variable in a2:\n%s", a2.Text)
	}
	for _, n := range late {
		if strings.Contains(n.Text, "hp_") {
			t.Errorf("second-round note about an own variable: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// A redirect to %{ENV:BASE}/$1 at the root: the value leads, so it is not prefixed with the directory again («//b/…»),
// and the way back gives the original rules
func TestLeadingEnvRedirectRoot(t *testing.T) {
	src := "RewriteEngine On\nRewriteRule ^ - [E=BASE:/b]\n" +
		"RewriteRule ^a/(.*)$ %{ENV:BASE}/$1 [R=301,L]\nRewriteRule ^c/(.*)$ %{ENV:BASE}/x [R=301,L]\n"
	n1 := conv(t, Options{}, "/", src)
	hasNot(t, n1, `"/${hp_e_BASE}`)
	has(t, n1, `${hp_e_BASE}/$1" permanent;`)
	a2 := toA(t, n1.Text, ApacheOptions{})
	has(t, a2, "RewriteRule ^a/(.*)$ %{ENV:BASE}/$1 [R=301,L,NE]", "RewriteRule ^c/(.*)$ %{ENV:BASE}/x [R=301,L,NE]")
	if strings.Contains(a2.Text, "hp_") {
		t.Errorf("own variable in a2:\n%s", a2.Text)
	}
}

// A document root moved into a subdirectory by a no-flag rewrite (the rules of the subdirectory then test the
// new path): ToApache carries the current path in hp_uri, and ToNginx reads that carrier back as $uri, so the
// second round adds no variables
func TestMovedRootRoundTrip(t *testing.T) {
	n1, n3, n5, late := roundTrip(t, "/", "RewriteEngine On\nRewriteRule ^(.*)$ public/$1\n",
		"/public/", "<Files ~ \"\\.ya?ml$\">\nRequire all denied\n</Files>\nRewriteEngine On\n"+
			"RewriteRule ^vendor(/|$) - [F,L,NC]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule .* index.php\n")
	a2 := toA(t, n1.Text, ApacheOptions{})
	has(t, a2, "E=hp_uri:")
	hasNot(t, n3, "hp_e_hp_uri")
	for _, n := range late {
		if strings.Contains(n.Text, "hp_uri") {
			t.Errorf("second-round note about hp_uri: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// nginx "return 204" (a CORS preflight answer) is RewriteRule [R=204]: Apache answers 204 without a body too
// (checked on the VM); other 2xx codes get Apache's own HTML page, so they come with a note in both directions.
func TestReturnSuccessStatus(t *testing.T) {
	r := toA(t, "if ($request_method = OPTIONS) { return 204; }\nlocation = /b { return 200; }\nlocation = /c { return 299; }\n"+
		"location = /d { return 200 \"ok\"; }", ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_METHOD} =OPTIONS\nRewriteRule ^ - [R=204]")
	has(t, r, "[R=200]")
	hasNot(t, r, "R=299")
	hasNote(t, r, "return 200: Apache answers [R=200] with its own HTML page")
	hasNote(t, r, "return 299 without a text is not converted")
	hasNote(t, r, "return 200 with a response text is not converted")
	noNote(t, r, "return 204")

	n := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule ^a$ - [R=204,L]\nRewriteRule ^b$ - [R=202,L]\n")
	has(t, n, "return 204;", "return 202;")
	hasNote(t, n, "[R=202]: Apache answers with its own HTML page")
	noNote(t, n, "[R=204]")
}

// fastcgi_param with a constant value: the note has the .htaccess line (SetEnv, RequestHeader for HTTP_*).
func TestFastcgiParamHint(t *testing.T) {
	r := toA(t, "fastcgi_param APP_ENV production;\nfastcgi_param HTTP_PROXY \"\";\nfastcgi_param HTTP_X_A \"b c\";\n"+
		"fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\nfastcgi_param HTTPS on;", ApacheOptions{})
	hasNote(t, r, "SetEnv APP_ENV production")
	hasNote(t, r, "RequestHeader unset Proxy")
	hasNote(t, r, `RequestHeader set X-A "b c"`)
	noNote(t, r, "SetEnv SCRIPT_FILENAME")
	noNote(t, r, "SetEnv HTTPS")
	hasNot(t, r, "SetEnv")
}

// $hp_pcN / $hp_prN are %N / $N only inside ToNginx's hp_and rule; outside it a variable of that name is an
// ordinary one and must not turn into a backreference (RewriteCond $1 =x never matches the rule's «^»)
func TestOwnGroupNamesOutsideAnd(t *testing.T) {
	a := toA(t, "set $hp_pr1 \"x\";\nset $hp_pc2 \"y\";\nif ($hp_pr1 = \"x\") { return 403; }\nif ($hp_pc2 = \"y\") { return 404; }\n", ApacheOptions{})
	has(t, a, "RewriteCond %{ENV:hp_pr1} =x", "RewriteCond %{ENV:hp_pc2} =y")
	if strings.Contains(a.Text, "RewriteCond $1") || strings.Contains(a.Text, "RewriteCond %2") {
		t.Errorf("the variable became a backreference:\n%s", a.Text)
	}
}

// A flagless server rewrite to a path with a comma cannot carry the new path in [E=hp_uri:…] (the comma splits the
// flags): the later $uri tests see the old path, and the note says so
func TestUriEnvCommaNote(t *testing.T) {
	a := toA(t, "rewrite ^/old/(.*)$ /new,a/$1;\nif ($uri ~ \"^/new\") { return 403; }\n", ApacheOptions{})
	hasNote(t, a, "rewrite to a path with a comma or a space")
	if strings.Contains(a.Text, "E=hp_uri:/new,") {
		t.Errorf("comma in [E=…]:\n%s", a.Text)
	}
}

// An [OR] chain without %N keeps the source order: n1 checks -f before -d, and the round no longer swaps them
// (WordPress Multisite: «-f [OR] -d» before the pass-through rule)
func TestOrChainOrderRoundTrip(t *testing.T) {
	src := "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} -f [OR]\nRewriteCond %{REQUEST_FILENAME} -d\n" +
		"RewriteRule ^ - [L]\nRewriteRule . index.php [L]\n"
	n1, n3, n5, _ := roundTrip(t, "/", src)
	f, d := strings.Index(n1.Text, "(-f "), strings.Index(n1.Text, "(-d ")
	if f < 0 || d < 0 || f > d {
		t.Errorf("in n1 -f is not before -d:\n%s", n1.Text)
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// An [OR] chain with %N stays reversed in nginx (the first match of Apache writes last), and the round keeps it
func TestOrChainPctOrderRoundTrip(t *testing.T) {
	src := "RewriteEngine On\nRewriteCond %{HTTP_HOST} ^a\\.(.+)$ [OR]\nRewriteCond %{HTTP_HOST} ^b\\.(.+)$\n" +
		"RewriteRule ^(.*)$ https://%1/$1 [R=301,L]\n"
	n1, n3, n5, _ := roundTrip(t, "/", src)
	a, b := strings.Index(n1.Text, `"^a\\.`), strings.Index(n1.Text, `"^b\\.`)
	if a < 0 || b < 0 || b > a {
		t.Errorf("in n1 the group with %%N is not in reverse order:\n%s", n1.Text)
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// Vary of a fired rule ($hp_mhN, mod_rewrite adds the header names its conditions read) folds back into the rule:
// the condition loses [NV] and keeps the source spelling, no $hp_mh variable is left in the .htaccess
func TestVaryFoldRoundTrip(t *testing.T) {
	src := "RewriteEngine On\nRewriteCond %{HTTP:Accept-encoding} gzip\nRewriteCond %{REQUEST_FILENAME}.gz -s\n" +
		"RewriteRule ^(.*)\\.css$ $1.css.gz [L]\n"
	n1, n3, n5, _ := roundTrip(t, "/", src)
	has(t, n1, "$hp_mh")
	a := toA(t, n1.Text, ApacheOptions{})
	has(t, a, "RewriteCond %{HTTP:Accept-encoding} gzip\n")
	hasNot(t, a, "[NV]", "hp_mh", "HP_MH")
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// Locations with only «types { } default_type» (Joomla's precompressed files): ToApache writes ForceType inside <If>
// and no location selection rules (nothing reads HP_LOC); ToNginx takes the <If> chain back as the same locations
func TestForceTypeIfRoundTrip(t *testing.T) {
	src := "RewriteEngine On\nRewriteRule \\.css\\.gz$ - [T=text/css]\nRewriteRule \\.js\\.gz$ - [T=text/javascript,NC]\n"
	n1, n3, n5, _ := roundTrip(t, "/", src)
	locs := []string{`location ~ "^/.*?\\.css\\.gz$" { types { } default_type text/css; }`,
		`location ~* "^/.*?\\.js\\.gz$" { types { } default_type text/javascript; }`}
	has(t, n1, locs...)
	a := toA(t, n1.Text, ApacheOptions{})
	has(t, a, "ForceType text/css", "ForceType text/javascript")
	hasNot(t, a, "HP_LOC", "HP_PFX", "HP_SUBLOC")
	has(t, n3, locs...)
	for _, n := range n3.Notes {
		if strings.Contains(n.Text, "ForceType") {
			t.Errorf("second-round note: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
	// a condition other than the address: a note, no location
	r := conv(t, Options{}, "/", "<If \"%{HTTP_HOST} == 'a.test'\">\nForceType text/plain\n</If>")
	hasNot(t, r, "default_type")
	hasNote(t, r, "ForceType inside <If>: a condition on %{HTTP_HOST} is not converted")
	// a subdirectory region and a remaining negation: lookaheads
	r = conv(t, Options{}, "/sub/", "<If \"%{REQUEST_URI} =~ m#\\.gz$# && %{REQUEST_URI} !~ m#\\.svgz#i\">\nForceType application/gzip\n</If>")
	has(t, r, `default_type application/gzip;`, `(?=.*?(?:\\.gz$))(?!.*?(?:(?i:\\.svgz)))`)
}

// A rewrite without [L] into the area of an <If> denial (ToApache's access gate, SilverStripe's «.ss» in public/):
// Apache evaluates <If> again after the internal redirect, ToNginx repeats the access block after the rewrite; a
// literal target outside the gate's regex needs no recheck
func TestIfGateChain(t *testing.T) {
	src := "RewriteEngine On\n<If \"%{REQUEST_URI} =~ m#^/pub/(?:.*/)?[^/]*\\.ss$#\">\n    Require all denied\n</If>\n" +
		"RewriteCond %{REQUEST_URI} !^/pub/\nRewriteRule ^(.*)$ pub/$1\nRewriteRule ^pub/x$ pub/index.php\n"
	r := conv(t, Options{}, "/", src)
	gate := `if ($uri ~ "^/pub/(?:.*/)?[^/]*\\.ss$") { return 403; }`
	if n := strings.Count(r.Text, gate); n != 2 {
		t.Errorf("<If> check %d times, want 2 (at the start and after the rewrite to /pub/):\n%s", n, r.Text)
	}
	i, j := strings.Index(r.Text, `"/pub/$1"`), strings.LastIndex(r.Text, gate)
	if i < 0 || j < i || !strings.Contains(r.Text[i:j], "# access by the new address") {
		t.Errorf("repeated check is not after the rewrite to /pub/:\n%s", r.Text)
	}
	// a target that cannot be in the gate: no recheck
	r = conv(t, Options{}, "/", strings.Replace(src, "RewriteRule ^(.*)$ pub/$1", "RewriteRule ^(.*)$ other/$1", 1))
	if n := strings.Count(r.Text, gate); n != 1 {
		t.Errorf("<If> check %d times, want 1:\n%s", n, r.Text)
	}
}

// [S=N] skips: ToNginx's skip flag (set $hp_rN 0; if … { set 1 } if … { set 0 } with no action) goes back as one
// rule that sets an environment variable, [E=hp_rN:1], with no [E=…:0] reset and no doubled guards; the round gives
// the same nginx, also when the flag of the second round has the name of the variable it sets ($hp_r1 → hp_r1)
func TestSkipFlagRoundTrip(t *testing.T) {
	src := "RewriteEngine On\nRewriteCond %{REQUEST_URI} ^/a/ [NC]\nRewriteRule . - [S=2]\n" +
		"RewriteCond %{REQUEST_URI} ^/b/\nRewriteRule . - [S=1]\nRewriteRule ^x$ - [F]\nRewriteRule ^y$ - [F]\n"
	n1, n3, n5, _ := roundTrip(t, "/", src)
	for i, txt := range []string{n1.Text, n3.Text} {
		a := toA(t, txt, ApacheOptions{}).Text
		if n := strings.Count(a, ":1]"); n != 2 || strings.Contains(a, ":0]") {
			t.Errorf("round %d: the skip flag is not a single [E=hp_rN:1] rule:\n%s", i+1, a)
		}
		if strings.Count(a, "%{ENV:hp_r1}") != 2 {
			t.Errorf("round %d: the flag check repeats:\n%s", i+1, a)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}
