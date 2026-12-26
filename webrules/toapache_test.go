// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func toA(t *testing.T, text string, o ApacheOptions) Result {
	t.Helper()
	ds, err := ParseNginx(text)
	if err != nil {
		t.Fatal(err)
	}
	return ToApache(ds, o)
}

func TestToApacheWordPress(t *testing.T) {
	r := toA(t, `location / { try_files $uri $uri/ /index.php?$args; }`, ApacheOptions{})
	has(t, r, "RewriteCond %{ENV:HP_LOC} =loc1", "RewriteCond %{REQUEST_FILENAME} -f", "RewriteRule ^ /index.php [L]")
}

// Rules without <IfModule mod_rewrite.c>: the wrapper would silently disable the denies; a leading comment explains why.
func TestToApacheNoIfModule(t *testing.T) {
	r := toA(t, `if ($http_user_agent ~ bad) { return 403; }`, ApacheOptions{})
	if !strings.HasPrefix(r.Text, noIfModule+"RewriteEngine On\n") || strings.Contains(r.Text, "\n<IfModule") {
		t.Fatalf("no explanation before RewriteEngine, or a wrapper is present:\n%s", r.Text)
	}
	if r := toA(t, `error_page 404 /404.html;`, ApacheOptions{}); strings.Contains(r.Text, "mod_rewrite") {
		t.Fatalf("explanation without rewrite rules:\n%s", r.Text)
	}
}

func TestToApacheRedirects(t *testing.T) {
	r := toA(t, `if ($host = www.example.com) { return 301 https://example.com$request_uri; }
if ($https = "") { return 301 https://$host$request_uri; }
rewrite ^/old/(.*)$ /new/$1 permanent;
rewrite ^/p/([0-9]+)$ /index.php?p=$1 last;
return 302 /x;`, ApacheOptions{})
	has(t, r, `RewriteCond %{HTTP_HOST} ^www\.example\.com\.?(?::\d+)?$ [NC]`, "RewriteRule ^ https://example.com%{ENV:hp_request_path} [R=301,L,NE]",
		`RewriteCond %{THE_REQUEST} ^\S+\s+(?:https?://[^/]+)?([^?\s]*) [NC]`, "RewriteRule ^ - [E=hp_request_path:%1]",
		"RewriteCond %{HTTPS} !=on", "RewriteRule ^old/(.*)$ /new/$1 [R=301,L,NE]", "[L,E=HP_SRV:1,QSA]",
		"RewriteCond %{ENV:REDIRECT_HP_SRV} !=1", "RewriteRule ^ /x [R=302,L,NE,QSD]")
	// "?" from a variable in the path part is refused by Apache 2.4.60+ (AH10508): only the path, the query passes on.
	hasNot(t, r, "hp_request_uri")
}

// $request_uri is the original target with the query string and unmerged slashes, not Apache's %{REQUEST_URI}.
func TestToApacheRequestURI(t *testing.T) {
	r := toA(t, `location / { try_files $uri $uri/ /index.php?page=$request_uri; }`, ApacheOptions{})
	has(t, r, "RewriteRule ^ /index.php?page=%{ENV:hp_request_uri} [L]", "[E=hp_request_uri:%1]")
}

// nginx takes the location modifier glued to the path.
func TestToApacheGluedLocationModifier(t *testing.T) {
	r := toA(t, `location ~^/(tmp|config)/ { return 403; }
location =/x { return 410; }
location ~*\.bak$ { deny all; }`, ApacheOptions{})
	has(t, r, "RewriteRule ^(tmp|config)/ - [E=HP_LOC:loc1]", "RewriteRule ^x$ - [E=HP_LOC:loc2]", `RewriteRule \.bak$ - [NC,E=HP_LOC:loc3]`)
}

func TestToApacheLocations(t *testing.T) {
	r := toA(t, `location = /x { return 410; }
location ^~ /static/ { add_header Cache-Control "max-age=3600"; }
location ~* \.(jpg|png)$ { expires 30d; }
location /admin/ { allow 10.0.0.0/8; deny all; }
location /api/ { limit_except GET POST { deny all; } }
location /int/ { internal; }
add_header X-Frame-Options SAMEORIGIN always;
error_page 404 /404.html;`, ApacheOptions{BuiltinRegex: []string{`\.php$`}})
	has(t, r, "E=HP_LOC:loc1", "E=HP_PFX:", "E=HP_LOC:builtin", "RewriteRule \\.(jpg|png)$ - [NC,E=HP_LOC:loc3]",
		`Header always set Cache-Control max-age=2592000 "expr=(%{ENV:HP_SUBLOC} == 'loc3' || -z %{ENV:HP_SUBLOC} && (%{ENV:HP_LOC} == 'loc3' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc3')) && %{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/"`,
		"RewriteCond %{REMOTE_ADDR} !", "RewriteCond %{REQUEST_METHOD} !^(?:GET|POST|HEAD)$",
		"RewriteCond %{ENV:REDIRECT_STATUS} ^$", "[R=404]", "ErrorDocument 404 /404.html",
		`Header always add X-Frame-Options SAMEORIGIN "expr=!(%{ENV:HP_SUBLOC} == 'loc2' || -z %{ENV:HP_SUBLOC} && (%{ENV:HP_LOC} == 'loc2' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc2'))"`,
		// without always: only nginx's codes, on the always table (Apache's onsuccess differs on its own redirects)
		`Header always add Cache-Control max-age=3600 "expr=(%{ENV:HP_SUBLOC} == 'loc2' || -z %{ENV:HP_SUBLOC} && (%{ENV:HP_LOC} == 'loc2' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc2')) && %{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/"`)
}

func TestToApacheModules(t *testing.T) {
	r := toA(t, `charset utf-8;
etag off;
autoindex on;
client_max_body_size 64m;
expires 7d;
auth_basic "Closed";
auth_basic_user_file /etc/nginx/htpasswd;
gzip on;
gzip_types text/css;
access_log off;
types { text/x-foo foo bar; }
location /c/ { charset koi8-r; }`, ApacheOptions{})
	has(t, r, "AddDefaultCharset utf-8", "FileETag None", "Options +Indexes", "LimitRequestBody 67108864",
		"ExpiresActive On", `ExpiresDefault "access plus 604800 seconds"`, "AuthType Basic", "AuthName Closed",
		"AuthUserFile /etc/nginx/htpasswd", "Require valid-user", "AddType text/x-foo .foo .bar")
	has(t, r, "<If \"%{REQUEST_URI} =~ m#^/c/#\">\n    # nginx:12\n    AddDefaultCharset koi8-r\n    Header edit Content-Type \"^(text/xml|text/vnd\\.wap\\.wml|application/javascript|application/rss\\+xml)$\" \"$1; charset=koi8-r\"\n</If>")
	has(t, r, "<IfModule mod_deflate.c>\n    AddOutputFilterByType DEFLATE text/html text/css\n</IfModule>")
	hasNot(t, r, "gzip", "access_log")
	hasNote(t, r, "AuthUserFile")
	hasNote(t, r, "charset in location /c/ → AddDefaultCharset in the root .htaccess inside <If>")
	for _, x := range r.Notes {
		if strings.Contains(x.Text, "compression") {
			t.Errorf("compression note although gzip is converted: %v", x)
		}
	}
	// gzip in a location is still a note; gzip_types * compresses every type
	r = toA(t, "gzip on;\ngzip_types *;\ngzip_comp_level 6;\nlocation /a/ { gzip off; }", ApacheOptions{})
	has(t, r, "    SetOutputFilter DEFLATE")
	hasNote(t, r, "response compression is set by the target server")
	hasNote(t, r, "gzip_comp_level: in mod_deflate this is set by the server")
}

func TestToApacheVariables(t *testing.T) {
	r := toA(t, `if ($arg_lang = "en") { return 302 /en$uri; }
if ($cookie_mobile) { rewrite ^ /m$uri; }
add_header X-Host $host;
add_header X-UA "$http_user_agent 50%";
rewrite ^/s$ /search.php$is_args$args break;`, ApacheOptions{})
	has(t, r, `RewriteCond %{QUERY_STRING} (?:^|&)lang=([^&]*) [NC]`, `RewriteRule ^ - [E=hp_arg_lang:%1]`,
		"RewriteCond %{ENV:hp_arg_lang} =en", `(?:^|;\s*)mobile=([^;]*)`, "RewriteCond %{ENV:hp_cookie_mobile} !^$",
		`RewriteRule ^ - [E=hp_v_host:%{HTTP_HOST}]`, `Header always add X-Host %{hp_v_host}e "expr=(%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/) && -n %{ENV:hp_v_host}"`, `"%{User-Agent}i 50%%"`)
	// Captures come before the rules.
	if strings.Index(r.Text, "hp_arg_lang:%1") > strings.Index(r.Text, "=en") {
		t.Errorf("capture after use:\n%s", r.Text)
	}
}

func TestToApacheReferers(t *testing.T) {
	r := toA(t, `location ~* \.(jpg|png)$ {
valid_referers none blocked server_names *.example.com example.org/pics/ ~\.google\.;
if ($invalid_referer) { return 403; }
}`, ApacheOptions{})
	has(t, r, "E=invalid_referer:1", "RewriteCond %{HTTP_REFERER} ^$", "RewriteCond %{HTTP_REFERER} !^https?:// [NC,NV]",
		`RewriteCond %{HTTP_REFERER}#%{HTTP_HOST} ^https?://([^/:#]+)(?:[/:][^#]*)?#\1(?::[0-9]+)?$ [NC,NV]`,
		`^https?://[^/:]*\.example\.com(?:[:/]|$)`, `^https?://example\.org/pics/`, `^https?://.*(?:\.google\.)`,
		"RewriteCond %{ENV:invalid_referer} !=0")
	hasNote(t, r, "server_names")
}

func TestToApacheNotes(t *testing.T) {
	r := toA(t, `root /var/www/x;
proxy_pass http://127.0.0.1:3000;
limit_req zone=one;
location /a/ { location /a/b/ { return 403; } }
return 200 "ok";`, ApacheOptions{})
	for _, s := range []string{"the document root", "proxying", "request rate limiting", "a nested location", "with a response text"} {
		hasNote(t, r, s)
	}
}

func TestNginxTimeSize(t *testing.T) {
	for s, want := range map[string]int64{"30d": 2592000, "1h30m": 5400, "10": 10, "-1": -1, "1y": 31536000, "2M": 5184000, "1500ms": 1} {
		if got, err := nginxTime(s); err != nil || got != want {
			t.Errorf("%s: %d %v", s, got, err)
		}
	}
	for _, s := range []string{"", "1x", "d"} {
		if _, err := nginxTime(s); err == nil {
			t.Errorf("%q: want an error", s)
		}
	}
	if n, _ := nginxSize("1g"); n != 1<<30 {
		t.Error("1g")
	}
	if _, err := nginxSize("x"); err == nil {
		t.Error("x")
	}
}

// Round trip: WordPress .htaccess rules → nginx → .htaccess give essentially the same result.
func TestRoundTripWordPress(t *testing.T) {
	n := conv(t, Options{}, "/", wordpress)
	r := toA(t, n.Text, ApacheOptions{})
	if len(r.Text) == 0 {
		t.Fatalf("empty; nginx:\n%s\nnotes: %v", n.Text, r.Notes)
	}
	has(t, r, "/index.php")
	for _, x := range r.Notes {
		t.Logf("note: %v", x)
	}
}

// location selection in <If> mirrors nginx: exact → longest prefix → "^~" or regexes in order.
func TestToApacheIfSelect(t *testing.T) {
	r := toA(t, `auth_basic "Site";
auth_basic_user_file /etc/pw;
location = /admin/ping { auth_basic off; }
location /admin/ { auth_basic "Admin"; auth_basic_user_file /etc/admin.pw; }
location /admin/open/ { auth_basic off; }
location ^~ /files/ { autoindex on; }
location ~ \.txt$ { charset utf-8; }
location /dl/ { client_max_body_size 1g; }`, ApacheOptions{BuiltinRegex: []string{`\.php$`}})
	has(t, r,
		`<If "%{REQUEST_URI} =~ m#^/admin/ping$#">`+"\n    # nginx:3\n    Require all granted",
		`<If "!(%{REQUEST_URI} =~ m#^/admin/ping$#) && %{REQUEST_URI} =~ m#^/admin/# && !(%{REQUEST_URI} =~ m#^/admin/open/# && %{REQUEST_URI} !~ m#\.(?:php\d?|phtml|phar)/#i) && !(%{REQUEST_URI} =~ m#\.txt$# && %{REQUEST_URI} !~ m#\.(?:php\d?|phtml|phar)/#i || %{REQUEST_URI} =~ m#\.php$#)">`,
		"    AuthName Admin\n    AuthUserFile /etc/admin.pw\n    Require valid-user",
		`<If "!(%{REQUEST_URI} =~ m#^/admin/ping$#) && !(%{REQUEST_URI} =~ m#^/files/#) && %{REQUEST_URI} =~ m#\.txt$# && %{REQUEST_URI} !~ m#\.(?:php\d?|phtml|phar)/#i">`,
		`<If "!(%{REQUEST_URI} =~ m#^/admin/ping$#) && %{REQUEST_URI} =~ m#^/files/#">`+"\n    # nginx:6\n    Options +Indexes",
		"LimitRequestBody 1073741824")
	hasNote(t, r, "auth_basic in location /admin/open/ → Require all granted")
	if r.Files != nil {
		t.Errorf("without Split there must be no subdirectory files: %v", r.Files)
	}
}

func TestToApacheSplit(t *testing.T) {
	src := `location ^~ /private/ { auth_basic "P"; auth_basic_user_file /etc/pw; autoindex on; }
location ^~ /a/ { charset utf-8; }
location ^~ /a/b/ { etag off; }
location /up/ { client_max_body_size 10m; }
location ~ \.php$ { }
location /x { autoindex on; }
rewrite ^/old$ /new last;`
	r := toA(t, src, ApacheOptions{Split: true})
	got := r.Files["private/.htaccess"]
	for _, want := range []string{"AuthType Basic", "AuthName P", "AuthUserFile /etc/pw", "Require valid-user", "Options +Indexes"} {
		if !strings.Contains(got, want) {
			t.Errorf("private/.htaccess without %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Rewrite") {
		t.Errorf("rewrite in a subdirectory: %s", got)
	}
	if _, ok := r.Files["a/b/.htaccess"]; !ok {
		t.Errorf("no a/b/.htaccess: %v", r.Files)
	}
	for _, f := range []string{"a/.htaccess", "up/.htaccess", "x/.htaccess"} {
		if _, ok := r.Files[f]; ok {
			t.Errorf("%s must not appear: it has a nested location, a regex capture or is not a directory", f)
		}
	}
	has(t, r, `<If "%{REQUEST_URI} =~ m#^/a/# && !(%{REQUEST_URI} =~ m#^/a/b/#)">`, "RewriteRule ^old$ /new")
	hasNote(t, r, "it contains a location /a/b/")
	hasNote(t, r, "regex location \\.php$ may capture")
	hasNote(t, r, "the location path is not a directory")
	hasNote(t, r, "→ Options +Indexes in private/.htaccess")
}

// try_files … @name runs the named location's rules when no file exists; error_page 404 = @name in a location
// is the same fallback.
func TestToApacheNamedFallback(t *testing.T) {
	r := toA(t, `location / { try_files $uri @rewrite; }
location @rewrite { rewrite ^/(.*)$ /index.php?q=$1; }`, ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_FILENAME} -f", "RewriteRule ^(.*)$ /index.php?q=$1")
	hasNot(t, r, "not converted")
	r = toA(t, `location / { index index.php; error_page 404 = @ee; }
location @ee { rewrite ^(.*) /index.php?$1 last; }`, ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_FILENAME} -d", "RewriteRule ^ /index.php?%1 [L,E=HP_SRV:1,QSA]")
	if !strings.Contains(notesText(r), "converted as try_files $uri $uri/ @ee") {
		t.Fatalf("no note about the error_page replacement:\n%s", notesText(r))
	}
}

// try_files without $uri/ sends a directory requested without the slash to the fallback; mod_dir must not answer 301.
func TestToApacheDirectorySlash(t *testing.T) {
	r := toA(t, `location / { try_files $uri /index.php?$args; }
location /docs/ { try_files $uri $uri/ =404; }`, ApacheOptions{})
	has(t, r, "DirectorySlash Off", "RewriteRule [^/]$ %{REQUEST_URI}/ [R=301,L]")
	if strings.Count(r.Text, "[R=301,L]") != 2 {
		t.Fatalf("want two 301 rules for a directory (try_files $uri/ and the common one):\n%s", r.Text)
	}
	r = toA(t, `location / { try_files $uri $uri/ /index.php?$args; }`, ApacheOptions{})
	hasNot(t, r, "DirectorySlash", "R=301")
}

// $is_args$args after a path: Apache passes the query on by itself, a "?" from a variable there is refused (AH10508).
func TestToApacheIsArgsPath(t *testing.T) {
	r := toA(t, `location / { try_files $uri $uri/ /index.php$is_args$args; }`, ApacheOptions{})
	has(t, r, "RewriteRule ^ /index.php [L]")
	hasNot(t, r, "hp_is_args")
}

// A DirectoryIndex subrequest inherits HP_LOC of "dir/": the location must be selected anew for index.php.
func TestToApacheSubrequestLocation(t *testing.T) {
	r := toA(t, `location ~ \..*/.*\.php$ { return 403; }
location ~* ^/.well-known/ { allow all; }`, ApacheOptions{})
	has(t, r, "RewriteCond %{IS_SUBREQ} =true", "RewriteRule ^ - [E=HP_LOC:,E=HP_PFX:]")
	hasNot(t, r, "HP_SUBLOC") // no Header reads it
	// location / { expires max; }: "/" is answered by index.php from the \.php$ location, without expires
	r = toA(t, "location / { expires max; }\nlocation ~ \\.php$ { fastcgi_pass unix:/s; }", ApacheOptions{})
	has(t, r, "RewriteRule ^ - [E=HP_SUBLOC:%{ENV:HP_LOC}]",
		`Header always set Cache-Control max-age=315360000 "expr=(%{ENV:HP_SUBLOC} == 'loc1' || -z %{ENV:HP_SUBLOC} && (`)
}

func TestToApacheTryFilesDropsArgs(t *testing.T) {
	// nginx: /index.php without "?" gets no query string; with ?$args it gets it as is
	r := toA(t, "location / { try_files $uri /index.php; }", ApacheOptions{})
	has(t, r, "RewriteRule ^ /index.php [L,QSD]")
	r = toA(t, "location / { try_files $uri /index.php?$args; }", ApacheOptions{})
	has(t, r, "RewriteRule ^ /index.php [L]")
	r = toA(t, "location / { try_files $uri /index.php?q=$uri; }", ApacheOptions{})
	hasNot(t, r, "QSD")
	// $request_uri brings the query with it (Nextcloud): Apache keeps the query, no QSD
	r = toA(t, "location / { try_files $uri /index.php$request_uri; }", ApacheOptions{})
	hasNot(t, r, "QSD")
}

func TestToApacheIndex(t *testing.T) {
	r := toA(t, "index index.html index.php;", ApacheOptions{})
	has(t, r, "DirectoryIndex index.html index.php")
	// index in location /: nginx answers 403 for a directory without doku.php, not with index.php
	r = toA(t, "location / { index doku.php; try_files $uri $uri/ /doku.php; }", ApacheOptions{})
	has(t, r, "DirectoryIndex doku.php")
	for _, n := range r.Notes {
		if strings.HasPrefix(n.Text, "index") && strings.Contains(n.Text, "not converted") {
			t.Errorf("note: %v", n)
		}
	}
	r = toA(t, "index $x.html;", ApacheOptions{})
	hasNote(t, r, "names with variables")
}

func TestToApacheBuiltinMissingScript(t *testing.T) {
	r := toA(t, "location / { try_files $uri /index.php?$query_string; }\nerror_page 404 /index.php;",
		ApacheOptions{BuiltinRegex: []string{`\.php$`}})
	has(t, r, "RewriteCond %{ENV:HP_LOC} =builtin\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ - [R=404]")
}

func TestToApacheTryFilesRelative(t *testing.T) {
	r := toA(t, "location / { try_files $uri $uri/ index.php; }", ApacheOptions{})
	has(t, r, "RewriteRule ^ - [R=404]")
	hasNote(t, r, "without a leading “/”")
}

func TestToApacheUnknownStatus(t *testing.T) {
	r := toA(t, "if ($request_method !~ ^(GET|POST)$) { return 444; }\nlocation /a { return 429; }\nlocation /b { return 499; }\nlocation /c { try_files $uri =520; }\nlocation /d { try_files $uri =204; }", ApacheOptions{})
	has(t, r, "[R=204]")
	has(t, r, "RewriteRule ^ - [F]")
	has(t, r, "[R=429]")
	has(t, r, "[R=400]")
	has(t, r, "[R=500]")
	hasNot(t, r, "R=444")
	hasNot(t, r, "R=499")
	hasNote(t, r, "Apache does not know code 499")
}

func TestToApacheCharsetTypes(t *testing.T) {
	r := toA(t, "charset utf-8;\ncharset_types text/css text/plain application/manifest+json;\nlocation /a/ { charset koi8-r; }\nlocation /b/ { charset utf-8; charset_types *; }", ApacheOptions{})
	has(t, r, `Header edit Content-Type "^(text/css|application/manifest\+json)$" "$1; charset=utf-8"`)
	has(t, r, `Header edit Content-Type "^(text/css|application/manifest\+json)$" "$1; charset=koi8-r"`)
	has(t, r, `Header edit Content-Type "^([^;\s]+)$" "$1; charset=utf-8"`)
	hasNot(t, r, "text/vnd")
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "charset_types") {
			t.Errorf("unexpected note %q", n.Text)
		}
	}
	r = toA(t, "charset utf-8; charset_types text/css;", ApacheOptions{})
	hasNote(t, r, "without text/plain")
}

func TestParseNginxBackslashes(t *testing.T) {
	ds, err := ParseNginx(`rewrite ^/(.*)/image/([^/\\\]+)$ /a;` + "\n" + `rewrite "^/x/([^/\\\]+)$" /b;` + "\n" + `rewrite ^/\d+\.php$ /c;`)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{`^/(.*)/image/([^/\\]+)$`, `^/x/([^/\\]+)$`, `^/\d+\.php$`} {
		if ds[i].Args[0] != want {
			t.Errorf("%d: %q, want %q", i, ds[i].Args[0], want)
		}
	}
}

func TestToApacheErrorPageEquals(t *testing.T) {
	r := toA(t, "error_page 404 403 = /errors/404.php;\nerror_page 500 =200 /e.html;", ApacheOptions{})
	has(t, r, "ErrorDocument 404 /errors/404.php", "ErrorDocument 403 /errors/404.php")
	hasNot(t, r, "ErrorDocument =", "ErrorDocument 500")
	hasNote(t, r, "the script itself sets the response code")
	hasNote(t, r, "error_page with a status override")
}

// A plain Header with a local ErrorDocument: ToNginx repeats it on the error page, the way back keeps it on that code,
// and the second trip to nginx gives the same plain add_header again.
func TestHeaderOnErrorPageRoundTrip(t *testing.T) {
	src := "Header set X-Frame-Options SAMEORIGIN\nErrorDocument 404 /nf.html\n"
	n := conv(t, Options{}, "/", src)
	a := toA(t, n.Text, ApacheOptions{})
	if !strings.Contains(a.Text, "Header set X-Frame-Options SAMEORIGIN\n") || strings.Contains(a.Text, "REQUEST_STATUS") {
		t.Fatalf("Header set did not come back as it was:\n%s", a.Text)
	}
	// the condition is dropped on the way back: a plain "add_header … always" again
	for _, src := range []string{
		`Header always add Set-Cookie %{c}e "expr=-n %{ENV:c}"`,
		`Header always add X-A %{c}e "expr=(%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/) && -n %{ENV:c}"`,
	} {
		ds, err := ParseApache(src)
		if err != nil {
			t.Fatal(err)
		}
		h, ok := parseHeader(ds[0])
		if !ok || len(h.If) != 0 || h.Always != !strings.Contains(src, "REQUEST_STATUS") || h.Value != "%{c}e" {
			t.Fatalf("%s → %+v, %v", src, h, ok)
		}
	}
}

// A set value with spaces goes into a quoted flags argument: unquoted, Apache answers 500 ("bad flag delimiters").
func TestSetValueWithSpaceQuoted(t *testing.T) {
	r := toA(t, `set $hp_c "";
if ($arg_x = 1) { set $hp_c "a=1; path=/"; }
add_header Set-Cookie $hp_c always;`, ApacheOptions{})
	if !strings.Contains(r.Text, `"[E=hp_c:a=1; path=/]"`) {
		t.Fatalf("flag with a value with a space, unquoted:\n%s", r.Text)
	}
	// the parser reads the quoted argument back as one flag
	ds, err := ParseApache(r.Text)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range ds {
		if d.Name == "RewriteRule" && len(d.Args) == 3 && d.Args[2] == "[E=hp_c:a=1; path=/]" {
			found = true
		}
	}
	if !found {
		t.Fatalf("parsing did not return the whole flag:\n%s", r.Text)
	}
}

// nginx drops a header whose value came out empty: Apache gets the same through "-n %{ENV:…}", and the second
// trip back to nginx loses the condition again.
func TestHeaderEmptyVarRoundTrip(t *testing.T) {
	src := "RewriteEngine On\nRewriteRule ^go$ - [CO=frontdoor:yes:.example.com:1440:/]\n"
	n := conv(t, Options{}, "/", src)
	if !strings.Contains(n.Text, "add_header Set-Cookie $") {
		t.Fatalf("no cookie header:\n%s", n.Text)
	}
	a := toA(t, n.Text, ApacheOptions{})
	if !regexp.MustCompile(`Header always add Set-Cookie %\{(\w+)\}e "expr=-n %\{ENV:(\w+)\}"`).MatchString(a.Text) {
		t.Fatalf("an empty cookie would go to Apache:\n%s", a.Text)
	}
	// the condition is dropped on the way back: a plain "add_header … always" again
	for _, src := range []string{
		`Header always add Set-Cookie %{c}e "expr=-n %{ENV:c}"`,
		`Header always add X-A %{c}e "expr=(%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/) && -n %{ENV:c}"`,
	} {
		ds, err := ParseApache(src)
		if err != nil {
			t.Fatal(err)
		}
		h, ok := parseHeader(ds[0])
		if !ok || len(h.If) != 0 || h.Always != !strings.Contains(src, "REQUEST_STATUS") || h.Value != "%{c}e" {
			t.Fatalf("%s → %+v, %v", src, h, ok)
		}
	}
}

func TestFlagValueCommaFromVariable(t *testing.T) {
	src := "set $v \"\";\nif ($http_x_a) { set $v \"a, b]\"; }\nset $w $v;\nadd_header X-W $w;\n"
	r := toA(t, src, ApacheOptions{File: "t.conf"})
	out := r.Text + fmt.Sprint(r.Notes)
	for _, want := range []string{
		"RewriteCond , ^(.)$\nRewriteRule ^ - [E=hp_comma:%1]",
		"\"[E=v:a%{ENV:hp_comma} b%{ENV:hp_rbracket}]\"",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "cannot be written") {
		t.Errorf("note left:\n%s", out)
	}
}

func TestHeaderExprStatusFirstRoundTrip(t *testing.T) {
	h, ok := parseHeader(Directive{Name: "Header", Args: []string{"always", "add", "Cache-Control", "no-cache, private", "expr=(" + okStatusCond + ") && (%{REQUEST_URI} =~ m#\\.html$#i)"}})
	if !ok || h.Always || len(h.If) != 1 || h.Value != "no-cache, private" {
		t.Fatalf("parseHeader: %+v %v", h, ok)
	}
}

func TestHeaderRewriteEnvValueRoundTrip(t *testing.T) {
	a := toA(t, "set $v \"\";\nif ($http_x_a) { set $v \"a, b\"; }\nset $w $v;\nadd_header X-W $w;\n", ApacheOptions{File: "t.conf"})
	ds, err := ParseApache(a.Text)
	if err != nil {
		t.Fatal(err)
	}
	r := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	for _, want := range []string{`set $hp_e_v "a, b";`, `set $hp_e_w "${hp_e_v}";`, `add_header X-W "${hp_e_w}";`} {
		if !strings.Contains(r.Text, want) {
			t.Errorf("no %q in\n%s", want, r.Text)
		}
	}
	if len(otherNotes(r)) > 0 {
		t.Errorf("notes: %v", r.Notes)
	}
}

func TestExpiresPlus(t *testing.T) {
	r := toA(t, "expires modified +1h;\nlocation /a/ { expires +30d; }\n", ApacheOptions{})
	if !strings.Contains(r.Text, `ExpiresDefault "modification plus 3600 seconds"`) || !strings.Contains(r.Text, "max-age=2592000") {
		t.Errorf("expires +:\n%s", r.Text)
	}
	if strings.Contains(fmt.Sprint(r.Notes), "cannot parse") {
		t.Errorf("notes: %v", r.Notes)
	}
}

// A header value chosen by several ifs (the last matching one wins in nginx), one of them behind a $hp_hgN guard
// (ToNginx output for "&&" with negations): Apache gets one Header per value with exclusive conditions.
func TestHeaderGuardExclusiveRoundTrip(t *testing.T) {
	src := `set $hp_h7 "";
if ($uri ~* "\.appcache$") { set $hp_h7 "no-cache"; }
if ($uri ~* "\.html$") { set $hp_h7 "no-cache, private"; }
set $hp_hg2 1;
if ($uri !~* "\.(?:json|xml)$") { set $hp_hg2 0; }
if ($uri ~* "\.rss$") { set $hp_hg2 0; }
if ($hp_hg2 = 1) { set $hp_h7 "no-cache"; }
set $hp_h8 "";
set $hp_hg3 1;
if ($hp_env_is_cors != 1) { set $hp_hg3 0; }
if ($hp_hg3 = 1) { set $hp_h8 "*"; }
add_header Cache-Control $hp_h7;
add_header Access-Control-Allow-Origin $hp_h8;
`
	a := toA(t, src, ApacheOptions{File: "t.conf"})
	if strings.Contains(fmt.Sprint(a.Notes), "a conditional value is not converted") {
		t.Fatalf("notes: %v\n%s", a.Notes, a.Text)
	}
	for _, want := range []string{
		`Header always add Cache-Control "no-cache, private" "expr=(%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/) && (%{REQUEST_URI} =~ m#\.html$#i && %{REQUEST_URI} !~ m#\.(?:json|xml)$#i)"`,
		`%{ENV:hp_env_is_cors} == '1'`,
	} {
		if !strings.Contains(a.Text, want) {
			t.Errorf("no %q in\n%s", want, a.Text)
		}
	}
	if n := strings.Count(a.Text, "Header always add Cache-Control"); n < 3 {
		t.Errorf("%d Cache-Control lines:\n%s", n, a.Text)
	}
	ds, err := ParseApache(a.Text)
	if err != nil {
		t.Fatal(err)
	}
	r := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	if strings.Contains(fmt.Sprint(r.Notes), "Header") {
		t.Errorf("round 2 notes: %v", r.Notes)
	}
}

func TestParseHeaderExprNested(t *testing.T) {
	cs, ok := parseHeaderExpr(`(%{REQUEST_STATUS} =~ /^(20[0146]|404)$/) && (%{REQUEST_URI} =~ m#a&&b#i && %{REQUEST_URI} !~ m#\.(x|y)$#)`)
	if !ok || len(cs) != 3 || cs[1].Re != "a&&b" || !cs[2].Neg {
		t.Fatalf("%+v %v", cs, ok)
	}
}

func TestHeaderMaxAgeMapRoundTrip(t *testing.T) {
	src := "<IfModule mod_expires.c>\nExpiresActive on\nExpiresByType image/png \"access plus 1 year\"\n</IfModule>\n" +
		"Header merge Cache-Control \"public, immutable\" \"expr=%{resp:Cache-Control} == 'max-age=31536000'\"\n"
	n := conv(t, Options{}, "/", src)
	if !strings.Contains(n.Text, "map $status:$hp_exp") {
		t.Fatalf("no map:\n%s", n.Text)
	}
	a := toA(t, n.Text, ApacheOptions{File: "t.conf"})
	want := `Header merge Cache-Control "public, immutable" "expr=%{resp:Cache-Control} == 'max-age=31536000'"`
	if !strings.Contains(a.Text, want) || strings.Contains(fmt.Sprint(a.Notes), "map") {
		t.Fatalf("no %q:\n%s\n%v", want, a.Text, a.Notes)
	}
}

// "Header set Cache-Control" replaces the max-age of mod_expires: ToNginx turns the lifetime off by condition, and
// the way back is ExpiresActive Off in <If>.
func TestExpiresOffByConditionRoundTrip(t *testing.T) {
	src := `set $hp_exp off;
set $hp_exp "3600s";
if ($uri ~* "(?:\.html|/[^./]*)$") { set $hp_exp off; }
set $hp_ex2 1;
if ($uri !~* "\.(?:json|xml)$") { set $hp_ex2 0; }
if ($uri ~* "\.rss$") { set $hp_ex2 0; }
if ($hp_ex2 = 1) { set $hp_exp off; }
expires $hp_exp;
`
	a := toA(t, src, ApacheOptions{File: "t.conf"})
	for _, want := range []string{
		`ExpiresDefault "access plus 3600 seconds"`,
		"<If \"%{REQUEST_URI} =~ m#(?:\\.html|/[^./]*)$#i\">\n    ExpiresActive Off\n</If>",
		"<If \"%{REQUEST_URI} =~ m#\\.(?:json|xml)$#i && %{REQUEST_URI} !~ m#\\.rss$#i\">\n    ExpiresActive Off\n</If>",
	} {
		if !strings.Contains(a.Text, want) {
			t.Errorf("no %q in\n%s", want, a.Text)
		}
	}
	if len(a.Notes) > 0 {
		t.Errorf("notes: %v", a.Notes)
	}
}

// ToNginx's error page values ($hp_hN_e, copied before return 403 and in @hp_errorNNN) come back as a Header on
// those statuses; the main value is kept off them.
func TestHeaderErrorPageValuesRoundTrip(t *testing.T) {
	src := `set $hp_h1 "";
if ($uri ~* "(?:\.html|/[^./]*)$") { set $hp_h1 "DENY"; }
set $hp_h1_e "";
set $hp_h1_e "DENY";
set $hp_hg2_e 1;
set $hp_hg2_e 0;
if ($hp_hg2_e = 1) { set $hp_h1_e "SAMEORIGIN"; }
if ($uri ~ "\.bak$") { set $hp_h1 $hp_h1_e; return 403; }
error_page 404 @hp_error404;
location @hp_error404 { set $hp_h1 $hp_h1_e; try_files "/404.html" =404; }
add_header X-Frame-Options $hp_h1 always;
`
	a := toA(t, src, ApacheOptions{File: "t.conf"})
	for _, want := range []string{
		`Header always add X-Frame-Options DENY "expr=%{REQUEST_STATUS} !~ /^(403|404)$/ && %{REQUEST_URI} =~ m#(?:\.html|/[^./]*)$#i"`,
		`Header always add X-Frame-Options DENY "expr=%{REQUEST_STATUS} =~ /^(403|404)$/"`,
		"ErrorDocument 404 /404.html",
	} {
		if !strings.Contains(a.Text, want) {
			t.Fatalf("no %q:\n%s\n%v", want, a.Text, a.Notes)
		}
	}
	if strings.Contains(a.Text, "SAMEORIGIN") || strings.Contains(a.Text, "hp_h1_e") {
		t.Fatalf("dead guard or _e variable left:\n%s", a.Text)
	}
}

// mod_rewrite splits its arguments itself: no escaped quote inside quotes, «\ » for a space.
func TestRewriteArgQuotes(t *testing.T) {
	r := toA(t, `if ($args ~* "(<|\"|%22)") { return 403; }
if ($args ~* "(<|'|%27) x") { return 403; }
if ($args ~* "(\"|') x") { return 403; }`, ApacheOptions{})
	has(t, r, `RewriteCond %{QUERY_STRING} (<|"|%22) [NC]`, `RewriteCond %{QUERY_STRING} "(<|'|%27) x" [NC]`,
		`RewriteCond %{QUERY_STRING} ("|')\ x [NC]`)
	if strings.Contains(r.Text, `\"`) {
		t.Errorf("escaped quote in a mod_rewrite argument:\n%s", r.Text)
	}
	for _, c := range []struct{ in, out string }{{"", `""`}, {"a", "a"}, {`"a`, `'"a'`}, {`a b"`, `'a b"'`}, {`'a"`, `\'a"`}} {
		if got := rq(c.in); got != c.out {
			t.Errorf("rq(%q) = %q, want %q", c.in, got, c.out)
		}
	}
}

func TestEndFlagWithAlias(t *testing.T) {
	// "- [L]" without break (a Redirect follows the rules): the flag is set by the rule itself, not only by aliasMark
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule . /index.php [L]
Redirect 301 /old /new`)
	a := toA(t, r.Text, ApacheOptions{})
	has(t, a, "RewriteCond %{REQUEST_URI} ^/index\\.php$\nRewriteRule ^ - [E=hp_end1:1]",
		"RewriteCond %{ENV:hp_end1} !=1\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^.*?. /index.php [L,E=HP_SRV:1]")
	if len(a.Notes) > 0 {
		t.Errorf("notes: %v", a.Notes)
	}
}

// TestRewriteNoFlagServer: a server-level rewrite without a flag goes on to the next rules; in .htaccess its target is
// relative (the next rule sees it without the leading "/") and [DPI] keeps Apache from appending PATH_INFO.
func TestRewriteNoFlagServer(t *testing.T) {
	r := toA(t, `rewrite "^/old/(.*)$" "/new/$1";
rewrite "^/new/(.*)$" "/index.php?p=$1?" last;`, ApacheOptions{})
	has(t, r, "RewriteRule ^old/(.*)$ new/$1 [E=HP_SRV:1,DPI]", "RewriteRule ^new/(.*)$ /index.php?p=$1 [L,E=HP_SRV:1]")
}

// ToNginx's «map $status $hp_hN» (Header always … by status) and an error page header that no root add_header
// repeats come back as Header always with a status condition.
func TestStatusMapBack(t *testing.T) {
	src := `map $status $hp_h2 {
    default "";
    404 "nf";
    410 "nf";
}
error_page 404 @hp_error404;
location @hp_error404 { add_header Cache-Control "public" always; try_files "/404.html" =404; }
set $hp_h1 "public";
if ($uri ~ "^/nocache/") { set $hp_h1 "no-store"; }
add_header Cache-Control $hp_h1;
add_header X-Err $hp_h2 always;
`
	a := toA(t, src, ApacheOptions{File: "t.conf"})
	for _, want := range []string{
		`Header always add X-Err nf "expr=%{REQUEST_STATUS} =~ /^(404|410)$/"`,
		`Header always add Cache-Control public "expr=%{REQUEST_STATUS} == 404"`,
		"ErrorDocument 404 /404.html",
	} {
		if !strings.Contains(a.Text, want) {
			t.Fatalf("no %q:\n%s\n%v", want, a.Text, a.Notes)
		}
	}
	for _, n := range a.Notes {
		if strings.Contains(n.Text, "map") {
			t.Fatalf("map note: %v", a.Notes)
		}
	}
}

// A map with plain keys becomes rules right before its use: default, regexes from the last to the first, exact keys
// (case-insensitive, as nginx compares them) last, so that the same key wins as in nginx.
func TestToApacheMap(t *testing.T) {
	r := toA(t, `map $http_x_k $hp_v {
    default "none";
    "~^a" "first";
    "~^ab" "second";
    "AbC" "exact";
}
if ($uri = /m) { return 302 /out?v=$hp_v; }`, ApacheOptions{})
	has(t, r, "RewriteRule ^ - [E=hp_v:none]", "RewriteCond %{HTTP:X-K} =AbC [NC,NV]", "RewriteRule ^ /out?v=%{ENV:hp_v}")
	d, a, ab, ex := strings.Index(r.Text, "E=hp_v:none"), strings.Index(r.Text, "E=hp_v:first"),
		strings.Index(r.Text, "E=hp_v:second"), strings.Index(r.Text, "E=hp_v:exact")
	if strings.Contains(r.Text, "hp_comma") || strings.Contains(r.Text, "hp_rbracket") {
		t.Fatalf("extra rules for “,” and “]”:\n%s", r.Text)
	}
	if !(d < ab && ab < a && a < ex) || strings.Count(r.Text, "E=hp_v:none") != 1 {
		t.Fatalf("map rule order:\n%s", r.Text)
	}
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "map") || strings.Contains(n.Text, "hp_v") {
			t.Fatalf("note: %s", n.Text)
		}
	}
}

// ExpiresByType back from nginx comes with AddType of the nginx type: Apache's mime.types depends on the distro
// (.rss is application/x-rss+xml on Ubuntu), and then the lifetime would miss. The next round to nginx has no note.
func TestExpiresByTypeAddType(t *testing.T) {
	src := "ExpiresActive on\nExpiresByType application/rss+xml \"access plus 1 hour\"\n"
	n := conv(t, Options{}, "/", src)
	a := toA(t, n.Text, ApacheOptions{File: "t.conf"})
	if !strings.Contains(a.Text, "AddType application/rss+xml .rss\nExpiresByType application/rss+xml") {
		t.Fatalf("no AddType:\n%s", a.Text)
	}
	n2 := conv(t, Options{}, "/", a.Text)
	if strings.Contains(fmt.Sprint(n2.Notes), "already in nginx mime.types") {
		t.Fatalf("note on the generated AddType: %v", n2.Notes)
	}
	// an extension of the server's own types {} keeps its type from there
	a = toA(t, "types { application/xml rss; }\n"+n.Text, ApacheOptions{File: "t.conf"})
	if strings.Contains(a.Text, "AddType application/rss+xml") {
		t.Fatalf("AddType over own types:\n%s", a.Text)
	}
}

// A big map gets one note (each request checks every rule); a small one none (TestToApacheMap).
func TestToApacheBigMap(t *testing.T) {
	var b strings.Builder
	b.WriteString("map $uri $hp_v {\n default \"-\";\n")
	for i := range 250 {
		fmt.Fprintf(&b, " \"/k%d\" \"v%d\";\n", i, i)
	}
	b.WriteString("}\nif ($hp_v != \"-\") { return 302 /x/$hp_v; }\nif ($hp_v = a) { return 403; }\n")
	r := toA(t, b.String(), ApacheOptions{})
	n := 0
	for _, x := range r.Notes {
		if strings.Contains(x.Text, "250 keys") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("notes: %v", r.Notes)
	}
}

// Apache loses env variables on an internal redirect (only REDIRECT_… stays), and so does a header guarded by env=;
// the nginx output emulates this by resetting $hp_ehN before rewrite … last. The reverse .htaccess must not bring
// these variables back from REDIRECT_….
func TestToApacheEnvHeaderNotRestored(t *testing.T) {
	ds, err := ParseApache("RewriteEngine On\nRewriteRule ^(assets|bundles)/ - [ENV=ASSETS:true]\n" +
		"Header set Cache-Control \"max-age=31536000\" env=ASSETS\n" +
		"RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n")
	if err != nil {
		t.Fatal(err)
	}
	ng := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	if !strings.Contains(ng.Text, "if ($hp_lk = 1) {") {
		t.Fatalf("no reset before rewrite last:\n%s", ng.Text)
	}
	r := toA(t, ng.Text, ApacheOptions{})
	out := r.Text
	for _, f := range r.Files {
		out += f
	}
	if strings.Contains(out, "REDIRECT_hp_eh") || strings.Contains(out, "hp_eh") {
		t.Fatalf("hp_eh left in the output:\n%s", out)
	}
	// the header and its only reader fold back into the original line: ASSETS turns the header on,
	// the internal redirect renames it to REDIRECT_ASSETS as nginx's reset does — no restore
	if !strings.Contains(out, "Header add Cache-Control max-age=31536000 env=ASSETS") ||
		strings.Contains(out, "REDIRECT_ASSETS") {
		t.Fatalf("no «Header … env=ASSETS» back:\n%s", out)
	}
	// ASSETS is read by another rule: no fold, and ASSETS itself must still come back, as nginx keeps it
	ds, err = ParseApache("RewriteEngine On\nRewriteRule ^(assets|bundles)/ - [ENV=ASSETS:true]\n" +
		"Header set Cache-Control \"max-age=31536000\" env=ASSETS\n" +
		"RewriteCond %{ENV:ASSETS} =true\nRewriteRule ^assets/old$ /assets/new [R=302,L]\n" +
		"RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n")
	if err != nil {
		t.Fatal(err)
	}
	r = toA(t, ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{}).Text, ApacheOptions{})
	out = r.Text
	for _, f := range r.Files {
		out += f
	}
	if strings.Contains(out, "REDIRECT_hp_eh") {
		t.Fatalf("hp_eh restored from REDIRECT_:\n%s", out)
	}
	if !strings.Contains(out, "REDIRECT_ASSETS") {
		t.Fatalf("ASSETS itself must still come back, as nginx keeps it:\n%s", out)
	}
}

// A subdirectory expiry (Roundcube: ExpiresDefault in public_html/.htaccess) goes back as ExpiresDefault in <If>.
func TestToApacheSubdirExpires(t *testing.T) {
	r := toA(t, `set $hp_exp off;
if ($uri ~ "^/public_html(?:/|$)") { set $hp_exp "2592000s"; }
expires $hp_exp;
`, ApacheOptions{})
	has(t, r, `<If "%{REQUEST_URI} =~ m#^/public_html(?:/|$)#">`, "    ExpiresActive On",
		`    ExpiresDefault "access plus 2592000 seconds"`)
	for _, n := range r.Notes {
		if strings.Contains(n.Text, "cache expiry for subdirectories") {
			t.Fatalf("note: %v", n)
		}
	}
	// a lifetime by file mask after it: Apache would apply <If> last — a note
	r = toA(t, `set $hp_exp off;
if ($uri ~ "^/public_html(?:/|$)") { set $hp_exp "2592000s"; }
if ($uri ~* "\.(?:css)$") { set $hp_exp "3600s"; }
expires $hp_exp;
`, ApacheOptions{})
	found := false
	for _, n := range r.Notes {
		found = found || strings.Contains(n.Text, "cache expiry for subdirectories")
	}
	if !found {
		t.Fatalf("no note: %v", r.Notes)
	}
}

// TestRewriteNoFlagUriTests: after a server-level rewrite without a flag nginx tests the new $uri, while Apache keeps
// %{REQUEST_URI} as it came within the pass: later conditions read hp_uri (SilverStripe: denies of public/ after
// «rewrite ^/(.*)$ /public/$1»).
func TestRewriteNoFlagUriTests(t *testing.T) {
	r := toA(t, `if ($uri ~ "^/a\\.txt$") { return 403; }
if ($uri !~ "^/public(?:/|$)") { rewrite "^/(.*)$" "/public/$1"; }
if ($uri ~ "^/public/(?i:\\.env)") { return 403; }
`, ApacheOptions{})
	has(t, r, "RewriteCond %{REQUEST_URI} ^/a\\.txt$\nRewriteRule ^ - [F]",
		"RewriteRule ^ - [E=hp_uri:%{REQUEST_URI}]",
		"RewriteCond %{REQUEST_URI} !^/public(?:/|$)\nRewriteRule ^(.*)$ public/$1 [E=HP_SRV:1,DPI,E=hp_uri:/public/$1]",
		"RewriteCond %{ENV:hp_uri} ^/public/(?i:\\.env)\nRewriteRule ^ - [F]")
}

func TestPlural(t *testing.T) {
	for n, want := range map[int]string{1: "rule", 0: "rules", 2: "rules", 21: "rules", 201: "rules", 251: "rules"} {
		if got := plural(n, "rule", "rules"); got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
	}
}

// TestRedirectVarPrefixGroupRoundTrip: a redirect target with a variable prefix and a group that may not match
// (Symfony / Contao: %{ENV:BASE}/$1) comes back as one RewriteRule, without a note about $hp_sub.
func TestRedirectVarPrefixGroupRoundTrip(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteRule .* - [E=BASE:/x]\nRewriteCond %{ENV:REDIRECT_STATUS} =\"\"\nRewriteRule ^index\\.php(?:/(.*)|$) %{ENV:BASE}/$1 [R=301,L]")
	a := toA(t, r.Text, ApacheOptions{})
	if !strings.Contains(a.Text, `RewriteRule ^index\.php(?:/(.*)|$) %{ENV:BASE}/$1 [R=301,L,NE,NS]`) {
		t.Errorf("no rule:\n%s", a.Text)
	}
	for _, n := range a.Notes {
		if strings.Contains(n.Text, "hp_") {
			t.Errorf("note: %s", n.Text)
		}
	}
}

// A redirect from a subdirectory .htaccess: the base of a relative target is that directory, not "/".
func TestRedirectVarPrefixSubdirRoundTrip(t *testing.T) {
	r := conv(t, Options{}, "/sub/", "RewriteEngine On\nRewriteRule .* - [E=BASE:/x]\nRewriteCond %{ENV:REDIRECT_STATUS} =\"\"\nRewriteRule ^index\\.php(?:/(.*)|$) %{ENV:BASE}/$1 [R=301,L]")
	a := toA(t, r.Text, ApacheOptions{})
	if !strings.Contains(a.Text, `RewriteRule ^sub/index\.php(?:/(.*)|$) %{ENV:BASE}/$1 [R=301,L,NE,NS]`) {
		t.Errorf("no rule:\n%s", a.Text)
	}
	rel := false
	for _, n := range a.Notes {
		if strings.Contains(n.Text, "hp_") {
			t.Errorf("note: %s", n.Text)
		}
		rel = rel || strings.Contains(n.Text, "not /sub/")
	}
	if !rel {
		t.Errorf("no note about a relative target: %v", a.Notes)
	}
}

// Zen Cart admin/: ToNginx's DirectoryIndex emulation goes back as DirectoryIndex inside <If> (not literal rules with
// E=hp_ix…), and the next ToNginx keeps the index file's expiry
func TestDirectoryIndexRoundTrip(t *testing.T) {
	r := conv(t, Options{}, "/sub/", "DirectoryIndex index.php main.php\nExpiresActive On\nExpiresDefault A300")
	a := toA(t, r.Text, ApacheOptions{})
	want := "<If \"%{REQUEST_URI} =~ m#^/sub/(?:.*/)?$#\">\n    DirectoryIndex index.php main.php\n    Options -Indexes\n</If>"
	if !strings.Contains(a.Text, want) || strings.Contains(a.Text, "hp_ix") {
		t.Errorf("no DirectoryIndex in <If>:\n%s", a.Text)
	}
	for _, n := range a.Notes {
		t.Errorf("note: %s", n.Text)
	}
	n3 := conv(t, Options{}, "/", a.Text)
	for _, s := range []string{`if (-f "$document_root${hp_ix`, "set $hp_exp $hp_xfp_i", "rewrite ^ $hp_ixf"} {
		if !strings.Contains(n3.Text, s) {
			t.Errorf("no %q:\n%s", s, n3.Text)
		}
	}
	if strings.Contains(n3.Text, "hp_e_hp_ix") {
		t.Errorf("literal conversion of the emulation:\n%s", n3.Text)
	}
	for _, n := range n3.Notes {
		t.Errorf("note n3: %s", n.Text)
	}
	if a4 := toA(t, n3.Text, ApacheOptions{}); !strings.Contains(a4.Text, want) {
		t.Errorf("second round:\n%s", a4.Text)
	}
}

// roundTrip runs apache → nginx → apache → nginx → apache → nginx over one root .htaccess and returns the three nginx
// texts and the notes of the second round (a4, n5).
func roundTrip(t *testing.T, files ...string) (n1, n3, n5 Result, late []Note) {
	t.Helper()
	n1 = conv(t, Options{}, files...)
	a2 := toA(t, n1.Text, ApacheOptions{})
	n3 = conv(t, Options{}, "/", a2.Text)
	a4 := toA(t, n3.Text, ApacheOptions{})
	n5 = conv(t, Options{}, "/", a4.Text)
	return n1, n3, n5, append(append([]Note{}, a4.Notes...), n5.Notes...)
}

// Zen Cart, second round: ToNginx's own redirect expiry guards ($hp_exrN) are not taken for environment variables of
// the site, and the round gives the same nginx
func TestOwnExpiryGuardsRoundTrip(t *testing.T) {
	_, n3, n5, late := roundTrip(t, "/", "ExpiresActive On\nExpiresDefault A3600",
		"/admin/", "ExpiresDefault A300\n<FilesMatch \"\\.(js|css|foo)$\">\nExpiresDefault A600\n</FilesMatch>")
	for _, n := range late {
		if strings.Contains(n.Text, "hp_") || strings.Contains(n.Text, "variable") {
			t.Errorf("second-round note about an own variable: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// Access gates go back as <If> with Require all denied, LimitExcept too; the next round has the same gates and no
// environment variables, and Header add of one name by disjoint paths shares one variable again
func TestAccessHeadersRoundTrip(t *testing.T) {
	n1, n3, n5, late := roundTrip(t, "/", "",
		"/admin/", "<FilesMatch \"\\.(ico|png)$\">\nHeader set Cache-Control \"max-age=864000\"\n</FilesMatch>\n<FilesMatch \"\\.(html|xml)$\">\nHeader set Cache-Control \"max-age=7200\"\n</FilesMatch>",
		"/images/", "<FilesMatch \"\\.(png|gif)$\">\nHeader set Cache-Control \"max-age=864000\"\n</FilesMatch>",
		"/docs/", "<FilesMatch \".*\\..*\">\nRequire all denied\n</FilesMatch>\n<FilesMatch \"\\.(html|pdf)$\">\nRequire all granted\n</FilesMatch>",
		"/logs/", "<Limit GET POST>\nRequire all denied\n</Limit>")
	for _, n := range late {
		if strings.Contains(n.Text, "hp_") || strings.Contains(n.Text, "variable") {
			t.Errorf("second-round note about an own variable: %s", n.Text)
		}
	}
	a2 := toA(t, n1.Text, ApacheOptions{})
	if c := strings.Count(a2.Text, "Require all denied"); c != 2 || strings.Contains(a2.Text, "E=hp_") || strings.Contains(a2.Text, "!~ m#^/images/") {
		t.Errorf("a2:\n%s", a2.Text)
	}
	for _, bad := range []string{"hp_e_", "hp_r1", "hp_hg", "hp_h2"} {
		if strings.Contains(n3.Text, bad) {
			t.Errorf("unexpected %q in n3:\n%s", bad, n3.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

func TestURIDisjoint(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{`^/admin/(?:.*/)?x`, `^/images/x`, true},
		{`^/admin/`, `^/admin/inc/`, false},
		{`^/a/.*\.(ico|jpe?g)$`, `^/a/.*\.(html?|xml)$`, true},
		{`^/a/.*\.(ico|jpe?g)$`, `^/a/.*\.(jpg)$`, false},
		{`(?i)^/A/`, `^/a/x`, false},
		{`^/a/|^/b/`, `^/c/`, false},
		{`^/a/.*(?:(?i).*\.(PNG)$)`, `^/a/.*\.(png)$`, false},
	} {
		if got := uriDisjoint(c.a, c.b); got != c.want {
			t.Errorf("uriDisjoint(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// AddType that nginx's mime.types makes unneeded stays as a comment for the way back: Debian's Apache serves .rss as
// application/x-rss+xml. Types Apache already has (css) need no line in either direction, and include mime.types with
// types {} gives no notes about the include or the replaced table
func TestKeepTypeRoundTrip(t *testing.T) {
	n1 := conv(t, Options{}, "/", "AddType application/rss+xml .rss\nAddType text/css .css\nAddType application/x-foo .foo")
	has(t, n1, "# htconv: AddType application/rss+xml .rss")
	hasNot(t, n1, "AddType text/css")
	a2 := toA(t, n1.Text, ApacheOptions{})
	has(t, a2, "AddType application/rss+xml .rss")
	has(t, a2, "AddType application/x-foo .foo")
	hasNot(t, a2, ".css")
	if len(a2.Notes) > 0 {
		t.Errorf("notes a2: %v", a2.Notes)
	}
	n3 := conv(t, Options{}, "/", a2.Text)
	has(t, n3, "# htconv: AddType application/rss+xml .rss")
	a := toA(t, "include mime.types;\ntypes { text/css css; image/png png; application/x-foo foo; }", ApacheOptions{})
	hasNot(t, a, ".css")
	hasNot(t, a, ".png")
	has(t, a, "AddType application/x-foo .foo")
	if len(a.Notes) > 0 {
		t.Errorf("notes: %v", a.Notes)
	}
}

// The short front controller next to Redirect ($hp_fcN = $hp_alias) goes back as RewriteCond + RewriteRule [L], and the
// round gives the same nginx
func TestFrontControllerAliasRoundTrip(t *testing.T) {
	n1, n3, n5, late := roundTrip(t, "/", "RewriteEngine On\nRedirect 301 /old /new\n"+
		"RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]")
	if !strings.Contains(n1.Text, "set $hp_fc1 $hp_alias;") {
		t.Fatalf("no short form:\n%s", n1.Text)
	}
	a2 := toA(t, n1.Text, ApacheOptions{})
	for _, want := range []string{"Redirect 301 /old /new", "RewriteCond %{REQUEST_FILENAME} !-f", "RewriteRule"} {
		if !strings.Contains(a2.Text, want) {
			t.Errorf("no %q:\n%s", want, a2.Text)
		}
	}
	for _, bad := range []string{"hp_fc", "hp_alias", "ENV:hp_"} {
		if strings.Contains(a2.Text, bad) {
			t.Errorf("unexpected %q:\n%s", bad, a2.Text)
		}
	}
	for _, n := range append(a2.Notes, late...) {
		if strings.Contains(n.Text, "hp_") || strings.Contains(n.Text, "variable") {
			t.Errorf("note about an own variable: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}

// %{REQUEST_URI} in a redirect without [NE] ($hp_ru) goes back without [NE]: Apache escapes the decoded path itself
// (a Cyrillic letter → %D0%BF), as in the source; with [NE] ($hp_rune) the flag stays
func TestRequestURIRedirectEscapeRoundTrip(t *testing.T) {
	n1, n3, _, _ := roundTrip(t, "/", "RewriteEngine On\nRewriteCond %{HTTP_HOST} !^www\\. [NC]\n"+
		"RewriteRule ^ https://www.example.com%{REQUEST_URI} [R=301,L]")
	a2 := toA(t, n1.Text, ApacheOptions{})
	if !strings.Contains(a2.Text, "https://www.example.com%{REQUEST_URI} [R=301,L]\n") {
		t.Errorf("want no NE:\n%s", a2.Text)
	}
	if !strings.Contains(n3.Text, `return 301 "https://www.example.com${hp_ru}"`) || strings.Contains(n3.Text, "hp_rune") {
		t.Errorf("the second conversion must take $hp_ru:\n%s", n3.Text)
	}
	n1 = conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{HTTP_HOST} !^www\\. [NC]\n"+
		"RewriteRule ^ https://www.example.com%{REQUEST_URI} [R=301,L,NE]")
	if a2 := toA(t, n1.Text, ApacheOptions{}); !strings.Contains(a2.Text, "[R=301,L,NE]") {
		t.Errorf("with NE the flag is lost:\n%s", a2.Text)
	}
}

// [R] with %N under [OR]: the group goes back as RewriteCond … [OR] in the source order (Apache takes %N from the
// first matching condition), without environment variables, and the round gives the same nginx
func TestOrPercentRedirectRoundTrip(t *testing.T) {
	_, n3, n5, late := roundTrip(t, "/", "RewriteEngine On\n"+
		"RewriteCond %{HTTP_HOST} ^(www\\.)?old\\.example\\.com$ [NC,OR]\nRewriteCond %{HTTP_HOST} ^(m)\\.example\\.com$ [NC]\n"+
		"RewriteRule ^(.*)$ https://new.example.com/%1/$1 [R=301,L]")
	a2 := toA(t, conv(t, Options{}, "/", "RewriteEngine On\n"+
		"RewriteCond %{HTTP_HOST} ^(www\\.)?old\\.example\\.com$ [NC,OR]\nRewriteCond %{HTTP_HOST} ^(m)\\.example\\.com$ [NC]\n"+
		"RewriteRule ^(.*)$ https://new.example.com/%1/$1 [R=301,L]").Text, ApacheOptions{})
	i, j := strings.Index(a2.Text, "old\\.example"), strings.Index(a2.Text, "(m)\\.example")
	if i < 0 || j < 0 || i > j || !strings.Contains(a2.Text, "[NC,OR") || strings.Contains(a2.Text, "ENV:") {
		t.Errorf("the [OR] group with %%1 did not fold:\n%s", a2.Text)
	}
	if strings.Contains(n3.Text, "hp_e_") || strings.Contains(n3.Text, "hp_r2") {
		t.Errorf("second conversion through environment variables:\n%s", n3.Text)
	}
	for _, n := range late {
		if strings.Contains(n.Text, "variable") {
			t.Errorf("note about an own variable: %s", n.Text)
		}
	}
	if n3.Text != n5.Text {
		t.Errorf("the second round changes nginx:\n%s\n---\n%s", n3.Text, n5.Text)
	}
}
