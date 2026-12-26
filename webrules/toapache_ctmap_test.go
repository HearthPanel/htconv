// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"strings"
	"testing"
)

// ctLineRe — a Header line of a map by the response type: value and the %{CONTENT_TYPE} tests of its expr=
var (
	ctLineRe = regexp.MustCompile(`^Header (?:always )?(?:add|set) (\S+) ("(?:[^"\\]|\\.)*"|\S+)(?: "expr=(.*)")?$`)
	ctAtomRe = regexp.MustCompile(`%\{CONTENT_TYPE\} (=~|!~) m#([^#]*)#(i?)`)
)

// ctEval — the values Apache sends for name with this Content-Type, by the Header lines of r (only %{CONTENT_TYPE}
// tests; the status condition is taken as true).
func ctEval(t *testing.T, r Result, name, ct string) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(r.Text, "\n") {
		m := ctLineRe.FindStringSubmatch(l)
		if m == nil || m[1] != name {
			continue
		}
		ok := true
		for _, a := range ctAtomRe.FindAllStringSubmatch(m[3], -1) {
			p := a[2]
			if a[3] == "i" {
				p = "(?i)" + p
			}
			hit := regexp.MustCompile(p).MatchString(ct)
			ok = ok && hit == (a[1] == "=~")
		}
		if ok {
			out = append(out, strings.Trim(m[2], `"`))
		}
	}
	return out
}

// add_header with a map by $sent_http_content_type: a line per value, each on %{CONTENT_TYPE}, exclusive in nginx's
// order (exact keys first, then regexes as written, the first match wins); an empty value sends nothing.
func TestToApacheContentTypeMapHeader(t *testing.T) {
	r := toA(t, `map $sent_http_content_type $cc {
  default "public, max-age=60";
  "" "no-store";
  ~*application/feed\+json "public";
  ~*text/plain "";
  ~*image/svg\+xml "public, max-age=60";
  ~*text/(html|calendar) "private";
  ~*json "";
  ~*xml "";
  text/x-exact "exact";
}
map $sent_http_content_type $xfo {
  ~*text/html DENY;
}
map $sent_http_content_type $acao {
  ~*image/ "*";
  ~font/ "*";
}
add_header Cache-Control $cc;
add_header X-Frame-Options $xfo always;
add_header Access-Control-Allow-Origin $acao;`, ApacheOptions{})
	has(t, r, `Header always add X-Frame-Options DENY "expr=%{CONTENT_TYPE} =~ m#text/html#i"`,
		// without always: nginx's status list, as for a plain add_header
		`Header always add Access-Control-Allow-Origin * "expr=(%{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/) && %{CONTENT_TYPE} =~ m#(?i:image/)|(?:font/)#"`)
	hasNot(t, r, "sent_http_content_type")
	for ct, want := range map[string]string{
		"":                          "no-store",
		"text/x-exact":              "exact", // exact keys go first
		"application/feed+json":     "public",
		"text/plain; charset=utf-8": "",
		"image/svg+xml":             "public, max-age=60", // shadows ~*xml
		"text/html; charset=utf-8":  "private",
		"application/json":          "",
		"text/xml":                  "",
		"image/png":                 "public, max-age=60",
		"TEXT/HTML":                 "private",
	} {
		got := ctEval(t, r, "Cache-Control", ct)
		switch {
		case want == "" && len(got) != 0, want != "" && (len(got) != 1 || got[0] != want):
			t.Errorf("Cache-Control for %q: %q, want %q\n%s", ct, got, want, r.Text)
		}
	}
	for ct, n := range map[string]int{"image/png": 1, "font/woff2": 1, "FONT/WOFF2": 0, "text/css": 0} {
		if got := ctEval(t, r, "Access-Control-Allow-Origin", ct); len(got) != n {
			t.Errorf("Access-Control-Allow-Origin for %q: %q", ct, got)
		}
	}
}

// expires with a map by the response type: ExpiresDefault and ExpiresByType (with AddType where Apache's table may
// differ), epoch through Header on %{CONTENT_TYPE}.
func TestToApacheContentTypeMapExpires(t *testing.T) {
	r := toA(t, `map $sent_http_content_type $exp {
  default 1y;
  "" off;
  ~*image/svg\+xml 1y;
  ~*image/x-icon 1w;
  ~*application/x-demo\+json 2d;
  ~*application/(atom|rss)\+xml 1h;
  ~*text/(html|calendar) epoch;
  ~*json -1;
  ~*xml epoch;
}
expires $exp;`, ApacheOptions{})
	has(t, r, "ExpiresActive On", `ExpiresDefault "access plus 31536000 seconds"`,
		`ExpiresByType image/x-icon "access plus 604800 seconds"`, "AddType image/x-icon .ico",
		// a key that spells out one type: that type too, though nginx's table lacks it
		`ExpiresByType application/x-demo+json "access plus 172800 seconds"`,
		`ExpiresByType application/rss+xml "access plus 3600 seconds"`, "AddType application/rss+xml .rss",
		`ExpiresByType application/atom+xml "access plus 3600 seconds"`)
	hasNot(t, r, "ExpiresByType image/svg+xml", "ExpiresByType text/html", "ExpiresByType application/json", "AddType image/svg+xml")
	hasNote(t, r, "the map's pattern keys became ExpiresByType")
	// «"" off»: nginx's empty type is a 304, and Apache's 304 has the headers of the 200 — no note, no lines
	noNote(t, r, "off for individual types")
	for ct, n := range map[string]int{"text/html": 1, "application/json": 1, "text/xml": 1, "application/rss+xml": 0,
		"image/svg+xml": 0, "application/x-demo+json": 0, "": 0} {
		if got := ctEval(t, r, "Cache-Control", ct); len(got) != n || n == 1 && got[0] != "no-cache" {
			t.Errorf("Cache-Control for %q: %q\n%s", ct, got, r.Text)
		}
		if got := ctEval(t, r, "Expires", ct); len(got) != n {
			t.Errorf("Expires for %q: %q", ct, got)
		}
	}
	// off by type is lost only under a lifetime default; under epoch the Header lines leave the type out
	r = toA(t, `map $sent_http_content_type $exp { default 1d; ~*image/ off; }
expires $exp;`, ApacheOptions{})
	hasNote(t, r, "off for individual types is not converted")
	r = toA(t, `map $sent_http_content_type $exp { default epoch; ~*image/ off; text/css 1h; }
expires $exp;`, ApacheOptions{})
	noNote(t, r, "off for individual types")
	has(t, r, `ExpiresByType text/css "access plus 3600 seconds"`,
		`Header set Cache-Control no-cache "expr=%{CONTENT_TYPE} !~ m#(?:^text/css$)|(?:image/)#i"`)
	hasNot(t, r, "ExpiresDefault")
	// in a location, by a variable value, or with an unknown value: as before, a note
	for _, src := range []string{
		`map $sent_http_content_type $exp { default 1d; } location /a/ { expires $exp; }`,
		`map $sent_http_content_type $exp { default $x; } expires $exp;`,
		`map $sent_http_content_type $exp { default 1d; ~*a @10h; } expires $exp;`,
		`map $uri $exp { default 1d; } expires $exp;`,
	} {
		hasNote(t, toA(t, src, ApacheOptions{}), "(time of day or a variable) is not converted")
	}
}
