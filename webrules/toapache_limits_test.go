// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Rules of a few dozen kilobytes must take neither the memory nor the time of a whole migration; what does not fit
// closes the site.
func TestToApacheSizes(t *testing.T) {
	rep := func(n int, f func(int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
		}
		return b.String()
	}
	for name, src := range map[string]string{
		"nested prefixes":  rep(280, func(i int) string { return "location ^~ " + strings.Repeat(".", i+1) + "{}" }) + strings.Repeat("location ~ a{etag off;}", 900),
		"many locations":   strings.Repeat("location ^~ /a{}location ^~ /ab{}location ~ x{etag off;}", 1000),
		"response types":   "map $sent_http_content_type $x { " + rep(4000, func(i int) string { return fmt.Sprintf("~%x %d;", i+4096, i%2) }) + "}" + strings.Repeat("add_header a $x;", 1000),
		"headers":          "add_header a b;" + strings.Repeat("location ~ x{add_header a b;}", 1500) + strings.Repeat("add_header a b;", 1500),
		"optional letters": `if ($uri ~ "\.(` + strings.Repeat("a?b?c?", 14) + `)$") { set $hp_h1 a; } if ($uri ~ "\.(png)$") { set $hp_h1 b; } add_header X $hp_h1;`,
	} {
		ds, err := ParseNginx(src)
		if err != nil {
			t.Fatal(name, err)
		}
		start := time.Now()
		r := ToApache(ds, ApacheOptions{})
		if d := time.Since(start); d > 15*time.Second || len(r.Text) > 2*maxOut {
			t.Errorf("%s: %d bytes → %d in %v", name, len(src), len(r.Text), d)
		}
		if name != "optional letters" && r.Text != tooBigApache {
			t.Errorf("%s: the site is not closed (%d bytes)", name, len(r.Text))
		}
	}
	// a large ordinary site
	src := rep(300, func(i int) string {
		return fmt.Sprintf("location /dir%d/ { auth_basic A; auth_basic_user_file /etc/pw; expires 1d; charset utf-8; }\nlocation ~ ^/f%d/.*\\.css$ { add_header X-%d a; }\nrewrite ^/old%d$ /new%d permanent;\n", i, i, i, i, i)
	})
	if r := toA(t, src, ApacheOptions{}); r.Text == tooBigApache {
		t.Errorf("%d bytes of ordinary rules are refused", len(src))
	}
}
