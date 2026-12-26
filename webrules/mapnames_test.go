// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
)

// Two tables whose names differ only in characters nginx does not take keep their own variables.
func TestMapNamesDiffer(t *testing.T) {
	one, _ := ParseMap("a", MapTxt, "192.0.2.1 deny\n")
	two, _ := ParseMap("b", MapTxt, "h x\n")
	r := conv(t, Options{Maps: map[string]*Map{"block-ip": one, "block_ip": two, "Block_ip": two}}, "/", "RewriteEngine On\n"+
		"RewriteCond ${block-ip:%{REMOTE_ADDR}|ok} =deny\nRewriteRule ^ - [F]\nRewriteCond ${block_ip:%{HTTP_HOST}|ok} =x\nRewriteRule ^a - [F]\n"+
		"RewriteCond ${Block_ip:%{HTTP_HOST}|ok} =x\nRewriteRule ^b - [F]")
	has(t, r, "$hp_map_block_ip {", "$hp_map_block_ip_2 {", "$hp_map_Block_ip_3 {")
}

// A regex key of an nginx map stays a regex in RewriteCond.
func TestMapRegexKeys(t *testing.T) {
	r := toA(t, `map $args $bad { default 0; "~*<script" 1; "~!x" 1; "~=y" 1; "~-f" 1; "~^z" 1; }
if ($bad) { return 403; }`, ApacheOptions{})
	has(t, r, "RewriteCond %{QUERY_STRING} (?:<script) [NC]", "RewriteCond %{QUERY_STRING} (?:!x)", "RewriteCond %{QUERY_STRING} (?:=y)",
		"RewriteCond %{QUERY_STRING} (?:-f)", "RewriteCond %{QUERY_STRING} ^z")
}

// A map is written again after each change of its source, but not without end.
func TestMapAgainLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("map $a $m { default 0;\n" + strings.Repeat("k v;\n", 1500) + "}\n")
	b.WriteString(strings.Repeat("set $a x;\nif ($m) { return 403; }\n", 1500))
	if r := toA(t, b.String(), ApacheOptions{}); len(r.Text) > maxOut {
		t.Errorf("%d bytes", len(r.Text))
	}
}
