// SPDX-License-Identifier: Apache-2.0

package webrules

import "testing"

// cPanel escapes every sign in the targets of its redirects; the results are those of Apache 2.4.72.
func TestEscapedTarget(t *testing.T) {
	for src, want := range map[string]string{
		`RewriteRule ^old$ "https\:\/\/example\.com\/new" [R=301,L]`:             "https://example.com/new",
		`RewriteRule ^q$ "https\:\/\/my\-site\.test\/new\?a\=1\&b\=2" [R=301,L]`: "https://my-site.test/new?a=1&b=2",
	} {
		r := conv(t, Options{}, "/", "RewriteEngine on\n"+src)
		has(t, r, want)
		hasNot(t, r, "http_host}https", "http_host}/https")
	}
}
