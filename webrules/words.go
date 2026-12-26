// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

// Whatever a .htaccess or a folder name contains, it must stay one word (or a comment) of the nginx text. A value goes
// into the output only through q, word or printable, or after a check like headerNameRe.

// q returns an nginx quoted string: «\» and «"» are escaped, nginx unescapes them when reading; a line break becomes
// «\n», so that a string never takes two lines of the output (the lines are processed one by one afterwards).
func q(s string) string { return `"` + quoter.Replace(s) + `"` }

var quoter = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)

// plainWordRe matches a value that nginx reads as one word without quotes, with nothing special in it.
var plainWordRe = regexp.MustCompile(`^[A-Za-z0-9_./:=~^*|?!@%&+,-]+$`)

// word returns s as one nginx word: as is when it is plain, otherwise quoted.
func word(s string) string {
	if plainWordRe.MatchString(s) {
		return s
	}
	return q(s)
}

func words(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = word(s)
	}
	return strings.Join(out, " ")
}

// printable returns a file or folder name for a comment or a note: control characters are written as \xNN, a line break
// would end the comment.
func printable(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			fmt.Fprintf(&b, `\x%02x`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// headerNameRe matches a response or request header name: the characters HTTP allows, without those that nginx or
// headers-more take specially («#», «$», «'», «*», «`»).
var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9!%&+.^_|~-]+$`)

// headerVar returns the nginx variable of a request header (%{HTTP:Name}, %{Name}i).
func headerVar(name string) (string, bool) {
	v := strings.ToLower(strings.ReplaceAll(name, "-", "_"))
	return "http_" + v, v != "" && strings.Trim(v, "abcdefghijklmnopqrstuvwxyz0123456789_") == ""
}

// nginxAddress reports whether s is an address or a network as allow and deny of nginx take it.
func nginxAddress(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}
