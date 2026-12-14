// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"strings"
)

// scanRegex finds "^" anchors outside character classes and top-level "|" in a PCRE expression. Escaped characters
// and classes ([…], including [^…], []…] and [[:alpha:]]) are skipped.
func scanRegex(p string) (carets []int, topAlt bool) {
	depth := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(p, i)
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 {
				topAlt = true
			}
		case '^':
			carets = append(carets, i)
		}
	}
	return carets, topAlt
}

// topAlts splits a PCRE expression at its top-level "|" (outside groups, classes and escapes).
func topAlts(p string) []string {
	var out []string
	depth, last := 0, 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(p, i)
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 {
				out = append(out, p[last:i])
				last = i + 1
			}
		}
	}
	return append(out, p[last:])
}

// classEnd returns the index of the "]" closing the class that starts at p[i] == '['.
func classEnd(p string, i int) int {
	j := i + 1
	if j < len(p) && p[j] == '^' {
		j++
	}
	if j < len(p) && p[j] == ']' {
		j++
	}
	for ; j < len(p); j++ {
		switch {
		case p[j] == '\\':
			j++
		case p[j] == '[' && j+1 < len(p) && (p[j+1] == ':' || p[j+1] == '.' || p[j+1] == '='):
			if k := strings.Index(p[j+2:], string(p[j+1])+"]"); k >= 0 {
				j += k + 3
			}
		case p[j] == ']':
			return j
		}
	}
	return len(p)
}

// replaceCarets replaces the "^" anchors at positions pos with the string with.
func replaceCarets(p string, pos []int, with string) string {
	if len(pos) == 0 {
		return p
	}
	var b strings.Builder
	last := 0
	for _, i := range pos {
		b.WriteString(p[last:i])
		b.WriteString(with)
		last = i + 1
	}
	b.WriteString(p[last:])
	return b.String()
}

// anyPattern reports a RewriteRule pattern that matches any directory path and captures nothing.
func anyPattern(p string) bool {
	switch p {
	case "", "^", ".*", "^.*", "^.*$", "(?:.*)", "^(?:.*)$":
		return true
	}
	return false
}

// absPattern translates a RewriteRule pattern of directory prefix (Apache matches it against the path without the
// directory prefix) into an expression over the full path ($uri in nginx). nc is the [NC] flag; cap0 means $0 is needed:
// the part of the path the pattern matched becomes group 1, and the pattern's groups shift by one.
func absPattern(p, prefix string, nc, cap0 bool) string {
	q := "^" + regexp.QuoteMeta(prefix)
	wrap := func(body string) string {
		if nc {
			body = "(?i:" + body + ")"
		}
		if cap0 {
			body = "(" + body + ")"
		}
		return body
	}
	if !cap0 && anyPattern(p) {
		return q
	}
	carets, alt := scanRegex(p)
	switch {
	case len(carets) == 1 && carets[0] == 0 && !alt:
		return q + wrap(p[1:])
	case len(carets) == 0 && !alt:
		if !nc && !cap0 {
			return q + ".*?" + p
		}
		return q + ".*?" + wrap(p)
	}
	// "^" inside the expression or an alternative: the anchor is right after the directory prefix.
	return q + ".*?" + wrap("(?:"+replaceCarets(p, carets, "(?<="+q+")")+")")
}

// filesPattern builds an expression over $uri for <Files> / <FilesMatch> of directory prefix: a file name in it or below.
func filesPattern(prefix, pat string, isRegex bool) string {
	q := "^" + regexp.QuoteMeta(prefix) + "(?:.*/)?"
	if !isRegex {
		return q + globRegex(pat) + "$"
	}
	carets, _ := scanRegex(pat)
	return q + "(?=[^/]*$)[^/]*?(?:" + replaceCarets(pat, carets, "(?<=/)") + ")"
}

// globRegex converts an fnmatch pattern (as in <Files>) to a regex: * and ? don't cross "/".
func globRegex(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); i++ {
		switch c := g[i]; c {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(g[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			cls := g[i+1 : i+1+end]
			if strings.HasPrefix(cls, "!") {
				cls = "^" + cls[1:]
			}
			b.WriteString("[" + cls + "]")
			i += end + 1
		case '\\':
			if i+1 < len(g) {
				i++
				b.WriteString(regexp.QuoteMeta(string(g[i])))
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// regionPattern matches the directory path and everything inside: "/sub" and "/sub/…".
func regionPattern(dirs ...string) string {
	alts := make([]string, 0, len(dirs))
	for _, d := range dirs {
		alts = append(alts, regexp.QuoteMeta(strings.TrimSuffix(d, "/")))
	}
	if len(alts) == 1 {
		return "^" + alts[0] + "(?:/|$)"
	}
	return "^(?:" + strings.Join(alts, "|") + ")(?:/|$)"
}

// ipPattern converts a Require ip / Allow from address list to an expression over $remote_addr. Supported: IPv4,
// partial addresses (10.1) and /8, /16, /24, /32 networks; anything else (IPv6, other masks, names) gives false.
func ipPattern(list []string) (string, bool) {
	var alts []string
	for _, a := range list {
		addr, bits, hasMask := strings.Cut(a, "/")
		parts := strings.Split(strings.TrimSuffix(addr, "."), ".")
		if len(parts) == 0 || len(parts) > 4 {
			return "", false
		}
		for _, p := range parts {
			if p == "" || len(p) > 3 || strings.Trim(p, "0123456789") != "" {
				return "", false
			}
		}
		n := len(parts)
		if hasMask {
			if len(parts) != 4 {
				return "", false
			}
			switch bits {
			case "8":
				n = 1
			case "16":
				n = 2
			case "24":
				n = 3
			case "32":
				n = 4
			default:
				return "", false
			}
		}
		re := strings.Join(parts[:n], `\.`)
		if n == 4 {
			re += "$"
		} else {
			re += `\.`
		}
		alts = append(alts, re)
	}
	if len(alts) == 0 {
		return "", false
	}
	return "^(?:" + strings.Join(alts, "|") + ")", true
}
