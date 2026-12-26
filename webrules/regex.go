// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"encoding/binary"
	mathbits "math/bits"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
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

var (
	namedGroupRe = regexp.MustCompile(`^\(\?(?:P?<[A-Za-z_]\w*>|'[A-Za-z_]\w*')`)
	namedRefRe   = regexp.MustCompile(`\\[kg][{<'][A-Za-z_]|\(\?P[=>]|\(\?&|\(\?\([<'A-Za-z_]`)
)

// plainGroups turns the named groups of a PCRE expression, (?<name>…), (?P<name>…) and (?'name'…), into plain ones; the
// numbers stay the same. Apache's rules read a group by its number only ($1, %1), while for nginx the name is a variable
// of the whole server: a group takes the value away from the variable of the same name in all the sites. An expression
// that refers to its own group by name, \k<name>, (?P=name), (?&name), is left as it is.
func plainGroups(p string) string {
	if !strings.Contains(p, "(?") || namedRefRe.MatchString(p) {
		return p
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(p, i)
		case '(':
			if m := namedGroupRe.FindString(p[i:]); m != "" {
				b.WriteString(p[last:i] + "(")
				i += len(m) - 1
				last = i + 1
			}
		}
	}
	return b.String() + p[last:]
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
	for i := 0; i < len(g); {
		c, size := utf8.DecodeRuneInString(g[i:])
		at := i
		i += size
		switch c {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(g[i:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			cls := g[i : i+end]
			if strings.HasPrefix(cls, "!") {
				cls = "^" + cls[1:]
			}
			b.WriteString("[" + cls + "]")
			i += end + 1
		case '\\':
			if i < len(g) {
				_, size = utf8.DecodeRuneInString(g[i:])
				b.WriteString(regexp.QuoteMeta(g[i : i+size]))
				i += size
			}
		default:
			b.WriteString(regexp.QuoteMeta(g[at:i]))
		}
	}
	return b.String()
}

// closedFilesPattern is filesPattern for a denial: a script name also counts with a path after it (/x.php/a), since
// PHP may run it then.
func closedFilesPattern(prefix, pat string, isRegex bool) string {
	p := filesPattern(prefix, pat, isRegex)
	const after = `(?:$|(?<=\.php|\.phtml|\.phar)/)`
	if !isRegex {
		tail := pat[strings.LastIndexAny(pat, "*?]")+1:]
		if pat == "*" || !scriptTail(tail) {
			return p
		}
		if tail != "" && scriptTail("x"+tail) {
			return strings.TrimSuffix(p, "$") + "(?:/|$)" // the name always ends as a script's does
		}
		return strings.TrimSuffix(p, "$") + after
	}
	if backRefRe.MatchString(pat) { // the groups are numbered through the whole expression, it cannot be repeated
		return p
	}
	if fixedExtRe.MatchString(pat) && !strings.Contains(strings.ToLower(pat), "ph") {
		return p
	}
	// the name of the script is the last segment before "/", and "$" of the pattern is the end of that name
	q := "^" + regexp.QuoteMeta(prefix) + "(?:.*/)?"
	carets, _ := scanRegex(pat)
	body := replaceDollars(replaceCarets(pat, carets, "(?<=/)"), after)
	return "(?:" + p + ")|" + q + `(?=[^/]*\.(?:php|phtml|phar)/)[^/]*?(?:` + body + ")"
}

// fixedExtRe is an expression that ends with a list of extensions: \.(sql|log)$.
var fixedExtRe = regexp.MustCompile(`\\\.\(?(?:\?:|\?i:)?[A-Za-z0-9|?~]+\)*\$\)*$`)

var backRefRe = regexp.MustCompile(`\\[1-9gk]|\(\?(?:[0-9R+-]|\|)`)

// scriptTail reports whether a file name with this ending may be a script.
func scriptTail(tail string) bool {
	for _, e := range []string{".php", ".phtml", ".phar"} {
		if strings.HasSuffix(e, strings.ToLower(tail)) || strings.HasSuffix(strings.ToLower(tail), e) {
			return true
		}
	}
	return false
}

// replaceDollars replaces the "$" anchors of an expression (outside classes and escapes).
func replaceDollars(p, with string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			i = classEnd(p, i)
		case '$':
			b.WriteString(p[last:i] + with)
			last = i + 1
		}
	}
	return b.String() + p[last:]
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

// ipPattern converts a Require ip / Allow from address list to an expression over $remote_addr; false when a part of the
// list cannot be expressed (see ipPatternOf).
func ipPattern(list []string) (string, bool) {
	re, rest := ipPatternOf(list)
	return re, re != "" && len(rest) == 0
}

// ipPatternOf converts what it can of an address list to an expression over $remote_addr: IPv4 addresses, partial ones
// (10.1), networks with any mask and single IPv6 addresses. rest is the others (IPv6 networks, host names); an empty
// expression means there was nothing to convert.
func ipPatternOf(list []string) (string, []string) {
	var alts, rest []string
	for _, a := range list {
		if re, ok := ipAlt(a); ok {
			alts = append(alts, re)
		} else {
			rest = append(rest, a)
		}
	}
	if len(alts) == 0 {
		return "", rest
	}
	return "^(?:" + strings.Join(alts, "|") + ")", rest
}

func ipAlt(a string) (string, bool) {
	if ip, err := netip.ParseAddr(strings.TrimSuffix(a, "/128")); err == nil && ip.Is6() && !ip.Is4In6() && ip.Zone() == "" {
		return ip.String() + "$", true
	}
	addr, mask, hasMask := strings.Cut(a, "/")
	parts := strings.Split(strings.TrimSuffix(addr, "."), ".")
	if len(parts) > 4 {
		return "", false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			return "", false
		}
		parts[i] = strconv.FormatUint(n, 10)
	}
	bits := 8 * len(parts)
	if hasMask {
		if m, err := netip.ParseAddr(mask); err == nil && m.Is4() { // 10.0.0.0/255.0.0.0
			v := binary.BigEndian.Uint32(m.AsSlice())
			bits = mathbits.LeadingZeros32(^v)
			if v<<bits != 0 {
				return "", false
			}
		} else if n, err := strconv.Atoi(mask); err == nil && n >= 0 && n <= 32 {
			bits = n
		} else {
			return "", false
		}
		if len(parts) != 4 && bits > 8*len(parts) {
			return "", false
		}
	}
	re := strings.Join(parts[:bits/8], `\.`)
	if bits == 32 {
		return re + "$", true
	}
	if bits >= 8 {
		re += `\.`
	}
	if part := bits % 8; part != 0 {
		v, _ := strconv.Atoi(parts[bits/8])
		size := 1 << (8 - part)
		var ns []string
		for n, from := 0, v&^(size-1); n < size; n++ {
			ns = append(ns, strconv.Itoa(from+n))
		}
		re += "(?:" + strings.Join(ns, "|") + ")"
		if bits < 24 {
			re += `\.`
		} else {
			re += "$"
		}
	}
	return re, true
}
