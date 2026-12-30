// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"cmp"
	"path"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

// DeniedPlace is a place .htaccess closes to everyone or to all but some addresses: a directory, or the files of
// <Files> / <FilesMatch> in it.
type DeniedPlace struct {
	ProtectedPlace
	// Check is addresses the denial covers, the exceptions (a subdirectory with rules of its own, files granted to
	// everyone) left out; empty: the expression of the files is not one that examples can be made for.
	Check []string
}

const (
	maxDenied   = 2000 // places in the list
	maxExamples = 64   // file names made from one expression
	// maxDeniedWork is how many access rules may be looked at for exceptions: after that a denial counts as having none.
	maxDeniedWork = 4000000
)

// kindNames are the files that rules treat differently.
var kindNames = []string{"index.php", "x.html", "x.jpg", "x.css", "x.js", "x.zip"}

// DeniedPlaces lists the places with a denial of access: the panel compares the list with the nginx config the site is
// to get before the translation is removed. Denials inside <If>, for some methods or addresses only and the ones that
// stand for "PHP is off here" are not in it.
func DeniedPlaces(dirs []*Dir) []DeniedPlace {
	c := denialCheck{dirs: map[string][]*Dir{}}
	for _, d := range dirs {
		c.dirs[d.Path] = append(c.dirs[d.Path], d)
	}
	var res []DeniedPlace
	for _, d := range dirs {
		for _, a := range d.Access {
			if !a.Deny && len(a.AllowIPs) == 0 || a.Scripts || len(a.If) > 0 {
				continue
			}
			p := DeniedPlace{ProtectedPlace: ProtectedPlace{Path: d.Path, Files: a.Files}}
			var names []string
			if a.Files == "" {
				names = append([]string{"", "a/x.php"}, kindNames...)
			} else {
				p.Pattern = a.Regex || strings.ContainsAny(a.Files, "*?[")
				names = fileExamples(a.Files, a.Regex)
			}
			for _, n := range names {
				if c.covers(d, a, d.Path+n) {
					p.Check = append(p.Check, d.Path+n)
				}
			}
			if len(p.Check) > 0 || len(names) == 0 {
				res = append(res, p)
			}
		}
	}
	slices.SortStableFunc(res, func(x, y DeniedPlace) int {
		return cmp.Or(cmp.Compare(x.Path, y.Path), cmp.Compare(x.Files, y.Files))
	})
	res = slices.CompactFunc(res, func(x, y DeniedPlace) bool { return x.ProtectedPlace == y.ProtectedPlace })
	return res[:min(len(res), maxDenied)]
}

type denialCheck struct {
	dirs map[string][]*Dir
	work int
}

// covers reports whether the denial a of directory d covers the address: with the exceptions that the translation makes
// (gen.access, gen.dirScope).
func (c *denialCheck) covers(d *Dir, a Access, uri string) bool {
	at := strings.LastIndexByte(uri, '/') + 1
	dir, name := uri[:at], uri[at:]
	granted := func(x *Dir, after int) bool {
		if c.work += len(x.Access); c.work > maxDeniedWork {
			return false
		}
		return slices.ContainsFunc(x.Access, func(e Access) bool {
			return e.Grant && e.Old == a.Old && e.Files != "" && e.Line > after && len(e.If) == 0 && fileMatches(e.Files, e.Regex, name)
		})
	}
	if a.Files != "" {
		return !granted(d, a.Line)
	}
	for {
		for _, x := range c.dirs[dir] {
			if granted(x, 0) || dir != d.Path && ownAccess(x, a.Old) {
				return false
			}
		}
		if dir == d.Path || dir == "/" {
			return true
		}
		if dir = path.Dir(strings.TrimSuffix(dir, "/")); dir != "/" {
			dir += "/"
		}
	}
}

func filesRegex(files string, isRegex bool) string {
	if isRegex {
		return files
	}
	return "^" + globRegex(files) + "$"
}

func fileMatches(files string, isRegex bool, name string) bool {
	re, err := rxCompile(filesRegex(files, isRegex))
	return err == nil && re.MatchString(name)
}

// fileExamples makes names of files the argument of <Files> / <FilesMatch> matches, some for each of its alternatives;
// none when the expression is beyond Go's syntax.
func fileExamples(files string, isRegex bool) []string {
	if !isRegex && !strings.ContainsAny(files, "*?[\\") {
		return []string{files}
	}
	re, err := syntax.Parse(filesRegex(files, isRegex), syntax.Perl)
	if err != nil {
		return nil
	}
	var res []string
	add := func(n string) bool {
		if n == "" || n == "." || n == ".." || strings.ContainsFunc(n, func(r rune) bool { return r == '/' || unicode.IsControl(r) }) ||
			!fileMatches(files, isRegex, n) {
			return false
		}
		if !slices.Contains(res, n) {
			res = append(res, n)
		}
		return true
	}
	for _, s := range examples(re) {
		// "\.sql$" is about dump.sql: a name of the ending alone would be a hidden file
		if !add("x" + s) {
			add(s)
		}
	}
	for _, n := range kindNames {
		add(n)
	}
	return res
}

// examples makes strings for an expression: all the alternatives, but not all their combinations.
func examples(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		s := string(re.Rune)
		if re.Flags&syntax.FoldCase != 0 {
			s = strings.ToLower(s)
		}
		return []string{s}
	case syntax.OpCharClass:
		for _, r := range "x1_-." {
			for i := 0; i+1 < len(re.Rune); i += 2 {
				if re.Rune[i] <= r && r <= re.Rune[i+1] {
					return []string{string(r)}
				}
			}
		}
		if len(re.Rune) > 0 {
			return []string{string(unicode.ToLower(re.Rune[0]))}
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{"x"}
	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus:
		return examples(re.Sub[0])
	case syntax.OpQuest:
		return limited(append([]string{""}, examples(re.Sub[0])...))
	case syntax.OpRepeat:
		sub := examples(re.Sub[0])
		for i, s := range sub {
			sub[i] = strings.Repeat(s, min(max(re.Min, 1), 32))
		}
		return sub
	case syntax.OpAlternate:
		var out []string
		for _, s := range re.Sub {
			out = limited(append(out, examples(s)...))
		}
		return out
	case syntax.OpConcat:
		out := []string{""}
		for _, s := range re.Sub {
			next := examples(s)
			if len(next) == 0 {
				return nil
			}
			// each alternative once, with the first ones of the others
			var both []string
			for _, o := range out {
				both = append(both, o+next[0])
			}
			for _, n := range next[1:] {
				both = append(both, out[0]+n)
			}
			if slices.ContainsFunc(both, func(s string) bool { return len(s) > 255 }) { // longer than a file name can be
				return nil
			}
			out = limited(both)
		}
		return out
	}
	return []string{""}
}

func limited(s []string) []string { return s[:min(len(s), maxExamples)] }
