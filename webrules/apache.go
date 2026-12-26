// SPDX-License-Identifier: Apache-2.0

// Package webrules translates web server rules between Apache (.htaccess) and nginx in both directions. The goal is the
// same server response, not similar-looking text: what can't be expressed exactly is not translated "approximately"
// but goes into notes with the file line and the reason.
package webrules

import (
	"fmt"
	"strings"
	"unicode"
)

// Directive is one Apache directive or a block (<IfModule>, <Files>, <FilesMatch>, <If>…) with its own directives.
type Directive struct {
	Name  string // as in the file; compared case-insensitively
	Args  []string
	Line  int
	Block []Directive // for blocks: the contents
}

func (d Directive) is(name string) bool { return strings.EqualFold(d.Name, name) }

// ParseApache parses .htaccess text the same way Apache does: a line is a directive, `\` at the end of a line continues
// it (the next line is appended with its indentation), `#` starts a comment only at the start of a line, arguments are
// words or quoted strings.
func ParseApache(text string) ([]Directive, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	type frame struct {
		d    Directive
		name string
	}
	var stack []frame
	var top []Directive
	add := func(d Directive) {
		if len(stack) > 0 {
			stack[len(stack)-1].d.Block = append(stack[len(stack)-1].d.Block, d)
		} else {
			top = append(top, d)
		}
	}
	for i := 0; i < len(lines); i++ {
		// continuation as in ap_cfg_getline: a "\" right before the end of the line (not "\\") is removed, the next line
		// is appended as is, with its indentation; surrounding spaces are trimmed from the joined line as a whole
		raw, start := lines[i], i+1
		for strings.HasSuffix(raw, "\\") && !strings.HasSuffix(raw, "\\\\") && i+1 < len(lines) {
			i++
			if raw = raw[:len(raw)-1] + lines[i]; len(raw) > maxLine {
				break
			}
		}
		if len(raw) > maxLine {
			return nil, fmt.Errorf("line %d: longer than %d bytes, Apache does not read it either", start, maxLine)
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "</") {
			// the name is the first word up to ">": Apache does not read the rest of a closing line
			name, _, _ := strings.Cut(strings.TrimPrefix(line, "</"), ">")
			if len(stack) == 0 || !strings.EqualFold(stack[len(stack)-1].name, strings.TrimSpace(name)) {
				return nil, fmt.Errorf("line %d: unexpected %s", start, shown(line))
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			add(f.d)
			continue
		}
		if strings.HasPrefix(line, "<") {
			inner := strings.TrimPrefix(line, "<")
			if i := strings.LastIndexByte(inner, '>'); i >= 0 { // Apache reads the arguments up to the last ">"
				inner = inner[:i]
			}
			args, err := splitArgs(inner, false)
			if err != nil || len(args) == 0 {
				return nil, fmt.Errorf("line %d: cannot parse block %s", start, shown(line))
			}
			if len(stack) >= maxDepth {
				return nil, fmt.Errorf("line %d: more than %d nested blocks", start, maxDepth)
			}
			stack = append(stack, frame{d: Directive{Name: "<" + args[0], Args: args[1:], Line: start}, name: args[0]})
			continue
		}
		args, err := splitArgs(line, len(line) > 7 && strings.EqualFold(line[:7], "rewrite"))
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", start, err)
		}
		add(Directive{Name: args[0], Args: args[1:], Line: start})
	}
	if len(stack) > 0 {
		return nil, fmt.Errorf("line %d: block %s is not closed", stack[len(stack)-1].d.Line, shown(stack[len(stack)-1].name))
	}
	return top, nil
}

// Printable replaces control characters, which a terminal would obey: notes and errors quote the text of the file.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// shown is a piece of the file for an error text: short and printable.
func shown(s string) string {
	s = Printable(s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

// splitArgs splits a line into words like ap_getword_conf: quotes " and ' group, `\` before a quote escapes it;
// an unpaired quote takes the rest of the line (ProcessWire: ErrorDocument 404 "text without a closing quote).
// rw means mod_rewrite directives (parseargline): in an unquoted word `\` before a space doesn't split the word and
// stays in it (`\bBlack\ Hole\b` is one pattern with a space).
func splitArgs(s string, rw bool) ([]string, error) {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if q := s[i]; q == '"' || q == '\'' {
			i++
			var b strings.Builder
			for i < len(s) && s[i] != q {
				if s[i] == '\\' && i+1 < len(s) && (s[i+1] == q || s[i+1] == '\\') {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			if i < len(s) { // unclosed quote: the word runs to the end of the line, as in ap_getword_conf
				i++
			}
			out = append(out, b.String())
			continue
		}
		j := i
		for j < len(s) && s[j] != ' ' && s[j] != '\t' {
			if rw && s[j] == '\\' && j+1 < len(s) && (s[j+1] == ' ' || s[j+1] == '\t') {
				j++
			}
			j++
		}
		out = append(out, s[i:j])
		i = j
	}
	return out, nil
}
