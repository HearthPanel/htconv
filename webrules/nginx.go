// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"regexp"
	"strings"
)

// NDirective is an nginx directive: name, arguments (quotes removed) and a block, if any.
type NDirective struct {
	Name     string
	Args     []string
	Line     int
	HasBlock bool
	Block    []NDirective
}

// ParseNginx parses nginx directive text (server level, like the custom directives in HearthPanel).
func ParseNginx(text string) ([]NDirective, error) {
	p := &nparser{s: text, line: 1}
	ds, err := p.block(false)
	if err != nil {
		return nil, err
	}
	// ToNginx keeps an AddType that nginx's own mime.types makes unneeded, but Apache's table may lack, as a comment:
	// a pseudo-directive lets ToApache give it back
	for i, l := range strings.Split(text, "\n") {
		if m := keepTypeRe.FindStringSubmatch(l); m != nil {
			ds = append(ds, NDirective{Name: keepTypeName, Args: append([]string{m[1]}, strings.Fields(m[2])...), Line: i + 1})
		}
	}
	return ds, nil
}

// keepTypeRe is ToNginx's comment for an AddType the nginx table already has (server level, no indent).
var keepTypeRe = regexp.MustCompile(`^# htconv: AddType (\S+)((?:\s+\.[A-Za-z0-9_+-]+)+)\s*$`)

const keepTypeName = "# htconv: AddType"

type nparser struct {
	s    string
	i    int
	line int
	deep int // open blocks
}

// token returns the next word, ";", "{" or "}". quoted means the word was quoted (then ";" etc. are just text).
func (p *nparser) token() (tok string, quoted bool, line int, err error) {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '\n':
			p.line++
			p.i++
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			goto word
		}
	}
	return "", false, p.line, nil
word:
	line = p.line
	c := p.s[p.i]
	if c == ';' || c == '{' || c == '}' {
		p.i++
		return string(c), false, line, nil
	}
	var b strings.Builder
	if c == '"' || c == '\'' {
		p.i++
		for p.i < len(p.s) && p.s[p.i] != c {
			if p.s[p.i] == '\\' && p.i+1 < len(p.s) {
				// nginx (ngx_conf_read_token) removes "\" before either quote and in "\\"; before other characters
				// "\" stays (\d in regexes).
				n := p.s[p.i+1]
				if n == '"' || n == '\'' || n == '\\' {
					b.WriteByte(n)
					p.i += 2
					continue
				}
			}
			if p.s[p.i] == '\n' {
				p.line++
			}
			b.WriteByte(p.s[p.i])
			p.i++
		}
		if p.i >= len(p.s) {
			return "", false, line, fmt.Errorf("line %d: unclosed quote", line)
		}
		p.i++
		return b.String(), true, line, nil
	}
	depth := 0 // curly braces inside a word (${var}, \d{2})
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '\\' && p.i+1 < len(p.s) {
			// The same unescaping as in quotes: [^/\\\] in an unquoted regex is [^/\\] for nginx.
			if n := p.s[p.i+1]; n != '"' && n != '\'' && n != '\\' {
				b.WriteByte(c)
			}
			b.WriteByte(p.s[p.i+1])
			p.i += 2
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || (c == '}' && depth == 0) {
			break
		}
		if c == '{' {
			if b.Len() == 0 || !(strings.HasSuffix(b.String(), "$") || depth > 0 || isQuant(p.s[p.i:])) {
				break
			}
			depth++
		} else if c == '}' {
			depth--
		}
		b.WriteByte(c)
		p.i++
	}
	return b.String(), false, line, nil
}

// isQuant reports "{n}", "{n,}", "{n,m}" in an unquoted regex.
func isQuant(s string) bool {
	j := strings.IndexByte(s, '}')
	if j < 2 {
		return false
	}
	return strings.Trim(s[1:j], "0123456789,") == ""
}

func (p *nparser) block(inner bool) ([]NDirective, error) {
	var out []NDirective
	var cur *NDirective
	for {
		tok, quoted, line, err := p.token()
		if err != nil {
			return nil, err
		}
		if tok == "" && !quoted {
			if cur != nil {
				return nil, fmt.Errorf("line %d: directive %s without “;”", cur.Line, cur.Name)
			}
			if inner {
				return nil, fmt.Errorf("unclosed block “{”")
			}
			return out, nil
		}
		switch {
		case !quoted && tok == ";":
			if cur == nil {
				continue
			}
			out = append(out, *cur)
			cur = nil
		case !quoted && tok == "{":
			if cur == nil {
				return nil, fmt.Errorf("line %d: block without a directive", line)
			}
			if p.deep >= maxDepth {
				return nil, fmt.Errorf("line %d: more than %d nested blocks", line, maxDepth)
			}
			p.deep++
			b, err := p.block(true)
			if err != nil {
				return nil, err
			}
			p.deep--
			cur.HasBlock, cur.Block = true, b
			out = append(out, *cur)
			cur = nil
		case !quoted && tok == "}":
			if !inner {
				return nil, fmt.Errorf("line %d: unexpected “}”", line)
			}
			if cur != nil {
				return nil, fmt.Errorf("line %d: directive %s without “;”", cur.Line, cur.Name)
			}
			return out, nil
		case cur == nil:
			cur = &NDirective{Name: tok, Line: line}
		default:
			cur.Args = append(cur.Args, tok)
		}
	}
}
