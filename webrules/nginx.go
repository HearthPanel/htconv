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
//
// A text nginx accepts is read word for word as nginx reads it. Only a text nginx would refuse — a word cut short, a
// stray ";", braces that do not pair — is read again loosely (NWords.Loose): it is what a person wrote, and a regular
// expression with an unquoted {2} is a slip to forgive, not a block. So the loose reading never changes the meaning of a
// text that nginx itself would load.
func ParseNginx(text string) ([]NDirective, error) {
	ds, err := (&nparser{w: NewNWords(text, false)}).block(false)
	if err != nil {
		if ds, err = (&nparser{w: NewNWords(text, true)}).block(false); err != nil {
			return nil, err
		}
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

// errNotNginx ends the reading of a text as nginx reads it; nobody sees it, the text is read again loosely.
const errNotNginx = nWordsErr(3)

type nparser struct {
	w    *NWords
	deep int // open blocks
}

// token returns the next word, ";", "{" or "}"; comments are left out.
func (p *nparser) token() (NToken, error) {
	for {
		t, err := p.w.Next()
		if err != nil {
			return t, fmt.Errorf("line %d: unclosed quote", t.Line)
		}
		if t.Kind != NComment {
			return t, nil
		}
	}
}

func (p *nparser) block(inner bool) ([]NDirective, error) {
	var out []NDirective
	var cur *NDirective
	for {
		t, err := p.token()
		if err != nil {
			return nil, err
		}
		switch t.Kind {
		case NEnd:
			if cur != nil {
				return nil, fmt.Errorf("line %d: directive %s without “;”", cur.Line, cur.Name)
			}
			if inner {
				return nil, fmt.Errorf("unclosed block “{”")
			}
			return out, nil
		case NSemi:
			if cur == nil {
				if !p.w.Loose {
					return nil, errNotNginx // "unexpected ;" for nginx
				}
				continue
			}
			out = append(out, *cur)
			cur = nil
		case NOpen:
			if cur == nil {
				return nil, fmt.Errorf("line %d: block without a directive", t.Line)
			}
			if p.deep >= maxDepth {
				return nil, fmt.Errorf("line %d: more than %d nested blocks", t.Line, maxDepth)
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
		case NClose:
			if !inner {
				return nil, fmt.Errorf("line %d: unexpected “}”", t.Line)
			}
			if cur != nil {
				return nil, fmt.Errorf("line %d: directive %s without “;”", cur.Line, cur.Name)
			}
			return out, nil
		default:
			if cur == nil {
				cur = &NDirective{Name: t.Text(), Line: t.Line}
			} else {
				cur.Args = append(cur.Args, t.Text())
			}
		}
	}
}
