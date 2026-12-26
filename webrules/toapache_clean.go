// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
	"slices"
	"strings"
)

// Values of nginx that .htaccess would read as something else: it is parsed line by line, and a type there can name a
// handler.

var (
	breakRe   = regexp.MustCompile(`[ \t]*[\r\n\x00][\s\x00]*`)
	setNameRe = regexp.MustCompile(`^\$(?:[A-Za-z0-9_]+|\{[A-Za-z0-9_]+\})$`)
	// scriptTypeRe — types that Apache takes for a handler when a file has none: it would run the file.
	scriptTypeRe = regexp.MustCompile(`(?i)php|x-httpd|cgi|server-parsed|x-script|^(?:type-map|send-as-is|default-handler|proxy:.*|[^/]*)$`)
)

// oneLine — s without line breaks: a line of .htaccess ends there, and the rest would become a directive of its own.
func oneLine(s string) string {
	if !strings.ContainsAny(s, "\r\n\x00") {
		return s
	}
	return breakRe.ReplaceAllString(s, " ")
}

// clean gives the directives as the translation may write them. The source stays as it was.
func (c *acv) clean(ds []NDirective) []NDirective {
	out := make([]NDirective, 0, len(ds))
	for _, x := range ds {
		cut := oneLine(x.Name) != x.Name
		x.Name = oneLine(x.Name)
		if slices.ContainsFunc(x.Args, func(a string) bool { return oneLine(a) != a }) {
			x.Args, cut = slices.Clone(x.Args), true
			for i, a := range x.Args {
				x.Args[i] = oneLine(a)
			}
		}
		if cut {
			c.note(x.Line, "%s: a line break inside a value became a space, .htaccess has one line per directive", x.Name)
		}
		switch x.Name {
		case "set":
			if len(x.Args) == 2 && strings.HasPrefix(x.Args[0], "$") && !setNameRe.MatchString(x.Args[0]) {
				c.note(x.Line, "set %s: not a variable name — not converted", x.Args[0])
				continue
			}
		case "auth_basic":
			if len(x.Args) == 1 && x.Args[0] == "" {
				x.Args = []string{"Restricted"} // nginx asks for the password with an empty realm too
			}
		case "default_type", keepTypeName:
			if len(x.Args) > 0 && scriptTypeRe.MatchString(x.Args[0]) {
				c.scriptType(x.Line, x.Args[0])
				continue
			}
		case "types":
			var ts []NDirective
			for _, t := range x.Block {
				if scriptTypeRe.MatchString(t.Name) {
					c.scriptType(t.Line, t.Name)
					continue
				}
				ts = append(ts, t)
			}
			if len(ts) == 0 && len(x.Block) > 0 {
				continue
			}
			x.Block = ts
		}
		if len(x.Block) > 0 {
			x.Block = c.clean(x.Block)
		}
		out = append(out, x)
	}
	return out
}

func (c *acv) scriptType(line int, t string) {
	c.note(line, "type %s is not converted: Apache may take it for a handler and run the files as scripts", t)
}

// endLine — a line of the output: Apache joins a line that ends with "\" with the next one.
func endLine(l string) string {
	if strings.HasSuffix(l, `\`) {
		l += " "
	}
	return l + "\n"
}
