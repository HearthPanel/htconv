// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"strings"
)

// <If> expressions with "&&", "||", "!" and parentheses (a subset of ap_expr). The condition model is a conjunction of
// comparisons ([]IfCond), so the expression is reduced to it with De Morgan's laws: "!(A || B)" → "!A && !B". An
// expression that can't be reduced this way (a positive "||", a negated "&&") is not translated.

type ifNode struct {
	op   byte // 'a': comparison, '!' , '&', '|'
	atom string
	l, r *ifNode
}

type ifLexer struct {
	s   string
	pos int
}

func (p *ifLexer) space() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *ifLexer) peek(t string) bool {
	p.space()
	return strings.HasPrefix(p.s[p.pos:], t)
}

func (p *ifLexer) or() (*ifNode, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek("||") {
		p.pos += 2
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		l = &ifNode{op: '|', l: l, r: r}
	}
	return l, nil
}

func (p *ifLexer) and() (*ifNode, error) {
	l, err := p.unary()
	if err != nil {
		return nil, err
	}
	for p.peek("&&") {
		p.pos += 2
		r, err := p.unary()
		if err != nil {
			return nil, err
		}
		l = &ifNode{op: '&', l: l, r: r}
	}
	return l, nil
}

func (p *ifLexer) unary() (*ifNode, error) {
	switch {
	case p.peek("!") && !p.peek("!~") && !p.peek("!="):
		p.pos++
		n, err := p.unary()
		if err != nil {
			return nil, err
		}
		return &ifNode{op: '!', l: n}, nil
	case p.peek("("):
		p.pos++
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.peek(")") {
			return nil, fmt.Errorf("missing “)”")
		}
		p.pos++
		return n, nil
	case p.peek("%{"):
		return p.atom()
	}
	return nil, fmt.Errorf("cannot parse from %q", p.s[p.pos:])
}

// atom parses "%{VAR} op right_side"; the right side is a quoted string or a regex /re/, m#re# with flags.
func (p *ifLexer) atom() (*ifNode, error) {
	start := p.pos
	end := strings.IndexByte(p.s[p.pos:], '}')
	if end < 0 {
		return nil, fmt.Errorf("missing “}”")
	}
	p.pos += end + 1
	p.space()
	if p.pos+2 > len(p.s) {
		return nil, fmt.Errorf("missing comparison")
	}
	op := p.s[p.pos : p.pos+2]
	if op != "=~" && op != "!~" && op != "==" && op != "!=" {
		return nil, fmt.Errorf("operator %q is not converted", op)
	}
	p.pos += 2
	p.space()
	if p.pos >= len(p.s) {
		return nil, fmt.Errorf("missing right-hand side")
	}
	c := p.s[p.pos]
	var delim byte
	switch {
	case c == '\'' || c == '"':
		delim = c
	case c == '/':
		delim = '/'
	case c == 'm' && p.pos+1 < len(p.s):
		p.pos++
		delim = p.s[p.pos]
	default:
		return nil, fmt.Errorf("cannot parse the right-hand side %q", p.s[p.pos:])
	}
	p.pos++
	for p.pos < len(p.s) && p.s[p.pos] != delim {
		if p.s[p.pos] == '\\' {
			p.pos++
		}
		p.pos++
	}
	if p.pos >= len(p.s) {
		return nil, fmt.Errorf("the right-hand side is not closed")
	}
	p.pos++
	for p.pos < len(p.s) && p.s[p.pos] >= 'a' && p.s[p.pos] <= 'z' {
		p.pos++
	}
	return &ifNode{op: 'a', atom: p.s[start:p.pos]}, nil
}

// conj returns the conditions that must all hold for n (negated if neg) to be true.
func (n *ifNode) conj(neg bool) ([]IfCond, error) {
	switch {
	case n.op == 'a':
		c, err := parseIfExpr(n.atom)
		if err != nil {
			return nil, err
		}
		c.Neg = c.Neg != neg
		return []IfCond{c}, nil
	case n.op == '!':
		return n.l.conj(!neg)
	case (n.op == '&' && !neg) || (n.op == '|' && neg):
		a, err := n.l.conj(neg)
		if err != nil {
			return nil, err
		}
		b, err := n.r.conj(neg)
		if err != nil {
			return nil, err
		}
		return append(a, b...), nil
	}
	return nil, fmt.Errorf("“||” (or a negated “&&”) cannot be reduced to one set of conditions")
}

// maxIfAlts caps the alternatives an expression is split into.
const maxIfAlts = 16

// alts returns the sets of conditions of which one must hold for n (negated if neg) to be true; nil: too many or not parsed.
func (n *ifNode) alts(neg bool) [][]IfCond {
	switch {
	case n.op == 'a':
		c, err := parseIfExpr(n.atom)
		if err != nil {
			return nil
		}
		c.Neg = c.Neg != neg
		return [][]IfCond{{c}}
	case n.op == '!':
		return n.l.alts(!neg)
	}
	a, b := n.l.alts(neg), n.r.alts(neg)
	if a == nil || b == nil {
		return nil
	}
	if (n.op == '|') != neg {
		if len(a)+len(b) > maxIfAlts {
			return nil
		}
		return append(a, b...)
	}
	if len(a)*len(b) > maxIfAlts {
		return nil
	}
	var out [][]IfCond
	for _, x := range a {
		for _, y := range b {
			out = append(out, append(append([]IfCond{}, x...), y...))
		}
	}
	return out
}

// parseIfAlts parses an <If> expression with "||" as alternatives.
func parseIfAlts(s string) [][]IfCond {
	n, err := parseIfNode(s)
	if err != nil {
		return nil
	}
	return n.alts(false)
}

func parseIfNode(s string) (*ifNode, error) {
	p := &ifLexer{s: s}
	n, err := p.or()
	if err == nil {
		p.space()
		if p.pos != len(s) {
			err = fmt.Errorf("unexpected %q", s[p.pos:])
		}
	}
	return n, err
}

// parseIfConj parses an <If> expression as a set of "and" conditions.
func parseIfConj(s string) ([]IfCond, error) {
	n, err := parseIfNode(s)
	if err != nil {
		return nil, fmt.Errorf("expression %q: %v", s, err)
	}
	cs, err := n.conj(false)
	if err != nil {
		return nil, fmt.Errorf("expression %q: %v", s, err)
	}
	return cs, nil
}
