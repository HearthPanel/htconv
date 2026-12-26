// SPDX-License-Identifier: Apache-2.0

package i18n

// A tiny JSON reader for the dictionaries: objects, arrays and strings only. encoding/json would add about 1.9 MB
// to the WebAssembly build of the website, the dictionaries need none of it.

import (
	"errors"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

type jreader struct {
	s   []byte
	pos int
}

// parseJSON reads a value made of objects (map[string]any), arrays ([]any) and strings.
func parseJSON(b []byte) (any, error) {
	r := &jreader{s: b}
	v, err := r.value()
	if err != nil {
		return nil, err
	}
	if r.ws(); r.pos != len(r.s) {
		return nil, r.fail("extra data")
	}
	return v, nil
}

func (r *jreader) fail(msg string) error {
	return errors.New(msg + " at offset " + strconv.Itoa(r.pos))
}

func (r *jreader) ws() {
	for r.pos < len(r.s) {
		switch r.s[r.pos] {
		case ' ', '\t', '\n', '\r':
			r.pos++
		default:
			return
		}
	}
}

func (r *jreader) value() (any, error) {
	r.ws()
	if r.pos >= len(r.s) {
		return nil, r.fail("unexpected end")
	}
	switch r.s[r.pos] {
	case '{':
		r.pos++
		m := map[string]any{}
		r.ws()
		if r.pos < len(r.s) && r.s[r.pos] == '}' {
			r.pos++
			return m, nil
		}
		for {
			r.ws()
			if r.pos >= len(r.s) || r.s[r.pos] != '"' {
				return nil, r.fail("expected a key")
			}
			k, err := r.str()
			if err != nil {
				return nil, err
			}
			if r.ws(); r.pos >= len(r.s) || r.s[r.pos] != ':' {
				return nil, r.fail("expected ':'")
			}
			r.pos++
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			m[k] = v
			if r.ws(); r.pos < len(r.s) && r.s[r.pos] == ',' {
				r.pos++
				continue
			}
			if r.pos < len(r.s) && r.s[r.pos] == '}' {
				r.pos++
				return m, nil
			}
			return nil, r.fail("expected ',' or '}'")
		}
	case '[':
		r.pos++
		var a []any
		r.ws()
		if r.pos < len(r.s) && r.s[r.pos] == ']' {
			r.pos++
			return a, nil
		}
		for {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			a = append(a, v)
			if r.ws(); r.pos < len(r.s) && r.s[r.pos] == ',' {
				r.pos++
				continue
			}
			if r.pos < len(r.s) && r.s[r.pos] == ']' {
				r.pos++
				return a, nil
			}
			return nil, r.fail("expected ',' or ']'")
		}
	case '"':
		return r.str()
	}
	return nil, r.fail("only objects, arrays and strings are supported")
}

func (r *jreader) str() (string, error) {
	r.pos++ // opening quote
	var out []byte
	for r.pos < len(r.s) {
		c := r.s[r.pos]
		switch {
		case c == '"':
			r.pos++
			return string(out), nil
		case c < 0x20:
			return "", r.fail("control character in a string")
		case c != '\\':
			out = append(out, c)
			r.pos++
			continue
		}
		if r.pos+1 >= len(r.s) {
			break
		}
		e := r.s[r.pos+1]
		r.pos += 2
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			c1, ok := r.hex4()
			if !ok {
				return "", r.fail("bad \\u escape")
			}
			ru := rune(c1)
			if utf16.IsSurrogate(ru) {
				ru = utf8.RuneError
				if r.pos+1 < len(r.s) && r.s[r.pos] == '\\' && r.s[r.pos+1] == 'u' {
					r.pos += 2
					c2, ok := r.hex4()
					if !ok {
						return "", r.fail("bad \\u escape")
					}
					ru = utf16.DecodeRune(rune(c1), rune(c2))
				}
			}
			out = utf8.AppendRune(out, ru)
		default:
			return "", r.fail("bad escape")
		}
	}
	return "", r.fail("unterminated string")
}

func (r *jreader) hex4() (uint64, bool) {
	if r.pos+4 > len(r.s) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(r.s[r.pos:r.pos+4]), 16, 32)
	r.pos += 4
	return v, err == nil
}

// strMap converts an object of strings; anything else is an error.
func strMap(v any, what string) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New(what + ": not an object")
	}
	out := make(map[string]string, len(m))
	for k, x := range m {
		s, ok := x.(string)
		if !ok {
			return nil, errors.New(what + "." + k + ": not a string")
		}
		out[k] = s
	}
	return out, nil
}

func decodeDict(b []byte) (*Dict, error) {
	v, err := parseJSON(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	d := &Dict{}
	for k, x := range m {
		switch k {
		case "name":
			if d.Name, ok = x.(string); !ok {
				return nil, errors.New("name: not a string")
			}
		case "cli":
			if d.CLI, err = strMap(x, k); err != nil {
				return nil, err
			}
		case "notes":
			if d.Notes, err = strMap(x, k); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("unknown field " + strconv.Quote(k))
		}
	}
	return d, nil
}

func decodeCatalog(b []byte) ([]Message, error) {
	v, err := parseJSON(b)
	if err != nil {
		return nil, err
	}
	a, ok := v.([]any)
	if !ok {
		return nil, errors.New("not an array")
	}
	out := make([]Message, 0, len(a))
	for i, x := range a {
		m, err := strMap(x, "["+strconv.Itoa(i)+"]")
		if err != nil {
			return nil, err
		}
		out = append(out, Message{Key: m["key"], Src: m["src"], Mark: m["mark"]})
	}
	return out, nil
}
