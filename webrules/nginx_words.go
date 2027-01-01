// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strconv"
	"strings"
)

// The words of an nginx configuration text are read in one place, here. ParseNginx, the importers of internal/panel and
// the tests build their directives from these words, so a quote, a backslash or a comment means the same to all of them.
// The reading follows ngx_conf_read_token; where the converter is more forgiving than nginx, NWords.Loose says how.

// NTokenKind is what NWords.Next has read.
type NTokenKind uint8

const (
	NEnd     NTokenKind = iota // the text is over
	NWord                      // a word or a string
	NSemi                      // ";"
	NOpen                      // "{"
	NClose                     // "}"
	NComment                   // "#" to the end of the line
)

// NToken is a word, a comment or one of ";", "{", "}".
type NToken struct {
	Kind   NTokenKind
	Raw    string // a word as written, without its quotes; a comment with its "#"
	Quoted bool
	Line   int // where it starts
	Pos    int // its first byte in the text (of a string, the quote)
	End    int // the byte after it
}

// Word is the word as nginx keeps it: \" \' \\ give the character, \t \r \n a control character, a "\" before anything
// else stays.
func (t NToken) Word() string { return nUnescape(t.Raw, true) }

// Text is Word with \t \r \n left as written. The converter writes the word into another configuration, where a line
// break inside a word would end the directive, and in a regular expression both spellings mean the same.
func (t NToken) Text() string { return nUnescape(t.Raw, false) }

// What NWords.Next refuses. The one who reads names it in their own words, with NToken.Line or NWords.Line, so the
// errors themselves carry no text for a person.
var (
	ErrNUnfinished error = nWordsErr(1) // the text ends inside a word or a string
	ErrNNoSpace    error = nWordsErr(2) // no space after a string
)

type nWordsErr uint8

func (e nWordsErr) Error() string { return "nwords" + strconv.Itoa(int(e)) }

// NWords reads an nginx configuration text word by word. A quote opens a string only at the start of a word, "#" starts
// a comment only there too, "\" takes the next character into the word, "{" right after "$" is a part of the word.
type NWords struct {
	// Loose is how the converter reads a text that nginx refuses (ParseNginx tries the reading of nginx first). Such a
	// text is what a person pasted, and a rule must not be lost over a slip, so in an unquoted word and after a string
	// the loose reading departs from nginx:
	//   - "{" stays in the word if it starts a quantifier ("\d{2}", "{1,3}") or a brace is already open, and then its
	//     "}" stays too; nginx ends the word at any "{" that does not follow "$";
	//   - "{" after "\$" stays in the word as well; for nginx "\$" is not the start of a variable;
	//   - "}" outside such braces ends the word; for nginx it is a part of the word;
	//   - a text may end in the middle of a word; nginx wants ";" or "{" after it;
	//   - a word may follow a string at once (`"a"b` is two words); nginx refuses that.
	Loose bool

	s    string
	i    int
	line int
}

// NewNWords reads text; loose is NWords.Loose.
func NewNWords(text string, loose bool) *NWords { return &NWords{Loose: loose, s: text, line: 1} }

// Line is the line the reading has come to.
func (w *NWords) Line() int { return w.line }

// Next returns the next token; after the last one its Kind is NEnd. With an error the token keeps where it started.
func (w *NWords) Next() (NToken, error) {
	s := w.s
	for w.i < len(s) && nSpace(s[w.i]) {
		if s[w.i] == '\n' {
			w.line++
		}
		w.i++
	}
	t := NToken{Line: w.line, Pos: w.i, End: w.i}
	if w.i >= len(s) {
		return t, nil
	}
	switch c := s[w.i]; c {
	case '#':
		for w.i < len(s) && s[w.i] != '\n' {
			w.i++
		}
		t.Kind, t.Raw, t.End = NComment, s[t.Pos:w.i], w.i
		return t, nil
	case ';', '{', '}':
		w.i++
		t.Kind, t.End = NSemi, w.i
		if c == '{' {
			t.Kind = NOpen
		} else if c == '}' {
			t.Kind = NClose
		}
		return t, nil
	case '"', '\'':
		return w.quoted(t, c)
	}
	if w.Loose {
		return w.looseWord(t)
	}
	return w.word(t)
}

func nSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// quoted reads a string up to its quote q.
func (w *NWords) quoted(t NToken, q byte) (NToken, error) {
	s := w.s
	w.i++
	from := w.i
	for w.i < len(s) && s[w.i] != q {
		if s[w.i] == '\\' {
			if w.i++; w.i >= len(s) {
				break
			}
		}
		if s[w.i] == '\n' {
			w.line++
		}
		w.i++
	}
	if w.i >= len(s) {
		return t, ErrNUnfinished
	}
	t.Kind, t.Raw, t.Quoted = NWord, s[from:w.i], true
	w.i++
	t.End = w.i
	if !w.Loose && w.i < len(s) && !nSpace(s[w.i]) && s[w.i] != ';' && s[w.i] != '{' && s[w.i] != ')' {
		return t, ErrNNoSpace
	}
	return t, nil
}

// word reads an unquoted word as nginx does.
func (w *NWords) word(t NToken) (NToken, error) {
	s := w.s
	variable := false
	for w.i < len(s) {
		c := s[w.i]
		if c == '{' && variable {
			w.i++ // the flag stays, as in nginx: "${{" is still one word
			continue
		}
		variable = c == '$'
		if c == '\\' {
			if w.i+1 < len(s) && s[w.i+1] == '\n' {
				w.line++
			}
			if w.i += 2; w.i > len(s) {
				w.i = len(s)
			}
			continue
		}
		if nSpace(c) || c == ';' || c == '{' {
			t.Kind, t.Raw, t.End = NWord, s[t.Pos:w.i], w.i
			return t, nil
		}
		w.i++
	}
	return t, ErrNUnfinished
}

// looseWord reads an unquoted word as the converter does, see NWords.Loose.
func (w *NWords) looseWord(t NToken) (NToken, error) {
	s := w.s
	depth := 0 // curly braces inside the word (${var}, \d{2})
	for w.i < len(s) {
		c := s[w.i]
		if c == '\\' && w.i+1 < len(s) {
			if s[w.i+1] == '\n' {
				w.line++
			}
			w.i += 2
			continue
		}
		if nSpace(c) || c == ';' || c == '}' && depth == 0 {
			break
		}
		if c == '{' {
			if s[w.i-1] != '$' && depth == 0 && !nQuant(s[w.i:]) {
				break
			}
			depth++
		} else if c == '}' {
			depth--
		}
		w.i++
	}
	t.Kind, t.Raw, t.End = NWord, s[t.Pos:w.i], w.i
	return t, nil
}

// nQuant reports "{n}", "{n,}", "{n,m}" at the start of s: a quantifier of an unquoted regular expression.
func nQuant(s string) bool {
	j := 1
	for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == ',') {
		j++
	}
	return j > 1 && j < len(s) && s[j] == '}'
}

// nUnescape removes the "\" before a quote and before another "\"; control also turns \t \r \n into the characters.
func nUnescape(raw string, control bool) string {
	if strings.IndexByte(raw, '\\') < 0 {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			n := raw[i+1]
			if j := strings.IndexByte(`trn`, n); n == '"' || n == '\'' || n == '\\' || control && j >= 0 {
				if j >= 0 {
					n = "\t\r\n"[j]
				}
				b.WriteByte(n)
				i++
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}
