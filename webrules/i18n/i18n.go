// SPDX-License-Identifier: Apache-2.0

// Package i18n translates the converter's messages. The core (package webrules) writes notes, parse errors and the
// "# …" comments of its output in English, the source language. messages.json is the catalog of the core strings that
// are messages (key: the first 10 hex digits of sha1 of the string, src: a Go format template with %s %d %v %q %w,
// %[n]v included); it is generated from the sources (go generate) and a test keeps it in step. Which string constants
// are messages a heuristic decides (catalog.Looks); an entry may carry "mark": "skip" (looks like a message but is
// not: SQL, a directive, a file name) or "keep" (a message the heuristic misses), and the generator keeps the marks.
// A language is one file <lang>.json:
//
//	{"name": "Russian", "cli": {"name": "message", …}, "notes": {"key": "text with {0} {1}", …}}
//
// "cli" holds the command line messages (Go format verbs), "notes" the translations of core strings by catalog key
// ({N} is the value of verb N, {N|one|few|many} a plural form chosen by it). The source language has no notes. A new
// language is a new file and nothing else; a missing message stays in English.
package i18n

//go:generate go run ./extract .. messages.json

import (
	"embed"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Source is the language the core writes in.
const Source = "en"

// Fallback is the language used when a dictionary or a message is missing: the source text itself.
const Fallback = Source

//go:embed *.json
var files embed.FS

// Message is one catalog entry.
type Message struct {
	Key  string `json:"key"`
	Src  string `json:"src"`
	Mark string `json:"mark,omitempty"` // "skip": not a message; "keep": a message the heuristic misses
}

// Dict is one language file.
type Dict struct {
	Name  string            `json:"name"`
	CLI   map[string]string `json:"cli"`
	Notes map[string]string `json:"notes"`
}

// Bundle is a catalog (messages.json) with its dictionaries (<lang>.json) in one directory. The package functions
// use the converter's bundle; another program keeps its own catalog in the same form with NewBundle.
type Bundle struct {
	fsys   fs.FS
	once   sync.Once
	dicts  map[string]*Dict
	msgCat []Message
	tr     *translator
	also   []*Bundle
}

// NewBundle reads a catalog and its dictionaries from the top directory of fsys (on first use). The bundles in also
// lend their messages too: a program whose strings embed converter messages passes Core() and translates both.
// Its own catalog and notes win over theirs.
func NewBundle(fsys fs.FS, also ...*Bundle) *Bundle { return &Bundle{fsys: fsys, also: also} }

var std = NewBundle(files)

// Core returns the converter's bundle.
func Core() *Bundle { return std }

func (b *Bundle) load() {
	b.dicts = map[string]*Dict{}
	ents, err := fs.ReadDir(b.fsys, ".")
	if err != nil {
		panic(err)
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := fs.ReadFile(b.fsys, e.Name())
		if err != nil {
			panic(err)
		}
		if e.Name() == "messages.json" {
			if b.msgCat, err = decodeCatalog(raw); err != nil {
				panic("i18n: messages.json: " + err.Error())
			}
			continue
		}
		d, err := decodeDict(raw)
		if err != nil {
			panic("i18n: " + e.Name() + ": " + err.Error())
		}
		b.dicts[strings.TrimSuffix(e.Name(), ".json")] = d
	}
	msgs := append([]Message(nil), b.msgCat...)
	notes := map[string]map[string]string{}
	add := func(dicts map[string]*Dict) {
		for lang, d := range dicts {
			if notes[lang] == nil {
				notes[lang] = map[string]string{}
			}
			for k, v := range d.Notes {
				if _, ok := notes[lang][k]; !ok {
					notes[lang][k] = v
				}
			}
		}
	}
	add(b.dicts)
	for _, o := range b.also {
		o.init()
		msgs = append(msgs, o.msgCat...)
		add(o.dicts)
	}
	b.tr = newTranslator(msgs, notes)
}

func (b *Bundle) init() *Bundle { b.once.Do(b.load); return b }

// Langs returns the codes of the available languages, sorted.
func (b *Bundle) Langs() []string {
	var l []string
	for k := range b.init().dicts {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// Has reports whether there is a dictionary for the language.
func (b *Bundle) Has(lang string) bool { _, ok := b.init().dicts[lang]; return ok }

// Get returns the dictionary of a language (nil if there is none).
func (b *Bundle) Get(lang string) *Dict { return b.init().dicts[lang] }

// Catalog returns the source strings catalog.
func (b *Bundle) Catalog() []Message { return b.init().msgCat }

// CLI returns a command line message in the language, in the source language when the language lacks it, or the key
// itself.
func (b *Bundle) CLI(lang, key string) string {
	for _, l := range []string{lang, Fallback} {
		if d := b.init().dicts[l]; d != nil {
			if s, ok := d.CLI[key]; ok && s != "" {
				return s
			}
		}
	}
	return key
}

// Text translates a source string. complete is false when no known message was found in it or part of it that looks
// like a message stayed in the source language; in the source language, or one without a dictionary, s comes back
// as it is and complete is true.
func (b *Bundle) Text(s, lang string) (string, bool) { return b.init().tr.text(s, lang) }

// insideQuotes gives the numbers of the lines that begin inside a quoted value of nginx directives: "# …" there is a
// part of the value, and other text in its place could close the quote. Nothing for .htaccess, where a line is a
// directive: nginx directives end with ";" or "}".
func insideQuotes(s string) map[int]bool {
	in := map[int]bool{}
	line, last := 0, byte(0)
	quote, word := byte(0), false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\n' {
			line++
			if quote != 0 {
				in[line] = true
			}
		}
		switch {
		case ch == '\\':
			if i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
			word, last = true, ch
		case quote != 0:
			if ch == quote {
				quote, word = 0, false
			}
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			word = false
		case ch == ';' || ch == '{' && !(word && s[i-1] == '$') || ch == '}' && !word:
			word, last = false, ch
		case !word && ch == '#':
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case !word && (ch == '"' || ch == '\''):
			quote, last = ch, ch
		default:
			word, last = true, ch
		}
	}
	if last != ';' && last != '}' {
		return nil
	}
	return in
}

// Output translates the "# …" comments of converter output.
func (b *Bundle) Output(out, lang string) string {
	b.init()
	notes := b.tr.notes[lang]
	if lang == Source || notes == nil {
		return out
	}
	lines := strings.Split(out, "\n")
	inside := insideQuotes(out)
	for i, line := range lines {
		if inside[i] {
			continue
		}
		m := commentRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if r := b.tr.run(notes, m[2]); r.cov > 0 {
			lines[i] = m[1] + r.out
		}
	}
	return strings.Join(lines, "\n")
}

// Langs returns the codes of the converter's languages, sorted.
func Langs() []string { return std.Langs() }

// Has reports whether the converter has a dictionary for the language.
func Has(lang string) bool { return std.Has(lang) }

// Get returns the converter's dictionary of a language (nil if there is none).
func Get(lang string) *Dict { return std.Get(lang) }

// Catalog returns the core strings catalog.
func Catalog() []Message { return std.Catalog() }

// CLI returns a converter command line message (see Bundle.CLI).
func CLI(lang, key string) string { return std.CLI(lang, key) }

// FromLocale gives the language code of a POSIX locale ("ru_RU.UTF-8" → "ru"), "" for C / POSIX or an empty value.
func FromLocale(l string) string {
	l = strings.ToLower(l)
	if l == "" || l == "c" || l == "posix" || strings.HasPrefix(l, "c.") || strings.HasPrefix(l, "posix.") {
		return ""
	}
	if i := strings.IndexAny(l, "_.@-"); i >= 0 {
		l = l[:i]
	}
	return l
}

// FromEnv picks the language of a command line tool the way other tools do: the first set variable of LC_ALL,
// LC_MESSAGES, LANG names the locale; a locale language with a dictionary (has) gives that language, anything else —
// no locale, C / POSIX, a language without a dictionary — gives English. One rule for htconv and hp-migrate.
func FromEnv(getenv func(string) string, has func(string) bool) string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := getenv(k); v != "" {
			if l := FromLocale(v); l != "" && has(l) {
				return l
			}
			return Fallback
		}
	}
	return Fallback
}

// Text translates a core string (see Bundle.Text).
func Text(s, lang string) (string, bool) { return std.Text(s, lang) }

// Output translates the "# …" comments of converter output.
func Output(out, lang string) string { return std.Output(out, lang) }

var (
	commentRe = regexp.MustCompile(`^(\s*#\s?)(.*)$`)
	verbRe    = regexp.MustCompile(`%(%|(?:\[(\d+)\])?[-+# 0-9.]*[sdvqwxf])`)
	argRe     = regexp.MustCompile(`\{(\d+)((?:\|[^{}|]*)*)\}`)
)

// verbArgs returns, for every verb of a Go format template (%% left out), the number of the value it prints: values
// are counted as fmt does, and an index %[n]s moves the count.
func verbArgs(src string) []int {
	var out []int
	next := 0
	for _, m := range verbRe.FindAllStringSubmatch(src, -1) {
		if m[1] == "%" {
			continue
		}
		if m[2] != "" {
			next = atoi(m[2]) - 1
		}
		out = append(out, next)
		next++
	}
	return out
}

// VerbCount is the number of values a core template takes (%% does not count).
func VerbCount(src string) int {
	n := 0
	for _, a := range verbArgs(src) {
		n = max(n, a+1)
	}
	return n
}

// Placeholders returns the distinct {N} numbers used in a translation, plural selectors {N|one|other} included.
func Placeholders(s string) map[int]bool {
	used := map[int]bool{}
	for _, m := range argRe.FindAllStringSubmatch(s, -1) {
		used[atoi(m[1])] = true
	}
	return used
}

// PluralSelectors is the number of {N|…} forms in a translation. Each one may stand for a value of the source that
// only carried a plural word (the English core passes "key" / "keys" as a value of its own), so a translation may
// leave out as many values as it has selectors.
func PluralSelectors(s string) int {
	k := 0
	for _, m := range argRe.FindAllStringSubmatch(s, -1) {
		if m[2] != "" {
			k++
		}
	}
	return k
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// pluralForm picks one of the forms of {N|…} for the number n: two forms — one (n == 1) and other; three forms —
// the Slavic one (1, 21, 101), few (2–4, 22–24) and many; otherwise the last form.
func pluralForm(forms []string, num string) string {
	n := 0
	ok := num != ""
	for _, c := range num {
		if c < '0' || c > '9' {
			ok = false
			break
		}
		n = n*10 + int(c-'0')
	}
	switch {
	case !ok:
		return forms[len(forms)-1]
	case len(forms) == 2:
		if n == 1 {
			return forms[0]
		}
		return forms[1]
	case len(forms) == 3:
		switch d, h := n%10, n%100; {
		case d == 1 && h != 11:
			return forms[0]
		case d >= 2 && d <= 4 && (h < 12 || h > 14):
			return forms[1]
		}
		return forms[2]
	}
	return forms[len(forms)-1]
}

type template struct {
	key     string
	re      *regexp.Regexp
	args    []int // the value number of every group
	literal int   // letters in the constant part: longer templates are more precise
}

type plain struct{ src, key string }

type translator struct {
	exact     map[string]string
	plains    []plain // exact strings in catalog order (for the known tail)
	templates []template
	fragments []plain                      // exact strings of several words, longest first
	notes     map[string]map[string]string // language → key → translation
}

// templateRegex turns a Go format template into a regular expression: %d becomes a number, the other verbs (%s %v %q
// %w, %.1f …) lazy groups. args is the value number of every group.
func templateRegex(src string) (*regexp.Regexp, []int, int) {
	var b strings.Builder
	b.WriteString(`(?s)^`)
	nums := verbArgs(src)
	var args []int
	literal, last := 0, 0
	for _, ix := range verbRe.FindAllStringSubmatchIndex(src, -1) {
		lit := src[last:ix[0]]
		b.WriteString(regexp.QuoteMeta(lit))
		literal += letters(lit)
		switch v := src[ix[2]:ix[3]]; {
		case v == "%":
			b.WriteString("%")
		case strings.HasSuffix(v, "d"):
			b.WriteString(`(-?\d+)`)
			args = append(args, nums[len(args)])
		default:
			b.WriteString(`(.*?)`) // a value may be empty (e.g. a trailing hint)
			args = append(args, nums[len(args)])
		}
		last = ix[1]
	}
	tail := src[last:]
	b.WriteString(regexp.QuoteMeta(tail))
	literal += letters(tail)
	b.WriteString(`$`)
	return regexp.MustCompile(b.String()), args, literal
}

func newTranslator(msgs []Message, notes map[string]map[string]string) *translator {
	t := &translator{exact: map[string]string{}, notes: notes}
	for _, m := range msgs {
		if m.Mark == "skip" {
			continue
		}
		re, args, literal := templateRegex(m.Src)
		if len(args) == 0 {
			p := strings.ReplaceAll(m.Src, "%%", "%")
			t.exact[p] = m.Key
			t.plains = append(t.plains, plain{p, m.Key})
			if len([]rune(p)) >= 6 && strings.Contains(p, " ") {
				t.fragments = append(t.fragments, plain{p, m.Key})
			}
			continue
		}
		t.templates = append(t.templates, template{m.Key, re, args, literal})
	}
	sort.SliceStable(t.templates, func(i, j int) bool { return t.templates[i].literal > t.templates[j].literal })
	sort.SliceStable(t.fragments, func(i, j int) bool {
		return len([]rune(t.fragments[i].src)) > len([]rune(t.fragments[j].src))
	})
	return t
}

// result is a translation: cov counts the letters of the text that known messages account for (the values put
// into them are not counted), complete is false when a part that looks like a message had no translation.
type result struct {
	out      string
	cov      int
	complete bool
}

func (t *translator) text(s, lang string) (string, bool) {
	notes := t.notes[lang]
	if lang == Source || notes == nil {
		return s, true
	}
	r := t.run(notes, s)
	return r.out, r.complete && r.cov > 0
}

func (t *translator) run(notes map[string]string, s string) result {
	w := &walk{t: t, notes: notes, memo: map[string]result{}}
	return w.translate(s, 0)
}

type walk struct {
	t     *translator
	notes map[string]string
	memo  map[string]result
	steps int
}

// maxSteps bounds the readings tried for one text: names and arguments of a site's owner go into the notes, and each
// ": " in them doubles the places to split. A usual note takes a few dozen.
const maxSteps = 3000

// translate looks for the reading of text that known messages cover best: the whole text, a template with its values
// (each value translated in turn when it is a message itself), a message with a known tail, a prefix before ": ",
// known phrases inside.
func (w *walk) translate(text string, depth int) result {
	if r, ok := w.memo[text]; ok {
		return r
	}
	t := w.t
	if k, ok := t.exact[text]; ok && w.notes[k] != "" {
		return result{w.notes[k], letters(text), true}
	}
	best := result{text, 0, false}
	if w.steps++; w.steps > maxSteps {
		return best
	}
	consider := func(r result) {
		if r.cov > best.cov || r.cov == best.cov && r.cov > 0 && r.complete && !best.complete {
			best = r
		}
	}
	if depth < 4 {
		// a template's values add to its coverage, so only the text's own letters bound what it can reach
		total := letters(text)
		for _, tp := range t.templates {
			note := w.notes[tp.key]
			if note == "" || best.cov >= total {
				continue
			}
			m := tp.re.FindStringSubmatch(text)
			if m == nil {
				continue
			}
			r := result{cov: tp.literal, complete: true}
			raw, args := map[int]string{}, map[int]string{}
			for i, a := range m[1:] {
				n := tp.args[i]
				if _, ok := raw[n]; ok {
					continue
				}
				raw[n] = a
				ar := w.translate(a, depth+1)
				r.cov += ar.cov
				r.complete = r.complete && (ar.cov == 0 || ar.complete)
				args[n] = ar.out
			}
			r.out = argRe.ReplaceAllStringFunc(note, func(s string) string {
				p := argRe.FindStringSubmatch(s)
				n := atoi(p[1])
				a, ok := args[n]
				switch {
				case !ok:
					return s
				case p[2] != "":
					return pluralForm(strings.Split(p[2][1:], "|"), raw[n])
				}
				return a
			})
			consider(r)
		}
		// a message with a known tail appended after a space (the core writes "… only 2xx" + " and 304")
		for _, p := range t.plains {
			if w.notes[p.key] == "" || len(text) <= len(p.src)+1 || !strings.HasSuffix(text, " "+p.src) {
				continue
			}
			if h := w.translate(text[:len(text)-len(p.src)-1], depth+1); h.cov > 0 {
				consider(result{h.out + " " + w.notes[p.key], h.cov + letters(p.src), h.complete})
			}
		}
		// a prefix before ": " (a directive or file name the caller put in front, or a message of its own)
		for i := 0; ; {
			j := strings.Index(text[i:], ": ")
			if j < 0 {
				break
			}
			i += j
			if rest := w.translate(text[i+2:], depth+1); rest.cov > 0 {
				head := w.translate(text[:i], depth+1)
				consider(result{head.out + ": " + rest.out, head.cov + rest.cov, (head.cov == 0 || head.complete) && rest.complete})
			}
			i += 2
		}
	}
	// compound text: translate the known phrases
	out, cov := text, 0
	for _, f := range t.fragments {
		if s := w.notes[f.key]; s != "" && strings.Contains(out, f.src) {
			var n int
			out, n = replaceWords(out, f.src, s)
			cov += n * letters(f.src)
		}
	}
	consider(result{out, cov, false})
	w.memo[text] = best
	return best
}

// replaceWords replaces old with new where old stands as whole words (no letter or digit right before or after).
func replaceWords(s, old, repl string) (string, int) {
	var b strings.Builder
	n := 0
	for {
		i := strings.Index(s, old)
		if i < 0 {
			b.WriteString(s)
			return b.String(), n
		}
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(old):])
		if i > 0 && isWord(before) || i+len(old) < len(s) && isWord(after) {
			b.WriteString(s[:i+1])
			s = s[i+1:]
			continue
		}
		b.WriteString(s[:i])
		b.WriteString(repl)
		s = s[i+len(old):]
		n++
	}
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// letters counts the letters of s: punctuation and spaces of a template say nothing about the text being a message.
func letters(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			n++
		}
	}
	return n
}
