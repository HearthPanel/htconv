// SPDX-License-Identifier: Apache-2.0

// Package i18n translates the converter's messages. The core (package webrules) writes notes, parse errors and the
// "# …" comments of its output in Russian, the source language. messages.json is the catalog of all core strings with
// Cyrillic (key: the first 10 hex digits of sha1 of the string, src: a Go format template with %s %d %v %q); it is
// generated from the sources (go generate) and a test keeps it in step. A language is one file <lang>.json:
//
//	{"name": "English", "cli": {"name": "message", …}, "notes": {"key": "text with {0} {1}", …}}
//
// "cli" holds the command line messages (Go format verbs as in the Russian ones), "notes" the translations of core
// strings by catalog key. A new language is a new file and nothing else; a missing message falls back to English.
package i18n

//go:generate go run ./extract .. messages.json

import (
	"embed"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// Source is the language the core writes in.
const Source = "ru"

// Fallback is the language used when a dictionary or a message is missing.
const Fallback = "en"

//go:embed *.json
var files embed.FS

// Message is one catalog entry.
type Message struct {
	Key string `json:"key"`
	Src string `json:"src"`
}

// Dict is one language file.
type Dict struct {
	Name  string            `json:"name"`
	CLI   map[string]string `json:"cli"`
	Notes map[string]string `json:"notes"`
}

var (
	once   sync.Once
	dicts  map[string]*Dict
	msgCat []Message
	tr     *translator
)

func load() {
	dicts = map[string]*Dict{}
	ents, err := files.ReadDir(".")
	if err != nil {
		panic(err)
	}
	for _, e := range ents {
		b, err := files.ReadFile(e.Name())
		if err != nil {
			panic(err)
		}
		if e.Name() == "messages.json" {
			if msgCat, err = decodeCatalog(b); err != nil {
				panic("i18n: messages.json: " + err.Error())
			}
			continue
		}
		d, err := decodeDict(b)
		if err != nil {
			panic("i18n: " + e.Name() + ": " + err.Error())
		}
		dicts[strings.TrimSuffix(e.Name(), ".json")] = d
	}
	tr = newTranslator(msgCat)
}

// Langs returns the codes of the available languages, sorted.
func Langs() []string {
	once.Do(load)
	var l []string
	for k := range dicts {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// Has reports whether there is a dictionary for the language.
func Has(lang string) bool {
	once.Do(load)
	_, ok := dicts[lang]
	return ok
}

// Get returns the dictionary of a language (nil if there is none).
func Get(lang string) *Dict {
	once.Do(load)
	return dicts[lang]
}

// Catalog returns the core strings catalog.
func Catalog() []Message {
	once.Do(load)
	return msgCat
}

// CLI returns a command line message in the language, in English when the language lacks it, or the key itself.
func CLI(lang, key string) string {
	once.Do(load)
	for _, l := range []string{lang, Fallback} {
		if d := dicts[l]; d != nil {
			if s, ok := d.CLI[key]; ok && s != "" {
				return s
			}
		}
	}
	return key
}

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

// Text translates a core string; complete is false when part of it stayed in the source language.
func Text(s, lang string) (string, bool) {
	once.Do(load)
	return tr.translate(s, lang, 0)
}

// Output translates the "# …" comments of converter output.
func Output(out, lang string) string {
	once.Do(load)
	if lang == Source || !hasCyr(out) {
		return out
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		m := commentRe.FindStringSubmatch(line)
		if m == nil || !hasCyr(m[2]) {
			continue
		}
		t, _ := tr.translate(m[2], lang, 0)
		lines[i] = m[1] + t
	}
	return strings.Join(lines, "\n")
}

var (
	commentRe = regexp.MustCompile(`^(\s*#\s?)(.*)$`)
	verbRe    = regexp.MustCompile(`%(%|[sdvq])`)
	argRe     = regexp.MustCompile(`\{(\d+)((?:\|[^{}|]*)*)\}`)
)

func hasCyr(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cyrillic, r) {
			return true
		}
	}
	return false
}

// VerbCount is the number of values a core template takes (%% does not count).
func VerbCount(src string) int {
	n := 0
	for _, m := range verbRe.FindAllStringSubmatch(src, -1) {
		if m[1] != "%" {
			n++
		}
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
// only carried a plural word (the Russian core passes "ключ" / "ключа" / "ключей" separately), so a translation may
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
	literal int // length of the constant part: longer templates are more precise
}

type plain struct{ src, key string }

type translator struct {
	exact     map[string]string
	plains    []plain // exact strings in catalog order (for the known tail)
	templates []template
	fragments []plain // exact strings of 6+ characters, longest first
}

// templateRegex turns a Go format template into a regular expression: %s %v %q become lazy groups, %d a number.
func templateRegex(src string) (*regexp.Regexp, int, int) {
	var b strings.Builder
	b.WriteString(`(?s)^`)
	args, literal, last := 0, 0, 0
	for _, ix := range verbRe.FindAllStringSubmatchIndex(src, -1) {
		lit := src[last:ix[0]]
		b.WriteString(regexp.QuoteMeta(lit))
		literal += len([]rune(lit))
		switch src[ix[2]:ix[3]] {
		case "%":
			b.WriteString("%")
			literal++
		case "d":
			b.WriteString(`(-?\d+)`)
			args++
		default:
			b.WriteString(`(.*?)`) // a value may be empty (e.g. a trailing hint)
			args++
		}
		last = ix[1]
	}
	tail := src[last:]
	b.WriteString(regexp.QuoteMeta(tail))
	literal += len([]rune(tail))
	b.WriteString(`$`)
	return regexp.MustCompile(b.String()), args, literal
}

func newTranslator(msgs []Message) *translator {
	t := &translator{exact: map[string]string{}}
	for _, m := range msgs {
		re, args, literal := templateRegex(m.Src)
		if args == 0 {
			p := strings.ReplaceAll(m.Src, "%%", "%")
			t.exact[p] = m.Key
			t.plains = append(t.plains, plain{p, m.Key})
			if len([]rune(p)) >= 6 {
				t.fragments = append(t.fragments, plain{p, m.Key})
			}
			continue
		}
		t.templates = append(t.templates, template{m.Key, re, literal})
	}
	sort.SliceStable(t.templates, func(i, j int) bool { return t.templates[i].literal > t.templates[j].literal })
	sort.SliceStable(t.fragments, func(i, j int) bool {
		return len([]rune(t.fragments[i].src)) > len([]rune(t.fragments[j].src))
	})
	return t
}

func (t *translator) translate(text, lang string, depth int) (string, bool) {
	if lang == Source || !hasCyr(text) {
		return text, true
	}
	d := dicts[lang]
	if d == nil {
		d = dicts[Fallback]
	}
	note := func(k string) string {
		if s := d.Notes[k]; s != "" {
			return s
		}
		return dicts[Fallback].Notes[k]
	}
	if k, ok := t.exact[text]; ok && note(k) != "" {
		return note(k), true
	}
	// candidates that left part of the text untranslated: the one with the least source text left wins
	best, bestLeft := text, cyrCount(text)
	consider := func(s string) {
		if n := cyrCount(s); n < bestLeft {
			best, bestLeft = s, n
		}
	}
	if depth < 4 {
		for _, tp := range t.templates {
			m := tp.re.FindStringSubmatch(text)
			if m == nil || note(tp.key) == "" {
				continue
			}
			complete := true
			args := make([]string, len(m)-1)
			for i, a := range m[1:] {
				s, ok := t.translate(a, lang, depth+1)
				complete = complete && ok
				args[i] = s
			}
			out := argRe.ReplaceAllStringFunc(note(tp.key), func(s string) string {
				p := argRe.FindStringSubmatch(s)
				n := atoi(p[1])
				switch {
				case n >= len(args):
					return s
				case p[2] != "":
					return pluralForm(strings.Split(p[2][1:], "|"), m[1+n])
				}
				return args[n]
			})
			if complete {
				return out, true
			}
			consider(out)
		}
		// a message with a known tail appended after a space (the core writes "… only 2xx" + " и 304")
		for _, p := range t.plains {
			if note(p.key) == "" || len(text) <= len(p.src)+1 || !strings.HasSuffix(text, " "+p.src) {
				continue
			}
			if head, ok := t.translate(text[:len(text)-len(p.src)-1], lang, depth+1); ok {
				return head + " " + note(p.key), true
			}
		}
		// a prefix without source text before ": " (a directive or file name the caller put in front)
		for i := 0; ; {
			j := strings.Index(text[i:], ": ")
			if j < 0 {
				break
			}
			i += j
			if hasCyr(text[:i]) {
				break
			}
			rest, ok := t.translate(text[i+2:], lang, depth+1)
			if ok {
				return text[:i+2] + rest, true
			}
			consider(text[:i+2] + rest)
			i += 2
		}
	}
	// compound text: translate the known pieces
	out := text
	for _, f := range t.fragments {
		if s := note(f.key); s != "" && strings.Contains(out, f.src) {
			out = strings.ReplaceAll(out, f.src, s)
		}
	}
	if !hasCyr(out) {
		return out, true
	}
	consider(out)
	return best, false
}

func cyrCount(s string) int {
	n := 0
	for _, r := range s {
		if unicode.Is(unicode.Cyrillic, r) {
			n++
		}
	}
	return n
}
