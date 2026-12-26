// SPDX-License-Identifier: Apache-2.0

// Package catalog collects from Go sources the string constants that are messages (notes, parse errors, comments in
// the output) for a translation catalog messages.json: package webrules for i18n/messages.json, the sources of a
// program for its own catalog. Strings of several lines are split; a leading "#" (a comment in the output) is dropped.
// A line is a message when Looks says so, or when the previous catalog marks it "keep"; a line the previous catalog
// marks "skip" stays in the catalog with its mark, so that the translators and the tests pass it by. The key is the
// first 10 hex digits of sha1 of the string.
package catalog

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Message is one catalog entry.
type Message struct {
	Key  string `json:"key"`
	Src  string `json:"src"`
	Mark string `json:"mark,omitempty"`
}

// Key is the catalog key of a source string.
func Key(src string) string {
	h := sha1.Sum([]byte(src))
	return hex.EncodeToString(h[:])[:10]
}

// phrase finds English prose: two words in a row, a word before a value, a value before a word, a label "word: ".
var phrase = regexp.MustCompile(`[A-Za-z]{2,}[ ,:;]+[A-Za-z(«“]|[A-Za-z]{3,} %|%[-+# 0-9.]*[a-z] [A-Za-z]{3,}|[A-Za-z]{3,}: `)

// Looks reports whether a line of a string constant looks like a message.
func Looks(s string) bool { return phrase.MatchString(s) }

// fold returns the value of a string constant: a literal or a sum of literals.
func fold(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(x.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		a, ok1 := fold(x.X)
		b, ok2 := fold(x.Y)
		return a + b, ok1 && ok2
	case *ast.ParenExpr:
		return fold(x.X)
	}
	return "", false
}

// Extract reads the non-test .go files of the directories and returns the catalog sorted by source string. prev is
// the current catalog: its marks carry over.
func Extract(prev []Message, dirs ...string) ([]Message, error) {
	mark := map[string]string{}
	for _, m := range prev {
		if m.Mark != "" {
			mark[m.Src] = m.Mark
		}
	}
	var files []string
	for _, dir := range dirs {
		f, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			return nil, err
		}
		files = append(files, f...)
	}
	seen := map[string]bool{}
	fs := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fs, f, nil, 0)
		if err != nil {
			return nil, err
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.Field: // parameters and struct fields hold no strings but tags, which are no messages
				return false
			}
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			s, ok := fold(e)
			if !ok {
				return true
			}
			addLines(s, seen, mark)
			return false
		})
	}
	out := []Message{}
	for s := range seen {
		out = append(out, Message{Key(s), s, mark[s]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Src < out[j].Src })
	return out, nil
}

func addLines(s string, seen map[string]bool, mark map[string]string) {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "#"))
		if l != "" && (Looks(l) || mark[l] != "") {
			seen[l] = true
		}
	}
}

// JSON is the file form of a catalog.
func JSON(msgs []Message) []byte {
	b, _ := json.MarshalIndent(msgs, "", "  ")
	return append(b, '\n')
}
