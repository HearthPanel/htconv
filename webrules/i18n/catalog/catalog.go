// SPDX-License-Identifier: Apache-2.0

// Package catalog collects from Go sources all string constants with Cyrillic (notes, parse errors, comments in the
// output) for a translation catalog messages.json: package webrules for i18n/messages.json, the sources of a program
// for its own catalog. Strings of several lines are split;
// a leading "#" (a comment in the output) is dropped. The key is the first 10 hex digits of sha1 of the string.
package catalog

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Message is one catalog entry.
type Message struct {
	Key string `json:"key"`
	Src string `json:"src"`
}

// Key is the catalog key of a source string.
func Key(src string) string {
	h := sha1.Sum([]byte(src))
	return hex.EncodeToString(h[:])[:10]
}

func cyr(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cyrillic, r) {
			return true
		}
	}
	return false
}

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

// Extract reads the non-test .go files of the directories and returns the catalog sorted by source string.
func Extract(dirs ...string) ([]Message, error) {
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
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			s, ok := fold(e)
			if !ok {
				return true
			}
			if cyr(s) {
				for _, l := range strings.Split(s, "\n") {
					if l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "#")); cyr(l) {
						seen[l] = true
					}
				}
			}
			return false
		})
	}
	out := []Message{}
	for s := range seen {
		out = append(out, Message{Key(s), s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Src < out[j].Src })
	return out, nil
}

// JSON is the file form of a catalog.
func JSON(msgs []Message) []byte {
	b, _ := json.MarshalIndent(msgs, "", "  ")
	return append(b, '\n')
}
