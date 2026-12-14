// SPDX-License-Identifier: Apache-2.0

// extract-messages collects from the sources of package webrules all strings with Cyrillic (notes, parse errors,
// comments in the output) into the template catalog src/i18n/core-messages.json. With this catalog the site recognizes
// the Russian text of a core note and shows its translation from the dictionary src/i18n/notes/<lang>.json by key.
//
//	go run tools/extract-messages.go <webrules directory> > src/i18n/core-messages.json
package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type msg struct {
	Key string `json:"key"`
	Src string `json:"src"`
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

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: extract-messages <dir>")
		os.Exit(2)
	}
	files, _ := filepath.Glob(filepath.Join(os.Args[1], "*.go"))
	seen := map[string]bool{}
	fs := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fs, f, nil, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			if s, ok := fold(e); ok {
				if cyr(s) {
					// multi-line pieces (several comments at once) are split into lines
					for _, l := range strings.Split(s, "\n") {
						l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "#"))
						if cyr(l) {
							seen[l] = true
						}
					}
				}
				return false
			}
			return true
		})
	}
	var out []msg
	for s := range seen {
		h := sha1.Sum([]byte(s))
		out = append(out, msg{Key: hex.EncodeToString(h[:])[:10], Src: s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Src < out[j].Src })
	b, _ := json.MarshalIndent(out, "", "  ")
	os.Stdout.Write(append(b, '\n'))
}
