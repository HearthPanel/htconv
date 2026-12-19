// SPDX-License-Identifier: Apache-2.0

// Package htconv holds only this test: README.ru.md must stay a full translation of README.md.
package htconv

import (
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// readme is what a translation must keep from the original: the outline, the commands, the links and the tables.
type readme struct {
	switcher string     // the first line: links to the other language
	headings []int      // heading levels in order
	code     []string   // fenced blocks: language and lines without comments
	links    []string   // link targets in order, the language switcher excluded
	tables   [][]string // per table: the first cell of each body row when it is code, else "*"
}

var (
	mdLink     = regexp.MustCompile(`\]\(([^)\s]+)\)|<(https?://[^>\s]+)>`)
	tailRemark = regexp.MustCompile(`\s+#\s.*$`)
)

func parseReadme(t *testing.T, name string) readme {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	var r readme
	r.switcher = lines[0]
	var block []string
	inCode, inTable := false, false
	for i, l := range lines {
		if strings.HasPrefix(l, "```") {
			if inCode {
				r.code = append(r.code, strings.Join(block, "\n"))
			} else {
				block = []string{strings.TrimPrefix(l, "```")}
			}
			inCode = !inCode
			continue
		}
		if inCode {
			// comments are prose and get translated; commands and output lines must match
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			block = append(block, tailRemark.ReplaceAllString(l, ""))
			continue
		}
		if strings.HasPrefix(l, "|") {
			if !inTable {
				r.tables = append(r.tables, nil)
				inTable = true
			}
			cells := strings.Split(strings.Trim(l, "|"), "|")
			first := strings.TrimSpace(cells[0])
			if strings.HasPrefix(first, "---") || (i+1 < len(lines) && strings.HasPrefix(lines[i+1], "|---")) {
				continue // the header row is translated, the rule row is markup
			}
			if !strings.HasPrefix(first, "`") {
				first = "*"
			}
			r.tables[len(r.tables)-1] = append(r.tables[len(r.tables)-1], first)
		} else {
			inTable = false
		}
		if i == 0 {
			continue
		}
		if h := strings.IndexFunc(l, func(c rune) bool { return c != '#' }); h > 0 && l[h] == ' ' {
			r.headings = append(r.headings, h)
		}
		for _, m := range mdLink.FindAllStringSubmatch(l, -1) {
			r.links = append(r.links, m[1]+m[2])
		}
	}
	if inCode {
		t.Fatalf("%s: unclosed code block", name)
	}
	return r
}

func TestReadmeTranslation(t *testing.T) {
	en, ru := parseReadme(t, "README.md"), parseReadme(t, "README.ru.md")
	if !strings.Contains(en.switcher, "(README.ru.md)") || !strings.Contains(ru.switcher, "(README.md)") {
		t.Errorf("the first line links to the other language: %q / %q", en.switcher, ru.switcher)
	}
	if len(en.headings) == 0 || len(en.code) == 0 || len(en.links) == 0 {
		t.Fatal("README.md: nothing parsed")
	}
	check := func(what string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s differ:\nREADME.md:    %q\nREADME.ru.md: %q", what, a, b)
		}
	}
	check("heading levels", en.headings, ru.headings)
	check("link targets", en.links, ru.links)
	check("tables", en.tables, ru.tables)
	if len(en.code) != len(ru.code) {
		t.Fatalf("code blocks: %d in README.md, %d in README.ru.md", len(en.code), len(ru.code))
	}
	for i := range en.code {
		check("code block "+strconv.Itoa(i+1), en.code[i], ru.code[i])
	}
}
