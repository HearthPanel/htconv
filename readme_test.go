// SPDX-License-Identifier: Apache-2.0

// Package htconv holds only these tests: README.ru.md and CHANGELOG.ru.md must stay full translations of README.md
// and CHANGELOG.md.
package htconv

import (
	"os"
	"reflect"
	"regexp"
	"sort"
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
	ruTarget   = regexp.MustCompile(`\.ru\.md\b`)
)

// sameTarget maps a link of the Russian file to the one of the original: X.ru.md stands for X.md, and
// hearthpanel.ru for hearthpanel.com.
func sameTarget(target string) string {
	return strings.Replace(ruTarget.ReplaceAllString(target, ".md"), "https://hearthpanel.ru/", "https://hearthpanel.com/", 1)
}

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
	for i, l := range ru.links {
		ru.links[i] = sameTarget(l)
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

// changelog is what a translation must keep from the original: the versions, the sections, the items, the code and
// the links.
type changelog struct {
	switcher string
	releases []release
	links    []string // link targets in order, the language switcher and the definitions excluded
	defs     []string // link definitions at the end: "[label]: url"
}

type release struct {
	heading  string // "## [0.3.1] - 2026-12-19": the same in both languages
	sections []section
}

type section struct {
	name  string     // the English name: Added, Changed, Fixed…
	items [][]string // per item, nested items included: its code spans, sorted
	depth []int      // per item: 0 for a top level item, 1 for a nested one
}

// ruSections names the sections of Keep a Changelog in Russian.
var ruSections = map[string]string{
	"Добавлено": "Added", "Изменено": "Changed", "Устарело": "Deprecated",
	"Удалено": "Removed", "Исправлено": "Fixed", "Безопасность": "Security",
}

var (
	codeSpan = regexp.MustCompile("`[^`]+`")
	linkDef  = regexp.MustCompile(`^\[[^\]]+\]: \S+$`)
)

func parseChangelog(t *testing.T, name string, ru bool) changelog {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	c := changelog{switcher: lines[0]}
	var item *[]string // the item that continuation lines belong to
	for _, l := range lines[1:] {
		switch {
		case linkDef.MatchString(l):
			c.defs = append(c.defs, l)
			continue
		case strings.HasPrefix(l, "## "):
			c.releases = append(c.releases, release{heading: l})
			item = nil
			continue
		case strings.HasPrefix(l, "### "):
			if len(c.releases) == 0 {
				t.Fatalf("%s: %q before any release", name, l)
			}
			n := strings.TrimPrefix(l, "### ")
			if ru {
				en, ok := ruSections[n]
				if !ok {
					t.Errorf("%s: unknown section %q", name, n)
				}
				n = en
			}
			r := &c.releases[len(c.releases)-1]
			r.sections = append(r.sections, section{name: n})
			item = nil
			continue
		case strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "  - "):
			if s := lastSection(c); s != nil {
				depth := 0
				if strings.HasPrefix(l, " ") {
					depth = 1
				}
				s.items = append(s.items, nil)
				s.depth = append(s.depth, depth)
				item = &s.items[len(s.items)-1]
			}
		case strings.TrimSpace(l) == "" || !strings.HasPrefix(l, " "):
			item = nil // a blank line or a paragraph ends the item
		}
		if item != nil {
			for _, m := range codeSpan.FindAllString(l, -1) {
				*item = append(*item, m)
			}
		}
		for _, m := range mdLink.FindAllStringSubmatch(l, -1) {
			c.links = append(c.links, sameTarget(m[1]+m[2]))
		}
	}
	for _, r := range c.releases {
		for _, s := range r.sections {
			for _, it := range s.items {
				sort.Strings(it) // word order differs between languages
			}
		}
	}
	return c
}

func lastSection(c changelog) *section {
	if len(c.releases) == 0 {
		return nil
	}
	r := &c.releases[len(c.releases)-1]
	if len(r.sections) == 0 {
		return nil
	}
	return &r.sections[len(r.sections)-1]
}

func TestChangelogTranslation(t *testing.T) {
	en, ru := parseChangelog(t, "CHANGELOG.md", false), parseChangelog(t, "CHANGELOG.ru.md", true)
	if !strings.Contains(en.switcher, "(CHANGELOG.ru.md)") || !strings.Contains(ru.switcher, "(CHANGELOG.md)") {
		t.Errorf("the first line links to the other language: %q / %q", en.switcher, ru.switcher)
	}
	if len(en.releases) == 0 || len(en.defs) == 0 {
		t.Fatal("CHANGELOG.md: nothing parsed")
	}
	check := func(what string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s differ:\nCHANGELOG.md:    %q\nCHANGELOG.ru.md: %q", what, a, b)
		}
	}
	check("link targets", en.links, ru.links)
	check("link definitions", en.defs, ru.defs)
	if len(en.releases) != len(ru.releases) {
		t.Fatalf("releases: %d in CHANGELOG.md, %d in CHANGELOG.ru.md", len(en.releases), len(ru.releases))
	}
	for i, r := range en.releases {
		o := ru.releases[i]
		check("release headings", r.heading, o.heading)
		if len(r.sections) != len(o.sections) {
			t.Errorf("%s: %d sections in CHANGELOG.md, %d in CHANGELOG.ru.md", r.heading, len(r.sections), len(o.sections))
			continue
		}
		for j, s := range r.sections {
			z := o.sections[j]
			where := r.heading + " / " + s.name
			check(where+": section names", s.name, z.name)
			check(where+": item nesting", s.depth, z.depth)
			if len(s.items) != len(z.items) {
				continue // the nesting check above has reported it
			}
			for k := range s.items {
				check(where+": code of item "+strconv.Itoa(k+1), s.items[k], z.items[k])
			}
		}
	}
}
