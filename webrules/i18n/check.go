// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var goVerb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

func verbs(s string) []string {
	var v []string
	for _, m := range goVerb.FindAllString(s, -1) {
		if m != "%%" {
			v = append(v, m)
		}
	}
	return v
}

// Check lists what is wrong with the dictionaries, for the tests of a bundle: every language translates every catalog
// message but those marked "skip" (the source language has no notes) with the same values and has no stray keys; the
// command line messages have the same keys and the same Go verbs as the English ones.
func (b *Bundle) Check() []string {
	var bad []string
	errf := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	en := b.Get(Source)
	if en == nil {
		return []string{"no en.json"}
	}
	var ek []string
	for k := range en.CLI {
		ek = append(ek, k)
	}
	sort.Strings(ek)
	for _, lang := range b.Langs() {
		d := b.Get(lang)
		if d.Name == "" {
			errf("%s: no name", lang)
		}
		var ck []string
		for k := range d.CLI {
			ck = append(ck, k)
		}
		sort.Strings(ck)
		if strings.Join(ck, " ") != strings.Join(ek, " ") {
			errf("%s: cli keys differ from en:\n%v\n%v", lang, ck, ek)
		}
		for k, v := range d.CLI {
			if strings.TrimSpace(v) == "" {
				errf("%s: cli %s empty", lang, k)
			}
			if x, y := strings.Join(verbs(v), " "), strings.Join(verbs(en.CLI[k]), " "); x != y {
				errf("%s: cli %s verbs %q, en %q", lang, k, x, y)
			}
		}
		if lang == Source {
			if len(d.Notes) != 0 {
				errf("%s is the source language: notes must be empty", lang)
			}
			continue
		}
		keys := map[string]bool{}
		for _, m := range b.Catalog() {
			if m.Mark == "skip" {
				continue
			}
			keys[m.Key] = true
			v := d.Notes[m.Key]
			if strings.TrimSpace(v) == "" {
				errf("%s: not translated %s %q", lang, m.Key, m.Src)
				continue
			}
			used := Placeholders(v)
			n := VerbCount(m.Src)
			if len(used) > n || len(used) < n-PluralSelectors(v) {
				errf("%s: %s uses %d values, the source has %d: %q", lang, m.Key, len(used), n, v)
			}
			for i := range used {
				if i >= n {
					errf("%s: %s: {%d} out of range", lang, m.Key, i)
				}
			}
		}
		for k := range d.Notes {
			if !keys[k] {
				errf("%s: key %s is not in the catalog", lang, k)
			}
		}
	}
	return bad
}
