// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// LinkNote is the note about rules behind a symbolic link: Apache reads them, the converter does not.
func LinkNote(file string) Note {
	return Note{File: file, Text: "a symbolic link: the .htaccess rules behind it were not read, a denial there does not work in nginx — convert them separately"}
}

// JSONText prepares nginx directives for JSON, which holds no bytes outside UTF-8 (names in windows-1251 and the like):
// in a line with a regex such a byte becomes \xNN, the same for PCRE; elsewhere it is lost, and a note says so.
func JSONText(text string) (string, []Note) {
	if utf8.ValidString(text) {
		return text, nil
	}
	var notes []Note
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if utf8.ValidString(l) {
			continue
		}
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") {
			lines[i] = strings.ToValidUTF8(l, "\uFFFD")
			continue
		} else if !strings.Contains(l, "~") {
			lines[i] = strings.ToValidUTF8(l, "\uFFFD")
			notes = append(notes, Note{Text: fmt.Sprintf("line %d of the result has characters outside UTF-8, they were replaced: check the line", i+1)})
			continue
		}
		var b strings.Builder
		for len(l) > 0 {
			r, n := utf8.DecodeRuneInString(l)
			if r == utf8.RuneError && n == 1 {
				fmt.Fprintf(&b, `\x%02x`, l[0])
			} else {
				b.WriteString(l[:n])
			}
			l = l[n:]
		}
		lines[i] = b.String()
	}
	return strings.Join(lines, "\n"), notes
}
