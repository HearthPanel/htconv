// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRoundTrip: translation rounds .htaccess → nginx → .htaccess → ...: the core recognizes its own helper output ($hp_*, HP_LOC,
// the .ht deny), so from the fourth round on the text no longer changes (the third may merge headers the second set separately), nginx has exactly one .ht deny, and notes don't multiply.
func TestRoundTrip(t *testing.T) {
	files, err := filepath.Glob("testdata/roundtrip/*.htaccess")
	confs, _ := filepath.Glob("testdata/roundtrip/*.conf")
	files = append(files, confs...)
	if err != nil || len(files) == 0 {
		t.Fatalf("no samples: %v", err)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			text, apache := string(b), strings.HasSuffix(f, ".htaccess")
			var outs []string
			var notes []int
			for i := 0; i < 7; i++ {
				var r Result
				if apache {
					ds, err := ParseApache(text)
					if err != nil {
						t.Fatalf("round %d: %v\n%s", i+1, err, text)
					}
					r = ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
					if n := strings.Count(r.Text, `\\.ht[`); n != 1 {
						t.Errorf("round %d: the .ht denial occurs %d times:\n%s", i+1, n, r.Text)
					}
				} else {
					ds, err := ParseNginx(text)
					if err != nil {
						t.Fatalf("round %d: %v\n%s", i+1, err, text)
					}
					r = ToApache(ds, ApacheOptions{File: "site.conf"})
				}
				text, apache = r.Text, !apache
				outs, notes = append(outs, text), append(notes, len(r.Notes))
			}
			for i := 3; i+2 < len(outs); i++ {
				if outs[i] != outs[i+2] {
					t.Errorf("rounds %d and %d differ:\n%s\n----\n%s", i+1, i+3, outs[i], outs[i+2])
				}
				if notes[i] > notes[i%2] {
					t.Errorf("round %d: %d notes, round %d had %d", i+1, notes[i], i%2+1, notes[i%2])
				}
			}
		})
	}
}
