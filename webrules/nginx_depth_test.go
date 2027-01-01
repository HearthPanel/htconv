// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// A file of nothing but opening braces must end in an error, not in a stack overflow of the whole program.
func TestParseNginxDepth(t *testing.T) {
	nested := func(n int) string { return strings.Repeat("location / {\n", n) + strings.Repeat("}\n", n) }
	if _, err := ParseNginx(nested(maxDepth)); err != nil {
		t.Fatalf("%d blocks: %v", maxDepth, err)
	}
	// blocks one after another do not add up
	if _, err := ParseNginx(strings.Repeat(nested(2), maxDepth)); err != nil {
		t.Fatalf("blocks in a row: %v", err)
	}
	for _, text := range []string{nested(maxDepth + 1), strings.Repeat("a{", 5_000_000)} {
		if _, err := ParseNginx(text); err == nil || !strings.Contains(err.Error(), "nested blocks") {
			t.Fatalf("got %v", err)
		}
	}
}

// Nested blocks of a module the converter does not know are read once per level. Each level used to read what is inside it
// twice, so the time doubled with every level and a file of a kilobyte could hold the program for hours.
func TestUnknownModuleDepth(t *testing.T) {
	nested := func(n int) string {
		return strings.Repeat("<IfModule mod_foo.c>\n", n) + "Require all denied\n" + strings.Repeat("</IfModule>\n", n)
	}
	convert := func(text string) (Result, error) {
		ds, err := ParseApache(text)
		if err != nil {
			return Result{}, err
		}
		return ToNginx([]*Dir{LoadApache("/a/", "a/.htaccess", ds)}, Options{}), nil
	}
	one, err := convert(nested(1))
	if err != nil {
		t.Fatal(err)
	}
	has(t, one, `if ($uri ~ "^/a(?:/|$)") { return 403; }`)
	hasNote(t, one, "restricts access and is not converted")

	type out struct {
		r   Result
		err error
	}
	done := make(chan out, 1)
	go func() {
		r, err := convert(nested(maxDepth))
		done <- out{r, err}
	}()
	select {
	case deep := <-done:
		if deep.err != nil {
			t.Fatal(deep.err)
		}
		// the folder is closed the same way, however deep the rule is
		if deep.r.Text != one.Text {
			t.Errorf("%d levels:\n%s\none level:\n%s", maxDepth, deep.r.Text, one.Text)
		}
		if got, want := noteTexts(deep.r), noteTexts(one); !slices.Equal(got, want) {
			t.Errorf("%d levels: notes %q, one level: %q", maxDepth, got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%d nested <IfModule> blocks were not read in 5 seconds", maxDepth)
	}
}
