// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strings"
	"testing"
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
