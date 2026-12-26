// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"math/rand"
	"regexp"
	"strconv"
	"testing"
)

func TestIntRegex(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	nums := []int64{0, 1, -1, 9, 10, 11, 99, 100, 101, 123, 999, 1000, 4096, 65535, -10, -100, 2023,
		intMax, intMax - 1, -intMax, 123456789, 2147483647, -2147483648}
	var samples []string
	for _, n := range []int64{0, 1, 5, 9, 10, 11, 12, 19, 20, 50, 99, 100, 101, 999, 1000, 1001, 4095, 4096, 4097, 9999,
		65534, 65535, 65536, intMax - 1, intMax} {
		s := strconv.FormatInt(n, 10)
		samples = append(samples, s, "-"+s, "+"+s, " "+s, "\t-"+s, "00"+s, "-00"+s, s+"abc", s+".5", s+" 7", "+-"+s)
	}
	samples = append(samples, "", "abc", "-", "+", " ", "0", "-0", "+0", "1234567890", "99999999999999999999",
		"-1234567890", "0001234567890", "x12", "12x", "\v7")
	for i := 0; i < 3000; i++ {
		samples = append(samples, strconv.FormatInt(rnd.Int63n(2*intMax+1)-intMax, 10))
		samples = append(samples, strconv.FormatInt(rnd.Int63n(20000)-10000, 10))
	}
	for _, n := range nums {
		for op := range intOps {
			for _, negate := range []bool{false, true} {
				re := intRegex(intRanges(op, n, negate))
				var m *regexp.Regexp
				if re != "" {
					m = regexp.MustCompile(re)
				}
				for _, s := range samples {
					v, fits := atoi(s)
					want := false
					if fits {
						switch op {
						case "-eq":
							want = v == n
						case "-ne":
							want = v != n
						case "-lt":
							want = v < n
						case "-le":
							want = v <= n
						case "-gt":
							want = v > n
						case "-ge":
							want = v >= n
						}
						want = want != negate
					}
					got := m != nil && m.MatchString(s)
					if got != want {
						t.Fatalf("%s %d negate=%v on %q: got %v, want %v (re %s)", op, n, negate, s, got, want, re)
					}
				}
			}
		}
	}
}

func TestIntCondTranslated(t *testing.T) {
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{HTTP:X-N} -gt10\nRewriteRule ^igt$ /x [R=302,L]\nRewriteCond %{HTTP:X-N} !-lt10\nRewriteRule ^ige$ /y [R=302,L]\n")
	has(t, r, `if ($http_x_n ~ "^[ \\t\\n\\x0b\\f\\r]*(?:\\+?0*(?:1[1-9]|[2-9][0-9]|`, `rewrite "^/igt$"`, `rewrite "^/ige$"`)
	hasNot(t, r, "\nrewrite \"^/igt$\"")
}

// A condition that is not translated must not leave the rule without it: the whole rule is refused.
func TestUntranslatedCondRefusesRule(t *testing.T) {
	for _, src := range []string{
		"RewriteCond %{HTTP:X-N} -gt 10\n",          // Apache: bad flag delimiters
		"RewriteCond %{HTTP:X-N} ^1 [QQ]\n",         // unknown flag
		"RewriteCond %{REQUEST_FILENAME} !-l\n",     // no !-f/!-d next to it
		"RewriteCond %{HTTP:X-N} -gt99999999999\n",  // number beyond int
		"RewriteCond %{HTTP:X-N} -gt%{ENV:LIMIT}\n", // number from a variable
		"RewriteCond %{HTTP:X-N} <a [NC]\n",         // lexicographic with [NC]
		"<Files a>\nRewriteCond %{HTTP:X-N} ^1\n</Files>\n",
	} {
		r := conv(t, Options{}, "/", "RewriteEngine On\n"+src+"RewriteRule ^igt$ /x [R=302,L]\n")
		hasNot(t, r, `"^/igt$"`)
		if noteWith(r, "rule is not converted")+noteWith(r, "the whole rule is left out") == 0 {
			t.Errorf("%q: no note that the rule is not converted: %s", src, notesText(r))
		}
	}
	// !-l next to !-f and !-d (TYPO3, Magento) keeps the front controller.
	r := conv(t, Options{}, "/", "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteCond %{REQUEST_FILENAME} !-l\nRewriteRule ^.*$ index.php [QSA,L]\n")
	has(t, r, `"/index.php" last;`)
}
