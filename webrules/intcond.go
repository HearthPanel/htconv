// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"strconv"
	"strings"
)

// Integer comparisons of RewriteCond (-eq, -ne, -lt, -le, -gt, -ge). Apache compares atoi(TestString) with
// atoi(CondPattern): leading whitespace and one sign are skipped, the digits up to the first non-digit are the value,
// a string without digits is 0. nginx has no numeric comparison, so the set of matching values becomes a regex over
// the string. Values with more than intDigits significant digits (atoi overflows near them) match neither the
// comparison nor its negation: such a condition is false, so the rule never fires wider than in Apache.

const (
	intDigits = 9
	intMax    = 999999999 // the largest value with intDigits digits
)

var intOps = map[string]bool{"-eq": true, "-ne": true, "-lt": true, "-le": true, "-gt": true, "-ge": true}

// atoi is C atoi for values that fit an int (the CondPattern side and constant test strings).
func atoi(s string) (int64, bool) {
	s = strings.TrimLeft(s, " \t\n\v\f\r")
	neg := false
	if s != "" && (s[0] == '+' || s[0] == '-') {
		neg, s = s[0] == '-', s[1:]
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	d := strings.TrimLeft(s[:i], "0")
	if len(d) > intDigits {
		return 0, false
	}
	v, _ := strconv.ParseInt("0"+d, 10, 64)
	if neg {
		v = -v
	}
	return v, true
}

// intRanges — the values v with «v op n» (op already negated if the condition is), clipped to ±intMax.
func intRanges(op string, n int64, negate bool) [][2]int64 {
	if negate {
		op = map[string]string{"-eq": "-ne", "-ne": "-eq", "-lt": "-ge", "-ge": "-lt", "-le": "-gt", "-gt": "-le"}[op]
	}
	var r [][2]int64
	switch op {
	case "-eq":
		r = [][2]int64{{n, n}}
	case "-ne":
		r = [][2]int64{{-intMax, n - 1}, {n + 1, intMax}}
	case "-lt":
		r = [][2]int64{{-intMax, n - 1}}
	case "-le":
		r = [][2]int64{{-intMax, n}}
	case "-gt":
		r = [][2]int64{{n + 1, intMax}}
	case "-ge":
		r = [][2]int64{{n, intMax}}
	}
	var out [][2]int64
	for _, x := range r {
		x[0], x[1] = max(x[0], -intMax), min(x[1], intMax)
		if x[0] <= x[1] {
			out = append(out, x)
		}
	}
	return out
}

// intRegex — a regex matching the strings whose atoi value lies in one of the ranges; "" when none does.
func intRegex(ranges [][2]int64) string {
	const end = `(?:[^0-9]|$)`
	var alts []string
	zero := false
	var pos, neg []string
	for _, x := range ranges {
		lo, hi := x[0], x[1]
		if lo <= 0 && hi >= 0 {
			zero = true
		}
		if hi >= 1 {
			pos = append(pos, magRanges(max(lo, 1), hi)...)
		}
		if lo <= -1 {
			neg = append(neg, magRanges(max(-hi, 1), -lo)...)
		}
	}
	if zero {
		alts = append(alts, `[+-]0*`+end, `0+`+end, `(?:[^0-9+ \t\n\x0b\f\r-]|$)`)
	}
	if len(pos) > 0 {
		alts = append(alts, `\+?0*(?:`+strings.Join(pos, "|")+`)`+end)
	}
	if len(neg) > 0 {
		alts = append(alts, `-0*(?:`+strings.Join(neg, "|")+`)`+end)
	}
	if len(alts) == 0 {
		return ""
	}
	return `^[ \t\n\x0b\f\r]*(?:` + strings.Join(alts, "|") + `)`
}

// magRanges — regexes for the decimal numbers a..b (1 <= a <= b) written without leading zeros.
func magRanges(a, b int64) []string {
	var out []string
	for l := len(strconv.FormatInt(a, 10)); l <= len(strconv.FormatInt(b, 10)); l++ {
		lo, hi := pow10(l-1), pow10(l)-1
		lo, hi = max(lo, a), min(hi, b)
		if lo <= hi {
			out = append(out, fixedRange(strconv.FormatInt(lo, 10), strconv.FormatInt(hi, 10))...)
		}
	}
	return out
}

func pow10(n int) int64 {
	p := int64(1)
	for ; n > 0; n-- {
		p *= 10
	}
	return p
}

// fixedRange — regexes for the numbers x..y of the same length (x <= y).
func fixedRange(x, y string) []string {
	if x == "" {
		return []string{""}
	}
	n := len(x) - 1
	if x[0] == y[0] {
		var out []string
		for _, s := range fixedRange(x[1:], y[1:]) {
			out = append(out, x[:1]+s)
		}
		return out
	}
	if strings.Trim(x[1:], "0") == "" && strings.Trim(y[1:], "9") == "" {
		return []string{digitClass(x[0], y[0]) + anyDigits(n)}
	}
	var out []string
	lo, hi := x[0], y[0]
	if strings.Trim(x[1:], "0") != "" {
		for _, s := range fixedRange(x[1:], strings.Repeat("9", n)) {
			out = append(out, x[:1]+s)
		}
		lo++
	}
	last := []string(nil)
	if strings.Trim(y[1:], "9") != "" {
		for _, s := range fixedRange(strings.Repeat("0", n), y[1:]) {
			last = append(last, y[:1]+s)
		}
		hi--
	}
	if lo <= hi {
		out = append(out, digitClass(lo, hi)+anyDigits(n))
	}
	return append(out, last...)
}

func digitClass(a, b byte) string {
	if a == b {
		return string(a)
	}
	return "[" + string(a) + "-" + string(b) + "]"
}

func anyDigits(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "[0-9]"
	}
	return "[0-9]{" + strconv.Itoa(n) + "}"
}
