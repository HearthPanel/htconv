// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
)

// Sizes: the rules come from the owner of a site, the conversion may run for a whole server. Apache itself refuses a
// line of .htaccess longer than 8 KB; the products (rules × headers, denials × rewrites) are bounded here.
const (
	maxLine     = 8192     // a line of .htaccess, with its continuations
	maxDepth    = 64       // nested blocks
	maxOut      = 8 << 20  // bytes of generated text
	maxWork     = 40000000 // steps of the passes that compare each rule with each other one
	maxBranches = 200      // <ElseIf> after one <If>: each branch carries the conditions of those before it
	maxLex      = 256      // the string of RewriteCond <STRING, >STRING
	maxRx       = 50000    // steps of the program of a regular expression the passes try (rxCompile)
	maxRxSeen   = 16 << 20 // bytes of the expressions that are remembered, about
)

// tooBig stops a conversion that passed a limit (see ToNginx).
type tooBig struct{}

// tooBigText closes the site: the denials of rules that were not converted would be lost.
const tooBigText = "# the rules are too large to convert: the site is closed\nreturn 403;\n"

// tooBigApache is the same for .htaccess (ToApache).
const tooBigApache = "# the rules are too large to convert: the site is closed\nRequire all denied\n"

// grow counts generated text, spend counts steps.
func (g *gen) grow(n int) {
	if g.outN += n; g.outN > maxOut {
		panic(tooBig{})
	}
}

func (g *gen) spend(n int) {
	if g.workN += n; g.workN > maxWork {
		panic(tooBig{})
	}
}

func (c *acv) grow(n int) {
	if c.outN += n; c.outN > maxOut {
		panic(tooBig{})
	}
}

func (c *acv) spend(n int) {
	if c.workN += n; c.workN > maxWork {
		panic(tooBig{})
	}
}

// errRxSize is the error for an expression larger than maxRx.
var errRxSize = errors.New("the regular expression is too large to try")

// rxSteps is how many steps the program of an expression takes, about: a repeat is written out as many times as it says.
// A line of .htaccess has room for a million of them — «a{1000}» a thousand times, 0.2 s and 300 MB to build — and the
// passes try every rule of every file.
func rxSteps(re *syntax.Regexp) int {
	n := 1
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune)
	case syntax.OpConcat, syntax.OpEmptyMatch:
		n = 0
	case syntax.OpAlternate:
		n = len(re.Sub) - 1
	case syntax.OpCapture:
		n = 2
	case syntax.OpRepeat: // the part as many times as it must be there, then each time it may be, with a choice
		sub := rxSteps(re.Sub[0])
		if re.Max < 0 {
			return re.Min*sub + sub + 1
		}
		return re.Min*sub + (re.Max-re.Min)*(sub+1)
	}
	for _, sub := range re.Sub {
		n += rxSteps(sub)
	}
	return n
}

// rxCompile is regexp.Compile with a memory and a limit: the passes over the rules ask for the same expressions many
// times. An expression larger than maxRx is not built: for the passes it is one they cannot read, like one of PCRE
// that Go does not know — its text goes into the output as it is, and what it matches is taken for unknown.
func rxCompile(p string) (*regexp.Regexp, error) {
	rxMu.Lock()
	r, ok := rxSeen[p]
	rxMu.Unlock()
	if ok {
		return r.re, r.err
	}
	steps := 0
	if tree, err := syntax.Parse(p, syntax.Perl); err == nil {
		steps = rxSteps(tree)
	}
	if steps > maxRx {
		r.err, steps = errRxSize, 0
	} else {
		r.re, r.err = regexp.Compile(p)
	}
	rxMu.Lock()
	if rxSize += len(p) + 64*(steps+1); rxSize > maxRxSeen {
		clear(rxSeen)
		rxSize = len(p) + 64*(steps+1)
	}
	rxSeen[strings.Clone(p)] = r
	rxMu.Unlock()
	return r.re, r.err
}

type rxEntry struct {
	re  *regexp.Regexp
	err error
}

var (
	rxMu   sync.Mutex
	rxSeen = map[string]rxEntry{}
	rxSize int
)
