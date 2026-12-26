// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"regexp"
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

// rxCompile is regexp.Compile with a memory: the passes over the rules ask for the same expressions many times.
func rxCompile(p string) (*regexp.Regexp, error) {
	rxMu.Lock()
	r, ok := rxSeen[p]
	rxMu.Unlock()
	if ok {
		return r.re, r.err
	}
	r.re, r.err = regexp.Compile(p)
	rxMu.Lock()
	if rxSize += len(p) + 64; rxSize > 1<<20 {
		clear(rxSeen)
		rxSize = len(p) + 64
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
