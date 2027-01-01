// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"slices"
	"strings"
)

// Access rules of Apache: Require with its containers (mod_authz_core) and Order / Allow / Deny (mod_access_compat).
// A section (the directory, <Files>, <If>) is collected whole and evaluated at its end, since the result depends on all
// its lines. What cannot be expressed is closed, not left open: a visitor the converter knows nothing about gets 403.

// section is what one section says about access.
type section struct {
	req         []authz
	order       string // the argument of Order, lower case; empty: not set
	line        int    // the first Order / Allow / Deny
	allow, deny hostSet
}

// hostSet is the hosts of Allow from / Deny from.
type hostSet struct {
	line  int
	all   bool
	addrs []string
}

// authz is a Require line or a container (<RequireAll>, <RequireAny>, <RequireNone>).
type authz struct {
	line int
	name string // lower case: "require", "<requireall", …
	args []string
	sub  []authz
	bad  bool // a container with something else inside
}

// need is an evaluated section: all of its conditions must hold.
type need struct {
	line   int
	deny   bool       // nobody gets in
	grant  bool       // everybody gets in, but for the conditions below
	allow  [][]string // the address is in each of the lists
	notIPs []string   // and in none of these
	valid  int        // a password is asked for (the line)
	users  []string   // of these users only; empty: of any
	conds  []IfCond   // Require expr
	old    bool       // from Order / Allow / Deny
}

func (n need) open() bool {
	return !n.deny && len(n.allow) == 0 && len(n.notIPs) == 0 && n.valid == 0 && len(n.conds) == 0
}

func parseRequire(x Directive) authz {
	a := authz{line: x.Line, name: strings.ToLower(x.Name), args: x.Args}
	for _, y := range x.Block {
		if n := strings.ToLower(y.Name); n == "require" || strings.HasPrefix(n, "<require") {
			a.sub = append(a.sub, parseRequire(y))
		} else {
			a.bad = true
		}
	}
	return a
}

// localAddrs are the addresses of Require local.
var localAddrs = []string{"127.0.0.0/8", "::1"}

// evalRequire evaluates a Require line or a container.
func (d *Dir) evalRequire(a authz) need {
	switch a.name {
	case "require":
	case "<requireall", "<requireany":
		if a.bad {
			d.note(a.line, "%s> has directives that are not converted: access is closed to everyone", a.name)
			return need{line: a.line, deny: true}
		}
		if a.name == "<requireany" {
			return d.requireAny(a.line, a.sub)
		}
		var ns []need
		for _, s := range a.sub {
			ns = append(ns, d.evalRequire(s))
		}
		return both(a.line, ns)
	case "<requirenone":
		var ns []need
		for _, s := range a.sub {
			if s.name != "require" || a.bad {
				d.note(a.line, "%s> has directives that are not converted: access is closed to everyone", a.name)
				return need{line: a.line, deny: true}
			}
			s.args = append([]string{"not"}, s.args...)
			ns = append(ns, d.evalRequire(s))
		}
		return both(a.line, ns)
	default:
		d.note(a.line, "block %s cannot be converted automatically: move it manually", a.name+">")
		return need{line: a.line, deny: true}
	}
	args, not := a.args, false
	if len(args) > 1 && strings.EqualFold(args[0], "not") {
		args, not = args[1:], true
	}
	if len(args) == 0 {
		return need{line: a.line, deny: true}
	}
	kind, rest := strings.ToLower(args[0]), args[1:]
	switch {
	case kind == "all" && len(rest) == 1 && (strings.EqualFold(rest[0], "granted") || strings.EqualFold(rest[0], "denied")):
		if strings.EqualFold(rest[0], "granted") != not {
			return need{line: a.line, grant: true}
		}
		return need{line: a.line, deny: true}
	case kind == "valid-user" && !not:
		return need{line: a.line, valid: a.line}
	case kind == "user" && len(rest) > 0 && !not:
		return need{line: a.line, valid: a.line, users: rest}
	case kind == "ip" && len(rest) > 0, kind == "local":
		if kind == "local" {
			rest = localAddrs
		}
		if not {
			return need{line: a.line, grant: true, notIPs: rest}
		}
		return need{line: a.line, allow: [][]string{rest}}
	case kind == "expr" && len(rest) > 0:
		if cs, err := parseIfConj(strings.Join(rest, " ")); err == nil && (!not || len(cs) == 1) {
			if not {
				cs[0].Neg = !cs[0].Neg
			}
			return need{line: a.line, conds: cs}
		}
	}
	if not {
		d.note(a.line, "Require %s is not converted: those it refused are let in", strings.Join(a.args, " "))
		return need{line: a.line, grant: true}
	}
	d.note(a.line, "Require %s is not converted: those it let in are refused", strings.Join(a.args, " "))
	return need{line: a.line, deny: true}
}

// requireAny evaluates requirements of which one is enough. nginx has no "or" between an address and a password: both
// are asked for then, so nobody extra gets in.
func (d *Dir) requireAny(line int, subs []authz) need {
	var ns []need
	ips, valid := true, true // only addresses, only passwords
	for _, s := range subs {
		n := d.evalRequire(s)
		if n.grant && n.open() {
			return need{line: line, grant: true}
		}
		if n.deny {
			continue
		}
		ns = append(ns, n)
		plain := len(n.conds) == 0 && len(n.notIPs) == 0
		ips = ips && plain && len(n.allow) == 1 && n.valid == 0
		valid = valid && plain && len(n.allow) == 0 && n.valid > 0
	}
	switch {
	case len(ns) == 0:
		return need{line: line, deny: true}
	case len(ns) == 1:
		return ns[0]
	case ips:
		var all []string
		for _, n := range ns {
			all = append(all, n.allow[0]...)
		}
		return need{line: ns[0].line, allow: [][]string{all}}
	case valid:
		var users []string
		for _, n := range ns {
			if len(n.users) == 0 {
				return n
			}
			users = append(users, n.users...)
		}
		return need{line: ns[0].line, valid: ns[0].line, users: users}
	}
	d.note(line, "Apache asks for one of several Require lines, nginx gets all of them at once: move the rule manually if this is too strict")
	return both(line, ns)
}

// both evaluates requirements that must all hold.
func both(line int, ns []need) need {
	out := need{line: line, grant: len(ns) > 0}
	for _, n := range ns {
		if n.deny {
			return need{line: n.line, deny: true}
		}
		out.grant = out.grant && n.grant
		out.allow = append(out.allow, n.allow...)
		out.notIPs = append(out.notIPs, n.notIPs...)
		out.conds = append(out.conds, n.conds...)
		if n.valid == 0 {
			continue
		}
		out.valid = max(out.valid, n.valid)
		if len(n.users) == 0 {
			continue
		}
		if len(out.users) > 0 {
			if n.users = slices.DeleteFunc(slices.Clone(n.users), func(u string) bool { return !slices.Contains(out.users, u) }); len(n.users) == 0 {
				return need{line: n.line, deny: true}
			}
		}
		out.users = n.users
	}
	if len(ns) == 1 {
		out.line = ns[0].line
	}
	return out
}

// legacyAccess collects Order / Allow / Deny / Satisfy.
func (d *Dir) legacyAccess(x Directive) {
	s := d.sec
	if x.is("Satisfy") {
		if strings.EqualFold(strings.Join(x.Args, " "), "any") {
			d.note(x.Line, "Satisfy Any is not converted: nginx asks for both the address and the password")
		}
		return
	}
	if s.line == 0 {
		s.line = x.Line
	}
	if x.is("Order") {
		s.order = strings.ReplaceAll(strings.ToLower(strings.Join(x.Args, "")), " ", "")
		return
	}
	set := &s.allow
	if x.is("Deny") {
		set = &s.deny
	}
	if set.line == 0 {
		set.line = x.Line
	}
	args := x.Args
	if len(args) > 0 && strings.EqualFold(args[0], "from") {
		args = args[1:]
	}
	for _, a := range args {
		switch {
		case strings.EqualFold(a, "all"):
			set.all = true
		case !addressLike(a) && x.is("Deny"):
			d.note(x.Line, "%s %s is not converted: those it refused are let in", x.Name, "from "+a)
		case !addressLike(a):
			d.note(x.Line, "%s %s is not converted: those it let in are refused", x.Name, "from "+a)
		default:
			set.addrs = append(set.addrs, a)
		}
	}
}

// addressLike tells an address, a part of one or a network from a host name and env=….
func addressLike(s string) bool {
	return s != "" && strings.Trim(s, "0123456789./") == "" || nginxAddress(s)
}

// legacy evaluates Order / Allow / Deny.
func (s *section) legacy() (need, bool) {
	if s.line == 0 {
		return need{}, false
	}
	a, x := s.allow, s.deny
	grant := need{line: s.line, grant: true}
	if s.order == "allow,deny" || s.order == "mutual-failure" { // refused unless allowed; a denial wins
		switch {
		case x.all || !a.all && len(a.addrs) == 0:
			return need{line: max(x.line, s.line), deny: true}, true
		case a.all:
			grant.line, grant.notIPs = a.line, x.addrs
			return grant, true
		}
		return need{line: a.line, allow: [][]string{a.addrs}, notIPs: x.addrs}, true
	}
	switch { // let in unless denied; a permission wins
	case a.all:
		grant.line = a.line
		return grant, true
	case x.all && len(a.addrs) > 0:
		return need{line: a.line, allow: [][]string{a.addrs}}, true
	case x.all:
		return need{line: x.line, deny: true}, true
	case x.line == 0 && a.line == 0:
		return need{}, false // a lone Order deny,allow
	}
	grant.notIPs = x.addrs
	if x.line > 0 {
		grant.line = x.line
	}
	return grant, true
}

// evalSection evaluates the current section; ok is false when it says nothing about access.
func (d *Dir) evalSection() (n need, ok bool) {
	var ns []need
	if len(d.sec.req) > 0 {
		ns = append(ns, d.requireAny(d.sec.req[0].line, d.sec.req))
	}
	if l, ok := d.sec.legacy(); ok {
		ns = append(ns, l)
	}
	switch len(ns) {
	case 0:
		return need{}, false
	case 1:
		return ns[0], true
	}
	return both(min(ns[0].line, ns[1].line), ns), true
}

// ClosedDir is a directory nobody gets into: its .htaccess could not be read or parsed, so what it refused is not known.
func ClosedDir(dirPath, file string) *Dir {
	return LoadApache(dirPath, file, []Directive{{Name: "Require", Args: []string{"all", "denied"}, Line: 1}})
}

// scope loads the contents of a <Files> or <If> section as a section of its own.
func (d *Dir) scope(x Directive, block []Directive, files string, re bool, pending *[]Cond) {
	sec, auth := d.sec, d.curAuth
	d.sec, d.curAuth = &section{}, &IfAuth{Line: x.Line, If: d.curIf, Files: files, Regex: re}
	at := len(d.IfAuths)
	d.IfAuths = append(d.IfAuths, IfAuth{}) // sections inside this one apply after it
	d.load(block, files, re, pending)
	d.closeSection()
	if a := d.curAuth; a.Valid > 0 || a.Off > 0 {
		d.IfAuths[at] = *a
	} else {
		d.IfAuths = slices.Delete(d.IfAuths, at, at+1)
	}
	d.sec, d.curAuth = sec, auth
}

// closeSection turns the collected access lines of the section into Access entries and password protection.
func (d *Dir) closeSection() {
	// the two modules know nothing of each other: both must let the visitor in, and each inherits on its own
	if len(d.sec.req) > 0 {
		d.setNeed(d.requireAny(d.sec.req[0].line, d.sec.req))
	}
	if n, ok := d.sec.legacy(); ok {
		n.old = true
		d.setNeed(n)
	}
}

// goneModules are modules of Apache 1.3 and 2.0: no server that reads <RequireAll> has had them.
// The names are those of moduleName.
var goneModules = map[string]bool{"access": true, "auth": true}

func (d *Dir) setNeed(n need) {
	files, re := "", false
	if d.curAuth != nil {
		files, re = d.curAuth.Files, d.curAuth.Regex
	}
	add := func(a Access) {
		a.Line, a.Files, a.Regex, a.Old, a.If = n.line, files, re, n.old, append(slices.Clone(d.curIf), a.If...)
		d.Access = append(d.Access, a)
	}
	if n.deny {
		add(Access{Deny: true})
		return
	}
	if n.grant {
		switch {
		case len(d.curIf) == 0:
			add(Access{Grant: true})
			if files == "" && d.Auth.None == 0 && !n.old && n.open() {
				d.Auth.None = n.line
			}
		case files == "":
			if n.open() && !n.old {
				d.curAuth.Off = n.line
			}
		default:
			d.note(n.line, "Require %s inside <If> is not converted", "all granted")
		}
	}
	for _, c := range n.conds {
		c.Neg = !c.Neg
		add(Access{Deny: true, If: []IfCond{c}})
	}
	if len(n.notIPs) > 0 {
		add(Access{DenyIPs: n.notIPs})
	}
	for _, l := range n.allow {
		add(Access{AllowIPs: l})
	}
	if n.valid > 0 {
		if d.curAuth != nil {
			d.curAuth.Valid, d.curAuth.Users = n.valid, n.users
		} else {
			d.Auth.Valid, d.Auth.Users = n.valid, n.users
		}
	}
}

// limit handles <Limit> / <LimitExcept>. A denial to everyone is translated for these methods; another restriction
// covers all methods when GET is among them, and otherwise the methods are closed.
func (d *Dir) limit(x Directive, except bool, files string, re bool) {
	sec := d.sec
	d.sec = &section{}
	defer func() { d.sec = sec }()
	for _, y := range x.Block {
		switch name := strings.ToLower(y.Name); {
		case name == "require" || strings.HasPrefix(name, "<require"):
			d.sec.req = append(d.sec.req, parseRequire(y))
		case name == "order" || name == "allow" || name == "deny" || name == "satisfy":
			d.legacyAccess(y)
		default:
			d.note(y.Line, "%s %s inside %s> is not converted", y.Name, strings.Join(y.Args, " "), x.Name)
		}
	}
	n, ok := d.evalSection()
	if !ok || n.open() || len(x.Args) == 0 {
		return
	}
	l := Limit{Line: x.Line, Except: except}
	seen := map[string]bool{}
	for _, m := range x.Args {
		m = strings.ToUpper(m)
		if !seen[m] {
			seen[m] = true
			l.Methods = append(l.Methods, m)
		}
	}
	if seen["GET"] && !seen["HEAD"] {
		l.Methods = append(l.Methods, "HEAD") // in Apache, GET in <Limit> includes HEAD
	}
	get := seen["GET"] && !except
	switch {
	case files == "" && n.deny:
		d.Limits = append(d.Limits, l)
	case get:
		n.grant = false
		if !n.deny {
			d.note(x.Line, "%s>: the access rule is applied to all methods", x.Name)
		}
		d.setNeed(n)
	case files != "":
		d.note(x.Line, "%s> inside <Files> is not converted", x.Name)
	default:
		d.note(x.Line, "%s>: the access rule is not converted for separate methods, they are closed to everyone", x.Name)
		d.Limits = append(d.Limits, l)
	}
}

// lost closes the place of a block that is not converted if the block restricts access. For the whole site only a note
// is left: the condition of the block is usually about a few requests, and the site would be closed to all visitors.
func (d *Dir) lost(x Directive, block []Directive, files string, re bool) {
	access, php := restricts(block)
	d.lostAs(x, files, re, access, php)
}

// lostAs is lost for a block that restricts has already read: reading it again at every level of nested blocks doubles
// the work with each level.
func (d *Dir) lostAs(x Directive, files string, re, access, php bool) {
	if !access {
		if php && (files != "" || d.Path != "/") {
			d.closeScripts(x, files, re)
		}
		return
	}
	switch {
	case files != "" || d.Path != "/" || len(d.curIf) > 0:
		d.note(x.Line, "%s restricts access and is not converted: what it covers is closed to everyone until you move the rule manually", blockName(x))
		d.Access = append(d.Access, Access{Line: x.Line, Files: files, Regex: re, Deny: true, If: slices.Clone(d.curIf)})
	default:
		d.note(x.Line, "%s restricts access and is not converted: the restriction does NOT work, move it manually", blockName(x))
	}
}

func blockName(x Directive) string {
	if strings.HasPrefix(x.Name, "<") {
		return x.Name + ">"
	}
	return x.Name
}

// restricts reports whether the directives refuse anybody or ask for a password, and whether they turn PHP off.
func restricts(ds []Directive) (access, php bool) {
	t := &Dir{Path: "/x/", sec: &section{}}
	var pending []Cond
	t.load(ds, "", false, &pending)
	t.closeSection()
	access = len(t.Limits) > 0 || t.Auth.Valid > 0 ||
		slices.ContainsFunc(t.IfAuths, func(a IfAuth) bool { return a.Valid > 0 })
	for _, a := range t.Access {
		if a.Scripts {
			php = true
		} else if !a.Grant {
			access = true
		}
	}
	return access, php
}

// denialsOf leaves of a block the lines that refuse visitors: the access directives, and the rewrite rules and redirects
// that answer 4xx, with their conditions. found reports that a line of access stays (by its name: restricts tells
// whether the lines refuse anybody), denies — such a rule or redirect. whole is false when a denial cannot stand
// without the lines that are left out: a rule before it changes the address, ends the pass, skips rules or is chained
// to it, or sets a variable its conditions read.
func denialsOf(ds []Directive) (keep []Directive, found, denies, whole bool) {
	whole = true
	var conds []Directive
	moved := false // a rule that is left out decides what the rules after it see
	sets := false  // … or sets a variable they may read
	for _, x := range ds {
		switch n := strings.TrimPrefix(strings.ToLower(x.Name), "<"); {
		case n == "rewriteengine" || n == "rewritebase":
			keep = append(keep, x)
		case n == "rewritecond":
			conds = append(conds, x)
		case n == "rewriterule":
			r, err := parseRule(x)
			switch {
			case err == nil && (r.F.F || r.F.G || r.F.R/100 == 4):
				if moved || r.F.Chain || r.F.Skip > 0 || sets && slices.ContainsFunc(conds, readsEnv) {
					whole = false
				}
				keep, found, denies = append(append(keep, conds...), x), true, true
			case err != nil || r.Subst != "-" || r.F.L || r.F.End || r.F.Chain || r.F.Skip > 0 || r.F.R > 0:
				moved = true
			case len(r.F.Env) > 0:
				sets = true
			}
			conds = nil
		case n == "redirect" || n == "redirectmatch":
			if r, err := parseRedirect(x); err == nil && r.Status/100 == 4 {
				keep, found, denies = append(keep, x), true, true
			}
		case strings.HasPrefix(x.Name, "<") && !strings.HasPrefix(n, "require") && !strings.HasPrefix(n, "limit"):
			y := x
			var any, sub, all bool
			y.Block, any, sub, all = denialsOf(x.Block)
			found, denies, whole = found || any, denies || sub, whole && all
			// A branch of <If> stays even when it is empty: the branches after it depend on its condition.
			if len(y.Block) > 0 || n == "if" || n == "elseif" || n == "else" {
				keep = append(keep, y)
			}
		case strings.HasPrefix(x.Name, "<") || strings.HasPrefix(n, "require") || strings.HasPrefix(n, "auth") ||
			slices.Contains([]string{"order", "allow", "deny", "satisfy", "sslrequiressl"}, n):
			keep, found = append(keep, x), true
		}
	}
	return keep, found, denies, whole
}

// readsEnv reports whether a condition of a rewrite rule reads a variable of the environment.
func readsEnv(cond Directive) bool {
	return slices.ContainsFunc(cond.Args, func(a string) bool { return strings.Contains(strings.ToUpper(a), "%{ENV:") })
}

// accessOnly reports whether a block has nothing but access rules: it can be repeated for every "||" alternative.
func accessOnly(ds []Directive) bool {
	for _, x := range ds {
		switch n := strings.ToLower(x.Name); {
		case n == "<files" || n == "<filesmatch" || n == "<ifmodule" || n == "<ifversion":
			if !accessOnly(x.Block) {
				return false
			}
		case strings.HasPrefix(n, "<require"), n == "require", n == "order", n == "allow", n == "deny", n == "satisfy",
			n == "sslrequiressl", n == "authtype", n == "authname", n == "authuserfile":
		default:
			return false
		}
	}
	return len(ds) > 0
}
