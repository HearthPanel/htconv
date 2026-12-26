// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// req is a request for nginxRun: the address as sent, the client's address (203.0.113.9 by default), the user of a checked
// password, headers and variables by the nginx name (http_cookie, https), the files and directories («/dir/») of the site.
type req struct {
	uri, ip, user string
	vars          map[string]string
	files         []string
}

// answer is what the server-level directives lead to: a status (0 — the file at uri is served), the address, the password
// realm («off» — no password) and the redirect address.
type answer struct {
	status        int
	uri, auth, to string
	vars          map[string]string
}

// nginxRun runs the server-level directives of a converted text for one request, as nginx does: set, if, return, rewrite and
// break in order, then allow, deny and auth_basic. Locations and http-level map blocks are not run.
func nginxRun(t *testing.T, text string, r req) answer {
	t.Helper()
	p, args, _ := strings.Cut(r.uri, "?")
	dec, err := url.PathUnescape(p)
	if err != nil {
		t.Fatal(err)
	}
	if r.ip == "" {
		r.ip = "203.0.113.9"
	}
	v := map[string]string{"uri": dec, "request_uri": r.uri, "args": args, "query_string": args, "remote_addr": r.ip, "remote_user": r.user,
		"host": "site.test", "http_host": "site.test", "scheme": "http", "https": "", "request_method": "GET", "document_root": "/www",
		"status": "000", "server_port": "80", "server_name": "site.test", "is_args": ""}
	if args != "" {
		v["is_args"] = "?"
	}
	for k, x := range r.vars {
		v[k] = x
	}
	if v["https"] == "on" {
		v["scheme"] = "https"
	}
	x := &nginxExec{t: t, v: v, files: r.files}
	st := x.parse(text)
	x.run(st)
	a := answer{status: x.status, uri: v["uri"], to: x.to, auth: "off", vars: v}
	if a.status != 0 {
		return a
	}
	for _, s := range st { // the access phase
		if len(s.w) != 2 || s.w[0] != "allow" && s.w[0] != "deny" {
			continue
		}
		hit := s.w[1] == "all" || s.w[1] == r.ip
		if pre, err := netip.ParsePrefix(s.w[1]); err == nil {
			hit = pre.Contains(netip.MustParseAddr(r.ip))
		}
		if hit {
			if s.w[0] == "deny" {
				a.status = 403
			}
			break
		}
	}
	for _, s := range st {
		if len(s.w) == 2 && s.w[0] == "auth_basic" {
			a.auth = x.expand(s.w[1])
		}
	}
	return a
}

type nginxStmt struct {
	w    []string // words; for if — the condition words without the brackets
	body []nginxStmt
}

type nginxExec struct {
	t      *testing.T
	v      map[string]string
	caps   []string
	files  []string
	status int
	to     string
}

func (x *nginxExec) parse(s string) []nginxStmt {
	x.t.Helper()
	i := 0
	var block func(top bool) []nginxStmt
	block = func(top bool) []nginxStmt {
		var out []nginxStmt
		var w []string
		for {
			for i < len(s) && strings.IndexByte(" \t\n", s[i]) >= 0 {
				i++
			}
			if i >= len(s) {
				if !top || len(w) > 0 {
					x.t.Fatalf("unfinished config: %q", w)
				}
				return out
			}
			switch c := s[i]; {
			case c == '#':
				for i < len(s) && s[i] != '\n' {
					i++
				}
			case c == ';':
				i++
				out, w = append(out, nginxStmt{w: w}), nil
			case c == '{':
				i++
				out, w = append(out, nginxStmt{w: w, body: block(false)}), nil
			case c == '}':
				i++
				if top || len(w) > 0 {
					x.t.Fatalf("unexpected } after %q", w)
				}
				return out
			case c == '"' || c == '\'' || len(w) == 1 && w[0] == "if" && c == '(' && i+1 < len(s) && s[i+1] == '"':
				if c == '(' {
					i++
					c = s[i]
				}
				i++
				var b strings.Builder
				for i < len(s) && s[i] != c {
					if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '"' || s[i+1] == '\'') {
						i++
					}
					b.WriteByte(s[i])
					i++
				}
				i++
				w = append(w, b.String())
				if i < len(s) && s[i] == ')' && w[0] == "if" {
					i++
				}
			default:
				j := i
				for i < len(s) && strings.IndexByte(" \t\n;\"", s[i]) < 0 && (s[i] != '{' || i > 0 && s[i-1] == '$') {
					i++
				}
				a := s[j:i]
				if len(w) > 0 && w[0] == "if" {
					if len(w) == 1 {
						a = strings.TrimPrefix(a, "(")
					}
					a = strings.TrimSuffix(a, ")")
					if a == "" {
						continue
					}
				}
				w = append(w, a)
			}
		}
	}
	return block(true)
}

var nginxVarRe = regexp.MustCompile(`\$(?:\{(\w+)\}|(\d)|([A-Za-z_]\w*))`)

func (x *nginxExec) expand(s string) string {
	return nginxVarRe.ReplaceAllStringFunc(s, func(m string) string {
		n := strings.Trim(m, "${}")
		if len(n) == 1 && n[0] >= '0' && n[0] <= '9' {
			if i := int(n[0] - '0'); i < len(x.caps) {
				return x.caps[i]
			}
			return ""
		}
		if n == "request_filename" {
			return x.v["document_root"] + x.v["uri"]
		}
		return x.v[n]
	})
}

func (x *nginxExec) match(re, s string, nocase bool) bool {
	if nocase {
		re = "(?i)" + re
	}
	r, err := regexp.Compile(re)
	if err != nil { // a lookahead or \1: Go has none, Perl reads them as PCRE does
		cmd := exec.Command("perl", "-e", `my ($re, $s) = @ARGV; exit 1 unless $s =~ /$re/; no strict; print join("\x00", $&, map { $$_ // "" } 1..9)`, re, s)
		out, err := cmd.Output()
		if cmd.ProcessState == nil {
			x.t.Skip("no perl: ", err)
		}
		if err == nil {
			x.caps = strings.Split(string(out), "\x00")
		}
		return err == nil
	}
	m := r.FindStringSubmatch(s)
	if m != nil {
		x.caps = m
	}
	return m != nil
}

func (x *nginxExec) cond(w []string) bool {
	switch {
	case len(w) == 1:
		s := x.expand(w[0])
		return s != "" && s != "0"
	case len(w) == 2:
		op, neg := strings.CutPrefix(w[0], "!")
		f := strings.TrimPrefix(x.expand(w[1]), "/www")
		file, dir := false, strings.HasSuffix(f, "/") && f == "/"
		for _, n := range x.files {
			file = file || n == f
			dir = dir || strings.HasPrefix(n, strings.TrimSuffix(f, "/")+"/")
		}
		return neg != (op == "-f" && file || op == "-d" && dir || op == "-e" && (file || dir))
	case len(w) == 3:
		a := x.expand(w[0])
		switch w[1] {
		case "=":
			return a == x.expand(w[2])
		case "!=":
			return a != x.expand(w[2])
		case "~", "~*":
			return x.match(w[2], a, w[1] == "~*")
		case "!~", "!~*":
			return !x.match(w[2], a, w[1] == "!~*")
		}
	}
	x.t.Fatalf("condition %q", w)
	return false
}

// run reports whether the rest of the directives is not reached.
func (x *nginxExec) run(st []nginxStmt) bool {
	for _, s := range st {
		if len(s.w) == 0 {
			continue
		}
		switch s.w[0] {
		case "if":
			if x.cond(s.w[1:]) && x.run(s.body) {
				return true
			}
		case "set":
			x.v[strings.TrimPrefix(s.w[1], "$")] = x.expand(s.w[2])
		case "break":
			return true
		case "return":
			for _, c := range s.w[1] {
				x.status = x.status*10 + int(c-'0')
			}
			if len(s.w) > 2 {
				x.to = x.expand(s.w[2])
			}
			return true
		case "rewrite":
			if !x.match(s.w[1], x.v["uri"], false) {
				continue
			}
			flag := ""
			if len(s.w) > 3 {
				flag = s.w[3]
			}
			to := x.expand(s.w[2])
			if flag == "redirect" || flag == "permanent" || strings.Contains(to, "://") {
				x.status, x.to = 302, to
				return true
			}
			p, q, ok := strings.Cut(to, "?")
			if x.v["uri"] = p; ok {
				if rest, cut := strings.CutSuffix(q, "?"); cut || x.v["args"] == "" {
					x.v["args"] = rest
				} else {
					x.v["args"] = strings.TrimPrefix(rest+"&"+x.v["args"], "&")
				}
			}
			if flag != "" {
				return true
			}
		}
	}
	return false
}
