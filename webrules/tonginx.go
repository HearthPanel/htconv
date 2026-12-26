// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Options controls how nginx config is written for the target server.
type Options struct {
	// FrontController is the recipe's front controller (the panel's try_files, e.g. /index.php): an identical root
	// FallbackResource is not translated, since the panel's location / already serves it.
	FrontController string
	// HeadersMore emits headers via more_set_headers / more_clear_headers (Ubuntu's nginx); otherwise add_header … always
	// and fastcgi_hide_header (nginx.org's nginx, add_header_inherit merge in the site's server). Same as
	// NginxTarget = NginxHeadersMore; ignored when NginxTarget is set.
	HeadersMore bool
	// NginxTarget is the target nginx: NginxHeadersMore (headers-more module), NginxMerge (nginx.org 1.29.3+,
	// add_header_inherit merge in server) or NginxPlain (no module, before 1.29.3: server-level add_header
	// does not reach a location with its own add_header; a note). Empty means by HeadersMore (false → NginxMerge).
	NginxTarget string
	// PanelAuth means password protection is enabled in the hosting panel: AuthType / AuthUserFile are not translated
	// but go to notes; without it, auth_basic with variables chosen by directory.
	PanelAuth bool
	// PHPPass is the target site's PHP-FPM address (the fastcgi_pass value, e.g. unix:/run/php/site.sock): for targets
	// like «script.php/path» (PATH_INFO) a dedicated location with fastcgi_split_path_info is emitted.
	// Empty means such targets go to a note: the site's usual PHP handler is location ~ \.php$, which rejects a trailing path.
	PHPPass string
	// Maps holds RewriteMap tables by name (ParseMap): «${name:key|default}» is translated into an http-level map
	// block at the start of the output. The RewriteMap directive itself only exists in server config, never in
	// .htaccess, so the table is supplied separately. Without a table the reference goes to a note.
	Maps map[string]*Map
	// AuthFiles maps an AuthUserFile path to the password file already placed on the target (the panel carried it over):
	// the new path goes to auth_basic_user_file without the «path from the old server» note. A key equal to its value
	// marks a file written for this server.
	AuthFiles map[string]string
	// OwnRoot is the site's directory on this server (/srv/www/site): the rules are those of a working site, so an AuthUserFile
	// inside it is not a path on the old server.
	OwnRoot string
}

// Values of Options.NginxTarget.
const (
	NginxHeadersMore = "headers-more"
	NginxMerge       = "merge"
	NginxPlain       = "plain"
)

// Result is the server-level directive text plus notes on what was not translated.
type Result struct {
	Text  string
	Notes []Note
	// Files holds subdirectory .htaccess files (path from the site root, «dir/.htaccess»); only ToApache with Split.
	Files map[string]string
}

// ToNginx translates the site's directory rules (root and subdirectory .htaccess) into server-level nginx directives.
//
// Output order follows Apache's request processing: access denials first (authz runs before mod_rewrite),
// then RewriteRule (mod_rewrite fixup, first), Redirect / RedirectMatch (mod_alias fixup), FallbackResource
// (mod_dir fixup), ErrorDocument and headers.
func ToNginx(dirs []*Dir, o Options) (res Result) {
	defer func() {
		if x := recover(); x != nil {
			if _, ok := x.(tooBig); !ok {
				panic(x)
			}
			res = Result{Text: tooBigText, Notes: []Note{{Text: "the rules are too large to convert: the site is closed (403) until they are shortened or moved by hand"}}}
		}
	}()
	switch o.NginxTarget {
	case "":
		o.NginxTarget = NginxMerge
		if o.HeadersMore {
			o.NginxTarget = NginxHeadersMore
		}
	case NginxHeadersMore, NginxMerge, NginxPlain:
	default:
		return Result{Notes: []Note{{Text: fmt.Sprintf("unknown target nginx %q: expected %s, %s or %s", o.NginxTarget, NginxHeadersMore, NginxMerge, NginxPlain)}}}
	}
	o.HeadersMore = o.NginxTarget == NginxHeadersMore
	g := &gen{o: o}
	uriEnv := ownUriEnvOK(dirs)
	for _, d := range dirs {
		if hs, ok := collapseHeaders(d.Headers); ok {
			c := *d
			c.Headers = hs
			d = &c
		}
		if rs, ok := ownUriEnv(d); ok && uriEnv {
			c := *d
			c.Rules = rs
			d = &c
			if g.curURI == nil {
				g.curURI = map[string]bool{}
			}
			g.curURI[d.Path] = true
		}
		if rs := slices.DeleteFunc(slices.Clone(d.Rules), ownSubreqRule); len(rs) < len(d.Rules) {
			// ToApache's subrequest rules: nginx has no subrequests, so they never fire — dropped without a note
			// (the next round would otherwise report them as rules that never apply).
			c := *d
			c.Rules = rs
			d = &c
			g.ownApache = true
		}
		if slices.ContainsFunc(d.Rules, ownServiceEnv) {
			g.ownApache = true
		}
		g.dirs = append(g.dirs, d)
	}
	sort.Slice(g.dirs, func(i, j int) bool { return g.dirs[i].Path < g.dirs[j].Path })
	for _, d := range g.dirs {
		g.notes = append(g.notes, d.Notes...)
	}
	// Header variables are set before denials: Apache sends Header always on a 403 from Require and <Files ".ht*"> too.
	pre := g.b.Len()
	if len(g.dirs) > 0 {
		// Apache denies .ht* files by default (<Files ".ht*"> in apache2.conf), nginx does not: without this,
		// migrated .htaccess and .htpasswd would be served as static files. Apache denies before rewrite, even for
		// a nonexistent file, hence a return at the start of the rewrite phase rather than a location.
		g.line("# .ht* files are denied, as in Apache by default")
		g.line("%s", htFiles)
	}
	g.access()
	g.bodyLimits()
	g.auth()
	g.limits()
	early := g.b.Len()
	g.aliasMark()
	g.dirSlash()
	rwFrom := g.b.Len()
	g.rewrites()
	rwTo := g.b.Len()
	g.redirects()
	fbFrom := g.b.Len()
	g.fallbacks()
	g.indexes()
	fbTo := g.b.Len()
	g.errorDocs()
	late := g.b.Len()
	g.headers()
	for _, v := range slices.Sorted(maps.Values(g.hdrVar)) {
		// a conditional error-page header that headers did not translate (the <If> or env= condition is not translated):
		// empty variable, since nginx does not send add_header with an empty value
		g.line(`set $%s "";`, v)
	}
	g.extras()
	text := g.b.String()
	if g.exr != "" && fbTo > fbFrom {
		// FallbackResource is an internal redirect, like «rewrite … last»: it needs no redirect expiry
		x := "set $hp_exp off;\n"
		text = text[:fbFrom] + x + text[fbFrom:]
		late += len(x)
	}
	early1, fileHdr, exf := earlySets(text[late:])
	if fbTo == fbFrom && !rwAny(text[:late]) && !strings.Contains(text, chainMark) {
		// No rewrite, break or fallback: $uri stays as it was, so the copy before the rules already holds the values.
		// Without return the expiry copy is not needed either: nothing stops the lines below.
		if !retAnyRe.MatchString(text[:late]) {
			exf = ""
		}
		text = text[:late] + dropRepeats(text[late:], early1, text[:late])
	}
	early1 += exf
	if exf != "" {
		text = indexExpiry(text, exf)
	}
	early0 := early1
	ds := g.dsTo > g.dsFrom
	if ds && !g.anyDirSlashOff() && !regexp.MustCompile(`(?m)^(?:if \(.*\) \{ )?(?:rewrite|return|break)\b`).MatchString(text[rwFrom:rwTo]) {
		// no rule was translated and there is no DirectorySlash Off: nginx itself answers 301 for a directory without «/»
		text = text[:g.dsFrom] + text[g.dsTo:]
		rwFrom -= g.dsTo - g.dsFrom
		rwTo -= g.dsTo - g.dsFrom
		ds = false
	}
	if ds || len(fileHdr) > 0 || len(g.envHdrVars()) > 0 || g.exr != "" || exf != "" {
		seg, recalc, xfDone := g.lastGuards(text[rwFrom:rwTo], ds, g.dsOn, g.anyDirSlashOff(), fileHdr, g.envHdrVars(), early1, g.exr != "", exf)
		text = text[:rwFrom] + seg + text[rwTo:]
		early1 += recalc
		if len(g.expNote) > 0 && len(xfDone) > 0 {
			// expiry for the target is computed in advance: no difference from Apache
			var keep []Note
			for i, n := range g.notes {
				if t, ok := g.expNote[i]; !ok || !xfDone[t] {
					keep = append(keep, n)
				}
			}
			g.notes = keep
		}
	}
	if strings.Contains(text, chainMark+"\n") {
		// After a rewrite into a subdirectory Apache rechecks access and recomputes headers for the new URL: the same
		// lines as at the start (they depend only on $uri etc., so repeating them without a rewrite changes nothing).
		blk := ""
		if i := strings.IndexByte(early0, '\n'); i >= 0 && early0 != "" {
			blk = "# headers by the new address (Apache evaluates them again after the rewrite)\n" + early0[i+1:]
			if g.exr != "" {
				// redirect expiry is for the new URL (turning off the expiry from the start would reset it)
				blk = strings.Replace(blk, "set $hp_exp off;\n", g.exr, 1)
			}
		}
		if acc := text[pre:early]; acc != "" {
			blk += recheckBlock(acc)
		}
		if regexp.MustCompile(`\$\{?hp_rs\b`).MatchString(text) {
			// Apache performs a rewrite into a subdirectory as an internal redirect: in the subdirectory's rules
			// REDIRECT_STATUS = 200 (Symfony: «RewriteCond %{ENV:REDIRECT_STATUS} =""» before the 308 with index.php)
			text = chainRS(text)
			blk = "if ($hp_cw = 1) { set $hp_rs 200; }\n" + blk
		}
		text = strings.ReplaceAll(text, chainMark+"\n", blk)
	}
	text = recheckRewrites(text, recheckBlock(text[pre:early]), g.hdrBlock, g.passes)
	errBlk, swap := errPageHdrs(early1, g.ctPat)
	text = text[:pre] + early1 + g.matchInit() + errBlk + text[pre:early] + g.exr + text[early:]
	if swap != "" {
		g.grow(strings.Count(text, "return ") * len(swap))
		text = retRe.ReplaceAllStringFunc(text, func(l string) string {
			m := retRe.FindStringSubmatch(l)
			if m[2] != "" {
				return m[1] + "if (" + m[2] + ") {" + swap + " return " + m[3] + "; }"
			}
			return m[1] + strings.TrimSpace(swap) + "\n" + m[1] + "return " + m[3] + ";"
		})
		// the ErrorDocument page in a named location is text/html too
		text = regexp.MustCompile(`(?m)^(location @hp_error\d+ \{) `).ReplaceAllString(text, "$1"+strings.ReplaceAll(swap, "$", "$$")+" ")
	}
	usedRS := regexp.MustCompile(`\$\{?hp_rs\b`).MatchString(text)
	if usedRS {
		// nginx keeps variables set with set across an internal redirect but reruns the server-level rewrite phase:
		// $hp_seen marks a repeated pass. A pass via index is Apache's DirectoryIndex subrequest, without
		// REDIRECT_STATUS. On the first pass $hp_seen is unset: nginx logs this at the warn level.
		text = "# %{ENV:REDIRECT_STATUS}: empty on the first pass, the status code after an internal redirect\n" +
			"set $hp_rs \"\";\n" +
			"if ($hp_seen = 1) { set $hp_rs $status; }\n" +
			"if ($hp_rs = 000) { set $hp_rs 200; }\n" +
			"if ($hp_sub = 1) { set $hp_rs \"\"; }\n" +
			"set $hp_seen 1;\n" + text
		if strings.Contains(text, "$hp_cw = 1") {
			text = "set $hp_cw 0;\n" + text
		}
	}
	if g.usedSub || usedRS {
		text = "# Pass after an index redirect (a DirectoryIndex subrequest in Apache): rules with [R] and [NS] are skipped\n" +
			"set $hp_sub_t \"${request_uri}|${uri}\";\n" +
			"set $hp_sub 0;\n" +
			"if ($hp_sub_t ~ " + q(`^([^?]*/)(?:\?[^|]*)?\|\1[^/]+$`) + ") { set $hp_sub 1; }\n" +
			"if ($request_uri ~ \"[|#]\") { set $hp_sub 0; }\n" + text // these signs would let the address itself pass for such a pass
	}
	if g.usedRU {
		text = "# %{REQUEST_URI} in a redirect target: the path with “//” merged, like Apache; the original one if it has characters that must be encoded\n" +
			"set $hp_ru \"${request_uri}\";\n" +
			"if ($uri ~ \"^[A-Za-z0-9/._~!&'()*+,;=:@-]*\\\\z\") { set $hp_ru \"${uri}${is_args}${args}\"; }\n" + text
	}
	if g.usedRUNE {
		// With [NE] Apache sends the decoded path as is: UTF-8 bytes, spaces, «"», «#», «%» and tabs included
		// (checked on Apache 2.4.72). A path with other control characters stays in its original form: Apache
		// answers 500 there, and CR/LF must not get into the header. «?» from %3F too: Apache 2.4.60+ answers 403.
		text = "# %{REQUEST_URI} in a redirect target with [NE]: the decoded path, unless it has control characters or “?”\n" +
			"set $hp_rune \"${request_uri}\";\n" +
			"if ($uri ~ " + q(`^[^\x00-\x08\x0a-\x1f\x7f?]*\z`) + ") { set $hp_rune \"${uri}${is_args}${args}\"; }\n" + text
	}
	if strings.Contains(text, "hp_time") {
		text = "# %{TIME}: 20261231235959\nset $hp_time \"\";\n" +
			"if ($time_iso8601 ~ " + q(`^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)`) + ") { set $hp_time $1$2$3$4$5$6; }\n" + text
	}
	if g.noUser {
		text = "set $hp_nouser \"\";\n" + text
	}
	if strings.Contains(text, "hp_ruser") {
		text = strings.Replace(text, "auth_basic $hp_auth;\n", "auth_basic $hp_auth;\n# %{REMOTE_USER}: only a name whose password nginx checks\n"+
			"set $hp_ruser $remote_user;\nif ($hp_auth = off) { set $hp_ruser \"\"; }\n", 1)
	}
	text = ctlGuard(g.authAtTarget(text), g.mapBlocks)
	text = dropAdjacentDup(text)
	g.encTypeLocs()
	g.ifTypeLocs()
	text = g.varyRefs(g.pathInfoLocs() + strings.Join(g.typeLocs, "") + g.indexLocs() + text)
	if len(g.mapBlocks) > 0 {
		h := mapsHeaderGen
		if len(g.mapVars) > 0 {
			h = mapsHeader
		}
		text = h + strings.Join(g.mapBlocks, "") + "\n" + text
	}
	return Result{Text: text, Notes: g.notes}
}

// dsLoc is the mod_dir 301 Location for a directory without «/» that a rule would rewrite internally. By then Apache has
// already replaced the query string with the one from the rule target (with [QSA], appended the original), and mod_dir
// puts it into Location: «/system/storage/x» → «/system/storage/x/?route=error/not_found». A target without «?» keeps the
// original string ($hp_dsu); a string with variables (rule backreferences) is unavailable here, also $hp_dsu. [QSD] and
// an empty query in the target mean no query string.
func dsLoc(b *strings.Builder, ind, tq string) string {
	t, err := strconv.Unquote(tq)
	i := strings.IndexByte(t, '?')
	if err != nil || i < 0 {
		return "$hp_dsu"
	}
	qs, qsa := t[i+1:], t[i+1:] != ""
	if strings.HasSuffix(qs, "?") {
		qs, qsa = strings.TrimSuffix(qs, "?"), false
	}
	if qs == "" && qsa || strings.ContainsAny(qs, "$\\\"{}?") {
		return "$hp_dsu"
	}
	if qs != "" {
		qs = "?" + qs
	}
	b.WriteString(ind + "if ($request_uri ~ " + q(`^[/\\]*([^?]*)`) + ") { set $hp_dsx \"/$1/" + qs + "\"; }\n")
	if qsa {
		b.WriteString(ind + "if ($request_uri ~ " + q(`^[/\\]*([^?]*)\?(.+)$`) + ") { set $hp_dsx \"/$1/" + qs + "&$2\"; }\n")
	}
	return "$hp_dsx"
}

// lastGuards returns checks placed before an internal «rewrite … last» and «break» (same condition, same expression):
//   - ds: a directory without «/» ($hp_dsl): 301 where Apache would end with an internal rewrite, before such rules and
//     after all rules. Apache still performs external redirects, [F] and [G] for such a directory: mod_rewrite answers
//     before mod_dir;
//   - fileHdr: <FilesMatch>, <If> and directory headers computed before the rules from the original path: after an
//     internal rewrite Apache recomputes them for the new URL (usually index.php). For a constant target they are
//     recomputed in advance (a copy of the early lines with $uri = target, variables suffixed _tN, returned as the
//     second value) and inserted before «rewrite … last»; for a target with variables they are cleared.
func (g *gen) lastGuards(seg string, ds, dsOn, off bool, fileHdr, envHdr []string, early string, exr bool, exf string) (string, string, map[string]bool) {
	lastRe := regexp.MustCompile(`^(\s*)(?:if \((.*)\) \{ )?(?:rewrite ("(?:[^"\\]|\\.)*") ("(?:[^"\\]|\\.)*")(?: (last))?|break);(?: \})?$`)
	var rb, eb strings.Builder
	for _, v := range fileHdr {
		rb.WriteString(" set $" + v + ` "";`)
	}
	reset := rb.String()
	// headers by env= from a rule's [E=]: after an internal redirect the variable is REDIRECT_NAME, env=NAME is false
	for _, v := range envHdr {
		eb.WriteString(" set $" + v + ` "";`)
	}
	ehReset := eb.String()
	// early lines that set header variables (with intermediate $hp_hgN)
	hdrSet := regexp.MustCompile(`set \$hp_hg?\d+ `)
	var hdrLines []string
	for _, l := range strings.Split(early, "\n") {
		if hdrSet.MatchString(l) {
			hdrLines = append(hdrLines, l)
		}
	}
	uriRe := regexp.MustCompile(`\$uri\b|\$\{uri\}`)
	ren := regexp.MustCompile(`\$(\{?)(hp_hg?\d+)\b`)
	targets := map[string]int{}
	var recalc strings.Builder
	hdrSize := len(exf)
	for _, l := range hdrLines {
		hdrSize += len(l) + 8
	}
	// target with rule backreferences and $uri: recompute with the same expression if $uri did not change before the rule
	dynRe := regexp.MustCompile(`\$(?:\d|\{\d\}|uri\b|\{uri\})`)
	changed := false
	// lines computing cache expiry from the original path ($hp_xf…), for recomputing for the new URL
	var xfLines []string
	for _, l := range strings.Split(exf, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			xfLines = append(xfLines, l)
		}
	}
	xren := regexp.MustCompile(`\$(\{?)(hp_xf\w*)`)
	// target is the _tN suffix of variables recomputed for the «rewrite … last» target; false: not computable in advance
	target := func(re, tq string) (string, bool) {
		t, err := strconv.Unquote(tq)
		if err != nil {
			return "", false
		}
		if i := strings.IndexByte(t, '?'); i >= 0 {
			t = t[:i]
		}
		dyn := strings.Contains(t, "$")
		if dyn && (changed || strings.Contains(dynRe.ReplaceAllString(t, ""), "$")) {
			return "", false
		}
		key := t
		if dyn {
			key = re + "\x00" + t
		}
		k, ok := targets[key]
		sfx := "_t" + strconv.Itoa(len(targets)+1)
		if ok {
			sfx = "_t" + strconv.Itoa(k)
		} else {
			targets[key] = len(targets) + 1
			recalc.WriteString("# headers after the internal rewrite to " + t + " (Apache evaluates them for the new address)\n")
			switch {
			case !dyn || re == `"^"` || re == `"^/"` || re == "" && !regexp.MustCompile(`\$\{?\d`).MatchString(t):
				recalc.WriteString("set $hp_hu " + q(t) + ";\n")
			default:
				recalc.WriteString("set $hp_hu \"\";\n")
				recalc.WriteString("if ($uri ~ " + re + ") { set $hp_hu " + q(t) + "; }\n")
			}
			g.grow(2*len(t) + hdrSize)
			for _, l := range hdrLines {
				l = uriRe.ReplaceAllStringFunc(l, func(u string) string { return strings.Replace(u, "uri", "hp_hu", 1) })
				l = ren.ReplaceAllString(l, "$$${1}${2}"+sfx)
				recalc.WriteString(l + "\n")
			}
			for _, l := range xfLines {
				l = uriRe.ReplaceAllStringFunc(l, func(u string) string { return strings.Replace(u, "uri", "hp_hu", 1) })
				l = xren.ReplaceAllString(l, "$$${1}${2}"+sfx)
				recalc.WriteString(l + "\n")
			}
		}
		return sfx, true
	}
	g.hdrBlock = headerBlock(early, exf != "")
	copies := 0
	// again: the values are computed after the rewrite, from the address it gave
	again := func(re, tq string) bool {
		if _, ok := target(re, tq); ok || copies+len(g.hdrBlock) > maxHdrCopies {
			return false
		}
		copies += len(g.hdrBlock)
		return true
	}
	resetFor := func(re, tq string) string {
		g.grow(len(reset))
		sfx, ok := target(re, tq)
		if !ok || len(hdrLines) == 0 {
			return reset
		}
		var r strings.Builder
		for _, v := range fileHdr {
			r.WriteString(" set $" + v + " $" + v + sfx + ";")
		}
		return r.String()
	}
	xfDone := map[string]bool{}
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSuffix(seg, "\n"), "\n") {
		m := lastRe.FindStringSubmatch(l)
		brk := m != nil && m[3] == ""
		// rewrite into a subdirectory (no flag, followed by chainMark): only the directory 301; the chain block recomputes
		// headers, expiry and access for the new URL
		chn := m != nil && m[3] != "" && m[5] == ""
		hdr := m != nil && m[5] != "" && (reset != "" || ehReset != "")
		// a rule that never fires on a directory (!-e / !-d of the requested file) needs no slash check
		noDir := m != nil && (strings.HasPrefix(m[2], `!-e "${request_filename}"`) ||
			strings.HasPrefix(m[2], `!-d "${request_filename}"`) ||
			strings.HasPrefix(m[2], "$hp_fc"))
		dsHere := ds && (dsOn || brk) && !noDir
		xf := exf != "" && (brk || m != nil && m[5] == "last")
		if m != nil && strings.HasPrefix(strings.TrimSpace(l), "if (") == (m[2] != "") && (dsHere || !chn && (hdr || exr || xf)) {
			ind := m[1]
			if m[2] != "" {
				b.WriteString(ind + "set $hp_lk 0;\n" + ind + "if (" + m[2] + ") { set $hp_lk 1; }\n")
			} else {
				b.WriteString(ind + "set $hp_lk 1;\n")
			}
			if m[3] != "" && m[3] != `"^"` && m[3] != `"^/"` {
				b.WriteString(ind + "if ($uri !~ " + m[3] + ") { set $hp_lk 0; }\n")
			}
			if dsHere {
				b.WriteString(ind + "set $hp_dsk \"${hp_lk}${hp_dsl}\";\n")
				if dsOn {
					b.WriteString(ind + "if ($hp_dsk = 11) { return 301 \"" + dsLoc(&b, ind, m[4]) + "\"; }\n")
				}
				if brk && off { // $hp_dsl is 2 only under DirectorySlash Off
					b.WriteString(ind + "if ($hp_dsk = 12) { return 403; }\n")
				}
			}
			if !chn && (hdr || exr || xf) {
				r, late := "", !brk && (hdr && reset != "" || xf) && again(m[3], m[4])
				if hdr {
					if reset != "" && !late {
						r = resetFor(m[3], m[4])
					}
					r += ehReset
				}
				sfx, ok := "", false
				if xf && !brk {
					sfx, ok = target(m[3], m[4])
				}
				switch {
				case ok:
					// expiry for the new URL, computed in advance: the computation below won't run after «rewrite … last»
					r += " set $hp_exp $hp_xfp" + sfx + ";"
					if t, err := strconv.Unquote(m[4]); err == nil {
						xfDone[strings.SplitN(t, "?", 2)[0]] = true
					}
				case xf && brk:
					// break serves the same file: expiry from its path, computed before the rules ($hp_xfp); the expiry
					// computation below won't run after break
					r += " set $hp_exp $hp_xfp;"
				case exr:
					// the redirect expiry must not end up on the file after an internal rewrite
					r += " set $hp_exp off;"
				}
				if r != "" {
					b.WriteString(ind + "if ($hp_lk = 1) {" + r + " }\n")
				}
				if late {
					l += "\n" + hdrMark
				}
			}
		}
		if chn {
			changed = true // from here on $uri may differ from the original
		}
		b.WriteString(l + "\n")
	}
	if ds {
		if dsOn {
			b.WriteString("if ($hp_dsl = 1) { return 301 \"$hp_dsu\"; }\n")
		}
		if off {
			b.WriteString("if ($hp_dsl = 2) { return 403; }\n")
		}
	}
	return b.String(), recalc.String(), xfDone
}

var (
	hdrVarRe  = regexp.MustCompile(`^hp_h\d+$`)
	envTestRe = regexp.MustCompile(`^\$hp_env_\w+ !?= 1$`)
)

// retRe matches a response with a built-in error page: «return 403;», including in a one-line if.
var retRe = regexp.MustCompile(`(?m)^([ \t]*)(?:if \((.*)\) \{ )?return (403|404|410);(?: \})?$`)

// errPageHdrs returns headers for a built-in error page (return 403/404/410). Apache serves it as text/html,
// so %{CONTENT_TYPE} conditions are true for it, while nginx evaluates them by the URL extension (/backup.sql is no page).
// Returns a copy of the header computation from early (variables suffixed _e, type conditions already evaluated for
// text/html) and assignments « set $hp_hN $hp_hN_e;» for type-dependent headers, placed before return.
// If ErrorDocument sets its own page, nginx recomputes headers after switching to it, so the assignments do no harm.
func errPageHdrs(early string, ctPat map[string]bool) (string, string) {
	if len(ctPat) == 0 {
		return "", ""
	}
	lineRe := regexp.MustCompile(`^(?:if \((.*)\) \{ )?set \$(hp_hg?\d+) (.*?);(?: \})?$`)
	ctRe := regexp.MustCompile(`^\$uri (!?)~\* ("(?:[^"\\]|\\.)*")$`)
	refRe := regexp.MustCompile(`\$\{?(hp_hg?\d+)\b`)
	ren := regexp.MustCompile(`\$(\{?)(hp_hg?\d+)\b`)
	affected := map[string]bool{}
	var b strings.Builder
	var order []string
	ct := false
	for _, l := range strings.Split(early, "\n") {
		m := lineRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		cond, v := m[1], m[2]
		if c := ctRe.FindStringSubmatch(cond); c != nil {
			page, ok := ctPat[c[2]]
			if ok {
				ct = true
				if !affected[v] {
					affected[v] = true
					order = append(order, v)
				}
				if page == (c[1] == "!") {
					continue // condition is false for text/html
				}
				l = "set $" + v + " " + m[3] + ";"
			}
		} else {
			for _, r := range refRe.FindAllStringSubmatch(cond+" "+m[3], -1) {
				if affected[r[1]] && !affected[v] {
					affected[v] = true
					order = append(order, v)
				}
			}
		}
		b.WriteString(ren.ReplaceAllString(l, "$$${1}${2}_e") + "\n")
	}
	if !ct {
		return "", ""
	}
	var sb strings.Builder
	for _, v := range order {
		if hdrVarRe.MatchString(v) {
			sb.WriteString(" set $" + v + " $" + v + "_e;")
		}
	}
	swap := sb.String()
	if swap == "" {
		return "", ""
	}
	return "# headers of the built-in error page: in Apache its type is text/html — %{CONTENT_TYPE} conditions are true for it\n" + b.String(), swap
}

// indexExpiry computes the cache expiry for the DirectoryIndex file before its «rewrite … last»: at server level the
// expiry computation below does not run after it, while Apache sets the expiry on the index file (Zen Cart admin/).
func indexExpiry(text, exf string) string {
	ixRe := regexp.MustCompile(`(?m)^if \(\$hp_ixr(\d+) = 1\) \{ rewrite \^ \$(hp_ixf\d+) last; \}$`)
	uriRe := regexp.MustCompile(`\$uri\b|\$\{uri\}`)
	xren := regexp.MustCompile(`\$(\{?)(hp_xf\w*)`)
	return ixRe.ReplaceAllStringFunc(text, func(l string) string {
		m := ixRe.FindStringSubmatch(l)
		sfx := "_i" + m[1]
		var b strings.Builder
		b.WriteString("# cache expiry of the index file: after “rewrite … last” the calculation below does not run\n")
		for _, x := range strings.Split(exf, "\n") {
			if x == "" || strings.HasPrefix(x, "#") {
				continue
			}
			x = uriRe.ReplaceAllString(x, "$$"+m[2])
			b.WriteString(xren.ReplaceAllString(x, "$$${1}${2}"+sfx) + "\n")
		}
		b.WriteString("if ($hp_ixr" + m[1] + " = 1) { set $hp_exp $hp_xfp" + sfx + "; }\n")
		return b.String() + l
	})
}

// earlySets returns header and environment (SetEnvIf) variables repeated before rewrite: server-level «rewrite … last»
// and «break» stop the following directives, and without a copy the variables would stay unset. Apache evaluates
// SetEnvIf on the original request. Path-dependent headers (<FilesMatch>, directory) also use the original path: right
// for «break» and for a request without a rewrite; before «rewrite … last» lastGuards clears them (their list is returned).
// For expires (file type) the copy only turns it off. If the rewrite did not fire, the original below recomputes the values.
func earlySets(seg string) (string, []string, string) {
	setRe := regexp.MustCompile(`^(?:if \(([^{}]*)\) \{ )?set \$(hp_\w+) (?:"(?:[^"\\]|\\.)*"|[^{};"]*);(?: \})?$`)
	exRe := regexp.MustCompile(`\$(\{?)hp_ex(\w*)`)
	var b, xf strings.Builder
	var fileHdr []string
	seen := map[string]bool{}
	for _, l := range strings.Split(seg, "\n") {
		t := strings.TrimSpace(l)
		m := setRe.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		if strings.HasPrefix(m[2], "hp_mh") {
			continue // varyDedup: the rule variables are set by the rules, after this copy
		}
		if strings.HasPrefix(m[2], "hp_ex") && t != "set $hp_exp off;" {
			xf.WriteString(exRe.ReplaceAllString(l, "$$${1}hp_xf${2}") + "\n")
			continue
		}
		if hdrVarRe.MatchString(m[2]) && m[1] != "" && !envTestRe.MatchString(m[1]) && !seen[m[2]] {
			seen[m[2]] = true
			fileHdr = append(fileHdr, m[2])
		}
		b.WriteString(l + "\n")
	}
	x := ""
	if xf.Len() > 0 {
		// copy of the cache expiry computation from the original path ($hp_ex… → $hp_xf…): for break, after which the
		// computation below does not run, while Apache sets the expiry on the served file
		x = xfComment + "set $hp_xfp off;\n" + xf.String()
	}
	if b.Len() == 0 {
		return "", nil, x
	}
	return "# header and environment variables go before rewrites: “rewrite … last” and “break” stop the directives below\n" + b.String(), fileHdr, x
}

// contKey names a rule of the directory being translated (file and line) for gen.cont.
type contKey struct {
	file string
	line int
}

type gen struct {
	linkSafe      map[string]bool  // tests with !-f and !-d in the current rule (see conds)
	condRefused   bool             // the last conds call met a condition it cannot translate
	cont          map[contKey]bool // internal rewrites that go without last: a later rule takes the target (passOn)
	qNoted        map[string]bool  // files that already have a noteQuery note
	dsqNoted      map[string]bool  // files that already have the «directory 301 query string» note
	dsOn          bool             // there are directories with DirectorySlash On (301)
	dsFrom, dsTo  int              // 301 lines for a directory without «/» (dirSlash); removed if no rules are translated
	o             Options
	plainNoted    bool               // the NginxPlain note is already there
	encSlashNoted bool               // the note on %2F in the path (AllowEncodedSlashes) is already there
	ownApache     bool               // the input is ToApache's output (its service rules found): the source was nginx
	hdrVar        map[*Header]string // conditional header variables chosen in advance for the error page (errHeaders)
	expNote       map[int]string     // notes on cache expiry after an internal rewrite: index in notes → target
	piScripts     []string           // scripts of PATH_INFO targets (Options.PHPPass): they get their own location
	dirs          []*Dir
	b             bytes.Buffer
	expCfgs       map[*Dir]expCfg
	typeExts      map[string]string // typeExt
	noUser        bool              // $hp_nouser is needed: %{REMOTE_USER} of <If> where nothing checks a password
	notes         []Note
	n             int // number of the last rule: variable names $hp_rN
	m             int // number of other variables

	hasAlias    bool                // there is a Redirect: $hp_alias
	canBreak    bool                // «- [L]» can be translated to break
	end         string              // variable that stops the rules of the current set
	lastRule    bool                // the rule being translated is the last of its set: nothing after it reads end
	usedRU      bool                // $hp_ru is needed: %{REQUEST_URI} at the end of a redirect target
	usedSub     bool                // $hp_sub is needed: a pass after an internal redirect via index
	outN, workN int                 // limits.go
	usedRUNE    bool                // $hp_rune is needed: same as $hp_ru, for a redirect with [NE]
	ccOff       [][]ncond           // where Header set Cache-Control replaces Cache-Control from mod_expires
	ccExp       []ccExpiry          // expiry from Header pairs (ToApache's translation of a location's expires)
	envDone     map[string]bool     // SetEnvIf variables whose set lines are already written (false: not translated)
	envVal      map[string]bool     // SetEnvIf variables whose value is used (envNeedValue)
	exr         string              // computation of $hp_exr, the cache expiry for redirects, placed before rewrite rules
	rwEnv       map[string]bool     // [E=…] variables read via %{ENV:…} in rules: $hp_e_NAME
	onMatch     []matchHdr          // headers a rule sets when it fires: [CO] and condition Vary
	typeLocs    []string            // locations for RewriteRule [T=…]: the file type by its URL
	envHdr      map[string][]envHdr // Header … env=NAME where NAME is set by a RewriteRule [E=NAME:…]
	ctPat       map[string]bool     // %{CONTENT_TYPE} condition patterns (quoted) → whether text/html matches them

	hdrBlock string          // headers and cache expiry by the address after a rewrite (hdrMark)
	passes   []string        // the blocks of passMark
	pass     string          // the block for the rule being translated: goes after its rewrite
	uriVar   string          // where %{REQUEST_URI} of the conditions is, once a rewrite without [L] has changed $uri
	curURI   map[string]bool // directories whose %{REQUEST_URI} stands for the current path (ownUriEnv)

	authTab   []authEnt         // password protection in order (auth): set for the target of an internal rewrite
	mapVars   map[string]string // map block variables: table name, key, default value → variable
	mapNamed  map[string]bool   // variable names in use, lower case
	mapBlocks []string          // http-level map blocks
	okVars    map[string]string // Header without always: map variable by name and value (okHeader)
	varyVals  []string          // values of the Vary headers written (okHeader): a variable or a literal
	varyTok   map[string]string // condition Vary variable of a rule → its one header name (varyDedup)
	varyDD    map[string]string // condition Vary variable of a rule → its deduplicated map variable (varyDedup)
}

// matchHdr is a response header from a variable set by a fired rule (empty: no header).
type matchHdr struct {
	name, v string
	always  bool
	file    string
	line    int
}

// envHdr is «Header set NAME VALUE env=VAR» where VAR comes from a RewriteRule [E=VAR:…] (Contao: assets get
// Cache-Control). The header value variable v is empty until a rule in the header's area sets VAR.
type envHdr struct {
	dir *Dir
	h   Header
	v   string
	val string
}

// envSet is a rule's [E=NAME:value] flag: del means [E=!NAME].
type envSet struct {
	name, val string
	del       bool
}

func parseEnvFlag(e string) envSet {
	name, val, ok := strings.Cut(e, ":")
	if !ok {
		val = "1"
	}
	if strings.HasPrefix(name, "!") {
		return envSet{name: name[1:], del: true}
	}
	return envSet{name: name, val: val}
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// envVarName returns the nginx variable name for [E=NAME]; Apache names are case-sensitive.
func envVarName(name string) string { return "hp_e_" + name }

// rwEnvSets returns a rule's [E=…] flags that are translated (other rules read them via %{ENV:…}).
func (g *gen) rwEnvSets(r Rule) []envSet {
	var out []envSet
	for _, e := range r.F.Env {
		if es := parseEnvFlag(e); g.rwEnv[es.name] {
			out = append(out, es)
		}
	}
	return out
}

func (g *gen) line(format string, a ...any) {
	n, _ := fmt.Fprintf(&g.b, format+"\n", a...)
	g.grow(n)
}

func (g *gen) from(file string, line int) { g.line("# %s:%d", file, line) }

func (g *gen) note(file string, line int, format string, a ...any) {
	g.notes = append(g.notes, Note{File: file, Line: line, Text: fmt.Sprintf(format, a...)})
}

func (g *gen) nextVar(prefix string) string {
	g.m++
	return fmt.Sprintf("hp_%s%d", prefix, g.m)
}

// parent returns the directory's nearest ancestor from the list for which ok holds.
func (g *gen) parent(d *Dir, ok func(*Dir) bool) *Dir {
	var best *Dir
	for _, x := range g.dirs {
		if x != d && strings.HasPrefix(d.Path, x.Path) && ok(x) && (best == nil || len(x.Path) > len(best.Path)) {
			best = x
		}
	}
	return best
}

// below returns directories inside d for which ok holds, without nesting (upper ones cover lower ones).
func (g *gen) below(d *Dir, ok func(*Dir) bool) []string {
	var out []string
	for _, x := range g.dirs {
		if x == d || !strings.HasPrefix(x.Path, d.Path) || !ok(x) {
			continue
		}
		covered := false
		for _, p := range out {
			if strings.HasPrefix(x.Path, p) {
				covered = true
			}
		}
		if !covered {
			out = append(out, x.Path)
		}
	}
	return out
}

// ncond is an nginx if condition: direct and negated, preparation lines (set) before it, and group saving.
type ncond struct {
	setup    []string
	pos, neg string
	saves    []string
}

func reCond(v, re string, negate, nc bool) ncond {
	op := "~"
	if nc {
		op = "~*"
	}
	c := ncond{pos: v + " " + op + " " + q(re), neg: v + " !" + op + " " + q(re)}
	if negate {
		c.pos, c.neg = c.neg, c.pos
	}
	return c
}

// gate applies an action when all conditions hold: nginx has no nested if and no «and», hence a flag variable.
func (g *gen) gate(prefix string, conds []ncond, action string) {
	switch len(conds) {
	case 0:
		g.line("%s", action)
	case 1:
		for _, s := range conds[0].setup {
			g.line("%s", s)
		}
		g.line("if (%s) { %s }", conds[0].pos, action)
	default:
		v := g.nextVar(prefix)
		g.line("set $%s 1;", v)
		for _, c := range conds {
			for _, s := range c.setup {
				g.line("%s", s)
			}
			g.line("if (%s) { set $%s 0; }", c.neg, v)
		}
		g.line("if ($%s = 1) { %s }", v, action)
	}
}

// ---------- access ----------

// ownAccess reports whether the directory itself, not some of its files, has Require or Allow / Deny: in Apache they replace
// the parent's.
func ownAccess(d *Dir, old bool) bool {
	return slices.ContainsFunc(d.Access, func(a Access) bool { return a.Files == "" && len(a.If) == 0 && a.Old == old })
}

// dirScope is the condition «in directory d, but not in its subdirectories with access rules of their own». Files a
// subdirectory grants to everyone are out of it too.
func (g *gen) dirScope(d *Dir, old bool) []ncond {
	var scope []ncond
	if d.Path != "/" {
		scope = append(scope, reCond("$uri", regionPattern(d.Path), false, false))
	}
	sub := g.below(d, func(x *Dir) bool { return ownAccess(x, old) })
	if len(sub) > 0 {
		scope = append(scope, reCond("$uri", regionPattern(sub...), true, false))
	}
	for _, x := range g.dirs {
		if !strings.HasPrefix(x.Path, d.Path) || slices.ContainsFunc(sub, func(p string) bool { return strings.HasPrefix(x.Path, p) }) {
			continue
		}
		for _, e := range x.Access {
			if e.Grant && e.Old == old && e.Files != "" && len(e.If) == 0 {
				scope = append(scope, reCond("$uri", filesPattern(x.Path, e.Files, e.Regex), true, false))
			}
		}
	}
	return scope
}

func (g *gen) access() {
	for _, d := range g.dirs {
		for _, a := range d.Access {
			if a.Grant {
				continue
			}
			scope, ok := g.ifConds(d, a.Line, a.If)
			if !ok {
				if a.Files == "" && d.Path == "/" {
					g.note(d.File, a.Line, "the access restriction inside <If> does NOT work: move it manually")
					continue
				}
				// the condition is not known: the restriction holds without it
				g.note(d.File, a.Line, "the access restriction inside <If> is applied without its condition")
				a.If = nil
			}
			switch {
			case a.Files != "":
				scope = append(scope, reCond("$uri", filesDirPattern(d.Path, a.Files, a.Regex), false, false))
				// <Files> sections merge in order, and a later Require replaces an earlier one: a later
				// «Require all granted» section (Matomo: <Files "*"> denied, then allowed static files) is an exception.
				if len(a.If) == 0 {
					for _, e := range d.Access {
						if e.Grant && e.Old == a.Old && e.Files != "" && e.Line > a.Line && len(e.If) == 0 {
							scope = append(scope, reCond("$uri", filesPattern(d.Path, e.Files, e.Regex), true, false))
						}
					}
				}
			case len(a.If) == 0:
				// A subdirectory with own access rules and <Files … > with «Require all granted» are exceptions to the denial.
				scope = append(scope, g.dirScope(d, a.Old)...)
			case d.Path != "/":
				scope = append(scope, reCond("$uri", regionPattern(d.Path), false, false))
			}
			g.from(d.File, a.Line)
			whole := len(scope) == 0
			if a.Deny {
				if whole {
					g.line("deny all;")
					continue
				}
				g.gate("a", scope, "return 403;")
				continue
			}
			if len(a.DenyIPs) > 0 {
				g.denyIPs(d, a, scope)
				continue
			}
			re, rest := ipPatternOf(a.AllowIPs)
			if len(rest) == 0 {
				g.gate("a", append(scope, reCond("$remote_addr", re, true, false)), "return 403;")
				continue
			}
			if whole {
				for _, ip := range a.AllowIPs {
					if !nginxAddress(ip) {
						if re, ok := ipAlt(ip); !ok || re == "" {
							g.note(d.File, a.Line, "Require %s is not converted", "ip "+printable(ip))
							continue
						}
						ip = fullNetwork(ip)
					}
					g.line("allow %s;", ip)
				}
				g.line("deny all;")
				g.note(d.File, a.Line, "IP access rules %s converted to allow/deny: nginx checks them after redirects", strings.Join(a.AllowIPs, " "))
				continue
			}
			if re != "" {
				scope = append(scope, reCond("$remote_addr", re, true, false))
			}
			g.gate("a", scope, "return 403;")
			g.note(d.File, a.Line, "IP access rules for part of the site: %s (an IPv6 network or a host name) is not converted, these visitors are refused — let them in manually", strings.Join(rest, " "))
		}
	}
}

// denyIPs writes an entry that refuses some addresses only.
func (g *gen) denyIPs(d *Dir, a Access, scope []ncond) {
	whole := len(scope) == 0
	re, rest := ipPatternOf(a.DenyIPs)
	if re != "" {
		g.gate("a", append(scope, reCond("$remote_addr", re, false, false)), "return 403;")
	}
	var lost []string
	for _, ip := range rest {
		if whole && nginxAddress(ip) {
			g.line("deny %s;", ip)
			continue
		}
		lost = append(lost, printable(ip))
	}
	if len(lost) > 0 {
		g.note(d.File, a.Line, "the denial for %s is not converted: these visitors are let in", strings.Join(lost, " "))
	}
}

// fullNetwork writes a partial address of Apache (10.1) as a network nginx knows (10.1.0.0/16).
func fullNetwork(a string) string {
	addr, mask, hasMask := strings.Cut(a, "/")
	parts := strings.Split(strings.TrimSuffix(addr, "."), ".")
	if !hasMask {
		mask = strconv.Itoa(8 * len(parts))
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".") + "/" + mask
}

// authFile is the password file path on the target: Options.AuthFiles or the path as written; placed — the file
// is already there (Options.OwnRoot too).
func (g *gen) authFile(f string) (string, bool) {
	if n, ok := g.o.AuthFiles[f]; ok {
		return n, true
	}
	return f, g.o.OwnRoot != "" && strings.HasPrefix(path.Clean(f), strings.TrimRight(g.o.OwnRoot, "/")+"/")
}

// dirAuth is the directory's protection with what Apache takes from the parents: AuthType, AuthName and AuthUserFile.
func (g *gen) dirAuth(d *Dir) Auth {
	a := d.Auth
	for x := d; x != nil && (a.Type == "" || a.Name == "" || a.File == ""); x = g.parent(x, func(*Dir) bool { return true }) {
		a.Type, a.Name, a.File = cmp.Or(a.Type, x.Auth.Type), cmp.Or(a.Name, x.Auth.Name), cmp.Or(a.File, x.Auth.File)
	}
	return a
}

// usersOnly refuses the users of the password file that Require user does not name. An empty name is a request without a
// password yet: nginx asks for it.
func (g *gen) usersOnly(scope []ncond, users []string) {
	if len(users) == 0 {
		return
	}
	names := []string{""}
	for _, u := range users {
		names = append(names, regexp.QuoteMeta(u))
	}
	g.gate("a", append(slices.Clone(scope), reCond("$remote_user", "^(?:"+strings.Join(names, "|")+")$", true, false)), "return 403;")
}

// closeDir refuses everyone where the password protection of the old server cannot be set up.
func (g *gen) closeDir(file string, line int, scope []ncond) {
	g.from(file, line)
	if len(scope) == 0 {
		g.line("deny all;")
		return
	}
	g.gate("a", scope, "return 403;")
}

// auth handles directory password protection. auth_basic and auth_basic_user_file accept variables, and «off» for
// auth_basic disables the check, so the directory is chosen by the original URL at the server level, as in Apache
// (the password is checked before mod_rewrite), and a deeper directory overrides its parent.
func (g *gen) auth() {
	type dirProt struct {
		*Dir
		a Auth
	}
	var on []dirProt
	for _, d := range g.dirs {
		a := g.dirAuth(d)
		if a.At == 0 && a.Valid == 0 && a.None == 0 {
			continue
		}
		if g.o.PanelAuth {
			if a.At == 0 && a.Valid == 0 {
				continue
			}
			g.note(d.File, max(a.At, a.Valid), "password protection of directory %s — enable it in the site settings", d.Path)
			continue
		}
		switch {
		case a.None > 0 && a.Valid == 0:
			on = append(on, dirProt{d, a})
		case a.Valid > 0 && a.Type != "basic" && a.Type != "":
			g.note(d.File, cmp.Or(a.TypeAt, a.Valid), "AuthType %s is not converted: nginx supports only Basic. The directory is closed to everyone until you protect it another way", a.Type)
			g.closeDir(d.File, a.Valid, g.dirScope(d, false))
		case a.Valid == 0:
			if !ownAccess(d, false) && !ownAccess(d, true) && len(d.Limits) == 0 && !hasIfValid(d) && len(g.below(d, func(x *Dir) bool { return x.Auth.Valid > 0 || hasIfValid(x) })) == 0 {
				g.note(d.File, a.At, "AuthType without Require valid-user: Apache does not protect anything either — not converted")
			}
		case a.File == "" || a.Name == "" || a.Type == "":
			g.note(d.File, a.Valid, "Require valid-user without AuthType Basic, AuthName and AuthUserFile is not converted: the directory is closed to everyone")
			g.closeDir(d.File, a.Valid, g.dirScope(d, false))
		default:
			on = append(on, dirProt{d, a})
		}
	}
	// Protection inside <If>: Apache applies <If> sections after directories, and a later Require replaces an earlier one.
	type ifAuth struct {
		d          *Dir
		a          IfAuth
		name, file string
		conds      []ncond
	}
	var ifs []ifAuth
	for _, d := range g.dirs {
		for _, a := range d.IfAuths {
			line := max(a.Valid, a.Off)
			if g.o.PanelAuth {
				if a.Valid > a.Off {
					g.note(d.File, line, "password protection under an <If> condition or for <Files> — the site card only protects the whole site: move it manually")
				}
				continue
			}
			conds, ok := g.ifConds(d, line, a.If)
			if !ok {
				if a.Valid <= a.Off {
					continue
				}
				g.note(d.File, line, "the password inside <If> is asked for without its condition")
			}
			if a.Files != "" {
				conds = append([]ncond{reCond("$uri", closedFilesPattern(d.Path, a.Files, a.Regex), false, false)}, conds...)
			} else if d.Path != "/" {
				conds = append([]ncond{reCond("$uri", regionPattern(d.Path), false, false)}, conds...)
			}
			x := ifAuth{d: d, a: a, name: a.Name, file: a.File}
			if a.Valid > a.Off {
				da := g.dirAuth(d)
				typ := cmp.Or(a.Type, da.Type)
				x.name, x.file = cmp.Or(a.Name, da.Name), cmp.Or(a.File, da.File)
				if typ != "" && typ != "basic" || x.name == "" || x.file == "" {
					g.note(d.File, a.Valid, "Require valid-user inside <If> or <Files> without AuthType Basic, AuthName and AuthUserFile is not converted: what it covers is closed to everyone")
					g.closeDir(d.File, a.Valid, conds)
					continue
				}
			}
			x.conds = conds
			ifs = append(ifs, x)
		}
	}
	if len(on) == 0 && len(ifs) == 0 {
		return
	}
	first := ""
	for _, d := range on {
		if d.a.Valid > 0 && first == "" {
			first = d.a.File
		}
	}
	for _, x := range ifs {
		if x.a.Valid > x.a.Off && first == "" {
			first = x.file
		}
	}
	if first == "" {
		return // only protection removal, no protection itself
	}
	g.line("set $hp_auth off;")
	first, _ = g.authFile(first)
	old := false // a password file from the old server: only then the note about the panel's own auth_basic
	g.line("set $hp_authf %s;", q(first))
	for _, d := range on {
		g.from(d.File, max(d.a.At, d.a.Valid))
		set := "set $hp_auth off;"
		if d.a.Valid > 0 {
			g.usersOnly(g.dirScope(d.Dir, false), d.a.Users)
			file, placed := g.authFile(d.a.File)
			set = fmt.Sprintf("set $hp_auth %s; set $hp_authf %s;", q(realm(d.a.Name)), q(file))
			if !placed {
				old = true
				g.note(d.File, cmp.Or(d.a.At, d.a.Valid), "AuthUserFile %s is a path on the old server: copy the password file and fix the path (the htpasswd format is shared)", d.a.File)
			}
		}
		if d.Path == "/" {
			g.line("%s", set)
			g.authTab = append(g.authTab, authEnt{set: set})
		} else {
			g.line("if ($uri ~ %s) { %s }", q(regionPattern(d.Path)), set)
			g.authTab = append(g.authTab, authEnt{conds: []ncond{reCond("$uri", regionPattern(d.Path), false, false)}, set: set})
		}
	}
	for _, x := range ifs {
		g.from(x.d.File, max(x.a.Valid, x.a.Off))
		set := "set $hp_auth off;"
		if x.a.Valid > x.a.Off {
			g.usersOnly(x.conds, x.a.Users)
			file, placed := g.authFile(x.file)
			set = fmt.Sprintf("set $hp_auth %s; set $hp_authf %s;", q(realm(x.name)), q(file))
			if !placed {
				old = true
			}
			if x.a.File != "" && !placed {
				g.note(x.d.File, x.a.Valid, "AuthUserFile %s is a path on the old server: copy the password file and fix the path (the htpasswd format is shared)", x.file)
			}
		}
		g.gate("hg", x.conds, set)
		g.authTab = append(g.authTab, authEnt{conds: x.conds, set: set})
	}
	g.line("auth_basic $hp_auth;")
	g.line("auth_basic_user_file $hp_authf;")
	if !old {
		return // the panel carried the files over: the protection is the panel's own
	}
	nf, nl := "", 0
	if len(on) > 0 {
		nf, nl = on[0].File, max(on[0].a.At, on[0].a.Valid)
	} else {
		nf, nl = ifs[0].d.File, max(ifs[0].a.Valid, ifs[0].a.Off)
	}
	g.note(nf, nl, "password protection is a server-level auth_basic: if the site already has its own auth_basic, remove one of them; Apache also asks for the password for the URL after an internal rewrite, nginx only for the original URL")
}

// realm is the text of the password dialog: nginx takes «off» for no protection.
func realm(name string) string {
	if name == "off" {
		return "off "
	}
	return name
}

// hasIfValid reports whether the directory has Require valid-user inside <If> (the directory's AuthType and AuthName are for it).
func hasIfValid(d *Dir) bool {
	for _, a := range d.IfAuths {
		if a.Valid > a.Off {
			return true
		}
	}
	return false
}

// ---------- RewriteRule ----------

func (g *gen) engineOn(d *Dir) bool {
	for x := d; x != nil; x = g.parent(x, func(*Dir) bool { return true }) {
		if x.EngineSet {
			return x.RewriteOn
		}
	}
	return false
}

// effRules returns the rules in effect in a directory: its own and (RewriteOptions Inherit) the parent's. Apache applies
// inherited rules in this directory's context: the path without its prefix, and its base.
func (g *gen) effRules(d *Dir) []Rule {
	rules := d.Rules
	if d.Inherit == 0 {
		return rules
	}
	p := g.parent(d, func(x *Dir) bool { return x.RewriteSet })
	if p == nil {
		return rules
	}
	pr := g.effRules(p)
	g.spend(20 * (len(pr) + len(rules)))
	if d.Inherit == 1 {
		return append(append([]Rule{}, rules...), pr...)
	}
	return append(append([]Rule{}, pr...), rules...)
}

// ownSubreqRule recognizes ToApache's subrequest rules: «RewriteCond %{IS_SUBREQ} =true» with
// «RewriteRule ^ - [E=HP_LOC:,E=HP_PFX:]» (location selected anew for a subrequest) or «[E=HP_SUBLOC:%{ENV:HP_LOC}]»
// (the subrequest's location for Header conditions). Only these exact forms: a rule of the site on IS_SUBREQ keeps its note.
func ownSubreqRule(r Rule) bool {
	if len(r.Conds) != 1 || r.Pattern != "^" || r.Negate || r.Subst != "-" || len(r.F.Other) > 0 || r.F.R != 0 ||
		r.F.L || r.F.End || r.F.NC || r.F.QSA || r.F.QSD || r.F.NE || r.F.F || r.F.G || r.F.Chain || r.F.NS || r.F.DPI || r.F.Skip != 0 {
		return false
	}
	c := r.Conds[0]
	if c.Test != "%{IS_SUBREQ}" || c.Pattern != "=true" || c.Negate || c.NoCase || c.Or || c.Bad {
		return false
	}
	e := strings.Join(r.F.Env, ",")
	return e == "HP_LOC:,HP_PFX:" || e == "HP_SUBLOC:%{ENV:HP_LOC}"
}

// ownServiceEnv: the rule sets one of ToApache's service labels (location selection HP_LOC / HP_PFX / HP_SUBLOC,
// the repeated-pass marker HP_SRV) — the file is ToApache's output.
func ownServiceEnv(r Rule) bool {
	return slices.ContainsFunc(r.F.Env, func(e string) bool {
		switch strings.ToUpper(parseEnvFlag(e).name) {
		case "HP_LOC", "HP_PFX", "HP_SUBLOC", "HP_SRV":
			return true
		}
		return false
	})
}

// uriEnvName is ToApache's carrier of the current path within one pass of the rules (see ownUriEnv).
const uriEnvName = "hp_uri"

// ownUriEnvOK: only the root directory mentions hp_uri (ToApache writes it there), nowhere in headers.
func ownUriEnvOK(dirs []*Dir) bool {
	for _, d := range dirs {
		for _, h := range d.Headers {
			if strings.Contains(h.Value, uriEnvName) || strings.Contains(h.Env, uriEnvName) {
				return false
			}
			for _, c := range h.If {
				if strings.Contains(c.Var, uriEnvName) {
					return false
				}
			}
		}
		if d.Path == "/" {
			continue
		}
		for _, r := range d.Rules {
			if ruleMentions(r, uriEnvName) {
				return false
			}
		}
	}
	return true
}

func ruleMentions(r Rule, s string) bool {
	if strings.Contains(r.Pattern, s) || strings.Contains(r.Subst, s) || slices.ContainsFunc(r.F.Env, func(e string) bool {
		return strings.Contains(e, s)
	}) {
		return true
	}
	return slices.ContainsFunc(r.Conds, func(c Cond) bool { return strings.Contains(c.Test, s) || strings.Contains(c.Pattern, s) })
}

// ownUriEnv recognizes ToApache's carrier of the current path in the root .htaccess: «RewriteRule ^ - [E=hp_uri:
// %{REQUEST_URI}]» before the first server-level rewrite without a flag, «E=hp_uri:/<target path>» on each such
// rewrite ([DPI], relative target), and %{ENV:hp_uri} in the conditions after them. nginx's $uri already is that
// path, so the reads become %{REQUEST_URI} ($uri) and the sets go: otherwise the next round would carry hp_uri as a
// variable of the site and add a layer of rules every time.
func ownUriEnv(d *Dir) ([]Rule, bool) {
	if d.Path != "/" {
		return nil, false
	}
	ref := "%{ENV:" + uriEnvName + "}"
	var out []Rule
	init, set := false, false
	for _, r := range d.Rules {
		var vals, rest []string
		for _, e := range r.F.Env {
			if es := parseEnvFlag(e); es.name == uriEnvName && !es.del {
				vals = append(vals, es.val)
			} else {
				rest = append(rest, e)
			}
		}
		if len(vals) > 1 || strings.Contains(r.Pattern, uriEnvName) || strings.Contains(r.Subst, uriEnvName) ||
			slices.ContainsFunc(rest, func(e string) bool { return strings.Contains(e, uriEnvName) }) {
			return nil, false
		}
		var conds []Cond
		for _, c := range r.Conds {
			if strings.Contains(c.Pattern, uriEnvName) {
				return nil, false
			}
			if strings.Contains(c.Test, uriEnvName) {
				if !init || c.Test != ref {
					return nil, false
				}
				c.Test = "%{REQUEST_URI}"
			}
			conds = append(conds, c)
		}
		r.Conds = conds
		plain := r.F.R == 0 && !r.F.L && !r.F.End && !r.F.F && !r.F.G && !r.F.Chain && r.F.Skip == 0 && !r.Negate
		switch {
		case len(vals) == 0:
		case vals[0] == "%{REQUEST_URI}":
			// the start value: before any rewrite, a rule of its own with the repeated-pass gate only
			if init || !plain || r.Pattern != "^" || r.Subst != "-" || len(rest) > 0 || len(r.F.Other) > 0 ||
				slices.ContainsFunc(r.Conds, func(c Cond) bool { return !strings.EqualFold(c.Test, "%{ENV:REDIRECT_HP_SRV}") }) {
				return nil, false
			}
			init = true
			continue
		default:
			path, _, _ := strings.Cut(r.Subst, "?")
			if !init || !plain || !r.F.DPI || r.Subst == "-" || strings.HasPrefix(r.Subst, "/") ||
				strings.Contains(r.Subst, "://") || vals[0] != "/"+path {
				return nil, false
			}
			r.F.Env = rest
			set = true
		}
		out = append(out, r)
	}
	return out, set
}

// stopRule reports «RewriteRule … - [L]»: stop the rules without a rewrite.
func stopRule(r Rule) bool {
	return r.Subst == "-" && (r.F.L || r.F.End) && r.F.R == 0 && !r.F.F && !r.F.G
}

// internalLast reports an internal rewrite with [L]/[END].
func internalLast(r Rule) bool {
	return r.Subst != "-" && (r.F.L || r.F.End) && r.F.R == 0 && !r.F.F && !r.F.G && !hasScheme(r.Subst)
}

// plainRewrite reports an internal rewrite without [L]: the rules after it see the new path, their %{REQUEST_URI} the old one.
func plainRewrite(r Rule) bool {
	return r.Subst != "-" && !endsPass(r)
}

func readsURI(r Rule) bool {
	return slices.ContainsFunc(r.Conds, func(c Cond) bool { return strings.Contains(strings.ToUpper(c.Test), "%{REQUEST_URI}") })
}

func (g *gen) aliasMark() {
	// Apache checks Redirect / RedirectMatch even after an internal mod_rewrite rewrite in .htaccess (it changes the
	// file name, not the URI): Redirect yields only to rules with [R], [F], [G]. So we mark in advance that the request
	// will hit a Redirect ($hp_alias) and skip such rewrites.
	for _, d := range g.dirs {
		for _, r := range d.Redirects {
			if re, _, ok := g.redirectRe(d, r, false); ok {
				if !g.hasAlias {
					g.line("set $hp_alias 0;")
					g.hasAlias = true
				}
				g.line("if ($uri ~ %s) { set $hp_alias 1; }", q(re))
			}
		}
	}
}

func (g *gen) rewrites() {
	g.collectRwEnv()
	// nginx «break» would also stop Redirect and FallbackResource, which come after the rules: then a variable.
	g.canBreak = !g.hasAlias
	for _, d := range g.dirs {
		if f := d.Fallback; f != "" && !strings.EqualFold(f, "disabled") && !(d.Path == "/" && f == g.o.FrontController) {
			g.canBreak = false
		}
	}
	for _, d := range g.dirs {
		if !d.RewriteSet {
			continue
		}
		rules := docRootTargets(g.effRules(d))
		if len(rules) == 0 {
			continue
		}
		if !g.engineOn(d) {
			g.note(d.File, rules[0].Line, "RewriteEngine is off — the directory's rules have no effect and are not converted")
			continue
		}
		if !g.encSlashNoted && !g.ownApache {
			// The note is not given for ToApache's own output: its source was nginx, which decodes %2F as well.
			// Apache answers 404 to an encoded «/» in the path before any rules (AllowEncodedSlashes Off, the default);
			// nginx decodes %2F into «/» and hands the request to the rules. A server-wide check would break sites
			// that need %2F, so the translation only tells how to add it.
			g.encSlashNoted = true
			g.note(d.File, rules[0].Line, "%%2F in the path: by default Apache answers 404 before any rules "+
				"(AllowEncodedSlashes Off), while nginx decodes %%2F into “/” and hands the request to the "+
				"rules. The translation does not add such a check: it would break URLs that need %%2F (a path or a "+
				"name inside the URL, APIs with an encoded “/”). To behave like Apache, add at the start of "+
				"server: if ($request_uri ~* \"^[^?]*%%2F\") { return 404; }")
		}
		excl := g.rulesExcl(d) // a subdirectory's rule set replaces this directory's rules
		first := g.n + 1
		g.end = ""
		guards := make([][]string, len(rules))
		referenced := make([]bool, len(rules))
		for i, r := range rules {
			if g.end != "" {
				guards[i] = append(guards[i], "$"+g.end+" = 1")
			}
			// the last rule needs end only as a «- [L]» stop: an alias hit merely skips it, nothing follows
			last := i == len(rules)-1
			if (!g.canBreak && stopRule(r)) || (g.hasAlias && internalLast(r) && !last) {
				if g.end == "" {
					g.m++
					g.end = fmt.Sprintf("hp_end%d", g.m)
					g.line("set $%s 0;", g.end)
				}
			}
		}
		for i, r := range rules {
			if (r.F.R != 0 || r.F.NS) && g.mayHitIndex(d, r) {
				guards[i] = append(guards[i], "$hp_sub = 1")
				g.usedSub = true
			}
		}
		for i, r := range rules {
			if r.F.Chain && i+1 < len(rules) {
				guards[i+1] = append(guards[i+1], fmt.Sprintf("$hp_r%d != 1", first+i))
				referenced[i] = true
			}
			for j := i + 1; j <= i+r.F.Skip && j < len(rules); j++ {
				g.spend(50)
				guards[j] = append(guards[j], fmt.Sprintf("$hp_r%d = 1", first+i))
				referenced[i] = true
			}
		}
		g.cont = map[contKey]bool{}
		if len(rules) > 1 {
			pairs := 0
			for _, r := range rules {
				if internalLast(r) {
					pairs += len(rules)
				}
			}
			g.spend(4 * pairs)
		}
		for i, r := range rules {
			if g.passOn(d, rules, i) {
				g.cont[contKey{r.File, r.Line}] = true
			}
		}
		plans := make([]*passPlan, len(rules))
		for i := range rules {
			plans[i] = g.rulePlan(d, rules, i)
		}
		g.diffNotes(d, rules, plans)
		extra := 0
		extraID := func() int { extra++; return first + len(rules) - 1 + extra }
		for i, r := range rules {
			var checks []passCheck
			if plans[i] == nil {
				checks = g.passDenies(d, rules, i)
			}
			for _, c := range checks {
				file := r.File
				if file == "" {
					file = d.File
				}
				g.line("# %s:%d: line %d denial also for the target — after a rewrite Apache runs the directory rules again",
					file, r.Line, c.line)
				g.lastRule = false
				g.rule(d, c.rule, extraID(), guards[i], false, excl)
			}
			if pl := plans[i]; pl != nil {
				guard := "$hp_rk != 1"
				if !internalLast(r) || g.cont[contKey{r.File, r.Line}] {
					guard = fmt.Sprintf("$hp_r%d != 1", first+i)
				}
				g.pass = g.passBlock(pl, guard, extraID)
			}
			if g.uriVar == "" && !g.curURI[d.Path] && plainRewrite(r) && slices.ContainsFunc(rules[i+1:], readsURI) {
				g.uriVar = g.nextVar("uo")
				g.line("set $%s $uri;", g.uriVar)
			}
			g.lastRule = i == len(rules)-1
			g.rule(d, r, first+i, guards[i], referenced[i], excl)
			g.pass = ""
			if g.cont[contKey{r.File, r.Line}] && g.uriVar != "" {
				g.uriVar = "" // a new pass: the address is the new one
			}
		}
		g.uriVar = ""
		g.n += len(rules) + extra
	}
}

// mayHitIndex reports whether a rule may fire on a directory's default file (index.html etc.). Apache does not apply
// rules with [R] and [NS] in the DirectoryIndex subrequest, while nginx reruns server-level rules after the index
// redirect: unguarded, «RewriteRule ^index\.html$ / [R=301]» would loop on «/». The guard is added only where
// the expression can match, to keep the output small.
func (g *gen) mayHitIndex(d *Dir, r Rule) bool {
	names := []string{"index.html", "index.htm", "index.php"}
	if len(d.Index) > 0 {
		names = d.Index
	} else if x := g.parent(d, func(x *Dir) bool { return len(x.Index) > 0 }); x != nil {
		names = x.Index
	}
	re, err := rxCompile(absPattern(r.Pattern, d.Path, r.F.NC, false))
	if err != nil {
		return true // a PCRE expression Go cannot parse: assume it may
	}
	// Path-dependent conditions: their result may differ on the second pass.
	uriDep := false
	for _, c := range r.Conds {
		up := strings.ToUpper(c.Test)
		uriDep = uriDep || strings.Contains(up, "%{REQUEST_URI}") || strings.Contains(up, "%{REQUEST_FILENAME}") ||
			strings.Contains(up, "%{SCRIPT_FILENAME}") || strings.Contains(up, "%{PATH_INFO}")
	}
	for _, dir := range []string{d.Path, d.Path + "x/"} {
		for _, n := range names {
			hit := re.MatchString(dir+n) != r.Negate
			// Matched on the directory itself too, and conditions are path-independent: it would fire on the first pass.
			if hit && (uriDep || re.MatchString(dir) == r.Negate) {
				return true
			}
		}
	}
	return false
}

// refs returns which $N and %N occur in an Apache string.
func refs(s string, dollar, percent map[int]bool) {
	for i := 0; i+1 < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case (s[i] == '$' || s[i] == '%') && s[i+1] >= '0' && s[i+1] <= '9':
			if s[i] == '$' {
				dollar[int(s[i+1]-'0')] = true
			} else if percent != nil {
				percent[int(s[i+1]-'0')] = true
			}
			i++
		}
	}
}

const (
	aNone = iota
	aBreak
	aReturn
	aRewrite
	aSet // set $target 1: stop the set's rules without break
)

type action struct {
	kind   int
	code   int
	target string // nginx value without quotes
	flag   string
	pre    []string
	// chain is an internal rewrite into a subdirectory with its own rules: without last, so its rules fire next
	chain bool
}

func (a action) render(regex string) string {
	switch a.kind {
	case aBreak:
		return "break;"
	case aSet:
		return fmt.Sprintf("set $%s 1;", a.target)
	case aReturn:
		if a.target == "" {
			return fmt.Sprintf("return %d;", a.code)
		}
		return fmt.Sprintf("return %d %s;", a.code, q(a.target))
	case aRewrite:
		if a.flag == "" {
			return fmt.Sprintf("rewrite %s %s;", q(regex), q(a.target))
		}
		return fmt.Sprintf("rewrite %s %s %s;", q(regex), q(a.target), a.flag)
	}
	return ""
}

func hasScheme(s string) bool {
	i := strings.Index(s, "://")
	if i <= 0 {
		return false
	}
	for _, c := range s[:i] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// collectRwEnv finds variables that rules set with the [E=NAME:…] flag and read via %{ENV:NAME}: they are
// translated to $hp_e_NAME. The value is set anew on each pass: in Apache, after an internal redirect the
// variable becomes REDIRECT_NAME and NAME is empty.
func (g *gen) collectRwEnv() {
	set := map[string]bool{}
	read := map[string]bool{}
	envRef := regexp.MustCompile(`%\{ENV:([^}]+)\}`)
	for _, d := range g.dirs {
		if !d.RewriteSet || !g.engineOn(d) {
			continue
		}
		for _, r := range g.effRules(d) {
			for _, e := range r.F.Env {
				if es := parseEnvFlag(e); envNameRe.MatchString(es.name) && !strings.EqualFold(es.name, "HTTP_AUTHORIZATION") {
					set[es.name] = true
				}
			}
			texts := []string{r.Subst}
			for _, c := range r.Conds {
				texts = append(texts, c.Test)
			}
			for _, e := range r.F.Env {
				texts = append(texts, parseEnvFlag(e).val)
			}
			for _, t := range texts {
				for _, m := range envRef.FindAllStringSubmatch(t, -1) {
					read[m[1]] = true
				}
			}
		}
	}
	for _, d := range g.dirs {
		for _, h := range d.Headers {
			for _, c := range h.If {
				if len(c.Var) > 4 && strings.EqualFold(c.Var[:4], "ENV:") {
					read[c.Var[4:]] = true
				}
			}
			for _, m := range envFmtRe.FindAllStringSubmatch(h.Value, -1) {
				read[m[1]] = true
			}
			if h.Env != "" && !strings.HasPrefix(h.Env, "!") && set[h.Env] && !g.envSets(h.Env) {
				read[h.Env] = true
			}
		}
	}
	g.rwEnv = map[string]bool{}
	var names []string
	for n := range set {
		if read[n] {
			g.rwEnv[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		g.line("set $%s \"\";", envVarName(n))
	}
	// Header set|add … env=NAME: the header is sent when a rule of its area has set NAME (Apache checks the variable
	// when the response goes out, so the order of Header and RewriteRule in the file does not matter). add_header adds
	// in both cases; ToApache gives the header back as add (header in toapache.go), the next round keeps it.
	g.envHdr = map[string][]envHdr{}
	for _, d := range g.dirs {
		for _, h := range d.Headers {
			if h.Env == "" || !g.rwEnv[h.Env] || g.envSets(h.Env) || h.Action != "set" && h.Action != "add" || h.Files != "" || len(h.If) > 0 ||
				strings.Contains(h.Value, "%{") || strings.Contains(h.Value, "$") {
				continue
			}
			val, ok, _ := headerValue(h.Value)
			if !ok {
				continue
			}
			eh := envHdr{dir: d, h: h, v: g.nextVar("eh"), val: val}
			g.line("set $%s \"\";", eh.v)
			g.envHdr[h.Env] = append(g.envHdr[h.Env], eh)
			g.onMatch = append(g.onMatch, matchHdr{name: h.Name, v: eh.v, always: h.Always, file: d.File, line: h.Line})
		}
	}
}

// filesDirPattern is filesPattern plus the directory itself requested without «/» (/config): Apache matches <Files> of
// the directory's .htaccess against its own name too, so Matomo's config/ with <Files "*"> denied gives 403, not 301.
func filesDirPattern(prefix, pat string, isRegex bool) string {
	p := closedFilesPattern(prefix, pat, isRegex)
	if prefix == "/" {
		return p
	}
	dir := strings.TrimSuffix(prefix, "/")
	name := dir[strings.LastIndexByte(dir, '/')+1:]
	re := "^" + globRegex(pat) + "$"
	if isRegex {
		re = pat
	}
	if m, err := rxCompile(re); err != nil || !m.MatchString(name) {
		return p
	}
	return "(?:" + p + ")|^" + regexp.QuoteMeta(dir) + "$"
}

// envHdrVars returns the variables of headers translated through envHdr.
func (g *gen) envHdrVars() []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(g.envHdr)) {
		for _, eh := range g.envHdr[k] {
			out = append(out, eh.v)
		}
	}
	return out
}

// envHdrDone: the header is translated through envHdr (the rule sets its value).
func (g *gen) envHdrDone(d *Dir, h Header) bool {
	for _, eh := range g.envHdr[h.Env] {
		if eh.dir == d && eh.h.Line == h.Line {
			return true
		}
	}
	return false
}

// resolver says how to write $N (kind '$') and %N (kind '%') in an nginx value.
type resolver func(kind byte, n int) string

func (g *gen) rule(d *Dir, r Rule, id int, guards []string, referenced bool, excl []ncond) {
	file := r.File
	if file == "" {
		file = d.File
	}
	skip := func(format string, a ...any) {
		g.note(file, r.Line, format, a...)
		if referenced {
			g.from(file, r.Line)
			g.line("set $hp_r%d 0;", id)
		}
	}
	var cookies []string
	for _, f := range r.F.Other {
		k, _, _ := strings.Cut(strings.ToLower(f), "=")
		switch k {
		case "p", "proxy":
			skip("RewriteRule [P] (proxy) is not converted: configure proxying for the site")
			return
		case "h", "handler":
			// without a handler nginx would serve the target as a file, source code included if it is a script
			skip("RewriteRule [%s] (handler) is not converted, the rule is skipped: nginx would serve the target as a "+
				"plain file, and a script as source text; set up execution in the recipe or the site's PHP settings", f)
			return
		case "n", "next":
			skip("RewriteRule [N] (restart the rule set) is not converted: move it manually")
			return
		case "co", "cookie":
			_, v, _ := strings.Cut(f, "=")
			if c, ok := cookieFlag(v); ok {
				cookies = append(cookies, c)
			} else {
				g.note(file, r.Line, "flag [%s] could not be parsed (name, value and domain are needed) — Apache does not set the cookie either", f)
			}
		case "qsl", "qslast":
			// Apache splits the target at the last «?», nginx at the «?» in the target itself: with a single «?» and no
			// $N/%N after it, these are the same.
			if i := strings.LastIndexByte(r.Subst, '?'); strings.Count(r.Subst, "?") > 1 || (i >= 0 && hasRef(r.Subst[i:])) {
				g.note(file, r.Line, "flag [%s] is not converted: nginx splits the target at the first “?”, not the last", f)
			}
		case "t", "type":
			// «RewriteRule \.css\.gz$ - [T=text/css]» (Joomla: precompressed files): nginx picks the type by the last
			// extension only, so the files get their own location with this type.
			_, v, _ := strings.Cut(f, "=")
			v = strings.Trim(v, `"'`)
			if r.Subst != "-" || len(r.Conds) > 0 || r.Negate || r.F.R != 0 || r.F.F || r.F.G || v == "" ||
				strings.ContainsAny(v, "$%{}; \t\"'") {
				g.note(file, r.Line, "flag [%s] is not converted — the rule was converted without it (a flag type is "+
					"converted only for a “pattern - [T=…]” rule without conditions)", f)
				break
			}
			op := "~"
			if r.F.NC {
				op = "~*"
			}
			g.typeLocs = append(g.typeLocs, fmt.Sprintf("# %s:%d — [%s]: the type comes from the file's address, nginx takes it only from the last extension\n"+
				"location %s %s { types { } default_type %s; }\n", file, r.Line, f, op, q(noScripts(absPattern(r.Pattern, d.Path, false, false), r.Pattern)), word(v)))
		case "unsafeallowspace":
			// nginx keeps a space from a group in the path anyway: no flag needed
		case "unsafeallow3f":
			// nginx keeps a «?» from a group in the file name; Apache with the flag splits the target there into path + query
			if path, _ := splitSubst(r.Subst); r.F.R == 0 && hasDollarRef(path) {
				g.note(file, r.Line, "flag [UnsafeAllow3F]: Apache treats “?” from $N (%%3F in the address) as the start "+
					"of the query string (/x.php%%3F → the script /x.php), nginx keeps it in the file name — "+
					"the target is not found (404)")
			}
		case "b", "bnp", "bctls", "bne":
			// nginx itself escapes $N in the target's query string (space, «#», «%», «&», «+», «;», «?», control
			// characters and non-ASCII), but not in the path.
			path, query := splitSubst(r.Subst)
			_, v, hasV := strings.Cut(f, "=")
			switch {
			case hasDollarRef(path):
				g.note(file, r.Line, "flag [%s] is not converted — the rule was converted without it", f)
			case !hasDollarRef(query):
			case k == "b" && !hasV && !hasFlag(r.F.Other, "bnp"):
				g.note(file, r.Line, "flag [%s]: nginx escapes $N in the target query string itself, but writes a space as %%20, not “+”", f)
			case k == "bctls" || k == "b" && hasV || k == "bne" && strings.ContainsAny(v, " #%&+;?"):
				g.note(file, r.Line, "flag [%s]: nginx escapes $N in the target query string its own way (space, “#”, "+
					"“%%”, “&”, “+”, “;”, “?”, control characters) — a value with these "+
					"characters splits into parameters differently than in Apache", f)
			}
		default:
			g.note(file, r.Line, "flag [%s] is not converted — the rule was converted without it", f)
		}
	}
	if refInPath(r.Subst, r.F.Other) {
		g.note(file, r.Line, note403)
	}
	if r.F.R != 0 && d.Base == "" && r.Subst != "-" && r.Subst != "" && !strings.HasPrefix(r.Subst, "/") &&
		!hasScheme(r.Subst) && !strings.HasPrefix(r.Subst, "$") && !strings.HasPrefix(r.Subst, "%") {
		g.note(file, r.Line, "redirect to a relative path without RewriteBase: Apache prepends the directory's path on "+
			"disk (/var/www/…), nginx — the directory's path in the address; set RewriteBase or use a path "+
			"from the root")
	}
	if _, query := splitSubst(r.Subst); r.Subst != "-" && r.F.R == 0 && !hasScheme(r.Subst) && hasDollarRef(query) && !escFlag(r.F.Other) && !g.qNoted[file] {
		if g.qNoted == nil {
			g.qNoted = map[string]bool{}
		}
		g.qNoted[file] = true
		g.note(file, r.Line, noteQuery)
	}
	envs := g.rwEnvSets(r)
	for _, e := range r.F.Env {
		if g.rwEnv[parseEnvFlag(e).name] {
			continue
		}
		if strings.EqualFold(e, "HP_SRV:1") {
			continue // ToApache repeated-pass marker
		}
		if strings.HasPrefix(strings.ToUpper(e), "HTTP_AUTHORIZATION:") {
			g.note(file, r.Line, "[E=HTTP_AUTHORIZATION] is not needed: nginx passes the Authorization header to PHP itself")
		} else {
			g.note(file, r.Line, "environment variable [E=%s] is not converted", e)
		}
	}
	// The path in .htaccess has no leading "/": "^/…" never matches, an unanchored "/…" only matches a "/" inside the
	// path. Only when every top-level alternative starts so (Drupal's `/\.|^\.(?!well-known/)` works).
	anchored, slash := true, true
	for _, a := range topAlts(r.Pattern) {
		anchored = anchored && strings.HasPrefix(a, "^/")
		slash = slash && (strings.HasPrefix(a, "/") || strings.HasPrefix(a, "^/"))
	}
	if anchored {
		g.note(file, r.Line, "pattern %q starts with “/”: in .htaccess the path is matched without it, so the rule never fires in Apache", r.Pattern)
	} else if slash {
		g.note(file, r.Line, "pattern %q starts with “/”: in .htaccess the path is matched without the leading “/”, so the rule fires only on a “/” inside the path", r.Pattern)
	}

	dollar, percent := map[int]bool{}, map[int]bool{}
	refs(r.Subst, dollar, percent)
	for _, e := range envs {
		refs(e.val, dollar, percent)
	}
	targetPercent := len(percent) > 0
	condRefs := false
	for _, c := range r.Conds {
		dl, pc := map[int]bool{}, map[int]bool{}
		refs(c.Test, dl, pc)
		for k := range dl {
			dollar[k] = true
		}
		if len(dl) > 0 || len(pc) > 0 {
			condRefs = true
		}
	}
	cap0 := dollar[0] && !r.Negate
	shift := 0
	if cap0 {
		shift = 1
	}
	for n := range dollar {
		if n+shift > 9 {
			skip("$%d together with $0 does not fit into nginx groups ($1…$9): rule not converted", n)
			return
		}
	}
	abs := absPattern(r.Pattern, d.Path, r.F.NC, cap0)
	trivial := !r.Negate && !cap0 && abs == "^/"

	// Conditions.
	g.condRefused = false
	conds, ok := g.conds(d, r, id, shift, file)
	if !ok {
		for _, c := range r.Conds {
			if strings.EqualFold(c.Test, "%{ENV:REDIRECT_HP_SRV}") {
				// ToApache repeated-pass rule: nginx has no such pass
				if referenced {
					g.from(file, r.Line)
					g.line("set $hp_r%d 0;", id)
				}
				return
			}
		}
		if g.condRefused {
			if g.denyWider(d, r, id, guards, referenced, excl, file) {
				return
			}
			skip("the condition is not converted — the whole rule is left out so it cannot match wider than the original")
		} else {
			skip("the rule's conditions never match — rule not converted")
		}
		return
	}
	groups := conds
	if len(excl) > 0 {
		groups = append(groups, [][]ncond{excl}...)
	}
	if r.Negate && d.Path != "/" {
		groups = append(groups, []ncond{reCond("$uri", regionPattern(d.Path), false, false)})
	}

	alias := g.hasAlias && r.Subst != "-" && (internalLast(r) || plainRewrite(r))
	pass := g.pass
	inline := pass != "" && (!internalLast(r) || g.cont[contKey{r.File, r.Line}]) // the block reads $hp_rN
	var vary []string
	if r.F.R == 0 && !r.F.F && !r.F.G && r.Subst != "-" {
		// Apache puts Vary into headers_out: redirects and errors don't get it. Rules without substitution (Laravel:
		// [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]) are left alone: caches don't need Vary: Authorization.
		vary = varyHeaders(r.Conds)
	}
	guard := r.F.R == 0 && !r.F.F && !r.F.G && r.Subst != "-" && !plainTarget(r)
	extra := len(cookies) > 0 || len(vary) > 0 || guard
	simple0 := len(groups) == 0 && len(guards) == 0 && !referenced && !alias && len(envs) == 0 && !extra
	simple1 := len(envs) == 0 && !extra && len(groups) == 1 && len(groups[0]) == 1 && len(groups[0][0].saves) == 0 && !condRefs && !targetPercent &&
		len(guards) == 0 && !referenced && !r.Negate && !alias
	if strings.Contains(r.Subst, "${") {
		// RewriteMap table: a matched regex map key resets the $N groups of the last expression (nginx), and rewrite
		// evaluates the target twice (length, then copy); with reset $N the key and value differ the second time
		// («no buffer space in script copy», 500). The general form takes $N from saved variables.
		simple0, simple1 = false, false
	}
	if inline {
		simple0, simple1 = false, false
	}

	direct := func(kind byte, n int) string {
		if kind == '%' || r.Negate {
			return ""
		}
		return "$" + strconv.Itoa(n+shift)
	}
	pctSrc := false // whether there is a condition Apache takes %N from; otherwise %N is an empty string
	for _, c := range r.Conds {
		pctSrc = pctSrc || (!c.Negate && condKind(c.Pattern) == kRegex)
	}
	saved := func(kind byte, n int) string {
		if kind == '%' {
			if !pctSrc {
				return ""
			}
			return "${" + fmt.Sprintf("hp_r%d_c%d", id, n) + "}"
		}
		if r.Negate {
			return ""
		}
		return "${" + fmt.Sprintf("hp_r%d_%d", id, n) + "}"
	}

	// Short forms that the single-if paths below cannot take, both without the $hp_rN flag:
	//  orTerm — one [OR] group and a terminal action (redirect, return): one if per condition, the first true one ends
	//           the request, exactly as Apache's OR (canonical host and HTTPS redirects);
	//  aliasFC — an internal [L] rewrite that only has to yield to Redirect ($hp_alias), with plain AND conditions
	//            (the front controller next to Redirect): the flag starts from $hp_alias and any failed condition sets it.
	plainConds := len(envs) == 0 && !extra && !condRefs && !targetPercent && len(guards) == 0 && !referenced && !r.Negate &&
		!strings.Contains(r.Subst, "${")
	for _, grp := range groups {
		for _, c := range grp {
			plainConds = plainConds && len(c.saves) == 0
		}
	}
	orTerm := plainConds && !alias && len(groups) == 1 && len(groups[0]) > 1
	aliasFC := plainConds && alias && g.lastRule && len(groups) > 0 && !inline
	for _, grp := range groups {
		aliasFC = aliasFC && len(grp) == 1
	}
	if orTerm || aliasFC {
		a, ok := g.action(d, r, direct, file)
		if !ok {
			return
		}
		terminal := a.kind == aRewrite && (a.flag == "permanent" || a.flag == "redirect") || a.kind == aReturn && trivial
		switch {
		case orTerm && terminal:
			g.from(file, r.Line)
			for _, p := range a.pre {
				g.line("%s", p)
			}
			// a group without %N saves keeps the source order (conds). A rewrite takes the pattern as in the
			// one-condition form (simple1).
			for _, c := range groups[0] {
				for _, s := range c.setup {
					g.line("%s", s)
				}
				if a.kind == aRewrite {
					g.line("if (%s) { %s }", c.pos, a.render(abs))
				} else {
					g.line("if (%s) { %s }", c.pos, a.render("^"))
				}
			}
			return
		case aliasFC && a.kind == aRewrite && a.flag == "last" && !a.chain:
			// $hp_fcN: the flag of a rule that never fires on a directory (!-e / !-d): lastGuards adds no slash check
			v := fmt.Sprintf("hp_r%d", id)
			for _, grp := range groups {
				if strings.HasPrefix(grp[0].pos, `!-e "${request_filename}"`) || strings.HasPrefix(grp[0].pos, `!-d "${request_filename}"`) {
					v = fmt.Sprintf("hp_fc%d", id)
				}
			}
			g.from(file, r.Line)
			for _, p := range a.pre {
				g.line("%s", p)
			}
			g.line("set $%s $hp_alias;", v)
			for _, grp := range groups {
				for _, s := range grp[0].setup {
					g.line("%s", s)
				}
				g.line("if (%s) { set $%s 1; }", grp[0].neg, v)
			}
			g.line("if ($%s = 0) { %s }", v, a.render(abs))
			g.recheck(d, a.target, keeps(r), pass)
			return
		}
	}

	if simple0 || simple1 {
		a, ok := g.action(d, r, direct, file)
		if !ok {
			return
		}
		var out []string
		var c ncond
		if simple1 {
			c = groups[0][0]
		}
		switch {
		case a.kind == aNone:
			out = []string{}
		case simple0 && a.kind == aRewrite && !r.Negate:
			out = []string{a.render(abs)}
		case simple0 && trivial:
			out = []string{a.render("^")}
		case simple0:
			op := "~"
			if r.Negate {
				op = "!~"
			}
			out = []string{fmt.Sprintf("if ($uri %s %s) { %s }", op, q(abs), a.render("^"))}
		case a.kind == aRewrite:
			out = append(append([]string{}, c.setup...), fmt.Sprintf("if (%s) { %s }", c.pos, a.render(abs)))
		case trivial:
			out = append(append([]string{}, c.setup...), fmt.Sprintf("if (%s) { %s }", c.pos, a.render("^")))
		}
		if out != nil {
			if len(out)+len(a.pre) == 0 {
				return
			}
			g.from(file, r.Line)
			for _, p := range append(a.pre, out...) {
				g.line("%s", p)
			}
			if a.chain {
				g.line("%s", chainMark)
			} else if a.kind == aRewrite && a.flag == "last" {
				g.recheck(d, a.target, keeps(r), pass)
			}
			return
		}
	}

	// General form: flag $hp_rN means the rule matched (pattern, then conditions by [OR] groups); the action uses the flag.
	g.from(file, r.Line)
	a, ok := g.action(d, r, saved, file)
	if !ok {
		if referenced {
			g.line("set $hp_r%d 0;", id)
		}
		return
	}
	v := fmt.Sprintf("hp_r%d", id)
	if guard && a.kind == aRewrite && (a.flag == "last" || a.flag == "") {
		a.pre = append(a.pre, dotDotGuard(id, a.target)...)
	}
	if trivial {
		g.line("set $%s 1;", v)
	} else {
		g.line("set $%s 0;", v)
		var saves []string
		for n := range dollar {
			if !r.Negate {
				saves = append(saves, fmt.Sprintf("set $%s_%d $%d;", v, n, n+shift))
			}
		}
		sort.Strings(saves)
		if len(a.pre) > 0 {
			// pre reads the groups even when the rule did not match: without an initial value nginx logs
			// «using uninitialized variable» on every request
			for _, n := range slices.Sorted(maps.Keys(dollar)) {
				if !r.Negate {
					g.line("set $%s_%d \"\";", v, n)
				}
			}
		}
		op := "~"
		if r.Negate {
			op = "!~"
		}
		g.line("if ($uri %s %s) { set $%s 1;%s }", op, q(abs), v, joinSp(saves))
	}
	for _, gd := range guards {
		g.line("if (%s) { set $%s 0; }", gd, v)
	}
	for j, grp := range groups {
		if len(grp) == 1 && len(grp[0].saves) == 0 {
			for _, s := range grp[0].setup {
				g.line("%s", s)
			}
			g.line("if (%s) { set $%s 0; }", grp[0].neg, v)
			continue
		}
		gv := fmt.Sprintf("%s_g%d", v, j)
		g.line("set $%s 0;", gv)
		for _, c := range grp {
			for _, s := range c.setup {
				g.line("%s", s)
			}
			g.line("if (%s) { set $%s 1;%s }", c.pos, gv, joinSp(c.saves))
		}
		g.line("if ($%s = 0) { set $%s 0; }", gv, v)
	}
	if alias {
		// The request will hit a Redirect: the rewrite is skipped, but the rules after it no longer apply.
		g.line("if ($hp_alias = 1) { set $%s \"${%s}a\"; }", v, v)
		if g.end != "" && internalLast(r) {
			g.line("if ($%s = 1a) { set $%s 1; }", v, g.end)
		}
	}
	for _, p := range a.pre {
		g.line("%s", p)
	}
	for _, e := range envs {
		val := ""
		if !e.del {
			var err string
			if val, _, err = g.value(e.val, saved, false); err != "" {
				g.note(file, r.Line, "[E=%s]: %s — the variable stays empty", e.name, err)
				continue
			}
		}
		g.line("if ($%s = 1) { set $%s %s; }", v, envVarName(e.name), q(val))
		for _, eh := range g.envHdr[e.name] {
			if !strings.HasPrefix(d.Path, eh.dir.Path) {
				continue
			}
			hv := eh.val
			if e.del {
				hv = ""
			}
			g.line("if ($%s = 1) { set $%s %s; }", v, eh.v, q(hv))
		}
	}
	for _, c := range cookies {
		val, _, err := g.value(c, saved, false)
		if err != "" {
			g.note(file, r.Line, "[CO]: %s — the cookie is not converted", err)
			continue
		}
		g.matchSet(v, matchHdr{name: "Set-Cookie", always: true, file: file, line: r.Line}, val)
	}
	if len(vary) > 0 {
		g.matchSet(v, matchHdr{name: "Vary", file: file, line: r.Line}, strings.Join(vary, ", "))
		if len(vary) == 1 {
			if g.varyTok == nil {
				g.varyTok = map[string]string{}
			}
			g.varyTok[g.onMatch[len(g.onMatch)-1].v] = vary[0]
		}
	}
	if a.kind != aNone {
		g.line("if ($%s = 1) { %s }", v, a.render("^"))
		if a.chain {
			g.line("%s", chainMark)
		} else if a.kind == aRewrite && a.flag == "last" {
			g.recheck(d, a.target, keeps(r), pass)
		}
		if inline && a.kind == aRewrite {
			g.b.WriteString(pass)
		}
	}
}

var rwArgRe = regexp.MustCompile(`^rewrite ("(?:[^"\\]|\\.)*"|[^\s"]+) `)

var chainRwRe = regexp.MustCompile(`(?m)^(.*)\n` + chainMark + `\n`)

// chainRS records in $hp_cw that the rewrite into a subdirectory (the line before chainMark) was performed.
func chainRS(text string) string {
	return chainRwRe.ReplaceAllStringFunc(text, func(m string) string {
		l := strings.TrimSuffix(m, "\n"+chainMark+"\n")
		switch {
		case rwArgRe.MatchString(l):
			l = "if ($uri ~ " + rwArgRe.FindStringSubmatch(l)[1] + ") { set $hp_cw 1; }\n" + l
		case strings.Contains(l, "{ rewrite "):
			l = strings.Replace(l, "{ rewrite ", "{ set $hp_cw 1; rewrite ", 1)
		}
		return l + "\n" + chainMark + "\n"
	})
}

// chainMark marks the spot after a rewrite into a subdirectory with its own rules (action.chain): ToNginx puts there
// the recomputation of header variables for the new URL or removes the line.
const chainMark = "#hp-chain"

// chainsInto reports whether an internal rewrite of directory d leads into a subdirectory with its own rules (a target
// with a constant prefix, e.g. «web/$1» or «public/index.php»). After such a rewrite Apache reprocesses .htaccess for
// the new URL, and the subdirectory's rules apply. In nginx a server-level «rewrite … last» does not rerun server
// directives, so such a rewrite goes without last: d's other rules exclude the subdirectory area (excl),
// and the subdirectory's rules follow later in the output.
func (g *gen) chainsInto(d *Dir, tgt string) bool {
	pre := tgt
	if i := strings.IndexAny(pre, "$?"); i >= 0 {
		pre = pre[:i]
	}
	for _, x := range g.dirs {
		if x == d || !strings.HasPrefix(x.Path, d.Path) || !x.RewriteSet || !strings.HasPrefix(pre, x.Path) {
			continue
		}
		if len(g.effRules(x)) > 0 && g.engineOn(x) {
			return true
		}
	}
	return false
}

// gateInto reports whether a rewrite target of directory d may land in the area of an <If> access denial of d by
// %{REQUEST_URI} (ToApache's form of an access gate): a target without references is matched against the gate's
// regex, otherwise its constant prefix («/public/» of «/public/$1») against the gate's literal start. Apache evaluates
// <If> again after the internal redirect, so nginx rechecks access after such a rewrite (the chain block).
func (g *gen) gateInto(d *Dir, tgt string) bool {
	pre := tgt
	if i := strings.IndexAny(pre, "$?"); i >= 0 {
		pre = pre[:i]
	}
	if len(pre) < 2 || !strings.HasPrefix(pre, "/") {
		return false
	}
	for _, a := range d.Access {
		if !a.Deny || a.Files != "" {
			continue
		}
		for _, c := range a.If {
			if c.Neg || !strings.EqualFold(c.Var, "REQUEST_URI") || !strings.HasPrefix(c.Re, "^/") || topAlt(c.Re) {
				continue
			}
			if pre == tgt {
				rx := c.Re
				if c.NC {
					rx = "(?i)" + rx
				}
				if re, err := rxCompile(rx); err == nil {
					if re.MatchString(pre) {
						return true
					}
					continue
				}
			}
			if len(litHead(c.Re[1:])) > 1 && prefixMayMatch(c.Re, c.NC, pre) {
				return true
			}
		}
	}
	return false
}

// litHead — the literal text a regex starts with («/public/» of «/public/(?:.*/)?x»); a character followed by a
// quantifier is not part of it.
func litHead(re string) string {
	var b strings.Builder
	for i := 0; i < len(re); i++ {
		ch := re[i]
		if ch == '\\' && i+1 < len(re) && !isAlnum(re[i+1]) {
			i++
			ch = re[i]
		} else if strings.IndexByte(`.[](){}*+?|^$\\`, ch) >= 0 {
			break
		}
		if i+1 < len(re) && strings.IndexByte("?*{", re[i+1]) >= 0 {
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func joinSp(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return " " + strings.Join(s, " ")
}

// conds translates a rule's RewriteCond into groups: «or» ([OR]) within a group, «and» between groups. false: the rule
// never fires.
func (g *gen) conds(d *Dir, r Rule, id, shift int, file string) ([][]ncond, bool) {
	// Source of %N: the last condition with an expression (not negated) before this point; Apache saves its groups.
	isRegexCond := func(c Cond) bool {
		return !c.Negate && condKind(c.Pattern) == kRegex
	}
	need := make(map[int]map[int]bool) // condition index → which of its %N are needed
	grpOf := make([]int, len(r.Conds)) // the condition's [OR] chain index
	for i, gi := 0, 0; i < len(r.Conds); i++ {
		grpOf[i] = gi
		if !r.Conds[i].Or {
			gi++
		}
	}
	src := func(before int) int {
		for j := before - 1; j >= 0; j-- {
			if isRegexCond(r.Conds[j]) {
				return j
			}
		}
		return -1
	}
	mark := func(s string, before int) {
		pc := map[int]bool{}
		refs(s, map[int]bool{}, pc)
		if len(pc) == 0 {
			return
		}
		j := src(before)
		if j < 0 {
			return
		}
		// In an [OR] chain Apache skips conditions after a match: the source is the chain's first matching condition.
		for k := j; k >= 0 && (k == j || r.Conds[k].Or); k-- {
			if !isRegexCond(r.Conds[k]) || grpOf[k] != grpOf[j] {
				continue
			}
			if need[k] == nil {
				need[k] = map[int]bool{}
			}
			for n := range pc {
				need[k][n] = true
			}
		}
	}
	for i, c := range r.Conds {
		mark(c.Test, i)
	}
	mark(r.Subst, len(r.Conds))
	for _, e := range g.rwEnvSets(r) {
		mark(e.val, len(r.Conds))
	}
	// An [OR] chain with %N sources goes in reverse order: the first matching condition writes the groups last, as in
	// Apache. Not possible if a chain condition itself refers to %N: then order matters, so a note.
	orderNote := false
	for i, c := range r.Conds {
		inChain := c.Or || (i > 0 && r.Conds[i-1].Or)
		if inChain && len(need) > 0 && refsPct(c.Test) {
			orderNote = true
		}
	}
	if orderNote {
		g.note(file, r.Line, "%%N from [OR] conditions: Apache takes the groups of the first matching condition in the chain, nginx of the last one")
	}

	// «Not a link» is dropped as true only next to !-f and !-d on the same string (not in an [OR] chain): there only
	// a dangling link or a special file would tell the two servers apart.
	g.linkSafe = map[string]bool{}
	has := map[string]int{}
	for i, c := range r.Conds {
		if c.Negate && !c.Or && (i == 0 || !r.Conds[i-1].Or) {
			switch c.Pattern {
			case "-f", "-F":
				has[c.Test] |= 1
			case "-d":
				has[c.Test] |= 2
			}
		}
	}
	for t, m := range has {
		g.linkSafe[t] = m == 3
	}
	var groups [][]ncond
	var cur []ncond
	curTrue := false
	closeGroup := func() bool {
		defer func() { cur, curTrue = nil, false }()
		if curTrue {
			return true
		}
		if len(cur) == 0 {
			return false
		}
		// Only a group that saves %N needs the reverse order; without saves the order does not matter, and keeping
		// the source one makes the round through ToApache stable (it reverses back only a group with saves).
		if !orderNote && slices.ContainsFunc(cur, func(c ncond) bool { return len(c.saves) > 0 }) {
			for a, b := 0, len(cur)-1; a < b; a, b = a+1, b-1 {
				cur[a], cur[b] = cur[b], cur[a]
			}
		}
		groups = append(groups, cur)
		return true
	}
	for i, c := range r.Conds {
		res := func(kind byte, n int) string {
			if kind == '$' {
				if r.Negate {
					return ""
				}
				return "${" + fmt.Sprintf("hp_r%d_%d", id, n) + "}"
			}
			if src(i) < 0 {
				return ""
			}
			return "${" + fmt.Sprintf("hp_r%d_c%d", id, n) + "}"
		}
		nc, konst, ok := g.cond(c, res, fmt.Sprintf("hp_r%d_t%d", id, i), file)
		switch {
		case !ok:
			g.condRefused = true
			return nil, false
		case konst > 0:
			curTrue = true
		case konst < 0:
		default:
			for n := range need[i] {
				nc.saves = append(nc.saves, fmt.Sprintf("set $hp_r%d_c%d $%d;", id, n, n))
			}
			sort.Strings(nc.saves)
			cur = append(cur, nc)
		}
		if !c.Or {
			if !closeGroup() {
				return nil, false
			}
		}
	}
	if len(cur) > 0 || curTrue {
		// A last condition with [OR] and nothing after it: Apache treats the chain as satisfied.
		g.note(file, r.Line, "the last RewriteCond has [OR]: Apache treats such a chain as satisfied — converted that way")
	}
	_ = shift
	return mergeNotFileNotDir(groups), true
}

// mergeNotFileNotDir — «!-f X» and «!-d X» as separate conditions (the front controller of most CMSs) become one
// «!-e X», as in FallbackResource: the rule then fits the short form, one if without the $hp_rN flag. They differ
// only on a special file (socket, FIFO), which no site keeps in its document root.
func mergeNotFileNotDir(groups [][]ncond) [][]ncond {
	single := func(g []ncond, op string) (string, bool) {
		if len(g) != 1 || len(g[0].setup) > 0 || len(g[0].saves) > 0 || !strings.HasPrefix(g[0].pos, op+" ") {
			return "", false
		}
		return strings.TrimPrefix(g[0].pos, op+" "), true
	}
	dirs := map[string][]int{} // «!-d X» still without its «!-f X»
	for i, g := range groups {
		if v, ok := single(g, "!-d"); ok {
			dirs[v] = append(dirs[v], i)
		}
	}
	pair := map[int]int{} // «!-f X» → its «!-d X»
	used := map[int]bool{}
	for i, g := range groups {
		if v, ok := single(g, "!-f"); ok && len(dirs[v]) > 0 {
			pair[i], used[dirs[v][0]] = dirs[v][0], true
			dirs[v] = dirs[v][1:]
		}
	}
	if len(pair) == 0 {
		return groups
	}
	out := make([][]ncond, 0, len(groups)-len(pair))
	for i, g := range groups {
		if _, ok := pair[i]; ok {
			v, _ := single(g, "!-f")
			g = []ncond{{pos: "!-e " + v, neg: "-e " + v}}
		}
		if !used[i] {
			out = append(out, g)
		}
	}
	return out
}

// refsPct reports whether the string has %N references.
func refsPct(s string) bool {
	pc := map[int]bool{}
	refs(s, map[int]bool{}, pc)
	return len(pc) > 0
}

const (
	kRegex = iota
	kEqual
	kFile
	kInt
	kUnsupported
)

func condKind(p string) int {
	switch {
	case strings.HasPrefix(p, "="):
		return kEqual
	case len(p) >= 3 && intOps[p[:3]]:
		return kInt
	case p == "-f" || p == "-F" || p == "-d" || p == "-s" || p == "-x" || p == "-U":
		return kFile
	case p == "-l" || p == "-L" || p == "-h" || strings.HasPrefix(p, "<") || strings.HasPrefix(p, ">") ||
		p == "-ipmatch" ||
		p == "-strmatch" || p == "-strcmatch" || p == "-fnmatch":
		return kUnsupported
	}
	return kRegex
}

// cond translates one RewriteCond. konst: 1 means always true, -1 always false (the tested string has no nginx
// variables, e.g. %{ENV:REDIRECT_STATUS}: nginx runs server-level rules once). ok=false: not translated.
func (g *gen) cond(c Cond, res resolver, tmp, file string) (ncond, int, bool) {
	if c.Bad {
		return ncond{}, 0, false
	}
	if strings.EqualFold(c.Test, "expr") {
		return g.exprCond(c, file)
	}
	kind := condKind(c.Pattern)
	if kind == kInt {
		// -eq/-ne/-lt/-le/-gt/-ge: atoi(test) against atoi(rest of the pattern), as a regex over the string.
		n, fits := atoi(c.Pattern[3:])
		if !fits || strings.ContainsAny(c.Pattern[3:], "%$") {
			g.note(file, c.Line, "RewriteCond %s %s: the number is not converted — the rule is not converted", c.Test, c.Pattern)
			return ncond{}, 0, false
		}
		re := intRegex(intRanges(c.Pattern[:3], n, c.Negate))
		if re == "" {
			return ncond{}, -1, true
		}
		c.Pattern, c.Negate, c.NoCase, kind = re, false, false, kRegex
	}
	if c.Pattern == "-l" || c.Pattern == "-L" || c.Pattern == "-h" {
		// nginx cannot tell a symlink apart. In the typical !-f !-d !-l chain a link to a file or directory is caught by
		// -f and -d (nginx follows the link), so «not a link» is true and «a link» is false.
		if c.Negate {
			if !g.linkSafe[c.Test] {
				g.note(file, c.Line, "RewriteCond %s !%s without !-f and !-d on the same string: nginx does not tell symbolic links apart — the rule is not converted", c.Test, c.Pattern)
				return ncond{}, 0, false
			}
			return ncond{}, 1, true
		}
		g.note(file, c.Line, "RewriteCond %s %s: nginx does not tell symbolic links apart — the condition is treated as false", c.Test, c.Pattern)
		return ncond{}, -1, true
	}
	if re, ok := lexRegex(c.Pattern); ok && kind == kUnsupported && !c.NoCase {
		c.Pattern, kind = re, kRegex
	}
	if kind == kUnsupported {
		g.note(file, c.Line, "RewriteCond %s %s is not converted", c.Test, c.Pattern)
		return ncond{}, 0, false
	}
	upper := strings.ToUpper(c.Test)
	if (upper == "%{HTTPS}" || upper == "%{SERVER_PORT}") && kind != kFile {
		on, off := "on", "off"
		if upper == "%{SERVER_PORT}" {
			on, off = "443", "80"
		}
		mOn, ok1 := matchConst(c, on)
		mOff, ok2 := matchConst(c, off)
		if ok1 && ok2 && mOn != mOff {
			// Site HTTPS in the panel's nginx: $https = on (the HTTPS port inside the server is not 443).
			want := mOn
			if c.Negate {
				want = !want
			}
			nc := ncond{pos: "$https = on", neg: "$https != on"}
			if !want {
				nc.pos, nc.neg = nc.neg, nc.pos
			}
			return nc, 0, true
		}
		if upper == "%{SERVER_PORT}" {
			g.note(file, c.Line, "%%{SERVER_PORT} %s converted via $server_port: behind HTTPS termination the internal port may differ — check it", c.Pattern)
		}
	}
	val, dynamic, err := g.value(c.Test, res, false)
	if strings.Contains(upper, "%{REMOTE_USER}") {
		val = g.userVar(val)
		dynamic = strings.Contains(val, "$")
	}
	if g.uriVar != "" && strings.Contains(upper, "%{REQUEST_URI}") {
		val = strings.ReplaceAll(val, "${uri}", "${"+g.uriVar+"}")
	}
	if err != "" {
		g.note(file, c.Line, "RewriteCond %s: %s", c.Test, err)
		return ncond{}, 0, false
	}
	if kind == kFile {
		op := "-f"
		switch c.Pattern {
		case "-d":
			op = "-d"
		case "-x":
			op = "-x"
		case "-U":
			// mod_rewrite: ap_sub_req_lookup_uri, true when the subrequest status is below 400. The lookup runs the
			// access phases but not the handler, so a missing file is no 404 there: true for any URL access allows
			g.note(file, c.Line, "-U (subrequest): Apache does not use it to check that a file exists — the condition is true for any address except those closed by access rules (401, 403); converted as always true")
			if c.Negate {
				return ncond{}, -1, true
			}
			return ncond{}, 1, true
		case "-s":
			if c.Negate {
				g.note(file, c.Line, "!-s (empty file or no file) converted as !-f: nginx does not check the size, so for an empty file the condition is false")
			} else {
				g.note(file, c.Line, "-s (non-empty file) converted as -f: nginx does not check the size, so an empty file matches too")
			}
		case "-F":
			g.note(file, c.Line, "-F (subrequest) converted as -f")
		}
		nc := ncond{pos: op + " " + q(val), neg: "!" + op + " " + q(val)}
		if c.Negate {
			nc.pos, nc.neg = nc.neg, nc.pos
		}
		return nc, 0, true
	}
	re := c.Pattern
	if kind == kEqual {
		re = "^" + regexp.QuoteMeta(c.Pattern[1:]) + "$"
	}
	if !dynamic {
		m, ok := matchConst(Cond{Pattern: c.Pattern, NoCase: c.NoCase, Negate: c.Negate}, val)
		if !ok {
			g.note(file, c.Line, "RewriteCond %s %s: the expression cannot be checked in advance", c.Test, c.Pattern)
			return ncond{}, 0, false
		}
		if m != c.Negate {
			return ncond{}, 1, true
		}
		return ncond{}, -1, true
	}
	v := val
	if !singleVar(val) {
		v = "$" + tmp
		nc := reCond(v, re, c.Negate, c.NoCase)
		nc.setup = []string{fmt.Sprintf("set $%s %s;", tmp, q(val))}
		return nc, 0, true
	}
	return reCond("$"+strings.Trim(val, "${}"), re, c.Negate, c.NoCase), 0, true
}

// userVar replaces $remote_user in a condition: nginx has there any name the visitor sends, checked or not.
func (g *gen) userVar(val string) string {
	v := "${hp_ruser}"
	switch {
	case g.ownApache:
		return val
	case g.o.PanelAuth:
		if slices.ContainsFunc(g.dirs, func(d *Dir) bool { return d.Auth.Valid > 0 || hasIfValid(d) }) {
			return val // the panel's protection asks for the password
		}
		v = ""
	case len(g.authTab) == 0:
		v = ""
	}
	return strings.ReplaceAll(val, "${remote_user}", v)
}

// lexRegex — a lexicographic comparison (<S, >S, <=S, >=S: byte by byte, as strcmp) as a regex: «less» is a proper
// prefix of S or a smaller byte where the strings first differ; «greater» is S with more after it or a larger byte
// there. S must be a plain string (no variables): the regex is built in advance.
func lexRegex(p string) (string, bool) {
	op := ""
	if len(p) > maxLex {
		return "", false
	}
	for _, o := range []string{"<=", ">=", "<", ">"} {
		if strings.HasPrefix(p, o) {
			op = o
			break
		}
	}
	s := strings.TrimPrefix(p, op)
	if op == "" || strings.ContainsAny(s, "%$\\") {
		return "", false
	}
	var alts []string
	for i := 0; i < len(s); i++ {
		pre := regexp.QuoteMeta(s[:i])
		if op[0] == '<' {
			alts = append(alts, "^"+pre+"$")
			if s[i] > 0 {
				alts = append(alts, fmt.Sprintf(`^%s[\x00-\x%02x]`, pre, s[i]-1))
			}
		} else if s[i] < 0xff {
			alts = append(alts, fmt.Sprintf(`^%s[\x%02x-\xff]`, pre, s[i]+1))
		}
	}
	if op[0] == '>' {
		alts = append(alts, "^"+regexp.QuoteMeta(s)+"(?s:.)")
	}
	if len(op) == 2 {
		alts = append(alts, "^"+regexp.QuoteMeta(s)+"$")
	}
	if len(alts) == 0 {
		return "", false
	}
	return "(?:" + strings.Join(alts, "|") + ")", true
}

// matchConst reports whether the condition matches the constant string s (ignoring Negate); false as the second value
// means the expression cannot be parsed (Go's RE2 is narrower than PCRE).
func matchConst(c Cond, s string) (bool, bool) {
	switch condKind(c.Pattern) {
	case kEqual:
		if c.NoCase {
			return strings.EqualFold(c.Pattern[1:], s), true
		}
		return c.Pattern[1:] == s, true
	case kRegex:
		p := c.Pattern
		if c.NoCase {
			p = "(?i)" + p
		}
		re, err := rxCompile(p)
		if err != nil {
			return false, false
		}
		return re.MatchString(s), true
	}
	return false, false
}

func singleVar(v string) bool {
	return strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") && strings.Count(v, "$") == 1 && !strings.ContainsAny(v[2:len(v)-1], "{}")
}

// value translates an Apache string (%{VAR}, $N, %N, «\» before a char) into an nginx value. dynamic: has nginx variables.
func (g *gen) value(s string, res resolver, hashEsc bool) (string, bool, string) {
	var b strings.Builder
	dynamic := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			if s[i] == '$' {
				return "", false, "a “$” sign cannot be written in an nginx string"
			}
			b.WriteByte(s[i])
		case (c == '$' || c == '%') && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			v := res(c, int(s[i+1]-'0'))
			if v != "" {
				dynamic = true
			}
			b.WriteString(v)
			i++
		case c == '%' && i+1 < len(s) && s[i+1] == '{':
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return "", false, "unclosed %{"
			}
			name := s[i+2 : i+end]
			if len(name) > 4 && strings.EqualFold(name[:4], "ENV:") && g.rwEnv[name[4:]] {
				b.WriteString("${" + envVarName(name[4:]) + "}")
				dynamic = true
				i += end
				continue
			}
			v, dyn, err := apacheVar(name)
			if err != "" {
				return "", false, err
			}
			dynamic = dynamic || dyn
			b.WriteString(v)
			i += end
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			n, name, key, def, hasDef, err := mapRef(s[i:])
			if err != "" {
				return "", false, err
			}
			v, dyn, err := g.mapValue(name, key, def, hasDef, res, hashEsc)
			if err != "" {
				return "", false, err
			}
			dynamic = dynamic || dyn
			b.WriteString(v)
			i += n - 1
		case c == '$':
			return "", false, "a “$” sign cannot be written in an nginx string"
		case c == '#' && hashEsc:
			b.WriteString("%23")
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), dynamic, ""
}

// apacheVar maps an Apache variable to nginx; for constants, the string itself and dynamic=false.
func apacheVar(name string) (string, bool, string) {
	up := strings.ToUpper(name)
	nv := func(v string) (string, bool, string) { return "${" + v + "}", true, "" }
	switch {
	case strings.HasPrefix(up, "HTTP:"):
		if v, ok := headerVar(name[5:]); ok {
			return nv(v)
		}
		return "", false, "variable %{" + name + "} is not converted"
	case strings.HasPrefix(up, "HTTP_"):
		if v, ok := headerVar(name[5:]); ok {
			return nv(v)
		}
		return "", false, "variable %{" + name + "} is not converted"
	case up == "ENV:REDIRECT_STATUS" || up == "REDIRECT_STATUS":
		// Empty on the first pass; after an internal redirect (error_page, try_files) it is the status code, as in
		// Apache after ErrorDocument and an internal rewrite. $hp_rs is set at the start of the output (ToNginx).
		return nv("hp_rs")
	case up == "IS_SUBREQ":
		return "false", false, ""
	case up == "ENV:REDIRECT_HP_SRV":
		// The repeated-pass marker from ToApache (rewrite last): nginx runs server rules once, and on the
		// first pass the marker is empty.
		return "", false, ""
	case strings.HasPrefix(up, "ENV:") && literalChars[up[4:]] != "":
		return literalChars[up[4:]], false, ""
	case strings.HasPrefix(up, "ENV:"), strings.HasPrefix(up, "SSL:"):
		return "", false, "variable %{" + name + "} is not converted"
	}
	m := map[string]string{
		"REQUEST_URI": "uri", "REQUEST_FILENAME": "request_filename", "SCRIPT_FILENAME": "request_filename",
		"QUERY_STRING": "args", "THE_REQUEST": "request", "REQUEST_METHOD": "request_method", "REQUEST_SCHEME": "scheme",
		"REMOTE_ADDR": "remote_addr", "REMOTE_HOST": "remote_addr", "REMOTE_PORT": "remote_port", "REMOTE_USER": "remote_user",
		"SERVER_NAME": "host", "SERVER_ADDR": "server_addr", "SERVER_PORT": "server_port", "SERVER_PROTOCOL": "server_protocol",
		"DOCUMENT_ROOT": "document_root", "CONTEXT_DOCUMENT_ROOT": "document_root", "HTTPS": "https",
		"TIME": "hp_time", "REQUEST_TIME": "msec",
	}
	if v, ok := m[up]; ok {
		return nv(v)
	}
	if up == "CONTEXT_PREFIX" {
		return "", false, ""
	}
	return "", false, "variable %{" + name + "} is not converted"
}

// absPath returns the substitution path: Apache prefixes a relative one with RewriteBase, or without it, the directory path.
func absPath(subst, t string, d *Dir) string {
	if strings.HasPrefix(subst, "/") || strings.HasPrefix(strings.ToUpper(subst), "%{REQUEST_URI}") {
		return t
	}
	base := d.Base
	if base == "" {
		base = d.Path
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return base + t
}

// absTarget is absPath, but when the substitution starts with a reference ($N, %N, %{VAR}), Apache looks at the
// substituted value: if it starts with «/» it is a root path, otherwise RewriteBase is prepended. Then nginx does the check.
// host is the redirect URL prefix (scheme and host) or "" for an internal rewrite; for a redirect, a value that
// turns out to be a full URL (%{ENV:PROTO}://…) Apache sends as is.
func (g *gen) absTarget(subst, t string, d *Dir, pre *[]string, host string) string {
	up := strings.ToUpper(subst)
	lead := len(subst) > 1 && ((subst[0] == '$' || subst[0] == '%') && subst[1] >= '0' && subst[1] <= '9' ||
		strings.HasPrefix(subst, "%{") && !strings.HasPrefix(up, "%{REQUEST_URI}") || strings.HasPrefix(subst, "${"))
	if !lead {
		return host + absPath(subst, t, d)
	}
	base := absPath("x", "", d)
	path := t
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if loc := directRef.FindStringIndex(path); loc != nil {
		// $N of the rewrite itself cannot be read before it: the check looks at the path up to it
		// (%{ENV:BASE}/$1 — the leading value and the «/» after it decide)
		path = path[:loc[0]]
		if path == "" {
			return host + absPath(subst, t, d)
		}
	}
	pv, tv := g.nextVar("p"), g.nextVar("t")
	*pre = append(*pre, fmt.Sprintf("set $%s %s;", pv, q(host+base)), fmt.Sprintf("set $%s %s;", tv, q(path)),
		fmt.Sprintf(`if ($%s ~ "^/") { set $%s %s; }`, tv, pv, q(host)))
	if host != "" {
		*pre = append(*pre, fmt.Sprintf(`if ($%s ~* "^[a-z][a-z0-9+.-]*://") { set $%s ""; }`, tv, pv))
	}
	return "${" + pv + "}" + t
}

// directRef matches $N without braces: groups of nginx's last expression, unreadable in pre.
var directRef = regexp.MustCompile(`\$[0-9]`)

// rewriteQuery makes the nginx rewrite query string behave like Apache: nginx appends the original args unless the
// target ends with «?»; Apache does so with QSA (target with «?») or if the target has no «?» and there is no QSD.
func rewriteQuery(t string, hasQ, qsa, qsd bool) string {
	switch {
	case hasQ && qsa:
		return strings.TrimSuffix(t, "?")
	case hasQ:
		if !strings.HasSuffix(t, "?") {
			t += "?"
		}
		return t
	case qsd:
		return t + "?"
	}
	return t
}

func (g *gen) action(d *Dir, r Rule, res resolver, file string) (action, bool) {
	code := r.F.R
	switch {
	case r.F.F:
		return action{kind: aReturn, code: 403}, true
	case r.F.G:
		return action{kind: aReturn, code: 410}, true
	case code != 0 && (code < 300 || code > 399):
		if code < 300 && code != 204 {
			g.note(file, r.Line, "[R=%d]: Apache answers with its own HTML page “%d …”, while nginx return %d has an "+
				"empty body (usually irrelevant for an OPTIONS answer)", code, code, code)
		}
		return action{kind: aReturn, code: code}, true
	}
	if r.Subst == "-" {
		switch {
		case code != 0:
			g.note(file, r.Line, "a redirect with the “-” substitution is not converted")
			return action{}, false
		case (r.F.L || r.F.End) && g.canBreak:
			return action{kind: aBreak}, true
		case r.F.L || r.F.End:
			return action{kind: aSet, target: g.end}, true
		}
		return action{kind: aNone}, true
	}
	// «%{REQUEST_SCHEME}://…» is a full URL after substitution (as written by ToApache and many .htaccess files).
	isURL := hasScheme(r.Subst) || strings.HasPrefix(strings.ToUpper(r.Subst), "%{REQUEST_SCHEME}://")
	if isURL && code == 0 {
		code = 302
		g.note(file, r.Line, "full URL without [R]: Apache responds with a 302 redirect — converted that way")
	}
	t, _, err := g.value(r.Subst, res, code != 0 && !r.F.NE)
	if err != "" {
		g.note(file, r.Line, "RewriteRule %s: %s", r.Subst, err)
		return action{}, false
	}
	hasQ := strings.Contains(strings.ReplaceAll(r.Subst, `\?`, ""), "?")
	var pre []string
	if code == 0 {
		tgt := dotSegments(g.absTarget(r.Subst, t, d, &pre, ""))
		if climbs(tgt) {
			g.note(file, r.Line, "RewriteRule %s: “..” after a variable is not converted: nginx would take such a path as is", r.Subst)
			return action{}, false
		}
		a := action{kind: aRewrite, target: rewriteQuery(tgt, hasQ, r.F.QSA, r.F.QSD), pre: pre}
		g.pathInfoNote(file, r.Line, "RewriteRule "+r.Subst, tgt)
		if r.F.L || r.F.End {
			a.flag = "last"
			if !r.F.End && (g.chainsInto(d, tgt) || g.cont[contKey{r.File, r.Line}]) {
				a.flag, a.chain = "", true
			}
		} else if g.chainsInto(d, tgt) || g.gateInto(d, tgt) || g.mayBeClosed(d, tgt, keeps(r)) || g.authed(tgt) {
			// without [L] Apache also reprocesses .htaccess for the new URL once the directory's rules end: access and
			// headers of the subdirectory are rechecked (Silverstripe: «RewriteRule ^(.*)$ public/$1» and <Files> in public/)
			a.chain = true
		}
		return a, true
	}
	if !isURL {
		t = g.absTarget(r.Subst, t, d, &pre, "${scheme}://${http_host}")
	}
	// %{REQUEST_URI} at the end of the target: in Apache it is the path as requested (not decoded), while nginx $uri is
	// decoded. The original path with the query string is $request_uri; args are then no longer appended.
	if !hasQ && !r.F.QSD && strings.HasSuffix(strings.ToUpper(r.Subst), "%{REQUEST_URI}") && strings.HasSuffix(t, "${uri}") {
		// Apache's path has «//» merged (MergeSlashes); nginx $uri is the same but decoded. $hp_ru (at the start of the
		// output): a path without characters that need encoding comes from $uri, otherwise the original $request_uri.
		ru := "hp_ru"
		if r.F.NE {
			ru, g.usedRUNE = "hp_rune", true
		} else {
			g.usedRU = true
		}
		// return, not rewrite: rewrite … permanent decodes part of a variable in its result (%3C → «<», %3F → «?»),
		// return sends the value as is.
		t = strings.TrimSuffix(t, "${uri}") + "${" + ru + "}"
		return action{kind: aReturn, code: code, target: t, pre: pre}, true
	}
	if code == 301 || code == 302 {
		flag := "redirect"
		if code == 301 {
			flag = "permanent"
		}
		return action{kind: aRewrite, target: rewriteQuery(t, hasQ, r.F.QSA, r.F.QSD), flag: flag, pre: pre}, true
	}
	a := action{kind: aReturn, code: code, pre: pre}
	switch {
	case hasQ && r.F.QSA:
		a.target = strings.TrimSuffix(t, "?") + "${hp_qsa}"
		if strings.HasSuffix(t, "?") {
			a.target = strings.TrimSuffix(t, "?") + "${is_args}${args}"
		} else {
			a.pre = append(a.pre, `set $hp_qsa "";`, `if ($args != "") { set $hp_qsa "&$args"; }`)
		}
	case hasQ:
		a.target = strings.TrimSuffix(t, "?")
	case r.F.QSD:
		a.target = t
	default:
		a.target = t + "${is_args}${args}"
	}
	return a, true
}

// ---------- Redirect / RedirectMatch ----------

func (g *gen) redirects() {
	ds := append([]*Dir(nil), g.dirs...)
	// mod_alias: the subdirectory's rules first, then those inherited from the parent.
	sort.SliceStable(ds, func(i, j int) bool { return len(ds[i].Path) > len(ds[j].Path) })
	for _, d := range ds {
		for _, r := range d.Redirects {
			g.redirect(d, r)
		}
	}
}

// redirectRe returns the $uri expression and target of d's Redirect / RedirectMatch. note=false: no notes (precheck).
func (g *gen) redirectRe(d *Dir, r Redirect, note bool) (string, string, bool) {
	fail := func(format string, a ...any) (string, string, bool) {
		if note {
			g.note(d.File, r.Line, format, a...)
		}
		return "", "", false
	}
	if r.Regex {
		re := r.From
		dl := map[int]bool{}
		refs(r.To, dl, nil)
		cap0 := dl[0]
		for n := range dl {
			if cap0 && n+1 > 9 {
				return fail("$%d together with $0 does not fit into nginx groups: RedirectMatch not converted", n)
			}
		}
		if cap0 {
			re = "(" + re + ")"
		}
		if d.Path != "/" {
			re = "^(?=" + regexp.QuoteMeta(d.Path) + ").*?(?:" + re + ")"
		}
		if r.To == "" {
			return re, "", true
		}
		to, err := redirectTarget(r.To, true, cap0)
		if err != "" {
			return fail("RedirectMatch %s: %s", r.To, err)
		}
		return re, to, true
	}
	if d.Path != "/" && !strings.HasPrefix(r.From, d.Path) && r.From+"/" != d.Path {
		return fail("Redirect %s in directory %s never fires (the path is outside the directory) — not converted", r.From, d.Path)
	}
	// Redirect matches the prefix by whole path segments: /foo means /foo and /foo/…, but not /foobar.
	re := "^" + regexp.QuoteMeta(r.From) + "(/.*)?$"
	if strings.HasSuffix(r.From, "/") {
		re = "^" + regexp.QuoteMeta(r.From) + "(.*)$"
	}
	if r.To == "" {
		return re, "", true
	}
	to, err := redirectTarget(r.To, false, false)
	if err != "" {
		return fail("Redirect %s: %s", r.To, err)
	}
	return re, to + "$1", true
}

func (g *gen) redirect(d *Dir, r Redirect) {
	re, rem, ok := g.redirectRe(d, r, true)
	if !ok {
		return
	}
	g.from(d.File, r.Line)
	if r.Status < 300 || r.Status > 399 {
		g.line("if ($uri ~ %s) { return %d; }", q(re), r.Status)
		return
	}
	hasQ := strings.Contains(r.To, "?")
	if r.Status == 301 || r.Status == 302 {
		flag := "redirect"
		if r.Status == 301 {
			flag = "permanent"
		}
		if hasQ && !strings.HasSuffix(rem, "?") {
			rem += "?"
		}
		g.line("rewrite %s %s %s;", q(re), q(rem), flag)
		return
	}
	if !hasQ {
		rem += "${is_args}${args}"
	}
	g.line("if ($uri ~ %s) { return %d %s; }", q(re), r.Status, q(rem))
}

// dotSegments handles «.» and «..» in the constant part of an internal substitution: Apache normalizes the new URL
// (Magento static/.htaccess: «../static.php»), nginx «rewrite» does not, and such a URL finds no file.
func dotSegments(t string) string {
	end := strings.IndexAny(t, "$?")
	if end < 0 {
		end = len(t)
	}
	if !strings.HasPrefix(t, "/") {
		return t
	}
	cut := strings.LastIndex(t[:end], "/") // the last segment may continue with a variable: leave it alone
	if last := t[cut+1 : end]; (last == "." || last == "..") && (end == len(t) || t[end] == '?') {
		t = t[:end] + "/" + t[end:]
		cut = end
	}
	if cut < 1 {
		return t
	}
	segs := strings.Split(t[1:cut], "/")
	var out []string
	changed := false
	for _, sg := range segs {
		switch sg {
		case ".":
			changed = true
		case "..":
			changed = true
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, sg)
		}
	}
	if !changed {
		return t
	}
	p := "/" + strings.Join(out, "/")
	if len(out) > 0 {
		p += "/"
	}
	return p + t[cut+1:]
}

// climbs reports a «..» segment in the path of an internal target: nginx takes the target as is, and in a location that
// serves files it would lead out of its folder.
func climbs(t string) bool {
	if i := strings.IndexByte(t, '?'); i >= 0 {
		t = t[:i]
	}
	return slices.Contains(strings.Split(t, "/"), "..")
}

// redirectTarget returns the Redirect target: a full URL or a path from the site root (then with the request scheme and host).
func redirectTarget(to string, subst, cap0 bool) (string, string) {
	if to == "" {
		return "", "no target"
	}
	var b strings.Builder
	if !hasScheme(to) {
		if !strings.HasPrefix(to, "/") {
			return "", "the target is neither a URL nor a root-relative path"
		}
		b.WriteString("${scheme}://${http_host}")
	}
	for i := 0; i < len(to); i++ {
		c := to[i]
		switch {
		case subst && c == '\\' && i+1 < len(to):
			i++
			if to[i] == '$' {
				return "", "a “$” sign cannot be written in an nginx string"
			}
			b.WriteByte(to[i])
		case subst && c == '$' && i+1 < len(to) && to[i+1] >= '0' && to[i+1] <= '9':
			n := int(to[i+1] - '0')
			if cap0 {
				n++
			}
			b.WriteString("$" + strconv.Itoa(n))
			i++
		case c == '$':
			return "", "a “$” sign cannot be written in an nginx string"
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), ""
}

// ---------- FallbackResource ----------

func (g *gen) fallbacks() {
	has := func(x *Dir) bool { return x.Fallback != "" }
	for i := len(g.dirs) - 1; i >= 0; i-- {
		d := g.dirs[i]
		if d.Fallback == "" || strings.EqualFold(d.Fallback, "disabled") {
			continue
		}
		target := d.Fallback
		if !strings.HasPrefix(target, "/") {
			target = d.Path + target
		}
		target = dotSegments(target)
		if d.Path == "/" && g.o.FrontController != "" && target == g.o.FrontController {
			g.note(d.File, d.FallbackAt, "FallbackResource %s matches the site's front controller: requests without a file already go to %s", d.Fallback, target)
			continue
		}
		if strings.Contains(target, "$") {
			g.note(d.File, d.FallbackAt, "FallbackResource %s: a “$” sign cannot be written in an nginx string", d.Fallback)
			continue
		}
		var conds []ncond
		if d.Path != "/" {
			conds = append(conds, reCond("$uri", regionPattern(d.Path), false, false))
		}
		if sub := g.below(d, has); len(sub) > 0 {
			conds = append(conds, reCond("$uri", regionPattern(sub...), true, false))
		}
		conds = append(conds, ncond{pos: "!-e $request_filename", neg: "-e $request_filename"})
		g.from(d.File, d.FallbackAt)
		g.gate("fb", conds, fmt.Sprintf("rewrite ^ %s last;", q(target)))
		g.recheck(d, target, 0, g.fallbackPass(d, target))
	}
}

// indexes translates DirectoryIndex of a subdirectory (and the subdirectories inheriting it): Apache serves the first
// listed file that exists (a relative name — in the requested directory, «/…» — from the site root) and answers 403
// when none does (without Options +Indexes). nginx «index» is not allowed in «if», hence -f checks and an internal
// rewrite, like the DirectoryIndex subrequest. The root's DirectoryIndex stays with the destination server (a note):
// the site's server already lists its default files.
func (g *gen) indexes() {
	has := func(x *Dir) bool { return len(x.Index) > 0 }
	autoindex := func(d *Dir) bool {
		return d.Indexes > 0 || g.parent(d, func(x *Dir) bool { return x.Indexes > 0 }) != nil
	}
	// <If> sections merge after the directory's own: DirectoryIndex of a block wins where its conditions hold, so its
	// rewrite goes first
	for _, d := range g.dirs {
		for _, x := range d.IfIdx {
			if !g.indexNames(d, x.Line, x.Names) {
				continue
			}
			conds, ok := g.ifConds(d, x.Line, x.If)
			if !ok {
				continue
			}
			if d.Path != "/" {
				conds = append(conds, reCond("$uri", regionPattern(d.Path), false, false))
			}
			g.indexBlock(d, x.Line, x.Names, conds, autoindex(d))
		}
	}
	for _, d := range g.dirs {
		if d.Path == "/" || len(d.Index) == 0 || !g.indexNames(d, d.IndexAt, d.Index) {
			continue
		}
		conds := []ncond{reCond("$uri", "^"+regexp.QuoteMeta(d.Path)+"(?:.*/)?$", false, false)}
		if sub := g.below(d, has); len(sub) > 0 {
			conds = append(conds, reCond("$uri", regionPattern(sub...), true, false))
		}
		g.indexBlock(d, d.IndexAt, d.Index, conds, autoindex(d))
	}
}

// indexNames reports whether a DirectoryIndex list translates, with a note when it does not.
func (g *gen) indexNames(d *Dir, line int, names []string) bool {
	if len(names) == 1 && strings.EqualFold(names[0], "disabled") {
		g.note(d.File, line, "DirectoryIndex disabled in %s: in nginx the default files of a directory are set by index in the location; move it by hand", d.Path)
		return false
	}
	if slices.ContainsFunc(names, func(n string) bool { return strings.ContainsAny(n, "$?") || strings.EqualFold(n, "disabled") }) {
		g.note(d.File, line, "DirectoryIndex %s: names with “$”, “?” and disabled in the list are not converted", strings.Join(names, " "))
		return false
	}
	if slices.ContainsFunc(names, climbs) {
		g.note(d.File, line, "DirectoryIndex %s: names with “..” are not converted", strings.Join(names, " "))
		return false
	}
	return true
}

// indexBlock writes the emulation of one DirectoryIndex for directories matching conds.
func (g *gen) indexBlock(d *Dir, line int, names []string, conds []ncond, autoindex bool) {
	dir, file := g.nextVar("ix"), g.nextVar("ixf")
	conds = append(slices.Clone(conds), ncond{pos: "-d $request_filename", neg: "!-d $request_filename"})
	g.from(d.File, line)
	g.line("# DirectoryIndex: the first existing file from the list, as in Apache (a subrequest is an internal redirect)")
	g.line(`set $%s "";`, dir)
	g.line(`set $%s "";`, file)
	g.gate("ixd", conds, fmt.Sprintf("set $%s $uri;", dir))
	// last listed first: an earlier existing name overwrites the variable. With $dir empty a relative name gives a
	// value without the leading «/», which the final check skips.
	for i := len(names) - 1; i >= 0; i-- {
		n := names[i]
		if strings.HasPrefix(n, "/") {
			g.line(`if (-f %s) { set $%s %s; }`, q("$document_root"+n), file, q(n))
		} else {
			g.line(`if (-f %s) { set $%s %s; }`, q("$document_root${"+dir+"}"+n), file, q("${"+dir+"}"+n))
		}
	}
	g.gate("ixr", []ncond{{pos: "$" + dir + ` != ""`, neg: "$" + dir + ` = ""`}, {pos: "$" + file + ` ~ "^/"`, neg: "$" + file + ` !~ "^/"`}},
		fmt.Sprintf("rewrite ^ $%s last;", file))
	if slices.ContainsFunc(names, func(n string) bool {
		if strings.HasPrefix(n, "/") {
			return g.mayBeClosed(d, n, 0)
		}
		return g.mayBeClosed(d, d.Path+"$d/"+n, keepDir)
	}) {
		g.line("%s", recheckMark)
	}
	g.indexPass(d, names)
	if !autoindex {
		g.line(`if ($%s != "") { return 403; }`, dir)
	}
}

// dirSlash handles DirectorySlash Off: Apache does not answer 301 «/dir» → «/dir/» nor look for an index file, and a
// request for a directory without «/» gets 403. nginx would redirect, hence a 403 after the rules (they may rewrite the URL).
//
// mod_rewrite in .htaccess leaves a directory without a trailing «/» alone (RewriteOptions AllowNoSlash is not translated):
// mod_dir answers 301 to the URL with «/», or 403 with DirectorySlash Off. nginx would run server-level rules, and the
// request would go to the front controller. Apache runs Redirect (mod_alias) earlier, so such requests are left alone.
func (g *gen) anyDirSlashOff() bool {
	for _, d := range g.dirs {
		if d.DirSlash == 1 {
			return true
		}
	}
	return false
}

func (g *gen) dirSlash() {
	has := func(x *Dir) bool { return x.DirSlash != 0 }
	var alias []ncond
	if g.hasAlias {
		alias = append(alias, ncond{pos: "$hp_alias = 0", neg: "$hp_alias = 1"})
	}
	rules := false
	for _, d := range g.dirs {
		if d.RewriteSet && g.engineOn(d) && len(g.effRules(d)) > 0 {
			rules = true
		}
	}
	if rules {
		// mod_rewrite rules (fixup FIRST) run before mod_dir (LAST): redirects, [F], [G] also apply to a directory
		// without «/». With DirectorySlash On mod_dir turns the result of an internal rewrite (and «- [L]») into a 301 with «/»;
		// with Off the rewrite is served as is, and 403 only if no rule fired (and for «- [L]»).
		// $hp_dsl: 0 = not a directory without «/», 1 = On (301), 2 = Off (403). lastGuards places the checks.
		ds := append([]*Dir{}, g.dirs...)
		sort.SliceStable(ds, func(i, j int) bool { return len(ds[i].Path) < len(ds[j].Path) })
		root := "1"
		for _, d := range ds {
			if d.Path == "/" && d.DirSlash == 1 {
				root = "2"
			}
		}
		g.dsOn = root == "1"
		for _, d := range ds {
			g.dsOn = g.dsOn || d.Path != "/" && d.DirSlash == -1
		}
		g.dsFrom = g.b.Len()
		g.line("# directory without a trailing “/”: rule redirects still apply, but mod_dir replaces the result of an internal rewrite with a 301 to the “/” URL (with DirectorySlash Off — 403 unless rules rewrote the URL)")
		if g.dsOn {
			// one «/» at the start: the browser takes «//host/…» for another site
			g.line(`set $hp_dsu "/";`)
			g.line(`if ($request_uri ~ %s) { set $hp_dsu "/$1/$2"; }`, q(`^[/\\]*([^?]*)(\?.*)?$`))
		}
		// own name instead of g.gate: the variable counter does not advance
		g.line("set $hp_dsl %s;", root)
		for _, d := range ds {
			if d.Path == "/" || d.DirSlash == 0 {
				continue
			}
			v := "1"
			if d.DirSlash == 1 {
				v = "2"
			}
			g.from(d.File, d.DirSlashAt)
			g.line("if ($uri ~ %s) { set $hp_dsl %s; }", q("^"+regexp.QuoteMeta(strings.TrimSuffix(d.Path, "/"))+"(?:/|$)"), v)
		}
		conds := append([]ncond{}, alias...)
		conds = append(conds, reCond("$uri", "/$", true, false), ncond{pos: "-d $request_filename", neg: "!-d $request_filename"})
		for _, c := range conds {
			for _, x := range c.setup {
				g.line("%s", x)
			}
			g.line("if (%s) { set $hp_dsl 0; }", c.neg)
		}
		g.dsTo = g.b.Len()
		return
	}
	for _, d := range g.dirs {
		if d.DirSlash != 1 {
			continue
		}
		conds := append([]ncond{}, alias...)
		if d.Path != "/" {
			conds = append(conds, reCond("$uri", "^"+regexp.QuoteMeta(strings.TrimSuffix(d.Path, "/"))+"(?:/|$)", false, false))
		}
		if sub := g.below(d, has); len(sub) > 0 {
			conds = append(conds, reCond("$uri", regionPattern(sub...), true, false))
		}
		conds = append(conds, reCond("$uri", "/$", true, false), ncond{pos: "-d $request_filename", neg: "!-d $request_filename"})
		g.from(d.File, d.DirSlashAt)
		g.gate("ds", conds, "return 403;")
	}
}

// pathInfoRe matches a script URL with a trailing path (index.php/error/403): Apache runs the script with PATH_INFO.
var pathInfoRe = regexp.MustCompile(`(?i)^/[^?]*\.php/`)

// piScriptRe matches the script itself (up to the first «.php/», like Apache: the first file segment); no variables.
var piScriptRe = regexp.MustCompile(`(?i)^(/[A-Za-z0-9/._~-]*?\.php)/`)

// pathInfoLocs returns locations for scripts with PATH_INFO (Options.PHPPass). A prefix location with ^~: regex locations
// (own and the panel's; e.g. FASTPANEL puts «~ \.php$» and static-by-extension before the included rules) don't override it,
// wherever it stands; in Apache <Files> and name-based denials also look at the script itself, not the trailing path.
func (g *gen) pathInfoLocs() string {
	var b strings.Builder
	for _, s := range g.piScripts {
		re := regexp.QuoteMeta(s)
		fmt.Fprintf(&b, "# %s/path: Apache runs the script with PATH_INFO (site PHP accepts only addresses ending in .php);\n", s)
		fmt.Fprintf(&b, "# «= %s» — otherwise, for the script itself nginx answers 301 with %s/ (a prefix ending in “/” plus fastcgi_pass)\n", s, s)
		for _, head := range []string{"location = " + s + " {\n", "location ^~ " + s + "/ {\n"} {
			b.WriteString(head)
			b.WriteString("    fastcgi_split_path_info " + q("^("+re+")(/.*)$") + ";\n")
			b.WriteString("    set $hp_path_info $fastcgi_path_info;\n")
			b.WriteString("    try_files $fastcgi_script_name =404;\n")
			b.WriteString("    include /etc/nginx/fastcgi_params;\n")
			b.WriteString("    fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;\n")
			b.WriteString("    fastcgi_param PATH_INFO $hp_path_info;\n")
			b.WriteString("    fastcgi_param DOCUMENT_ROOT $realpath_root;\n")
			b.WriteString("    fastcgi_param HTTPS $https if_not_empty;\n")
			b.WriteString("    fastcgi_pass " + g.o.PHPPass + ";\n")
			b.WriteString("}\n")
		}
	}
	return b.String()
}

// pathInfoNote adds a note on an x.php/tail target: the site's usual PHP handler is location ~ \.php$, which rejects
// such a URL (404) unless the CMS recipe added its own PATH_INFO location.
func (g *gen) pathInfoNote(file string, line int, what, tgt string) {
	if pathInfoRe.MatchString(tgt) {
		if m := piScriptRe.FindStringSubmatch(tgt); m != nil && g.o.PHPPass != "" {
			if !slices.Contains(g.piScripts, m[1]) {
				g.piScripts = append(g.piScripts, m[1])
			}
			return
		}
		g.note(file, line, `%s: a “script.php/path” address (PATH_INFO) — the site's usual PHP handler (location ~ \.php$) accepts only addresses ending in .php; without its own location with PATH_INFO the answer is 404`, what)
	}
}

// ---------- ErrorDocument ----------

func (g *gen) errorDocs() {
	for _, d := range g.dirs {
		for _, e := range d.ErrorDocs {
			if d.Path != "/" {
				g.note(d.File, e.Line, "ErrorDocument %d in subdirectory %s: nginx error pages apply to the whole site; not converted", e.Code, d.Path)
				continue
			}
			if strings.EqualFold(e.Target, "default") {
				continue
			}
			if strings.Contains(e.Target, "$") {
				g.note(d.File, e.Line, "ErrorDocument %d: a “$” sign cannot be written in an nginx string", e.Code)
				continue
			}
			if strings.HasPrefix(e.Target, "/") {
				e.Target = dotSegments(e.Target)
			}
			g.from(d.File, e.Line)
			g.pathInfoNote(d.File, e.Line, fmt.Sprintf("ErrorDocument %d", e.Code), e.Target)
			// Apache does not compress the ErrorDocument response (the AddOutputFilterByType filter never reaches it): without
			// gzip off nginx would serve the error page compressed and with Vary: Accept-Encoding
			gz := ""
			if len(d.Deflate) > 0 {
				gz = "gzip off; "
			}
			if hs := g.errHeaders(e.Code, e.Target); (len(hs) > 0 || gz != "") && strings.HasPrefix(e.Target, "/") && !strings.ContainsAny(e.Target, "?#") &&
				!strings.HasSuffix(strings.ToLower(e.Target), ".php") {
				// Apache applies Header set to the ErrorDocument page too, nginx without always does not. A named location
				// serves the same file with these headers always; a direct request works as usual, without duplicate lines.
				loc := fmt.Sprintf("@hp_error%d", e.Code)
				g.line("error_page %d %s;", e.Code, loc)
				g.line("location %s { %s try_files %s =%d; }", loc, strings.TrimSpace(gz+strings.Join(hs, " ")), q(e.Target), e.Code)
				continue
			}
			if strings.HasPrefix(e.Target, "/") || hasScheme(e.Target) {
				g.line("error_page %d %s;", e.Code, q(e.Target))
				continue
			}
			loc := fmt.Sprintf("@hp_error%d", e.Code)
			g.line("error_page %d %s;", e.Code, loc)
			g.line("location %s { %sdefault_type text/html; return %d %s; }", loc, gz, e.Code, q(e.Target))
		}
	}
}

// overridden reports a root Header merge/append/add without conditions that a later Header set of the same name in
// <If> replaces: Apache applies <If> after the directory's own directives, so where the <If> holds only its value
// remains.
func overridden(d *Dir, hi int) bool {
	h := d.Headers[hi]
	if (h.Action != "merge" && h.Action != "append" && h.Action != "add") || h.Files != "" || h.Env != "" || len(h.If) > 0 ||
		len(h.Codes) > 0 || strings.Contains(h.Value, "$") {
		return false
	}
	return slices.ContainsFunc(d.Headers[hi+1:], func(o Header) bool {
		return o.Action == "set" && strings.EqualFold(o.Name, h.Name) && o.Always == h.Always && len(o.If) > 0 && o.Files == "" && o.Env == ""
	})
}

// statusHeader translates «Header always … "expr=%{REQUEST_STATUS} == NNN"»: nginx has no condition on the response
// status outside map, so a map on $status (http level) gives the value, empty for other codes.
func (g *gen) statusHeader(d *Dir, hi int) {
	h := &d.Headers[hi]
	val, ok, why := headerValue(h.Value)
	switch {
	case d.Path != "/" || h.Files != "" || h.Env != "" || len(h.If) > 0 || h.Action == "unset" || g.o.HeadersMore:
		g.note(d.File, h.Line, "Header always %s %s by response code for part of the site is not converted", h.Action, h.Name)
		return
	case strings.Contains(h.Value, "$"):
		g.note(d.File, h.Line, "Header %s: a “$” sign cannot be written in an nginx string", h.Name)
		return
	case !ok:
		g.note(d.File, h.Line, "Header %s: %s", h.Name, why)
		return
	}
	v, used := g.hdrVar[h]
	if used {
		delete(g.hdrVar, h) // the error page reads the same map variable
	} else {
		v = g.nextVar("h")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s:%d: Header always %s %s by response code\nmap $status $%s {\n    default \"\";\n", d.File, h.Line, h.Action, h.Name, v)
	for _, c := range h.Codes {
		fmt.Fprintf(&b, "    %s %s;\n", c, q(val))
	}
	b.WriteString("}\n")
	g.mapBlocks = append(g.mapBlocks, b.String())
	g.from(d.File, h.Line)
	g.line("add_header %s $%s always;", h.Name, v)
	g.plainNote(d.File, h.Line)
}

// errHeaders returns add_header … always for the error page: root Header set/append/add without always, which nginx
// would otherwise not send with an error status.
func (g *gen) errHeaders(code int, uri string) []string {
	if g.o.HeadersMore {
		return nil
	}
	var out []string
	// Header set of one name with different conditions: headers uses one variable and one add_header (the last set
	// replaces earlier ones), so one here too
	setSeen := map[string]bool{}
	for _, d := range g.dirs {
		if d.Path != "/" {
			continue
		}
		for hi := range d.Headers {
			h := &d.Headers[hi]
			if h.OkOnly || (len(h.Codes) > 0 && !slices.Contains(h.Codes, strconv.Itoa(code))) {
				continue
			}
			// server-level always headers get here by themselves, except before nginx 1.29.3 (own add_header loses them)
			if (h.Always && g.o.NginxTarget != NginxPlain) || h.Files != "" || h.Action == "unset" || strings.Contains(h.Value, "$") {
				continue
			}
			// a non-always header: Apache evaluates <If> on the error page against its own address (ErrorDocument
			// target), so conditions on REQUEST_URI are known here
			if !h.Always && h.Env == "" && len(h.If) > 0 && len(h.Codes) == 0 {
				if m, ok := ifStatic(h.If, uri); ok {
					if !m {
						continue
					}
					if v, ok, _ := headerValue(h.Value); ok {
						if h.Action == "set" {
							out = slices.DeleteFunc(out, func(l string) bool {
								return strings.HasPrefix(strings.ToLower(l), "add_header "+strings.ToLower(h.Name)+" ")
							})
						}
						out = append(out, fmt.Sprintf("add_header %s %s always;", h.Name, q(v)))
					}
					continue
				}
			}
			ov := overridden(d, hi) && slices.ContainsFunc(d.Headers[hi+1:], func(o Header) bool {
				_, ok := ifStatic(o.If, uri)
				return o.Action == "set" && strings.EqualFold(o.Name, h.Name) && len(o.If) > 0 && (o.Always || !ok)
			})
			if h.Env != "" || len(h.If) > 0 || len(h.Codes) > 0 || ov {
				// a conditional header uses the same variable as the server-level add_header (headers): it is already set here
				if g.hdrVar == nil {
					g.hdrVar = map[*Header]string{}
				}
				v := g.nextVar("h")
				g.hdrVar[h] = v
				k := strings.ToLower(h.Name) + fmt.Sprint(h.Always)
				set := h.Action == "set" || ov
				if set && setSeen[k] {
					continue
				}
				if set {
					setSeen[k] = true
				}
				out = append(out, fmt.Sprintf("add_header %s $%s always;", h.Name, v))
				continue
			}
			if v, ok, _ := headerValue(h.Value); ok {
				out = append(out, fmt.Sprintf("add_header %s %s always;", h.Name, q(v)))
			}
		}
	}
	return out
}

// ifStatic evaluates <If> conditions on REQUEST_URI for a known address; ok is false when another variable or a
// regular expression Go cannot read is involved.
func ifStatic(conds []IfCond, uri string) (match, ok bool) {
	for _, c := range conds {
		if !strings.EqualFold(c.Var, "REQUEST_URI") {
			return false, false
		}
		re := c.Re
		if c.NC {
			re = "(?i)" + re
		}
		r, err := rxCompile(re)
		if err != nil {
			return false, false
		}
		if r.MatchString(uri) == c.Neg {
			return false, true
		}
	}
	return true, true
}

// ---------- Header ----------

// envAttr maps a SetEnvIf attribute to an nginx variable.
func envAttr(a string) (string, bool) {
	switch strings.ToLower(a) {
	case "request_uri":
		return "$uri", true
	case "remote_addr":
		return "$remote_addr", true
	case "server_addr":
		return "$server_addr", true
	case "request_method":
		return "$request_method", true
	case "request_protocol":
		return "$server_protocol", true
	case "remote_host", "remote_user", "query_string", "authorization":
		return "", false
	}
	for _, c := range a {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false // an expression or environment variable instead of an attribute
		}
	}
	return "$http_" + strings.ToLower(strings.ReplaceAll(a, "-", "_")), true
}

// envSets reports whether some SetEnvIf sets (or unsets) the variable name.
func (g *gen) envSets(name string) bool {
	for _, d := range g.dirs {
		for _, e := range d.EnvIfs {
			for _, set := range e.Sets {
				if strings.EqualFold(envSetName(set), name) {
					return true
				}
			}
		}
	}
	return false
}

func envSetName(set string) string {
	n := strings.TrimPrefix(set, "!")
	if i := strings.IndexByte(n, '='); i >= 0 {
		n = n[:i]
	}
	return n
}

func envVar(name string) string {
	return strings.ToLower(regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(name, "_"))
}

var envFmtRe = regexp.MustCompile(`%\{([^}]+)\}e`)

// envNeedValue lists the variables whose value (not only «is set») is used: %{NAME}e in a Header value and a SetEnvIf
// whose attribute is a variable set by another SetEnvIf (a chain). Their value goes to $hp_envv_NAME.
func (g *gen) envNeedValue() map[string]bool {
	if g.envVal != nil {
		return g.envVal
	}
	g.envVal = map[string]bool{}
	for _, d := range g.dirs {
		for _, h := range d.Headers {
			for _, m := range envFmtRe.FindAllStringSubmatch(h.Value, -1) {
				if g.envSets(m[1]) {
					g.envVal[envVar(m[1])] = true
				}
			}
		}
		for _, e := range d.EnvIfs {
			if g.envChain(e.Attr) {
				g.envVal[envVar(e.Attr)] = true
			}
		}
	}
	return g.envVal
}

// envChain: the SetEnvIf attribute is a variable set by another SetEnvIf, not a request attribute or header.
func (g *gen) envChain(attr string) bool {
	switch strings.ToLower(attr) {
	case "request_uri", "remote_addr", "server_addr", "request_method", "request_protocol", "remote_host", "remote_user",
		"query_string", "authorization":
		return false
	}
	return g.envSets(attr)
}

// envCond returns the «environment variable is set» condition for Header … env=NAME: on first use it writes set lines for all
// SetEnvIf with that name (in directory order, a subdirectory's within its area). false: the name is set some other way.
// A SetEnvIf that cannot be translated gets a note and is left out; the others still set the variable.
func (g *gen) envCond(env string) (ncond, bool) {
	neg := strings.HasPrefix(env, "!")
	name := strings.TrimPrefix(env, "!")
	v := "hp_env_" + envVar(name)
	vv := "hp_envv_" + envVar(name)
	c := ncond{pos: "$" + v + " = 1", neg: "$" + v + " != 1"}
	if neg {
		c.pos, c.neg = c.neg, c.pos
	}
	if g.envDone == nil {
		g.envDone = map[string]bool{}
	}
	if done, seen := g.envDone[v]; seen {
		return c, done
	}
	g.envDone[v] = false // a chain back to this variable is not translated
	needVal := g.envNeedValue()[envVar(name)]
	n := 0
	sub := &gen{o: g.o, dirs: g.dirs, m: g.m}
	for _, d := range g.dirs {
		for _, e := range d.EnvIfs {
			for _, set := range e.Sets {
				if !strings.EqualFold(envSetName(set), name) {
					continue
				}
				on, val := "1", ""
				if strings.HasPrefix(set, "!") {
					on = `""`
				} else if i := strings.IndexByte(set, '='); i >= 0 {
					val = set[i+1:]
				} else {
					val = "1"
				}
				if strings.Contains(val, "$") && needVal {
					g.note(d.File, e.Line, "SetEnvIf %s: a value with a “$” reference to part of the match is not converted", set)
					continue
				}
				if val == "" && !strings.HasPrefix(set, "!") && needVal {
					g.note(d.File, e.Line, "SetEnvIf %s: in nginx an empty value cannot be told apart from an unset variable", set)
				}
				var attr string
				if g.envChain(e.Attr) {
					// before the header check: Apache tests a header of that name first (rare in .htaccess)
					if _, ok := g.envCond(e.Attr); !ok {
						g.note(d.File, e.Line, "SetEnvIf %s %s: variable %s is not set through SetEnvIf — not converted", e.Attr, e.Regex, e.Attr)
						continue
					}
					attr = "$hp_envv_" + envVar(e.Attr)
				} else if a, ok := envAttr(e.Attr); ok {
					attr = a
				} else {
					g.note(d.File, e.Line, "SetEnvIf %s %s is not converted", e.Attr, e.Regex)
					continue
				}
				conds := []ncond{reCond(attr, e.Regex, false, e.NC)}
				if e.Files != "" {
					conds = append([]ncond{reCond("$uri", filesPattern(d.Path, e.Files, e.FilesRe), false, false)}, conds...)
				} else if d.Path != "/" {
					conds = append([]ncond{reCond("$uri", regionPattern(d.Path), false, false)}, conds...)
				}
				action := fmt.Sprintf("set $%s %s;", v, on)
				if needVal {
					action += fmt.Sprintf(" set $%s %s;", vv, q(val))
				}
				sub.from(d.File, e.Line)
				sub.gate("ev", conds, action)
				n++
			}
		}
	}
	g.envDone[v] = n > 0
	if n == 0 {
		return c, false
	}
	g.m = sub.m
	g.line(`set $%s "";`, v)
	if needVal {
		g.line(`set $%s "";`, vv)
	}
	g.b.WriteString(sub.b.String())
	return c, true
}

// unsetBeforeAlwaysSet: Header unset (hs[0]) is followed in the same area by Header always set of the same header.
func unsetBeforeAlwaysSet(hs []Header) bool {
	u := hs[0]
	for _, h := range hs[1:] {
		if strings.EqualFold(h.Name, u.Name) && h.Files == u.Files && h.Regex == u.Regex && h.Env == u.Env &&
			fmt.Sprint(h.If) == fmt.Sprint(u.If) {
			return h.Action == "set" && h.Always
		}
	}
	return false
}

// ifConds returns <If> conditions as nginx conditions; false: a variable is not translated (a note).
func (g *gen) ifConds(d *Dir, line int, ifs []IfCond) ([]ncond, bool) {
	var out []ncond
	for _, c := range ifs {
		if len(c.Var) > 4 && strings.EqualFold(c.Var[:4], "ENV:") && g.rwEnv[c.Var[4:]] {
			out = append(out, reCond("$"+envVarName(c.Var[4:]), c.Re, c.Neg, c.NC))
			continue
		}
		if strings.EqualFold(c.Var, "CONTENT_TYPE") {
			out = append(out, g.ctypeCond(d, line, c))
			continue
		}
		v, dyn, err := apacheVar(c.Var)
		if err != "" || !dyn {
			if err == "" {
				err = "variable %{" + c.Var + "} is not converted"
			}
			g.note(d.File, line, "<If> condition: %s — the directive is not converted", err)
			return nil, false
		}
		if nc, ok := g.valueCond(c, v); ok {
			out = append(out, nc)
			continue
		}
		out = append(out, reCond("$"+strings.Trim(v, "${}"), c.Re, c.Neg, c.NC))
	}
	return out, true
}

// plainNote adds a note once per output: in nginx without add_header_inherit merge, server-level add_header is lost in a
// location with its own add_header.
func (g *gen) plainNote(file string, line int) {
	if g.o.NginxTarget != NginxPlain || g.plainNoted {
		return
	}
	g.plainNoted = true
	g.note(file, line, "nginx before 1.29.3 without headers-more: server-level add_header does not apply in a location with its own add_header (for example, the PHP location) — repeat those add_header lines there or enable add_header_inherit merge (nginx 1.29.3+)")
}

// collapseHeaders applies Apache's order of Header directives of one name and table (onsuccess / always) within one
// .htaccess: set and unset discard everything before them, append joins values with ", " into one line, add adds
// a line, merge appends a value not yet present. nginx has no order between add_header lines, so after the last set or
// unset the sequence becomes one set (or unset) plus add lines. Only when all directives of the name share the same
// conditions; ok reports a change.
func collapseHeaders(hs []Header) ([]Header, bool) {
	key := func(h Header) string { return strings.ToLower(h.Name) + fmt.Sprint(h.Always) }
	conds := func(h Header) string { return fmt.Sprint(h.Files, h.Regex, h.Env, h.If) }
	groups := map[string][]int{}
	for i, h := range hs {
		groups[key(h)] = append(groups[key(h)], i)
	}
	out := make([]Header, 0, len(hs))
	at := map[int][]Header{} // position of the last set/unset -> the collapsed directives
	skip := map[int]bool{}
	changed := false
	for _, idx := range groups {
		last := -1
		same := true
		for _, i := range idx {
			switch hs[i].Action {
			case "set", "unset":
				last = i
			case "append", "add", "merge":
			default:
				same = false
			}
			same = same && conds(hs[i]) == conds(hs[idx[0]])
		}
		if !same || last < 0 || len(idx) < 2 {
			continue
		}
		var lines []Header
		if hs[last].Action == "set" {
			lines = append(lines, hs[last])
		}
		for _, i := range idx {
			h := hs[i]
			if i <= last {
				continue
			}
			switch {
			case len(lines) == 0:
				lines = append(lines, h)
			case h.Action == "add":
				lines = append(lines, h)
			case h.Action == "merge":
				present := false
				for _, l := range lines {
					for _, t := range strings.Split(l.Value, ",") {
						present = present || strings.TrimSpace(t) == h.Value
					}
				}
				if !present {
					lines[len(lines)-1].Value += ", " + h.Value
				}
			default: // append
				lines[len(lines)-1].Value += ", " + h.Value
			}
		}
		for n := range lines {
			lines[n].Action = "add"
		}
		if len(lines) == 0 {
			lines = []Header{hs[last]}
		} else {
			lines[0].Action = "set"
		}
		for _, i := range idx {
			skip[i] = true
		}
		at[last] = lines
		changed = true
	}
	if !changed {
		return hs, false
	}
	for i, h := range hs {
		if l, ok := at[i]; ok {
			out = append(out, l...)
		} else if !skip[i] {
			out = append(out, h)
		}
	}
	return out, true
}

// ifDisjoint — two <If> condition lists that never hold together: a %{REQUEST_URI} match in each, and the regexes
// match different paths (uriDisjoint).
func ifDisjoint(p, q []IfCond) bool {
	re := func(c IfCond) (string, bool) {
		if c.Var != "REQUEST_URI" || c.Neg {
			return "", false
		}
		if c.NC {
			return "(?i)" + c.Re, true
		}
		return c.Re, true
	}
	for _, a := range p {
		for _, b := range q {
			if ra, ok := re(a); ok {
				if rb, ok := re(b); ok && uriDisjoint(ra, rb) {
					return true
				}
			}
		}
	}
	return false
}

func (g *gen) headers() {
	for _, h := range g.onMatch {
		g.from(h.file, h.line)
		g.line("%s", g.okHeader(h.name, "$"+h.v, h.always, false, h.file, h.line))
		g.plainNote(h.file, h.line)
		if g.o.HeadersMore {
			g.note(h.file, h.line, "%s from the rule: a server-level add_header does not reach a location with its own add_header", h.name)
		}
	}
	// Header set of one name in several places (root and <FilesMatch>, directories): in Apache the last replaces
	// earlier ones; in nginx one variable per name and one add_header, otherwise the header would arrive twice.
	setKey := func(h Header) string { return strings.ToLower(h.Name) + fmt.Sprint(h.Always) }
	partSet := map[string]bool{}
	for _, d := range g.dirs {
		for _, h := range d.Headers {
			if h.Action == "set" && (d.Path != "/" || h.Files != "" || h.Env != "" || len(h.If) > 0) {
				partSet[setKey(h)] = true
			}
		}
	}
	shared := map[string]string{}
	// Header add of one name under conditions that never hold together (ToApache's form of one nginx variable with
	// values by path): one variable again, since at most one of them adds the header
	type addVar struct {
		v   string
		ifs [][]IfCond
	}
	adds := map[string]*addVar{}
	addKey := func(h Header) string { return strings.ToLower(h.Name) + fmt.Sprint(h.Always, h.NgxOk) }
	for _, d := range g.dirs {
		for hi, h := range d.Headers {
			if h.Action == "unset" && !h.Always && unsetBeforeAlwaysSet(d.Headers[hi:]) {
				// «Header onsuccess unset X» + «Header always set X» (Nextcloud): unset only removes the duplicate from
				// Apache's second table, which nginx lacks.
				continue
			}
			if len(h.Codes) > 0 {
				g.statusHeader(d, hi)
				continue
			}
			ov := overridden(d, hi)
			if ov {
				// the value before a Header set of the same name in <If>: one variable, the <If> replaces it
				h.Action = "set"
			}
			part := d.Path != "/" || h.Files != "" || h.Env != "" || len(h.If) > 0 || ov
			if h.Action == "set" && partSet[setKey(h)] && !g.o.HeadersMore {
				part = true
			}
			if part && h.Action == "unset" && strings.EqualFold(h.Name, "Expires") && hi > 0 {
				// «Header set Cache-Control max-age=N» + «Header unset Expires» with the same conditions is ToApache's
				// translation of expires: in nginx without expires static files have no Expires header.
				// (collapseHeaders may have moved a later Header add Cache-Control of the same conditions in between)
				if slices.ContainsFunc(d.Headers[:hi], func(p Header) bool {
					return p.Action == "set" && strings.EqualFold(p.Name, "Cache-Control") && strings.HasPrefix(p.Value, "max-age=") &&
						p.Files == h.Files && p.Regex == h.Regex && p.Env == h.Env && fmt.Sprint(p.If) == fmt.Sprint(h.If)
				}) {
					continue
				}
			}
			if part && h.Action == "unset" && strings.EqualFold(h.Name, "Cache-Control") && slices.ContainsFunc(d.Headers[:hi], func(p Header) bool {
				return p.Action == "unset" && strings.EqualFold(p.Name, "Expires") && sameScope(p, h)
			}) {
				continue // the second half of «unset Expires» + «unset Cache-Control»: expires off, below
			}
			if part && h.Action == "unset" && strings.EqualFold(h.Name, "Cache-Control") && slices.ContainsFunc(d.Headers[hi+1:], func(p Header) bool {
				return p.Action == "set" && strings.EqualFold(p.Name, "Cache-Control") && sameScope(p, h)
			}) {
				continue // ToApache's removal of mod_expires' Cache-Control before a location's expiry: the set replaces it
			}
			if g.respCacheControl(d, hi) {
				continue
			}
			envc, ok := g.ifConds(d, h.Line, h.If)
			if !ok {
				continue
			}
			if h.Env != "" && g.envHdrDone(d, h) {
				continue
			}
			if h.Env != "" {
				c, ok := g.envCond(h.Env)
				if !ok {
					g.note(d.File, h.Line, "Header %s %s env=%s: the variable is not set via SetEnvIf — not converted", h.Action, h.Name, h.Env)
					continue
				}
				envc = append(envc, c)
			}
			if part && !g.o.HeadersMore {
				if v, ok := expiryPair(d, hi); ok {
					conds := envc
					if h.Files != "" {
						conds = append(conds, reCond("$uri", filesPattern(d.Path, h.Files, h.Regex), false, false))
					} else if d.Path != "/" {
						conds = append(conds, reCond("$uri", regionPattern(d.Path), false, false))
					}
					g.ccExp = append(g.ccExp, ccExpiry{c: conds, v: v, file: d.File, line: h.Line})
					continue
				}
			}
			if part && (g.o.HeadersMore || h.Action == "unset") {
				g.note(d.File, h.Line, "Header %s %s for part of the site is not converted: in nginx this is a separate location — move it manually", h.Action, h.Name)
				continue
			}
			if strings.Contains(h.Value, "$") {
				g.note(d.File, h.Line, "Header %s: a “$” sign cannot be written in an nginx string", h.Name)
				continue
			}
			h.Value = envFmtRe.ReplaceAllStringFunc(h.Value, func(m string) string {
				n := envFmtRe.FindStringSubmatch(m)[1]
				if g.rwEnv[n] && !g.envSets(n) {
					return "${" + envVarName(n) + "}" // set by a RewriteRule [E=…]
				}
				if strings.EqualFold(n, "HTTPS") || !g.envSets(n) {
					return m
				}
				if _, ok := g.envCond(n); !ok {
					return m
				}
				return "${hp_envv_" + envVar(n) + "}"
			})
			if v, ok, why := headerValue(h.Value); ok {
				h.Value = v
			} else {
				g.note(d.File, h.Line, "Header %s: %s", h.Name, why)
				continue
			}
			g.from(d.File, h.Line)
			always := ""
			if h.Always || g.o.HeadersMore {
				always = " always"
			}
			if part {
				// For part of the site, via a variable: nginx does not send add_header with an empty value.
				conds := envc
				if h.Files != "" {
					conds = append(conds, reCond("$uri", filesPattern(d.Path, h.Files, h.Regex), false, false))
				} else if d.Path != "/" {
					conds = append(conds, reCond("$uri", regionPattern(d.Path), false, false))
				}
				hv, hok := g.hdrVar[&d.Headers[hi]]
				if sv, ok := shared[setKey(h)]; ok && h.Action == "set" {
					g.gate("hg", conds, fmt.Sprintf("set $%s %s;", sv, q(h.Value)))
					if hok { // the same variable for the error page (errHeaders)
						delete(g.hdrVar, &d.Headers[hi])
						g.line("set $%s $%s;", hv, sv)
					}
					if strings.EqualFold(h.Name, "Cache-Control") && ccDropsExpires(h.Value) {
						g.ccOff = append(g.ccOff, conds)
					}
					continue
				}
				addable := h.Action == "add" && !hok && d.Path == "/" && h.Files == "" && h.Env == "" && len(h.If) > 0
				if a := adds[addKey(h)]; addable && a != nil && !slices.ContainsFunc(a.ifs, func(p []IfCond) bool { return !ifDisjoint(p, h.If) }) {
					a.ifs = append(a.ifs, h.If)
					g.gate("hg", conds, fmt.Sprintf("set $%s %s;", a.v, q(h.Value)))
					continue
				}
				v := hv
				if hok {
					delete(g.hdrVar, &d.Headers[hi])
				} else {
					v = g.nextVar("h")
				}
				if h.Action == "set" {
					shared[setKey(h)] = v
				}
				if addable {
					adds[addKey(h)] = &addVar{v, [][]IfCond{h.If}}
				}
				g.line(`set $%s "";`, v)
				g.gate("hg", conds, fmt.Sprintf("set $%s %s;", v, q(h.Value)))
				g.line("%s", g.okHeader(h.Name, "$"+v, always != "", h.NgxOk, d.File, h.Line))
				g.plainNote(d.File, h.Line)
				if h.Action == "set" && !ov {
					g.note(d.File, h.Line, "Header set %s for part of the site: nginx adds the header instead of replacing it — PHP responses with the same header will have two", h.Name)
					if strings.EqualFold(h.Name, "Cache-Control") && ccDropsExpires(h.Value) {
						g.ccOff = append(g.ccOff, conds)
					}
				}
				continue
			}
			switch h.Action {
			case "unset":
				if g.o.HeadersMore {
					g.line("more_clear_headers %s;", q(h.Name))
				} else {
					g.line("fastcgi_hide_header %s;", h.Name)
					g.note(d.File, h.Line, "Header unset %s: the header is removed from PHP responses; nginx does not set it on static files anyway", h.Name)
				}
			case "set":
				if g.o.HeadersMore {
					g.line("more_set_headers %s;", q(h.Name+": "+h.Value))
				} else {
					g.line("fastcgi_hide_header %s;", h.Name)
					g.line("%s", g.okHeader(h.Name, h.Value, always != "", h.NgxOk, d.File, h.Line))
					g.plainNote(d.File, h.Line)
					if strings.EqualFold(h.Name, "Cache-Control") && ccDropsExpires(h.Value) {
						g.ccOff = append(g.ccOff, nil)
					}
				}
			default: // append, add, merge: one more header line
				g.line("%s", g.okHeader(h.Name, h.Value, always != "", h.NgxOk, d.File, h.Line))
				g.plainNote(d.File, h.Line)
				if g.o.HeadersMore {
					g.note(d.File, h.Line, "Header %s %s: a server-level add_header does not reach a location that has its own add_header", h.Action, h.Name)
				}
			}
		}
		for _, e := range d.EnvIfs {
			used := false
			for _, set := range e.Sets {
				n := strings.TrimPrefix(set, "!")
				if i := strings.IndexByte(n, '='); i >= 0 {
					n = n[:i]
				}
				used = used || g.envDone["hp_env_"+strings.ToLower(regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(n, "_"))]
			}
			if !used {
				g.note(d.File, e.Line, "SetEnvIf %s: converted only for Header … env=; not converted here", strings.Join(append([]string{e.Attr, e.Regex}, e.Sets...), " "))
			}
		}
		if d.Path == "/" && len(d.Index) > 0 {
			g.note(d.File, d.IndexAt, "DirectoryIndex %s: directory index files are set by the target server — check them", strings.Join(d.Index, " "))
		}
	}
	g.varyDedup()
}

// varyDedup: a condition Vary of a fired rule (mod_rewrite) next to «Header append Vary» with the same name gives one
// «Vary: Accept-Encoding» in Apache (the core merges Vary and drops repeated names) and two lines in nginx. The rule's
// header takes its value from an http-level map over the other Vary values: empty when one of them already holds the
// name. A map is evaluated when the headers are sent, after every rewrite: lines in the server block would not run
// after «rewrite … last» of that very rule. Earlier rule variables enter later maps already deduplicated, so of two
// rules with the same name the last one stays.
func (g *gen) varyDedup() {
	var own []string
	for _, h := range g.onMatch {
		if !strings.EqualFold(h.name, "Vary") {
			continue
		}
		tok := g.varyTok[h.v]
		if tok == "" {
			continue
		}
		var src []string
		size := 0
		g.spend(len(g.varyVals))
		for _, val := range g.varyVals {
			g.spend(len(src) / 16)
			if val == "$"+h.v || slices.Contains(src, val) {
				continue
			}
			if pureVarRe.MatchString(val) {
				if r, ok := g.varyDD[val[1:]]; ok {
					val = "$" + r
				}
			}
			src = append(src, val)
			size += len(val) + 1
		}
		g.grow(size)
		if len(src) == 0 {
			continue
		}
		if g.varyDD == nil {
			g.varyDD = map[string]string{}
		}
		nv := h.v + "_v"
		g.varyDD[h.v] = nv
		ref := regexp.MustCompile(`\$` + h.v + `\b`)
		for i, b := range g.mapBlocks {
			g.spend(1 + len(b)/32)
			g.mapBlocks[i] = ref.ReplaceAllString(b, "$$"+nv)
		}
		own = append(own, fmt.Sprintf("# %s:%d: rule Vary without repeating the name %s (Apache sends one line)\nmap %s $%s {\n    %s \"\";\n    default $%s;\n}\n",
			h.file, h.line, tok, q(strings.Join(src, "|")), nv, q(`~*(?:^|[,|])[ \t]*`+regexp.QuoteMeta(tok)+`[ \t]*(?:[,|]|$)`), h.v))
	}
	g.mapBlocks = append(g.mapBlocks, own...)
}

// varyRefs points the Vary add_header lines of the rule variables at their deduplicated map variables (varyDedup).
func (g *gen) varyRefs(text string) string {
	for v, nv := range g.varyDD {
		text = regexp.MustCompile(`(add_header Vary )\$`+v+`\b`).ReplaceAllString(text, "${1}$$"+nv)
	}
	return text
}

var respMaxAgeRe = regexp.MustCompile(`^\^max-age=([0-9]+)\$$`)

// respCacheControl translates «Header merge Cache-Control … "expr=%{resp:Cache-Control} == 'max-age=N'"» (h5bp): at
// that point the response has only the mod_expires header, so the condition means "the lifetime is N seconds from
// access". In nginx that is $hp_exp == "Ns" — known only after all rewrite-phase sets, so the value comes from a map
// (evaluated when headers are sent). Apache drops the mod_expires header on error responses (the error page keeps
// only err_headers_out), so the map also checks the status. Root, no other conditions, only with expires translated.
func (g *gen) respCacheControl(d *Dir, hi int) bool {
	h := &d.Headers[hi]
	if len(h.If) != 1 || !strings.EqualFold(h.If[0].Var, "resp:Cache-Control") || h.If[0].Neg {
		return false
	}
	m := respMaxAgeRe.FindStringSubmatch(h.If[0].Re)
	if m == nil || d.Path != "/" || h.Files != "" || h.Env != "" || h.Action == "set" || h.Action == "unset" ||
		!strings.EqualFold(h.Name, "Cache-Control") || !g.expiresAny() || strings.Contains(h.Value, "$") {
		return false
	}
	for _, p := range d.Headers[:hi] {
		if strings.EqualFold(p.Name, "Cache-Control") {
			return false // an earlier Header already changed the value the condition looks at
		}
	}
	val, ok, _ := headerValue(h.Value)
	if !ok {
		return false
	}
	sec, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false
	}
	v, used := g.hdrVar[h]
	if used {
		delete(g.hdrVar, h) // the error page reads the same map variable
	} else {
		v = g.nextVar("h")
	}
	g.mapBlocks = append(g.mapBlocks, fmt.Sprintf("# %s:%d: Header %s Cache-Control when Cache-Control: max-age=%d comes from ExpiresByType / ExpiresDefault\nmap $status:$hp_exp $%s {\n    default \"\";\n    \"~^(?:2..|304):%s$\" %s;\n}\n",
		d.File, h.Line, h.Action, sec, v, expVal(sec, false), q(val)))
	g.from(d.File, h.Line)
	always := ""
	if h.Always || g.o.HeadersMore {
		always = " always"
	}
	g.line("add_header Cache-Control $%s%s;", v, always)
	g.plainNote(d.File, h.Line)
	g.note(d.File, h.Line, "condition %%{resp:Cache-Control} == 'max-age=%d': the cache lifetime from Expires is checked (a map block of the http level); nginx does not see a Cache-Control header that PHP sets itself here", sec)
	return true
}

// denyWider writes a denial ([F], [G]) one of whose conditions cannot be converted without that condition: the place stays
// closed for everyone it may concern. Not for a rule about the whole site: that would close the site itself.
func (g *gen) denyWider(d *Dir, r Rule, id int, guards []string, referenced bool, excl []ncond, file string) bool {
	if !r.F.F && !r.F.G || r.Negate || d.Path == "/" && anyPattern(r.Pattern) {
		return false
	}
	n := len(g.notes)
	var keep []Cond
	for i := 0; i < len(r.Conds); {
		j := i
		for j < len(r.Conds)-1 && r.Conds[j].Or {
			j++
		}
		x := r
		x.Conds = r.Conds[i : j+1]
		g.condRefused = false
		_, ok := g.conds(d, x, id, 0, file)
		if ok {
			keep = append(keep, x.Conds...)
		} else if !g.condRefused {
			g.notes = g.notes[:n]
			return false // the other conditions never hold
		}
		i = j + 1
	}
	g.notes = g.notes[:n]
	if len(keep) == len(r.Conds) {
		return false
	}
	g.note(file, r.Line, "the condition is not converted — the denial works without it, for all requests to these addresses")
	r.Conds = keep
	g.rule(d, r, id, guards, referenced, excl)
	return true
}

var addrExprRe = regexp.MustCompile(`^(?:-R|%\{REMOTE_ADDR\}\s+-(?:ipmatch|R))\s+['"]([^'"]+)['"]$`)

// exprCond handles RewriteCond expr "…": constants true / false and one %{VARIABLE} comparison with =~ !~ == != (as in <If>).
func (g *gen) exprCond(c Cond, file string) (ncond, int, bool) {
	e, neg := strings.TrimSpace(c.Pattern), c.Negate
	for strings.HasPrefix(e, "!") {
		e, neg = strings.TrimSpace(e[1:]), !neg
	}
	if m := addrExprRe.FindStringSubmatch(e); m != nil {
		if re, ok := ipPattern([]string{m[1]}); ok {
			return reCond("$remote_addr", re, neg, false), 0, true
		}
	}
	switch strings.ToLower(e) {
	case "true", "false":
		if (strings.ToLower(e) == "true") != neg {
			return ncond{}, 1, true
		}
		return ncond{}, -1, true
	}
	ic, err := parseIfExpr(e)
	if err != nil {
		g.note(file, c.Line, "RewriteCond expr: %v", err)
		return ncond{}, 0, false
	}
	v, dyn, why := apacheVar(ic.Var)
	if why != "" || !dyn {
		if why == "" {
			why = "variable %{" + ic.Var + "} is not converted"
		}
		g.note(file, c.Line, "RewriteCond expr: %s", why)
		return ncond{}, 0, false
	}
	ic.Neg = ic.Neg != neg
	if nc, ok := g.valueCond(ic, v); ok {
		return nc, 0, true
	}
	return reCond("$"+strings.Trim(v, "${}"), ic.Re, ic.Neg, ic.NC), 0, true
}

// valueCond is a condition on a variable nginx keeps in another form: %{HTTPS} is on or off in Apache, $https is empty
// without TLS; %{REMOTE_USER} is a checked name.
func (g *gen) valueCond(c IfCond, v string) (ncond, bool) {
	switch strings.ToUpper(c.Var) {
	case "HTTPS":
		mc := Cond{Pattern: c.Re, NoCase: c.NC}
		on, ok1 := matchConst(mc, "on")
		off, ok2 := matchConst(mc, "off")
		if none, ok := matchConst(mc, ""); !ok || !ok1 || !ok2 || on == off || none == off {
			return ncond{}, false
		}
		nc := ncond{pos: "$https = on", neg: "$https != on"}
		if on == c.Neg {
			nc.pos, nc.neg = nc.neg, nc.pos
		}
		return nc, true
	case "REMOTE_USER":
		if u := g.userVar(v); u != v {
			if u == "" {
				u, g.noUser = "${hp_nouser}", true
			}
			return reCond("$"+strings.Trim(u, "${}"), c.Re, c.Neg, c.NC), true
		}
	}
	return ncond{}, false
}

// matchInit empties the header variables of the fired rules before any rule: an earlier rule's «rewrite … last» skips
// the later «set» lines, and a header (or a varyDedup map) reading such a variable would log «using uninitialized
// variable» on every request.
func (g *gen) matchInit() string {
	var b strings.Builder
	for _, h := range g.onMatch {
		fmt.Fprintf(&b, "set $%s \"\";\n", h.v)
	}
	return b.String()
}

// matchSet returns a header variable set by a fired rule (flag $v): empty until the rule fires.
func (g *gen) matchSet(v string, h matchHdr, val string) {
	h.v = g.nextVar("mh")
	g.line(`set $%s "";`, h.v)
	g.line("if ($%s = 1) { set $%s %s; }", v, h.v, q(val))
	g.onMatch = append(g.onMatch, h)
}

// cookieFlag builds Set-Cookie from [CO=NAME:VALUE:domain[:lifetime[:path[:secure[:httponly[:samesite]]]]]], like
// mod_rewrite: separator «:» or «;» (if the value starts with «;»), empty fields are skipped (apr_strtok), lifetime in
// minutes goes via Max-Age instead of an expires date.
func cookieFlag(v string) (string, bool) {
	sep := ":"
	if strings.HasPrefix(v, ";") {
		sep, v = ";", v[1:]
	}
	var p []string
	for _, x := range strings.Split(v, sep) {
		if x != "" {
			p = append(p, x)
		}
	}
	if len(p) < 3 {
		return "", false
	}
	get := func(i int) string {
		if i < len(p) {
			return p[i]
		}
		return ""
	}
	path := get(4)
	if path == "" {
		path = "/"
	}
	s := p[0] + "=" + p[1] + "; path=" + path + "; domain=" + p[2]
	if n, err := strconv.Atoi(get(3)); err == nil && n != 0 {
		s += fmt.Sprintf("; Max-Age=%d", n*60)
	}
	on := func(x, word string) bool {
		return strings.EqualFold(x, "true") || x == "1" || strings.EqualFold(x, word)
	}
	if on(get(5), "secure") {
		s += "; secure"
	}
	if on(get(6), "httponly") {
		s += "; HttpOnly"
	}
	if ss := get(7); ss != "" && ss != "0" && !strings.EqualFold(ss, "false") {
		s += "; SameSite=" + ss
	}
	return s, true
}

var varyVarRe = regexp.MustCompile(`(?i)%\{(HTTP:[^}]+|HTTP_ACCEPT|HTTP_COOKIE|HTTP_FORWARDED|HTTP_PROXY_CONNECTION|HTTP_REFERER|HTTP_USER_AGENT)\}`)

// varyHeaders returns request headers from rule conditions that Apache adds to Vary (except Host and conditions with [NV]).
func varyHeaders(conds []Cond) []string {
	names := map[string]string{"HTTP_ACCEPT": "Accept", "HTTP_COOKIE": "Cookie", "HTTP_FORWARDED": "Forwarded",
		"HTTP_PROXY_CONNECTION": "Proxy-Connection", "HTTP_REFERER": "Referer", "HTTP_USER_AGENT": "User-Agent"}
	var out []string
	for _, c := range conds {
		if c.NoVary {
			continue
		}
		for _, m := range varyVarRe.FindAllStringSubmatch(c.Test, -1) {
			n := names[strings.ToUpper(m[1])]
			if n == "" {
				n = m[1][5:]
			}
			if !strings.EqualFold(n, "Host") && !slices.ContainsFunc(out, func(x string) bool { return strings.EqualFold(x, n) }) {
				out = append(out, n)
			}
		}
	}
	return out
}

// hasRef reports whether the string has $N or %N.
func hasRef(s string) bool {
	dl, pc := map[int]bool{}, map[int]bool{}
	refs(s, dl, pc)
	return len(dl)+len(pc) > 0
}

// note403: Apache 2.4.57+ answers 403 if the substituted target has a space or control character, 2.4.60+ if a «?»
// came from $N/%N into the target path (without B or UnsafeAllow3F). nginx does not: a «?» from a group stays in the path.
// The note covers only $N: pattern groups come from the decoded path; %N usually comes from REQUEST_URI or HTTP_HOST,
// which have no «?» or space (Laravel's «^ %1» rule gets no note).
const note403 = "$N in the target path: if it turns out to hold “?” (from %%3F in the address), Apache 2.4.60+ answers 403, and 2.4.57+ does the same for a space or a control character; nginx serves the page"

// docRootTargets handles an internal «%{DOCUMENT_ROOT}/path» target: Apache strips the site root and rewrites to «/path».
func docRootTargets(rules []Rule) []Rule {
	var out []Rule
	for i, r := range rules {
		if r.F.R != 0 {
			continue
		}
		for _, p := range []string{"%{DOCUMENT_ROOT}/", "%{CONTEXT_DOCUMENT_ROOT}/"} {
			if len(r.Subst) > len(p) && strings.EqualFold(r.Subst[:len(p)], p) {
				if out == nil {
					out = append([]Rule(nil), rules...)
				}
				out[i].Subst = "/" + r.Subst[len(p):]
			}
		}
	}
	if out == nil {
		return rules
	}
	return out
}

// noteQuery: $N in the target query string without B flags; Apache substitutes the decoded value as is.
const noteQuery = "$N in the target query string (here and in the other rules of the file): Apache inserts it as is — a space or control character from the address gives 403 (2.4.56+), “&” splits the value into parameters; nginx escapes them (%%20, %%26)"

// refInPath reports whether $N is in the target path (before the first «?») and no flags lift Apache's check.
func refInPath(subst string, flags []string) bool {
	if subst == "-" || escFlag(flags) || hasFlag(flags, "unsafeallow3f") || hasFlag(flags, "unsafeallowspace") {
		return false
	}
	path, _ := splitSubst(subst)
	return hasDollarRef(path)
}

// escFlag reports whether there is a $N escaping flag (B, BNP, BCTLS, BNE).
func escFlag(flags []string) bool {
	return hasFlag(flags, "b") || hasFlag(flags, "bnp") || hasFlag(flags, "bctls") || hasFlag(flags, "bne")
}

// hasFlag reports whether there is a flag with this name (case-insensitive, ignoring the value after «=»).
func hasFlag(flags []string, name string) bool {
	for _, f := range flags {
		if k, _, _ := strings.Cut(strings.ToLower(f), "="); k == name {
			return true
		}
	}
	return false
}

// splitSubst splits the target into path and query string at the first unescaped «?».
func splitSubst(subst string) (string, string) {
	for i := 0; i < len(subst); i++ {
		if subst[i] == '\\' {
			i++
		} else if subst[i] == '?' {
			return subst[:i], subst[i+1:]
		}
	}
	return subst, ""
}

// hasDollarRef reports whether the string has $N.
func hasDollarRef(s string) bool {
	dl := map[int]bool{}
	refs(s, dl, nil)
	return len(dl) > 0
}

// authEnt is one step of the password protection computation: when all conditions hold (none — always), set.
type authEnt struct {
	conds []ncond
	set   string
}

// ifHeadRe — the head of a one-line if before its rewrite.
var ifHeadRe = regexp.MustCompile(`^(\s*)if \((.*)\) \{ [^{}]*$`)

var lastRwRe = regexp.MustCompile(`(?m)^(.*?)(rewrite ("(?:[^"\\]|\\.)*"|\S+) "(/[^"$?]*)(?:\?[^"]*)?" last;)`)

// authAtTarget — Apache checks the password after an internal rewrite once more, for the new URL (the .htaccess
// sections are merged for it), while nginx with auth_basic $hp_auth computed at the start of the server rewrite phase
// keeps the decision for the original URL. For a fixed target the decision is known in advance: if the target is
// protected, «rewrite … last» first sets its protection (an unprotected target keeps the original URL's one: Apache
// asked for the password there already).
func (g *gen) authAtTarget(text string) string {
	if len(g.authTab) == 0 {
		return text
	}
	return lastRwRe.ReplaceAllStringFunc(text, func(l string) string {
		m := lastRwRe.FindStringSubmatch(l)
		g.spend(10 * len(g.authTab))
		set, ok := authFor(g.authTab, m[4])
		if !ok || set == "set $hp_auth off;" {
			return l
		}
		g.grow(len(set) + 200)
		if m[3] == `"^"` || m[3] == `"^/"` || m[3] == "^" {
			return m[1] + set + " " + m[2]
		}
		// only when the rewrite fires: the protection of its target must not replace the one of any other address
		if m[1] == "" {
			return "if ($uri ~ " + m[3] + ") { " + set + " }\n" + l
		}
		c := ifHeadRe.FindStringSubmatch(m[1])
		if c == nil {
			return l
		}
		return c[1] + "set $hp_at 0;\n" + c[1] + "if (" + c[2] + ") { set $hp_at 1; }\n" + c[1] + "if ($uri !~ " + m[3] + ") { set $hp_at 0; }\n" +
			c[1] + "if ($hp_at = 1) { " + set + " }\n" + l
	})
}

// authed reports that a fixed target is behind a password.
func (g *gen) authed(tgt string) bool {
	p, _, _ := strings.Cut(tgt, "?")
	if len(g.authTab) == 0 || strings.Contains(p, "$") {
		return false
	}
	set, ok := authFor(g.authTab, p)
	return ok && set != "set $hp_auth off;"
}

// authFor replays the protection steps for a fixed $uri; ok is false when a condition is not a plain $uri regex.
func authFor(tab []authEnt, uri string) (string, bool) {
	set := "set $hp_auth off;"
	for _, e := range tab {
		all := true
		for _, c := range e.conds {
			r, ok := uriCondStatic(c, uri)
			if !ok {
				return "", false
			}
			if !r {
				all = false
				break
			}
		}
		if all {
			set = e.set
		}
	}
	return set, true
}

var uriCondRe = regexp.MustCompile(`^\$uri (!?)~(\*?) "((?:[^"\\]|\\.)*)"$`)

// uriCondStatic evaluates a «$uri ~ "re"» condition for a fixed URI (Go regexp: PCRE-only syntax is not static).
func uriCondStatic(c ncond, uri string) (match, ok bool) {
	if len(c.setup) > 0 || len(c.saves) > 0 {
		return false, false
	}
	m := uriCondRe.FindStringSubmatch(c.pos)
	if m == nil {
		return false, false
	}
	re := strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(m[3])
	if m[2] == "*" {
		re = "(?i)" + re
	}
	x, err := rxCompile(re)
	if err != nil {
		return false, false
	}
	return x.MatchString(uri) != (m[1] == "!"), true
}

// notModifiedHdrs are the headers Apache keeps on a 304 response (ap_http_header_filter); the rest it drops.
var notModifiedHdrs = map[string]bool{"cache-control": true, "content-location": true, "date": true, "etag": true,
	"expires": true, "server": true, "vary": true, "warning": true, "www-authenticate": true, "proxy-authenticate": true,
	"set-cookie": true, "set-cookie2": true}

// okHeader returns add_header for a Header with the given value (a literal or a variable). always stays as is; Apache's
// plain Header (onsuccess) differs from nginx's add_header without always both ways: it reaches every response of the
// application (PHP's 404 and 500 too) but not a redirect or an error Apache produces itself (mod_dir's slash, a
// missing file), and on 304 only a few headers survive. So the value comes from a map on the upstream status and the
// status, sent with always.
func (g *gen) okHeader(name, val string, always, ngx bool, file string, line int) string {
	if strings.EqualFold(name, "Vary") {
		g.varyVals = append(g.varyVals, val)
	}
	qv := q(val)
	if pureVarRe.MatchString(val) {
		qv = val
	}
	if always || g.o.HeadersMore {
		return fmt.Sprintf("add_header %s %s always;", name, qv)
	}
	if ngx {
		return fmt.Sprintf("add_header %s %s;", name, qv)
	}
	if g.okVars == nil {
		g.okVars = map[string]string{}
	}
	k := strings.ToLower(name) + "\x00" + val
	v, ok := g.okVars[k]
	if !ok {
		v = fmt.Sprintf("hp_ho%d", len(g.okVars)+1) // own counter: the numbering of other variables stays
		g.okVars[k] = v
		var b strings.Builder
		fmt.Fprintf(&b, "# %s:%d: Header %s as in Apache: PHP responses with any code, the server's own responses only 2xx", file, line, name)
		if notModifiedHdrs[strings.ToLower(name)] {
			b.WriteString(" and 304")
		}
		fmt.Fprintf(&b, "\nmap $upstream_status:$status $%s {\n", v)
		ok := "2.."
		if notModifiedHdrs[strings.ToLower(name)] {
			ok = "2..|304"
		} else {
			b.WriteString("    \"~:304$\" \"\";\n")
		}
		fmt.Fprintf(&b, "    \"~^:(?:%s)$\" %s;\n    \"~^:\" \"\";\n    default %s;\n}\n", ok, qv, qv)
		g.mapBlocks = append(g.mapBlocks, b.String())
	}
	return fmt.Sprintf("add_header %s $%s always;", name, v)
}

var pureVarRe = regexp.MustCompile(`^\$[A-Za-z0-9_]+$`)

var ccFreshRe = regexp.MustCompile(`(?i)(?:^|[\s,])(?:max-age|s-maxage|no-store|no-cache)\b`)

// ccDropsExpires reports whether a Cache-Control value that Header set puts over mod_expires' header makes its Expires
// meaningless (max-age, s-maxage, no-store, no-cache). Apache keeps that Expires, but nginx's expires always adds its own
// Cache-Control: max-age, so the translation turns the expiry off there. With any other value (public, private,
// immutable) Expires sets the lifetime, and nginx keeps expires: its max-age=N goes next to the value and means the same.
func ccDropsExpires(v string) bool {
	return ccFreshRe.MatchString(v)
}

// ccExpiry is an expiry that Header pairs set for part of the site: v is "Ns" or off.
type ccExpiry struct {
	c    []ncond
	v    string
	file string
	line int
}

var maxAgeOnlyRe = regexp.MustCompile(`^max-age=([0-9]+)$`)

// sameScope reports whether two headers apply to the same responses (section, environment, condition).
func sameScope(a, b Header) bool {
	return a.Files == b.Files && a.Regex == b.Regex && a.Env == b.Env && fmt.Sprint(a.If) == fmt.Sprint(b.If)
}

// expiryPair recognizes ToApache's translation of a location's expires: «Header always set Cache-Control max-age=N»
// (limited to nginx's codes) with «Header unset Expires» of the same scope after it, and «Header unset Expires» with
// «Header unset Cache-Control» (expires off). Apache cannot set a computed Expires, so the pair drops it; nginx's
// expires sends both headers, as the source nginx did. It returns the $hp_exp value.
func expiryPair(d *Dir, hi int) (string, bool) {
	h := d.Headers[hi]
	later := func(name, action string) bool {
		return slices.ContainsFunc(d.Headers[hi+1:], func(p Header) bool {
			return p.Action == action && strings.EqualFold(p.Name, name) && sameScope(p, h)
		})
	}
	switch {
	case h.Action == "set" && strings.EqualFold(h.Name, "Cache-Control") && (h.OkOnly || !h.Always) && len(h.Codes) == 0 && later("Expires", "unset"):
		if m := maxAgeOnlyRe.FindStringSubmatch(h.Value); m != nil {
			return `"` + m[1] + `s"`, true
		}
	case h.Action == "unset" && strings.EqualFold(h.Name, "Expires") && later("Cache-Control", "unset") &&
		// after «set Cache-Control max-age=N» this pair is ToApache's location expiry: the set above gave it
		!slices.ContainsFunc(d.Headers[:hi], func(p Header) bool {
			return p.Action == "set" && strings.EqualFold(p.Name, "Cache-Control") && sameScope(p, h)
		}):
		return "off", true
	}
	return "", false
}

var (
	setVarRe  = regexp.MustCompile(`(?m)^[^#\n]*\bset \$(\w+)`)
	readVarRe = regexp.MustCompile(`\$(\w+)`)
)

var retAnyRe = regexp.MustCompile(`(?m)^[^#\n]*\breturn\s`)

var rwAnyRe = regexp.MustCompile(`(?m)^[^#\n]*\b(?:rewrite\s|break;|try_files\s)`)

// rwAny tells whether a line changes $uri or stops the rewrite directives. A named location (error_page …
// @hp_errorNNN) does not count: it runs only after an internal redirect, where the server-level directives are not
// run again.
func rwAny(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(l, "location @") && rwAnyRe.MatchString(l) {
			return true
		}
	}
	return false
}

// dropRepeats removes from body the variable lines that early (earlySets' copy before the rules) already has, except
// the expiry ($hp_ex…): «set $hp_exp $hp_exr» comes in between, so its reset below is needed. A line that reads a
// variable the rules in head assign ($hp_e_HP_LOC and the like) stays: the copy before the rules saw the old value.
func dropRepeats(body, early, head string) string {
	assigned := map[string]bool{}
	for _, m := range setVarRe.FindAllStringSubmatch(head, -1) {
		assigned[m[1]] = true
	}
	// a variable with any such line keeps all its lines: its reset to "" belongs to the conditional values below
	keep := map[string]bool{}
	for _, l := range strings.Split(early, "\n") {
		if t := setVarRe.FindStringSubmatch(l); t != nil &&
			slices.ContainsFunc(readVarRe.FindAllStringSubmatch(l, -1), func(m []string) bool { return assigned[m[1]] }) {
			keep[t[1]] = true
		}
	}
	cnt := map[string]int{}
	for _, l := range strings.Split(early, "\n") {
		if strings.HasPrefix(l, "#") || l == "" || strings.Contains(l, "$hp_ex") {
			continue
		}
		if t := setVarRe.FindStringSubmatch(l); t == nil || keep[t[1]] {
			continue
		}
		cnt[l]++
	}
	var b strings.Builder
	for _, l := range strings.SplitAfter(body, "\n") {
		if k := strings.TrimSuffix(l, "\n"); cnt[k] > 0 {
			cnt[k]--
			continue
		}
		b.WriteString(l)
	}
	return b.String()
}

var setLineRe = regexp.MustCompile(`^(?:if \([^\n]*\) \{ )?set \$\w+ [^\n]*;(?: \})?$`)

// dropAdjacentDup removes a variable line repeated right after itself (only comments in between): the same assignment
// twice in a row changes nothing.
func dropAdjacentDup(text string) string {
	var b strings.Builder
	last := ""
	for _, l := range strings.SplitAfter(text, "\n") {
		k := strings.TrimSuffix(l, "\n")
		if strings.HasPrefix(k, "#") {
			b.WriteString(l)
			continue
		}
		if k != "" && k == last && setLineRe.MatchString(k) {
			continue
		}
		last = k
		b.WriteString(l)
	}
	return b.String()
}
