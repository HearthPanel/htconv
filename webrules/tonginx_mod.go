// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Translation of Apache module directives that have an nginx counterpart: mod_expires → expires, AddDefaultCharset →
// charset, FileETag None → etag off, Options +Indexes → autoindex, <Limit> / <LimitExcept> → a $request_method check.

// limits writes <Limit> / <LimitExcept> denying everyone: it is Apache authz, so it is output with the access denials.
func (g *gen) limits() {
	for _, d := range g.dirs {
		for _, l := range d.Limits {
			var conds []ncond
			if d.Path != "/" {
				conds = append(conds, reCond("$uri", regionPattern(d.Path), false, false))
			}
			conds = append(conds, reCond("$request_method", "^(?:"+strings.Join(l.Methods, "|")+")$", l.Except, false))
			g.from(d.File, l.Line)
			g.gate("lm", conds, "return 403;")
		}
	}
}

// extras writes server-level directives after the headers.
func (g *gen) extras() {
	g.expires()
	for _, d := range g.dirs {
		root := d.Path == "/"
		if !root {
			if d.Charset != "" {
				g.note(d.File, d.CharsetAt, "AddDefaultCharset in subdirectory %s: nginx sets charset per location; move it manually", d.Path)
			}
			for _, m := range d.Charsets {
				g.note(d.File, m.Line, "AddCharset in subdirectory %s: nginx sets charset per location; move it manually", d.Path)
			}
			for _, m := range d.Types {
				g.note(d.File, m.Line, "AddType in subdirectory %s: nginx sets types per location; move it manually", d.Path)
			}
			for _, m := range d.Encodings {
				g.note(d.File, m.Line, "AddEncoding in subdirectory %s: move it manually (add_header Content-Encoding in a location)", d.Path)
			}
			for _, m := range d.Deflate {
				dir := "AddOutputFilterByType"
				if slices.Contains(m.Exts, "*") {
					dir = "SetOutputFilter"
				}
				g.note(d.File, m.Line, "%s DEFLATE in subdirectory %s: nginx sets gzip per location; move it manually", dir, d.Path)
			}
		} else {
			g.mimeTypes(d)
			g.charset(d)
			g.deflate(d)
			g.encodings(d)
		}
		if d.ETagOff > 0 {
			if root {
				g.from(d.File, d.ETagOff)
				g.line("etag off;")
			} else {
				g.note(d.File, d.ETagOff, "FileETag None in subdirectory %s: nginx sets etag per location; move it manually", d.Path)
			}
		}
		if d.Indexes > 0 {
			if root {
				g.from(d.File, d.Indexes)
				g.line("autoindex on;")
			} else {
				g.note(d.File, d.Indexes, "Options +Indexes in subdirectory %s: nginx enables listings per location; move it manually", d.Path)
			}
		}
	}
}

// expiresActive reports whether ExpiresActive On applies to the directory (inherited from the nearest; Off by default).
func (g *gen) expiresActive(d *Dir) bool {
	for x := d; x != nil; x = g.parent(x, func(*Dir) bool { return true }) {
		if x.ExpiresOn != 0 {
			return x.ExpiresOn > 0
		}
	}
	return false
}

// expCfg is the effective mod_expires setup of a directory: Apache merges .htaccess from the root down, taking the
// nearest ExpiresActive and ExpiresDefault, while ExpiresByType entries add up (a subdirectory's override the parent's).
type expCfg struct {
	active bool
	def    *dirExp
	types  []dirExp
}

// dirExp is an expiry directive and the directory whose .htaccess contains it.
type dirExp struct {
	d *Dir
	Expire
}

func (g *gen) expCfg(d *Dir) expCfg {
	if c, ok := g.expCfgs[d]; ok {
		return c
	}
	var c expCfg
	if p := g.parent(d, func(*Dir) bool { return true }); p != nil {
		c = g.expCfg(p)
	}
	if d.ExpiresOn != 0 {
		c.active = d.ExpiresOn > 0
	}
	last := map[string]int{}
	for i, e := range d.Expires {
		if e.Type == "" {
			c.def = &dirExp{d, e}
		} else {
			last[e.Type] = i
		}
	}
	if len(last) > 0 {
		g.spend(len(c.types) + len(d.Expires))
		types := make([]dirExp, 0, len(c.types)+len(last))
		for _, t := range c.types {
			if _, own := last[t.Type]; !own {
				types = append(types, t)
			}
		}
		for i, e := range d.Expires {
			if e.Type != "" && last[e.Type] == i {
				types = append(types, dirExp{d, e})
			}
		}
		c.types = types
	}
	if g.expCfgs == nil {
		g.expCfgs = map[*Dir]expCfg{}
	}
	g.expCfgs[d] = c
	return c
}

// filesExp returns <Files> sections with ExpiresDefault from directory d and its parents (they apply to subdirectories).
func (g *gen) filesExp(d *Dir) []struct {
	d *Dir
	f FilesOff
} {
	var out []struct {
		d *Dir
		f FilesOff
	}
	for _, x := range g.dirs {
		if strings.HasPrefix(d.Path, x.Path) {
			for _, f := range x.ExpiresOff {
				if f.Default {
					out = append(out, struct {
						d *Dir
						f FilesOff
					}{x, f})
				}
			}
		}
	}
	return out
}

// modifiedRe is a generated line that sets a «modified» lifetime (and not a regular expression of the site with such text).
var modifiedRe = regexp.MustCompile(`(set \$hp_ex[pr] )"modified ([0-9]+s)";`)

func expVal(sec int64, mod bool) string {
	v := fmt.Sprintf("%ds", sec)
	if mod {
		v = "modified " + v
	}
	return v
}

// expires writes mod_expires via the $hp_exp variable and "expires $hp_exp". For each directory with its own directives
// its full effective setup is written (default lifetime, ExpiresDefault of <Files> sections, then types, since a type
// beats the default lifetime); directories go from general to specific, so a subdirectory overrides its parent.
// ExpiresActive Off of <Files> sections comes last: Apache merges <Files> after all directories. nginx infers the file
// type from the extension.
func (g *gen) expires() {
	var rel []*Dir
	for _, d := range g.dirs {
		if d.ExpiresOn != 0 || len(d.Expires) > 0 || len(d.ExpiresOff) > 0 || len(d.IfExps) > 0 {
			rel = append(rel, d)
		}
	}
	if len(rel) == 0 {
		if len(g.ccExp) > 0 {
			g.line("set $hp_exp off;")
			g.ccGates()
			g.line("expires $hp_exp;")
		}
		return
	}
	// A lifetime not enabled by ExpiresActive On anywhere (neither in the directory nor in subdirectories) has no effect.
	activeUnder := func(x *Dir) bool {
		for _, d := range rel {
			if strings.HasPrefix(d.Path, x.Path) && (g.expCfg(d).active || slices.ContainsFunc(d.IfExps, func(e IfExp) bool { return e.On > 0 })) {
				return true
			}
		}
		return false
	}
	noted := map[string]bool{}
	once := func(d *Dir, line int, format string, a ...any) {
		k := fmt.Sprintf("%s:%d", d.File, line)
		if !noted[k] {
			noted[k] = true
			g.note(d.File, line, format, a...)
		}
	}
	for _, d := range rel {
		if !activeUnder(d) {
			for _, e := range d.Expires {
				once(d, e.Line, "cache expiry without ExpiresActive On has no effect — not converted")
			}
			for _, f := range d.ExpiresOff {
				if f.Default {
					once(d, f.Line, "cache expiry without ExpiresActive On has no effect — not converted")
				}
			}
		}
	}
	sub := &gen{o: g.o, dirs: g.dirs, m: g.m}
	// Lifetime for redirects ($hp_exr): Apache mod_expires sets it on 3xx responses too (the error page filter only
	// skips 4xx/5xx), and such a response has type text/html. nginx "expires" applies to 301–308 as well, but
	// "return" and "rewrite … redirect" stop the set below, so the value is computed before the rewrite rules.
	rd := &gen{o: g.o, dirs: g.dirs}
	rdUsed := false
	for _, d := range rel {
		var region []ncond
		if d.Path != "/" {
			region = append(region, reCond("$uri", regionPattern(d.Path), false, false))
		}
		c := g.expCfg(d)
		if !c.active {
			if d.Path != "/" && activeUnder(g.root(d)) {
				sub.from(d.File, d.ExpiresAt)
				sub.gate("ex", region, "set $hp_exp off;")
				rd.gate("exr", region, "set $hp_exr off;")
			}
			continue
		}
		at := d.ExpiresAt
		if at == 0 && len(d.Expires) > 0 {
			at = d.Expires[0].Line
		}
		if at == 0 && len(d.ExpiresOff) > 0 {
			at = d.ExpiresOff[0].Line
		}
		sub.from(d.File, at)
		if c.def != nil {
			dd := c.def.d
			once(dd, c.def.Line, "ExpiresDefault: nginx also sets the expiry on PHP responses, even if the application set its own Expires — check your pages")
			v := q(expVal(c.def.Seconds, c.def.Modified))
			sub.gate("ex", region, "set $hp_exp "+v+";")
			rd.gate("exr", region, "set $hp_exr "+v+";")
			rdUsed = true
		} else if d.Path != "/" {
			sub.gate("ex", region, "set $hp_exp off;")
			rd.gate("exr", region, "set $hp_exr off;")
		}
		for _, x := range g.filesExp(d) {
			sub.from(x.d.File, x.f.Line)
			conds := region
			if x.d == d {
				conds = nil // the section pattern is already limited to the directory
			}
			conds = append(append([]ncond(nil), conds...), reCond("$uri", filesPattern(x.d.Path, x.f.Files, x.f.Regex), false, false))
			v := q(expVal(x.f.Seconds, x.f.Modified))
			sub.gate("ex", conds, "set $hp_exp "+v+";")
			rd.gate("exr", conds, "set $hp_exr "+v+";")
			rdUsed = true
		}
		g.spend(4 * len(c.types))
		for _, e := range c.types {
			dd := e.d
			ext, ok := g.typeExt(e.Type)
			if !ok {
				once(dd, e.Line, "ExpiresByType %s: file extensions for this type are unknown — not converted", e.Type)
				continue
			}
			v := q(expVal(e.Seconds, e.Modified))
			if e.Type == "text/html" {
				// In Apache a PHP page is a text/html response: otherwise nginx would give it ExpiresDefault (h5bp: a year).
				ext += "|php"
				once(dd, e.Line, "ExpiresByType text/html: nginx sets the expiry for .html/.htm and .php files requested directly, but not for pages behind the front controller (rewrite to index.php)")
				rd.gate("exr", region, "set $hp_exr "+v+";")
				rdUsed = true
			}
			sub.from(dd.File, e.Line)
			sub.gate("ex", append(append([]ncond(nil), region...), reCond("$uri", `\.(?:`+ext+`)$`, false, true)), "set $hp_exp "+v+";")
		}
	}
	// Apache merges <Files> after all directories: their ExpiresActive Off comes last, for subdirectories too.
	for _, d := range g.dirs {
		for _, f := range d.ExpiresOff {
			if f.Default {
				continue
			}
			sub.from(d.File, f.Line)
			sub.gate("ex", []ncond{reCond("$uri", filesPattern(d.Path, f.Files, f.Regex), false, false)}, "set $hp_exp off;")
			rd.gate("exr", []ncond{reCond("$uri", filesPattern(d.Path, f.Files, f.Regex), false, false)}, "set $hp_exr off;")
		}
	}
	// <If> sections merge after <Files> sections, in order: ExpiresActive / ExpiresDefault of the block replace the
	// directory's, while its ExpiresByType still beats the default lifetime (and an ExpiresActive On of the block turns
	// them on too), so the types are written again under the block's condition.
	for _, d := range g.dirs {
		for _, e := range d.IfExps {
			conds, ok := g.ifConds(d, e.Line, e.If)
			if !ok {
				continue
			}
			if d.Path != "/" {
				conds = append(conds, reCond("$uri", regionPattern(d.Path), false, false))
			}
			c := g.expCfg(d)
			// no ExpiresDefault in a block of an already active directory (ToApache's type lifetime within a
			// subdirectory): Apache merges the <If> sections in order, the block adds only its types and keeps the
			// default lifetime an earlier block may have set
			onlyTypes := e.Def == nil && c.active && e.On >= 0 && len(e.Types) > 0
			if e.On != 0 {
				c.active = e.On > 0
			}
			if e.Def != nil {
				c.def = &dirExp{d, *e.Def}
			}
			g.spend((1 + len(e.Types)) * len(c.types))
			for _, t := range e.Types {
				c.types = slices.DeleteFunc(slices.Clone(c.types), func(x dirExp) bool { return x.Type == t.Type })
				c.types = append(c.types, dirExp{d, t})
			}
			sub.from(d.File, e.Line)
			if onlyTypes {
				c.def, c.types = nil, nil
				for _, t := range e.Types {
					c.types = append(c.types, dirExp{d, t})
				}
			}
			if !c.active {
				sub.gate("ex", conds, "set $hp_exp off;")
				rd.gate("exr", conds, "set $hp_exr off;")
				continue
			}
			switch {
			case c.def != nil:
				v := q(expVal(c.def.Seconds, c.def.Modified))
				sub.gate("ex", conds, "set $hp_exp "+v+";")
				rd.gate("exr", conds, "set $hp_exr "+v+";")
				rdUsed = true
			case !onlyTypes && (e.On != 0 || e.Def != nil):
				sub.gate("ex", conds, "set $hp_exp off;")
				rd.gate("exr", conds, "set $hp_exr off;")
			}
			for _, t := range c.types {
				ext, ok := g.typeExt(t.Type)
				if !ok {
					continue
				}
				v := q(expVal(t.Seconds, t.Modified))
				if t.Type == "text/html" {
					ext += "|php"
					rd.gate("exr", conds, "set $hp_exr "+v+";")
				}
				sub.gate("ex", append(append([]ncond(nil), conds...), reCond("$uri", `\.(?:`+ext+`)$`, false, true)), "set $hp_exp "+v+";")
			}
		}
	}
	// nginx reads «modified» only as a separate word of the directive (expires modified $v), not from the variable's
	// value: «modified 60s» in $hp_exp gave no header at all. One directive cannot mix both bases, so with lifetimes
	// from both «modification» goes from the access time (a note). A redirect has no file: Apache sets no header for a
	// «modification» lifetime there, while nginx would count from the access time — off.
	body, exr := sub.b.String(), rd.b.String()
	exr = modifiedRe.ReplaceAllString(exr, "${1}off;")
	directive := "expires $hp_exp;"
	if modifiedRe.MatchString(body) {
		body = modifiedRe.ReplaceAllString(body, `${1}"${2}";`)
		if regexp.MustCompile(`set \$hp_exp "[0-9]+s"`).MatchString(sub.b.String()) {
			mixed := map[string]bool{}
			for _, d := range rel {
				for _, e := range d.Expires {
					if k := fmt.Sprintf("%s:%d", d.File, e.Line); e.Modified && !mixed[k] {
						mixed[k] = true
						g.note(d.File, e.Line, "an expiry from the file's modification time together with expiries from the request time: nginx has one base for the whole server (expires modified) — this expiry is converted from the request time")
					}
				}
			}
			for _, d := range rel {
				for _, e := range d.IfExps {
					if e.Def == nil || !e.Def.Modified {
						continue
					}
					if k := fmt.Sprintf("%s:%d", d.File, e.Def.Line); !mixed[k] {
						mixed[k] = true
						g.note(d.File, e.Def.Line, "an expiry from the file's modification time together with expiries from the request time: nginx has one base for the whole server (expires modified) — this expiry is converted from the request time")
					}
				}
				for _, f := range d.ExpiresOff {
					if k := fmt.Sprintf("%s:%d", d.File, f.Line); f.Default && f.Modified && !mixed[k] {
						mixed[k] = true
						g.note(d.File, f.Line, "an expiry from the file's modification time together with expiries from the request time: nginx has one base for the whole server (expires modified) — this expiry is converted from the request time")
					}
				}
			}
		} else {
			directive = "expires modified $hp_exp;"
		}
	}
	if rdUsed {
		g.exr = "# cache expiry for redirects (Apache uses the text/html type), before the rewrite rules\n" +
			"set $hp_exr off;\n" + exr + "set $hp_exp $hp_exr;\n"
	}
	g.m = sub.m
	if sub.b.Len() == 0 && len(g.ccExp) == 0 {
		return
	}
	g.line("set $hp_exp off;")
	g.b.WriteString(body)
	g.ccGates()
	g.line("%s", directive)
}

// ccGates writes the expiry changes from Header: Header set Cache-Control that replaces mod_expires' header (off), and
// the pairs «Header set Cache-Control max-age=N» + «Header unset Expires» (ToApache's translation of a location's
// expires: N seconds) and «Header unset Expires» + «Header unset Cache-Control» (expires off).
func (g *gen) ccGates() {
	for _, c := range g.ccOff {
		// In Apache, Header set Cache-Control replaces mod_expires' Cache-Control; nginx needs no second header.
		g.line("# Header set Cache-Control instead of a cache expiry")
		g.gate("ex", c, "set $hp_exp off;")
	}
	for _, e := range g.ccExp {
		g.from(e.file, e.line)
		g.gate("ex", e.c, "set $hp_exp "+e.v+";")
	}
}

// root returns the root directory of the set (the topmost ancestor).
func (g *gen) root(d *Dir) *Dir {
	for p := g.parent(d, func(*Dir) bool { return true }); p != nil; p = g.parent(p, func(*Dir) bool { return true }) {
		d = p
	}
	return d
}

// mimeTypes maps types to file extensions, as in the nginx and Apache mime.types (the types sites use most).
var mimeTypes = map[string][]string{
	"text/html":                     {"html", "htm"},
	"text/css":                      {"css"},
	"text/plain":                    {"txt"},
	"text/markdown":                 {"md", "markdown"},
	"text/calendar":                 {"ics", "ifb"},
	"text/cache-manifest":           {"appcache", "manifest"},
	"text/x-component":              {"htc"},
	"image/apng":                    {"apng"},
	"image/jxl":                     {"jxl"},
	"text/xml":                      {"xml"},
	"text/csv":                      {"csv"},
	"text/javascript":               {"js", "mjs"},
	"application/javascript":        {"js", "mjs"},
	"application/x-javascript":      {"js"},
	"application/json":              {"json"},
	"application/ld+json":           {"jsonld"},
	"application/manifest+json":     {"webmanifest"},
	"application/xml":               {"xml"},
	"application/rss+xml":           {"rss"},
	"application/atom+xml":          {"atom"},
	"application/pdf":               {"pdf"},
	"application/zip":               {"zip"},
	"application/x-shockwave-flash": {"swf"},
	"application/wasm":              {"wasm"},
	"application/vnd.ms-fontobject": {"eot"},
	"application/font-woff":         {"woff"},
	"application/x-font-woff":       {"woff"},
	"application/font-woff2":        {"woff2"},
	"application/x-font-ttf":        {"ttf"},
	"application/x-font-otf":        {"otf"},
	"font/woff":                     {"woff"},
	"font/woff2":                    {"woff2"},
	"font/ttf":                      {"ttf"},
	"font/otf":                      {"otf"},
	"font/opentype":                 {"otf"},
	"font/collection":               {"ttc"},
	"image/jpeg":                    {"jpg", "jpeg", "jpe"},
	"image/jpg":                     {"jpg", "jpeg"},
	"image/pjpeg":                   {"jpg", "jpeg"},
	"image/png":                     {"png"},
	"image/gif":                     {"gif"},
	"image/webp":                    {"webp"},
	"image/avif":                    {"avif"},
	"image/svg+xml":                 {"svg", "svgz"},
	"image/x-icon":                  {"ico"},
	"image/vnd.microsoft.icon":      {"ico"},
	"image/bmp":                     {"bmp"},
	"image/tiff":                    {"tif", "tiff"},
	"audio/mpeg":                    {"mp3"},
	"audio/ogg":                     {"ogg", "oga"},
	"audio/wav":                     {"wav"},
	"audio/webm":                    {"weba"},
	"audio/mp4":                     {"m4a"},
	"video/mp4":                     {"mp4", "m4v"},
	"video/webm":                    {"webm"},
	"video/ogg":                     {"ogv"},
	"video/mpeg":                    {"mpeg", "mpg"},
	"video/quicktime":               {"mov"},
	"video/x-flv":                   {"flv"},
}

// mimeExt returns extensions for ExpiresByType: an exact type or a group like "image/" (Apache 2.4 has no wildcards,
// but people write them anyway; then it is an unknown type).
// typeExt is mimeExt with the root's AddType applied: extensions AddType gave to another type are out, its own are in.
func (g *gen) typeExt(t string) (string, bool) {
	if x, ok := g.typeExts[t]; ok {
		return x, x != ""
	}
	x, ok := g.typeExtOf(t)
	if g.typeExts == nil {
		g.typeExts = map[string]string{}
	}
	g.typeExts[t] = x
	return x, ok
}

func (g *gen) typeExtOf(t string) (string, bool) {
	g.spend(1 + len(g.rootTypes()))
	var own, other []string
	for _, m := range g.rootTypes() {
		if m.Value == t {
			own = append(own, m.Exts...)
		} else {
			other = append(other, m.Exts...)
		}
	}
	var out []string
	for _, e := range own {
		if !slices.Contains(out, regexp.QuoteMeta(e)) {
			out = append(out, regexp.QuoteMeta(e))
		}
	}
	for _, e := range mimeTypes[t] {
		if !slices.Contains(other, e) && !slices.Contains(own, e) {
			out = append(out, regexp.QuoteMeta(e))
		}
	}
	return strings.Join(out, "|"), len(out) > 0
}

// apacheTyped are compression extensions that have a type in Apache's own table (Debian: mime.types and
// mods-available/mime.conf, application/x-gzip .gz): there AddEncoding alone leaves that type, RemoveType clears it.
var apacheTyped = map[string]bool{"gz": true, "tgz": true, "z": true, "bz2": true, "xz": true, "zst": true, "zip": true, "7z": true}

// typelessEnc returns the root's AddEncoding extensions without a type of their own: mod_mime then takes the response
// type from the file's other extensions (file.js.gz → text/javascript), nginx only from the last one.
func (g *gen) typelessEnc() []string {
	var root *Dir
	for _, d := range g.dirs {
		if d.Path == "/" {
			root = d
		}
	}
	if root == nil {
		return nil
	}
	removed := func(e string) bool {
		return slices.ContainsFunc(root.NoTypes, func(m ExtMap) bool { return slices.Contains(m.Exts, e) })
	}
	var out []string
	for _, m := range root.Encodings {
		for _, e := range m.Exts {
			if !extRe.MatchString(e) || slices.Contains(out, e) {
				continue
			}
			if removed(e) || (!apacheTyped[e] && g.extType(e) == "") {
				out = append(out, e)
			}
		}
	}
	return out
}

// encTypeLocs gives precompressed files that rules rewrite to (h5bp: %{REQUEST_URI}.gz, WP Super Cache: index.html.gz)
// the type of the extension before the encoding one, as mod_mime does: nginx picks the type by the last extension
// only, so each type gets its own location.
func (g *gen) encTypeLocs() {
	g.typedEncNote()
	enc := g.typelessEnc()
	if len(enc) == 0 {
		return
	}
	type key struct{ e, t string }
	var order []key
	exts := map[key][]string{}
	from := map[key]string{}
	for _, d := range g.dirs {
		for _, r := range d.Rules {
			if r.Subst == "-" || r.F.R != 0 || r.F.F || r.F.G {
				continue
			}
			path, _ := splitSubst(r.Subst)
			for _, e := range enc {
				if len(path) <= len(e)+1 || !strings.EqualFold(path[len(path)-len(e)-1:], "."+e) {
					continue
				}
				inner := []string{staticExt(path[:len(path)-len(e)-1])}
				if inner[0] == "" {
					inner = patternExts(r.Pattern)
				}
				for _, x := range inner {
					t := g.extType(x)
					if x == "" || t == "" {
						continue
					}
					k := key{e, t}
					if _, ok := exts[k]; !ok {
						order = append(order, k)
						file := r.File
						if file == "" {
							file = d.File
						}
						from[k] = fmt.Sprintf("%s:%d", file, r.Line)
					}
					if !slices.Contains(exts[k], regexp.QuoteMeta(x)) {
						exts[k] = append(exts[k], regexp.QuoteMeta(x))
					}
				}
			}
		}
	}
	// mod_mime does the same for any file, not only rule targets (a direct request of /b.js.gz): common web types
	// get their location too
	for _, e := range enc {
		for _, x := range encCommonExts {
			t := g.extType(x)
			if t == "" {
				continue
			}
			k := key{e, t}
			if slices.Contains(exts[k], regexp.QuoteMeta(x)) {
				continue
			}
			if _, ok := exts[k]; !ok {
				order = append(order, k)
				from[k] = g.encSource(e)
			}
			exts[k] = append(exts[k], regexp.QuoteMeta(x))
		}
	}
	prev := ""
	for _, k := range order {
		if c := from[k] + "." + k.e; c != prev {
			prev = c
			g.typeLocs = append(g.typeLocs, fmt.Sprintf("# %s — .%s files: Apache takes the type from the extension before .%s (it only sets the encoding), nginx from the last one\n", from[k], k.e, k.e))
		}
		g.typeLocs = append(g.typeLocs, fmt.Sprintf("location ~* %s { types { } default_type %s; }\n",
			q(`\.(?:`+strings.Join(exts[k], "|")+`)\.`+regexp.QuoteMeta(k.e)+`$`), word(k.t)))
	}
}

// encCommonExts — web file types that keep the type of the extension before a typeless encoding one for any file.
var encCommonExts = []string{"css", "js", "mjs", "json", "svg", "html", "htm", "xml", "txt"}

// encSource returns "file:line" of the root's AddEncoding (or RemoveType) for the extension e.
func (g *gen) encSource(e string) string {
	for _, d := range g.dirs {
		if d.Path != "/" {
			continue
		}
		for _, l := range [][]ExtMap{d.NoTypes, d.Encodings} {
			for _, m := range l {
				if slices.Contains(m.Exts, e) {
					return fmt.Sprintf("%s:%d", d.File, m.Line)
				}
			}
		}
	}
	return ""
}

// typedEncNote: a rule rewrites to a file whose compression extension keeps a type of its own in Apache's table
// (AddEncoding gzip .gz without RemoveType): Apache sends application/gzip (x-gzip on some systems), the browser does
// not apply such CSS or JS; nginx has no type for .gz and sends application/octet-stream.
func (g *gen) typedEncNote() {
	var root *Dir
	for _, d := range g.dirs {
		if d.Path == "/" {
			root = d
		}
	}
	if root == nil {
		return
	}
	typeless := g.typelessEnc()
	var typed []string
	for _, m := range root.Encodings {
		for _, e := range m.Exts {
			if apacheTyped[e] && !slices.Contains(typeless, e) && g.extType(e) == "" && !slices.Contains(typed, e) {
				typed = append(typed, e)
			}
		}
	}
	for _, d := range g.dirs {
		for _, r := range d.Rules {
			if r.Subst == "-" || r.F.R != 0 || r.F.F || r.F.G || slices.ContainsFunc(r.F.Other, func(f string) bool { return strings.HasPrefix(strings.ToUpper(f), "T=") }) {
				continue
			}
			path, _ := splitSubst(r.Subst)
			for _, e := range typed {
				if len(path) > len(e)+1 && strings.EqualFold(path[len(path)-len(e)-1:], "."+e) {
					file := r.File
					if file == "" {
						file = d.File
					}
					g.note(file, r.Line, "a rewrite to a .%s file without RemoveType %s: Apache gives such a file the type application/gzip (from the server's table), nginx application/octet-stream; browsers will not apply CSS or JS served like that on either — add RemoveType .%s", e, e, e)
				}
			}
		}
	}
}

// patternExtsRe matches a rule pattern that ends with a list of extensions: \.(css|js)$, \.(?:css|js)$, \.css$.
var patternExtsRe = regexp.MustCompile(`\\\.(?:\((?:\?:)?([A-Za-z0-9_|]+)\)|([A-Za-z0-9_]+))\$$`)

// patternExts returns the extensions a rule pattern ends with (nil if it doesn't end with a plain list).
func patternExts(p string) []string {
	m := patternExtsRe.FindStringSubmatch(p)
	if m == nil {
		return nil
	}
	return strings.Split(strings.ToLower(m[1]+m[2]), "|")
}

// rootTypes returns AddType of the site root.
func (g *gen) rootTypes() []ExtMap {
	for _, d := range g.dirs {
		if d.Path == "/" {
			return d.Types
		}
	}
	return nil
}

// extType returns the nginx type of a file with extension ext after translating AddType ("" if unknown).
func (g *gen) extType(ext string) string {
	t := nginxMime[ext]
	for _, m := range g.rootTypes() {
		if slices.Contains(m.Exts, ext) {
			t = m.Value
		}
	}
	return t
}

// mimeTypes turns the root's AddType into a server-level types {}. A types block in server replaces the whole http table,
// so it is preceded by include mime.types (the nginx table) and only the differences go into the block; nginx -t warns
// about a repeated extension (duplicate extension), and the last one wins.
func (g *gen) mimeTypes(d *Dir) {
	type tl struct {
		t    string
		exts []string
	}
	var out []tl
	last := map[string]string{}
	for _, m := range d.Types {
		for _, e := range m.Exts {
			last[e] = m.Value
		}
	}
	seen := map[string]bool{}
	for _, m := range d.Types {
		var exts, same []string
		for _, e := range m.Exts {
			if last[e] == m.Value && !seen[e] && nginxMime[e] == m.Value {
				seen[e] = true
				same = append(same, "."+e)
				continue
			}
			if last[e] != m.Value || seen[e] || !extRe.MatchString(e) {
				continue
			}
			seen[e] = true
			exts = append(exts, e)
		}
		// the same AddType next to ExpiresByType of that type keeps Apache's lifetime independent of the distro's
		// mime.types (ToApache writes it so): no note
		if len(same) > 0 && !slices.ContainsFunc(d.Expires, func(e Expire) bool { return e.Type == m.Value }) {
			g.note(d.File, m.Line, "AddType %s %s: already in nginx mime.types — the line is not needed", m.Value, strings.Join(same, " "))
		}
		// Apache's table depends on the distro (Debian: .rss is application/x-rss+xml): the line stays as a comment that
		// ToApache gives back, so the round trip apache → nginx → apache keeps the type
		var keep []string
		for _, e := range same {
			if apacheSameMime[e[1:]] != m.Value {
				keep = append(keep, e)
			}
		}
		if len(keep) > 0 {
			g.from(d.File, m.Line)
			g.line("# htconv: AddType %s %s", m.Value, strings.Join(keep, " "))
		}
		if len(exts) > 0 {
			if i := slices.IndexFunc(out, func(x tl) bool { return x.t == m.Value }); i >= 0 {
				out[i].exts = append(out[i].exts, exts...)
			} else {
				out = append(out, tl{m.Value, exts})
			}
		}
	}
	if len(out) == 0 {
		return
	}
	g.from(d.File, d.Types[0].Line)
	g.line("include mime.types;")
	var b strings.Builder
	for _, x := range out {
		fmt.Fprintf(&b, " %s %s;", word(x.t), strings.Join(x.exts, " "))
	}
	g.line("types {%s }", b.String())
	g.note(d.File, d.Types[0].Line, "AddType → server-level types {}: the block replaces nginx's type table, so include mime.types before it (path relative to the nginx.conf directory); for extensions with a different type nginx -t reports “duplicate extension” — the type from .htaccess wins")
}

// ctypeCond translates a %{CONTENT_TYPE} condition (Header … expr=, <If>): nginx doesn't know the response type before
// sending, so the condition uses the URL extension: extensions whose type (nginx table and AddType, with charset) matches
// the expression; if text/html matches, also .php and URLs without an extension (pages).
func (g *gen) ctypeCond(d *Dir, line int, c IfCond) ncond {
	re, err := rxCompile(map[bool]string{true: "(?i)", false: ""}[c.NC] + c.Re)
	exts := map[string]bool{}
	for e := range nginxMime {
		exts[e] = true
	}
	for _, m := range g.rootTypes() {
		for _, e := range m.Exts {
			exts[e] = extRe.MatchString(e)
		}
	}
	cs, csTypes := g.charsetInfo()
	full := func(t string) string {
		if cs != "" && (t == "text/html" || slices.Contains(csTypes, t)) {
			return t + "; charset=" + cs
		}
		return t
	}
	var hit []string
	page := false
	if err == nil {
		for _, e := range slices.Sorted(maps.Keys(exts)) {
			if t := g.extType(e); exts[e] && t != "" && re.MatchString(full(t)) {
				hit = append(hit, regexp.QuoteMeta(e))
			}
		}
		page = re.MatchString(full("text/html"))
	}
	if page {
		hit = append(hit, "php")
	}
	// a typeless encoding extension after the typed one keeps the type (file.js.gz is text/javascript in Apache)
	sfx := ""
	if enc := g.typelessEnc(); len(enc) > 0 {
		sfx = `(?:\.(?:` + strings.Join(enc, "|") + `))?`
	}
	pat := `\.(?:` + strings.Join(hit, "|") + `)` + sfx + `$`
	switch {
	case len(hit) == 0:
		pat = `^\b$` // no type matches
	case page:
		pat = `(?:\.(?:` + strings.Join(hit, "|") + `)` + sfx + `|/[^./]*)$`
	}
	if g.ctPat == nil {
		g.ctPat = map[string]bool{}
	}
	g.ctPat[q(pat)] = page
	g.note(d.File, line, "%%{CONTENT_TYPE} condition: nginx does not know the response type in advance — the file extension in the address is checked against the type table; .php pages and addresses without an extension count as text/html")
	return reCond("$uri", pat, c.Neg, true)
}

// charsetInfo returns the root's charset and the types it is added to (without text/html), as in charset.
func (g *gen) charsetInfo() (string, []string) {
	for _, d := range g.dirs {
		if d.Path != "/" {
			continue
		}
		cs := d.Charset
		var types []string
		if cs != "" {
			types = append(types, "text/plain")
		}
		for _, m := range d.Charsets {
			if cs == "" {
				cs = m.Value
			}
			if !strings.EqualFold(m.Value, cs) {
				continue
			}
			for _, e := range m.Exts {
				if t := g.extType(e); t != "" && t != "text/html" && !slices.Contains(types, t) {
					types = append(types, t)
				}
			}
		}
		return cs, types
	}
	return "", nil
}

var extRe = regexp.MustCompile(`^[a-z0-9_+-]+$`)

// typeHashMax is the longest MIME type that gzip_types and charset_types take. nginx puts these lists into a hash whose
// bucket size is 64 and has no directive to raise it: one longer type and nginx refuses the whole configuration (checked
// on nginx: 46 characters pass, 47 do not).
const typeHashMax = 46

// fitTypes leaves out the types that nginx cannot take in the directive and names them in a note.
func (g *gen) fitTypes(types []string, file string, at int, directive string) []string {
	var fit, long []string
	for _, t := range types {
		if len(t) > typeHashMax {
			long = append(long, t)
		} else {
			fit = append(fit, t)
		}
	}
	if len(long) > 0 {
		g.note(file, at, "%s: nginx does not accept types longer than %d characters here — left out: %s", directive, typeHashMax, strings.Join(long, ", "))
	}
	return fit
}

// charset turns the root's AddDefaultCharset and AddCharset into charset and charset_types. In Apache AddDefaultCharset
// is only for text/plain and text/html, AddCharset goes by file extension; nginx adds the charset by response type.
func (g *gen) charset(d *Dir) {
	cs, at := d.Charset, d.CharsetAt
	var types []string
	if cs != "" {
		types = append(types, "text/plain")
	}
	html := cs != ""
	for _, m := range d.Charsets {
		if cs == "" {
			cs, at = m.Value, m.Line
		}
		if !strings.EqualFold(m.Value, cs) {
			g.note(d.File, m.Line, "AddCharset %s: nginx has one charset per server (%s) — not converted", m.Value, cs)
			continue
		}
		for _, e := range m.Exts {
			t := g.extType(e)
			if t == "" {
				g.note(d.File, m.Line, "AddCharset %s .%s: nginx does not know the type of .%s files — add it to types", m.Value, e, e)
				continue
			}
			if t == "text/html" {
				html = true
			} else if !slices.Contains(types, t) {
				types = append(types, t)
			}
		}
	}
	if cs == "" {
		return
	}
	types = g.fitTypes(types, d.File, at, "charset_types")
	g.from(d.File, at)
	g.line("charset %s;", word(cs))
	if len(types) > 0 {
		g.line("charset_types %s;", words(types))
	} else {
		g.line("charset_types text/html;")
	}
	g.note(d.File, at, "charset %s is a server-level directive: if the site’s server block already has charset (FASTPANEL sets charset utf-8), nginx will not accept a second one — keep only one", cs)
	if !html {
		g.note(d.File, at, "charset %s: nginx adds the charset to text/html too (Apache — only to the listed extensions)", cs)
	}
}

// deflate turns the root's AddOutputFilterByType DEFLATE (SetOutputFilter DEFLATE: every type) into server-level gzip; Vary: Accept-Encoding becomes gzip_vary.
func (g *gen) deflate(d *Dir) {
	if len(d.Deflate) == 0 {
		return
	}
	var types []string
	html := false
	for _, m := range d.Deflate {
		for _, t := range m.Exts {
			if t == "*" {
				// SetOutputFilter DEFLATE: every type
				html, types = true, []string{"*"}
			} else if slices.Contains(types, "*") {
				continue
			} else if t == "text/html" {
				html = true
			} else if !slices.Contains(types, t) && !strings.ContainsAny(t, "\"{};$ ") {
				types = append(types, t)
			}
		}
	}
	types = g.fitTypes(types, d.File, d.Deflate[0].Line, "gzip_types")
	g.from(d.File, d.Deflate[0].Line)
	g.line("gzip on;")
	g.line("gzip_vary on;")
	if len(types) > 0 {
		g.line("gzip_types %s;", words(types))
	}
	if d.DeflateLvl > 0 {
		g.line("gzip_comp_level %d;", d.DeflateLvl)
	}
	// mod_deflate doesn't compress a response shorter than 69 bytes and doesn't set Vary on it (checked on Apache 2.4)
	g.line("gzip_min_length 69;")
	g.note(d.File, d.Deflate[0].Line, "DEFLATE → server-level gzip: if the site's server already has gzip_types or gzip_vary, nginx will not accept a second one — keep one")
	if !html {
		g.note(d.File, d.Deflate[0].Line, "AddOutputFilterByType DEFLATE: nginx always compresses text/html when gzip is on")
	}
}

// encodings translates the root's AddEncoding: Content-Encoding by extension (as in mod_mime, any extension of the file
// name); nginx doesn't compress already encoded content again.
func (g *gen) encodings(d *Dir) {
	for _, m := range d.Encodings {
		var exts []string
		for _, e := range m.Exts {
			if extRe.MatchString(e) {
				exts = append(exts, regexp.QuoteMeta(e))
			}
		}
		if len(exts) == 0 || !extRe.MatchString(m.Value) {
			g.note(d.File, m.Line, "AddEncoding %s is not converted", m.Value)
			continue
		}
		// a map, not set/if: it is read when the header goes out, so it follows $uri after a server-level «rewrite …
		// last» (h5bp's precompressed file.js → file.js.gz), which skips the rest of the server's set directives
		v := g.nextVar("ce")
		g.mapBlocks = append(g.mapBlocks, fmt.Sprintf("# %s:%d: AddEncoding %s\nmap $uri $%s {\n    %s %s;\n    default \"\";\n}\n",
			d.File, m.Line, m.Value, v, q(`~*/[^/]*\.(?:`+strings.Join(exts, "|")+`)(?:\.[^/]*)?$`), q(m.Value)))
		g.from(d.File, m.Line)
		g.line("add_header Content-Encoding $%s;", v)
	}
}

func mimeExt(t string) (string, bool) {
	ext, ok := mimeTypes[t]
	if !ok {
		return "", false
	}
	out := make([]string, 0, len(ext))
	for _, e := range ext {
		out = append(out, regexp.QuoteMeta(e))
	}
	return strings.Join(out, "|"), true
}

var headerFmt = regexp.MustCompile(`%(?:%|\{([^}]*)\}([ie])|[a-zA-Z])`)

// headerValue converts a Header value to an nginx string: %{Name}i → ${http_name}, %% → %; other formats (%t, %D,
// %{VAR}e) give false and a reason.
func headerValue(v string) (string, bool, string) {
	bad := ""
	out := headerFmt.ReplaceAllStringFunc(v, func(m string) string {
		if m == "%%" {
			return "%"
		}
		s := headerFmt.FindStringSubmatch(m)
		if s[2] == "i" && s[1] != "" {
			if v, ok := headerVar(s[1]); ok {
				return "${" + v + "}"
			}
		}
		if s[2] == "e" && strings.EqualFold(s[1], "HTTPS") {
			return "${https}"
		}
		bad = m
		return m
	})
	if bad != "" {
		return "", false, fmt.Sprintf("format %s in the value is not converted", bad)
	}
	return out, true, ""
}

// bodyLimits — LimitRequestBody: nginx has client_max_body_size only for server and location (not inside if, and
// a second one at server level next to the site's own is a configuration error), hence a Content-Length check. The
// nearest directory and the last <If> win, as Apache merges them; 0 lifts the limit.
func (g *gen) bodyLimits() {
	type lim struct {
		d     *Dir
		l     BodyLimit
		conds []ncond
	}
	var ls []lim
	for _, d := range g.dirs {
		for _, l := range d.BodyLimits {
			conds, ok := g.ifConds(d, l.Line, l.If)
			if !ok {
				continue
			}
			if d.Path != "/" {
				conds = append([]ncond{reCond("$uri", regionPattern(d.Path), false, false)}, conds...)
			}
			ls = append(ls, lim{d, l, conds})
		}
	}
	// without <If> first (directories from the root down), then <If> sections: Apache applies them after directories
	sort.SliceStable(ls, func(i, j int) bool { return len(ls[i].l.If) == 0 && len(ls[j].l.If) > 0 })
	var alts []string
	for i, x := range ls {
		if x.l.N > 0 {
			alts = append(alts, fmt.Sprintf("%d:%s", i+1, gtRegex(x.l.N)))
		}
	}
	if len(alts) == 0 {
		return
	}
	g.line("set $hp_lb 0;")
	for i, x := range ls {
		g.from(x.d.File, x.l.Line)
		id := i + 1
		if x.l.N == 0 {
			id = 0
		}
		if len(x.conds) == 0 {
			g.line("set $hp_lb %d;", id)
		} else {
			g.gate("lb", x.conds, fmt.Sprintf("set $hp_lb %d;", id))
		}
	}
	g.line(`set $hp_lbk "${hp_lb}:${content_length}";`)
	g.line("if ($hp_lbk ~ %s) { return 413; }", q("^(?:"+strings.Join(alts, "|")+")$"))
	g.note(ls[0].d.File, ls[0].l.Line, "LimitRequestBody → a Content-Length header check: a body without it (Transfer-Encoding: chunked) is limited only by the server's client_max_body_size")
}

// gtRegex matches decimal numbers greater than n.
func gtRegex(n int64) string {
	s := strconv.FormatInt(n, 10)
	alts := []string{fmt.Sprintf(`[1-9]\d{%d,}`, len(s))}
	for i := 0; i < len(s); i++ {
		if s[i] == '9' {
			continue
		}
		lo := s[i] + 1
		r := string(lo)
		if lo < '9' {
			r = "[" + string(lo) + "-9]"
		}
		alt := s[:i] + r
		if rest := len(s) - i - 1; rest > 0 {
			alt += fmt.Sprintf(`\d{%d}`, rest)
		}
		alts = append(alts, alt)
	}
	return "0*(?:" + strings.Join(alts, "|") + ")"
}

// indexLocs — Options ±Indexes inside <If> and in a subdirectory: autoindex is allowed only in server and location,
// hence a regex location for directory URLs («/» at the end) where the conditions hold (lookaheads: all of them at
// once). Such a location does not take PHP scripts or other files. The last <If> wins: listed first.
func (g *gen) indexLocs() string {
	type ent struct {
		d  *Dir
		o  IfOpt
		re string
	}
	var es []ent
	on := false
	for _, d := range g.dirs {
		if d.Indexes > 0 && d.Path != "/" {
			g.notes = slices.DeleteFunc(g.notes, func(n Note) bool {
				return n.File == d.File && n.Line == d.Indexes && strings.HasPrefix(n.Text, "Options +Indexes in subdirectory")
			})
			es = append(es, ent{d, IfOpt{Line: d.Indexes, On: true}, ""})
		}
		if d.NoIndexes > 0 && d.Path != "/" && g.parent(d, func(x *Dir) bool { return x.Indexes > 0 }) != nil {
			es = append(es, ent{d, IfOpt{Line: d.NoIndexes}, ""})
		}
		for _, o := range d.IfIndexes {
			es = append(es, ent{d, o, ""})
		}
		on = on || d.Indexes > 0
	}
	var b strings.Builder
	for i := len(es) - 1; i >= 0; i-- {
		e := es[i]
		on = on || e.o.On
		re := "^"
		if e.d.Path != "/" {
			re += "(?=" + strings.TrimPrefix(regionPattern(e.d.Path), "^") + ")"
		}
		ok := true
		for _, c := range e.o.If {
			if !strings.EqualFold(c.Var, "REQUEST_URI") {
				g.note(e.d.File, e.o.Line, "Options inside <If>: a condition on %%{%s} is not converted — nginx has autoindex only in a location by address", c.Var)
				ok = false
				break
			}
			x := c.Re
			if c.NC {
				x = "(?i:" + x + ")"
			}
			op := "(?="
			if c.Neg {
				op = "(?!"
			}
			re += op + ".*?(?:" + x + "))"
		}
		if !ok {
			continue
		}
		es[i].re = re + ".*/$"
	}
	if !on {
		return ""
	}
	for i := len(es) - 1; i >= 0; i-- {
		if es[i].re == "" {
			continue
		}
		v := "off"
		if es[i].o.On {
			v = "on"
		}
		fmt.Fprintf(&b, "# %s:%d: Options %sIndexes — directory file listing\nlocation ~ %s { autoindex %s; }\n", es[i].d.File, es[i].o.Line, map[bool]string{true: "+", false: "-"}[es[i].o.On], q(es[i].re), v)
	}
	return b.String()
}

// ifTypeLocs translates ForceType inside <If> on %{REQUEST_URI} (ToApache writes a regex location with «types { }
// default_type T» so) into such a location. The chain «!(earlier) && this» of ToApache's location selection is nginx's
// own order of regex locations: a negated condition equal to an earlier location of the same directory is dropped.
func (g *gen) ifTypeLocs() {
	for _, d := range g.dirs {
		var prev []IfCond
		for _, x := range d.IfTypes {
			if strings.EqualFold(x.Type, "none") || strings.ContainsAny(x.Type, "$%{}; \t\"'") {
				g.note(d.File, x.Line, "ForceType %s inside <If> is not converted", x.Type)
				continue
			}
			var pos, neg []IfCond
			ok := true
			for _, c := range x.If {
				if !strings.EqualFold(c.Var, "REQUEST_URI") {
					g.note(d.File, x.Line, "ForceType inside <If>: a condition on %%{%s} is not converted — nginx sets the file type only in a location by address", c.Var)
					ok = false
					break
				}
				switch {
				case !c.Neg:
					pos = append(pos, c)
				case !slices.ContainsFunc(prev, func(p IfCond) bool { return p.Re == c.Re && p.NC == c.NC }):
					neg = append(neg, c)
				}
			}
			if !ok || len(pos) == 0 && len(neg) == 0 {
				if ok {
					g.note(d.File, x.Line, "ForceType inside <If> without a condition on the address is not converted")
				}
				continue
			}
			op, re, src := "~", "", ""
			if len(pos) == 1 {
				src = pos[0].Re
			}
			if d.Path == "/" && len(pos) == 1 && len(neg) == 0 {
				re = pos[0].Re
				if pos[0].NC {
					op = "~*"
				}
				prev = append(prev, pos[0])
			} else {
				re = "^"
				if d.Path != "/" {
					re += "(?=" + strings.TrimPrefix(regionPattern(d.Path), "^") + ")"
				}
				for _, c := range append(pos, neg...) {
					r := c.Re
					if c.NC {
						r = "(?i:" + r + ")"
					}
					la := "(?="
					if c.Neg {
						la = "(?!"
					}
					re += la + ".*?(?:" + r + "))"
				}
			}
			g.typeLocs = append(g.typeLocs, fmt.Sprintf("# %s:%d — ForceType inside <If>: the file type by its address\n"+
				"location %s %s { types { } default_type %s; }\n", d.File, x.Line, op, q(noScripts(re, src)), word(x.Type)))
		}
	}
}
