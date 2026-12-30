// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Folders where Apache does not run PHP (uploads). nginx passes every .php to PHP-FPM, so scripts of such a folder are
// closed: on the old server an uploaded script was a harmless file.

// scriptURI matches the address of a script, with a path after its name too.
const scriptURI = `\.(?:php\d*|phtml|phar)(?:/|$)`

// scriptExts are the extensions a target server may pass to PHP by itself.
func scriptExt(e string) bool {
	e = strings.ToLower(strings.TrimPrefix(e, "."))
	return e == "phtml" || e == "phar" || strings.HasPrefix(e, "php") && strings.Trim(e[3:], "0123456789") == ""
}

// noPHPHandler reports a handler or a type with which Apache does not run the file as PHP.
func noPHPHandler(h string) bool {
	h = strings.ToLower(h)
	return !strings.HasPrefix(h, "proxy:") && !strings.Contains(h, "fcgi") && !strings.Contains(h, "lsphp") &&
		(!strings.Contains(h, "php") || strings.HasSuffix(h, "-source"))
}

func engineOff(line []string) bool {
	return len(line) == 3 && (strings.EqualFold(line[0], "php_flag") || strings.EqualFold(line[0], "php_admin_flag") ||
		strings.EqualFold(line[0], "php_value") || strings.EqualFold(line[0], "php_admin_value")) &&
		strings.EqualFold(line[1], "engine") && slices.Contains([]string{"off", "0", "false", "no"}, strings.ToLower(line[2]))
}

// engineLines returns the «php_flag engine off» lines of a block (nested <IfModule> included).
func engineLines(ds []Directive) []Directive {
	var out []Directive
	for _, x := range ds {
		switch {
		case engineOff(append([]string{x.Name}, x.Args...)):
			out = append(out, x)
		case x.is("<IfModule"):
			out = append(out, engineLines(x.Block)...)
		}
	}
	return out
}

// scriptsOff handles a directive that turns PHP off for the directory or for some files; false: it is not one.
func (d *Dir) scriptsOff(x Directive, name, files string, re bool) bool {
	switch name {
	case "php_flag", "php_admin_flag", "php_value", "php_admin_value":
		if !engineOff(append([]string{x.Name}, x.Args...)) {
			return false
		}
		d.closeScripts(x, files, re)
		return true
	case "sethandler", "forcetype":
		if name == "forcetype" || len(x.Args) != 1 || !noPHPHandler(x.Args[0]) {
			return false
		}
	case "removehandler", "removetype":
		if !slices.ContainsFunc(x.Args, scriptExt) {
			return false
		}
	case "addhandler", "addtype":
		if len(x.Args) < 2 || !noPHPHandler(x.Args[0]) || !slices.ContainsFunc(x.Args[1:], scriptExt) {
			return false
		}
	default:
		return false
	}
	if d.Path == "/" && files == "" && len(d.curIf) == 0 {
		return false // the handler of the whole site belongs to the server: its own <FilesMatch> runs PHP anyway
	}
	d.closeScripts(x, files, re)
	return name != "addtype" && name != "removetype" // these also set the type of other files
}

func (d *Dir) closeScripts(x Directive, files string, re bool) {
	d.note(x.Line, "%s turns PHP off here: in nginx the PHP scripts it covers are closed (403)",
		strings.TrimSpace(fmt.Sprintf("%s %s", blockName(x), strings.Join(x.Args, " "))))
	d.Access = append(d.Access, Access{Line: x.Line, Files: files, Regex: re, Deny: true, Scripts: true,
		If: append(slices.Clone(d.curIf), IfCond{Var: "REQUEST_URI", Re: scriptURI, NC: true})})
}

// phpTypeExts takes the extensions of AddType / AddHandler application/x-httpd-php out of exts: on a server that ran them
// as PHP their text is source code. Extensions of ordinary static files stay: such lines are often left over, and the
// site would lose its pages.
func (d *Dir) phpTypeExts(x Directive) {
	if len(x.Args) < 2 || !strings.Contains(strings.ToLower(x.Args[0]), "php") || noPHPHandler(x.Args[0]) {
		return
	}
	var closed, open []string
	for _, e := range x.Args[1:] {
		e = strings.ToLower(strings.TrimPrefix(e, "."))
		switch {
		case scriptExt(e) || e == "" || strings.Trim(e, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "":
		case slices.Contains([]string{"html", "htm", "shtml", "xml", "css", "js", "txt"}, e):
			open = append(open, e)
		default:
			closed = append(closed, e)
		}
	}
	if len(closed) > 0 {
		d.note(x.Line, "files .%s were run as PHP: in nginx they are closed (403) so that their source code is not shown; set up PHP for them on the new server",
			strings.Join(closed, ", ."))
		d.Access = append(d.Access, Access{Line: x.Line, Files: `\.(?i:` + strings.Join(closed, "|") + `)$`, Regex: true, Deny: true})
	}
	if len(open) > 0 {
		d.note(x.Line, "files .%s could be run as PHP on the old server: nginx serves them as they are — if they contain PHP code, it will be shown to visitors",
			strings.Join(open, ", ."))
	}
}

// extListRe is an expression for the files with one of the extensions: \.inc$, ^.+\.(?:inc|tpl)$.
var extListRe = regexp.MustCompile(`^(?:\(\?i\))?\^?(?:\.[*+]\??)?\\\.(?:([\w-]+)|\((?:\?:|\?i:)?([\w|-]+)\))\$$`)

// phListRe is an expression for scripts only: \.ph(p[2-6]?|tml)$.
var phListRe = regexp.MustCompile(`^(?:\(\?i\))?\^?(?:\.[*+]\??)?\\\.ph[^|()]*(?:\([^()]*\))?\$$`)

// openNameRe finds what a <FilesMatch> may cover besides the files to close: scripts and pages.
var openNameRe = regexp.MustCompile(`(?i)ph|htm|\bxml|\bcss|\bjs\b|\btxt`)

// phpFiles handles a SetHandler / ForceType that runs files as PHP: those that the new server will not run are closed, as in phpTypeExts.
// false: it is another handler or there is nothing to add to the common note.
func (d *Dir) phpFiles(x Directive, files string, re bool) bool {
	h := strings.ToLower(x.Args[0])
	if strings.HasPrefix(h, "proxy:") && !strings.Contains(h, "fcgi://") {
		return d.appFiles(x, files, re)
	}
	if noPHPHandler(h) || !strings.Contains(h, "php") && !strings.HasPrefix(h, "proxy:") {
		return false
	}
	if files == "" {
		re = true // matches everything
	}
	exts, one, all := PHPFiles(files, re)
	switch {
	case all:
		d.note(x.Line, "%s %s: files of every type could be run as PHP here: nginx runs only .php — if other files contain PHP code, it will be shown to visitors",
			x.Name, x.Args[0])
	case one:
		d.note(x.Line, "file %s was run as PHP: in nginx it is closed (403) so that its source code is not shown; set up PHP for it on the new server", files)
		d.Access = append(d.Access, Access{Line: x.Line, Files: files, Regex: re, Deny: true, If: slices.Clone(d.curIf)})
	case len(exts) > 0:
		d.phpTypeExts(Directive{Line: x.Line, Args: append([]string{"application/x-httpd-php"}, exts...)})
	default:
		return false
	}
	return true
}

// appFiles handles a SetHandler that passes requests to an application over HTTP, WebSocket or AJP: the files of the block are closed, those of a
// whole folder only get a note.
func (d *Dir) appFiles(x Directive, files string, re bool) bool {
	if files == "" || filesCover(files, re, "x.png") {
		d.note(x.Line, "%s %s: requests went to an application: add a location with proxy_pass for them, without it nginx looks for files", x.Name, x.Args[0])
		return true
	}
	d.note(x.Line, "%s %s: requests for %s went to an application: in nginx they are closed (403) so that the text of a file is not shown; add a location with proxy_pass for them",
		x.Name, x.Args[0], files)
	d.Access = append(d.Access, Access{Line: x.Line, Files: files, Regex: re, Deny: true, If: slices.Clone(d.curIf)})
	return true
}

// PHPFiles tells which files a <Files> or <FilesMatch> block that ran them as PHP covers: their extensions; one — files without a script's or
// a page's name, the block itself is to be closed; all — files of every type. Nothing: the expression is too complex to tell.
func PHPFiles(files string, re bool) (exts []string, one, all bool) {
	if filesCover(files, re, "x.png") || filesCover(files, re, "x.woff2") {
		return nil, false, true
	}
	if re {
		if m := extListRe.FindStringSubmatch(files); m != nil {
			return strings.Split(m[1]+m[2], "|"), false, false
		}
		if phListRe.MatchString(files) {
			return []string{"php"}, false, false
		}
		return nil, !openNameRe.MatchString(files), false
	}
	if e, ok := strings.CutPrefix(files, "*."); ok && !strings.ContainsAny(e, "*?[.") {
		return []string{e}, false, false
	}
	if strings.ContainsAny(files, "*?[") {
		return nil, false, false
	}
	if e := strings.TrimPrefix(path.Ext(files), "."); scriptExt(e) || openNameRe.MatchString("."+e) {
		return []string{e}, false, false
	}
	return nil, true, false
}

// noScripts makes the expression of a location without a PHP handler skip scripts: their source would be sent instead.
func noScripts(re, src string) string {
	const skip = `(?!.*` + scriptURI + `)`
	if fixedExtRe.MatchString(src) && !strings.Contains(strings.ToLower(src), "ph") || strings.HasPrefix(re, skip) {
		return re
	}
	if topAlt(re) {
		re = "(?:" + re + ")"
	}
	if !strings.HasPrefix(re, "^") {
		re = "^(?=.*?" + re + ")"
	}
	return "^" + skip + strings.TrimPrefix(re, "^")
}
