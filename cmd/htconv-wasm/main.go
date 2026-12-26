// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

// Command htconv-wasm is the .htaccess ⇄ nginx rules converter (package webrules) for the browser: the htconv.dev site.
// Build: GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w".
//
// It exposes one function on the global object: htconvConvert(direction, text, options) → object
//
//	{ output: string, notes: [{line, text, src, untranslated}], error: string, errorSrc: string, errorLine: number }
//
// direction is "apache2nginx" or "nginx2apache"; options is an object {lang, nginxTarget, headersMore, headerInheritMerge, phpPass} (may be absent);
// lang is the language of notes, errors and output comments (webrules.LocalizeResult, dictionaries webrules/i18n/<lang>.json):
// "en" or empty — the core's own (English) text, a language without a dictionary — English too. src is the note's original text,
// untranslated is true when part of it had no translation; errorSrc is the error's original text.
// nginxTarget is "merge" (default), "headers-more" or "plain", see webrules.Options.NginxTarget;
// phpPass is the site's PHP fastcgi_pass value (webrules.Options.PHPPass); a value that does not look like an address counts as empty.
// options.maps is an array of RewriteMap tables [{name, kind: "txt"|"dbm", file, text}] for ${name:key} (webrules.Options.Maps,
// as htconv convert --map); a table that does not parse is skipped — htconvParseMap(kind, file, text, lang) → {entries, error} checks it.
// The second function is htconvConvertFiles(files, options): several .htaccess files of one site, files is an array
// [{dir: "/", text}, {dir: "/blog/", text}, …], dir is the file's directory from the site root. The result is the same; notes and the error
// carry file — "/blog/.htaccess" (errorFile for the error). Directories work as in htconv convert: one nginx config for the server.
// htconvTranslate(text, lang) → {text, complete} and htconvTranslateOutput(output, lang) → string translate a core message
// and the comments of converted output (webrules.TranslateText / TranslateOutput).
// The rules text is sent nowhere: the function works only in the page's memory.
package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"syscall/js"

	"github.com/HearthPanel/htconv/webrules"
	"github.com/HearthPanel/htconv/webrules/i18n"
)

// Options are the conversion settings the site shows.
type Options struct {
	// HeadersMore: headers via more_set_headers (headers-more module), otherwise add_header … always.
	HeadersMore bool
	// NginxTarget is the destination nginx: "merge", "headers-more" or "plain"; empty — decided by HeadersMore.
	NginxTarget string
	// HeaderInheritMerge: the nginx source has add_header_inherit merge (nginx.org 1.29+).
	HeaderInheritMerge bool
	// PHPPass is the site's PHP fastcgi_pass: "script.php/path" targets get their own location with PATH_INFO.
	PHPPass string
	// Maps are the RewriteMap tables by name (.htaccess → nginx only).
	Maps map[string]*webrules.Map
	// Lang is the language of notes, errors and output comments; empty — the core's own (English) text.
	Lang string
}

// sourceLang is the core's own language: its texts are returned as they are.
const sourceLang = i18n.Source

// say picks this command's own message in the language: Russian for "ru", English otherwise.
func say(lang, en, ru string) string {
	if lang == "ru" {
		return ru
	}
	return en
}

// translate is webrules.TranslateText; empty lang keeps the source text.
func translate(s, lang string) (string, bool) {
	if lang == "" || lang == sourceLang || s == "" {
		return s, true
	}
	return webrules.TranslateText(s, lang)
}

// maxMaps and maxMapBytes limit the tables taken at once: the page shows the same limits.
const (
	maxMaps     = 20
	maxMapBytes = 2 << 20
)

// mapNameRe is a table name as written in ${name:key}: no spaces, braces, ":" or "|".
var mapNameRe = regexp.MustCompile(`^[^\s{}:|$%\\]{1,100}$`)

// parseMap reads one table; kind other than txt/dbm counts as txt.
func parseMap(kind, file, text, lang string) (*webrules.Map, error) {
	if kind != webrules.MapDbm {
		kind = webrules.MapTxt
	}
	if len(text) > maxMapBytes {
		return nil, fmt.Errorf(say(lang, "table %s: larger than %d MB", "таблица %s: больше %d МБ"), file, maxMapBytes>>20)
	}
	return webrules.ParseMap(file, kind, text)
}

// phpPassRe is an allowed fastcgi_pass value: a unix socket, host[:port], [IPv6]:port or an upstream name.
// No spaces or ";" — the value goes into the config as is.
var phpPassRe = regexp.MustCompile(`^(unix:/[A-Za-z0-9/._-]{1,200}|[A-Za-z0-9._-]{1,253}(:[0-9]{1,5})?|\[[0-9A-Fa-f:.]{2,45}\]:[0-9]{1,5})$`)

type note struct {
	File         string
	Line         int
	Text         string
	Src          string
	Untranslated bool
}

type result struct {
	Output    string
	Notes     []note
	Error     string
	ErrorSrc  string
	ErrorLine int
	ErrorFile string
}

func (r result) js() js.Value {
	notes := make([]any, len(r.Notes))
	for i, n := range r.Notes {
		src := n.Src
		if src == "" {
			src = n.Text
		}
		notes[i] = map[string]any{"file": n.File, "line": n.Line, "text": n.Text, "src": src, "untranslated": n.Untranslated}
	}
	errSrc := r.ErrorSrc
	if errSrc == "" {
		errSrc = r.Error
	}
	return js.ValueOf(map[string]any{"output": r.Output, "notes": notes, "error": r.Error, "errorSrc": errSrc, "errorLine": r.ErrorLine, "errorFile": r.ErrorFile})
}

// File is one .htaccess for htconvConvertFiles.
type File struct {
	Dir  string
	Text string
}

// maxFiles is how many .htaccess files are converted at once: more than that is a job for htconv convert on the server.
const maxFiles = 200

// dirRe is the file's directory: from the site root, segments of letters, digits and . _ ~ @ + - (no "..").
var dirRe = regexp.MustCompile(`^/(?:[\p{L}\p{N}._~@+-]+/)*$`)

// CleanDir normalizes a directory to "/blog/": "blog", "/blog", "\\blog\\" give the same. Empty is the root. An error gives false.
func CleanDir(s string) (string, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\\", "/")
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if !strings.HasSuffix(s, "/") {
		s += "/"
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if !dirRe.MatchString(s) {
		return "", false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return s, true
}

// convertFiles converts several .htaccess files of a site into one nginx config.
func convertFiles(files []File, o Options) (r result) {
	defer func() {
		if p := recover(); p != nil {
			r = result{Error: fmt.Sprintf("internal error: %v", p)}
		}
	}()
	if len(files) == 0 {
		return result{}
	}
	if len(files) > maxFiles {
		return result{Error: fmt.Sprintf(say(o.Lang, "more than %d files: convert the whole site with htconv convert",
			"больше %d файлов: переводите весь сайт командой htconv convert"), maxFiles)}
	}
	seen := map[string]bool{}
	dirs := make([]*webrules.Dir, 0, len(files))
	for _, f := range files {
		dir, ok := CleanDir(f.Dir)
		if !ok {
			return result{Error: fmt.Sprintf(say(o.Lang, "invalid directory %s: a path from the site root, e.g. /blog/",
				"неверный каталог %s: путь от корня сайта, например /blog/"), strconv.Quote(f.Dir)), ErrorFile: f.Dir + ".htaccess"}
		}
		name := dir + ".htaccess"
		if seen[dir] {
			return result{Error: fmt.Sprintf(say(o.Lang, "directory %s is given twice", "каталог %s указан дважды"), dir), ErrorFile: name}
		}
		seen[dir] = true
		ds, err := webrules.ParseApache(f.Text)
		if err != nil {
			e := parseErr(err, o.Lang)
			e.ErrorFile = name
			return e
		}
		dirs = append(dirs, webrules.LoadApache(dir, name, ds))
	}
	return fromResult(webrules.ToNginx(dirs, webrules.Options{HeadersMore: o.HeadersMore, NginxTarget: o.NginxTarget, PHPPass: o.PHPPass, Maps: o.Maps}), o.Lang)
}

// fromResult translates a core result into lang (empty — as is) and copies it.
func fromResult(res webrules.Result, lang string) (r result) {
	if lang != "" && lang != sourceLang {
		res = webrules.LocalizeResult(res, lang)
	}
	r.Output = res.Text
	r.Notes = make([]note, 0, len(res.Notes))
	for _, n := range res.Notes {
		r.Notes = append(r.Notes, note{File: n.File, Line: n.Line, Text: n.Text, Src: n.Src, Untranslated: n.Untranslated})
	}
	return r
}

// errLine is the line number from a parse error of the core ("line 3: …").
var errLine = regexp.MustCompile(`^line (\d+):`)

func convert(direction, text string, o Options) (r result) {
	defer func() {
		if p := recover(); p != nil {
			r = result{Error: fmt.Sprintf("internal error: %v", p)}
		}
	}()
	var res webrules.Result
	switch direction {
	case "apache2nginx":
		ds, err := webrules.ParseApache(text)
		if err != nil {
			return parseErr(err, o.Lang)
		}
		d := webrules.LoadApache("/", ".htaccess", ds)
		res = webrules.ToNginx([]*webrules.Dir{d}, webrules.Options{HeadersMore: o.HeadersMore, NginxTarget: o.NginxTarget, PHPPass: o.PHPPass, Maps: o.Maps})
	case "nginx2apache":
		ds, err := webrules.ParseNginx(text)
		if err != nil {
			return parseErr(err, o.Lang)
		}
		res = webrules.ToApache(ds, webrules.ApacheOptions{File: "nginx", HeaderInheritMerge: o.HeaderInheritMerge})
	default:
		return result{Error: "unknown direction " + strconv.Quote(direction)}
	}
	r = fromResult(res, o.Lang)
	for i := range r.Notes {
		r.Notes[i].File = "" // one file: no name needed in the notes
	}
	return r
}

// parseErr takes the line number from the original text, then translates the error into lang.
func parseErr(err error, lang string) result {
	r := result{ErrorSrc: err.Error()}
	if m := errLine.FindStringSubmatch(r.ErrorSrc); m != nil {
		r.ErrorLine, _ = strconv.Atoi(m[1])
	}
	r.Error, _ = translate(r.ErrorSrc, lang)
	return r
}

func options(v js.Value) (o Options) {
	if v.Type() != js.TypeObject {
		return o
	}
	o.Lang = str(v.Get("lang"))
	o.HeadersMore = v.Get("headersMore").Truthy()
	o.HeaderInheritMerge = v.Get("headerInheritMerge").Truthy()
	if t := v.Get("nginxTarget"); t.Type() == js.TypeString {
		o.NginxTarget = t.String()
	}
	if p := v.Get("phpPass"); p.Type() == js.TypeString && phpPassRe.MatchString(p.String()) {
		o.PHPPass = p.String()
	}
	if m := v.Get("maps"); m.Type() == js.TypeObject {
		for i := 0; i < m.Length() && len(o.Maps) < maxMaps; i++ {
			t := m.Index(i)
			if t.Type() != js.TypeObject {
				continue
			}
			name, kind, file, text := str(t.Get("name")), str(t.Get("kind")), str(t.Get("file")), str(t.Get("text"))
			if !mapNameRe.MatchString(name) {
				continue
			}
			if file == "" {
				file = name
			}
			mp, err := parseMap(kind, file, text, o.Lang)
			if err != nil {
				continue
			}
			if o.Maps == nil {
				o.Maps = map[string]*webrules.Map{}
			}
			o.Maps[name] = mp
		}
	}
	return o
}

func str(v js.Value) string {
	if v.Type() == js.TypeString {
		return v.String()
	}
	return ""
}

func main() {
	js.Global().Set("htconvConvert", js.FuncOf(func(_ js.Value, args []js.Value) any {
		get := func(i int) string {
			if i < len(args) && args[i].Type() == js.TypeString {
				return args[i].String()
			}
			return ""
		}
		var o Options
		if len(args) > 2 {
			o = options(args[2])
		}
		return convert(get(0), get(1), o).js()
	}))
	js.Global().Set("htconvConvertFiles", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) == 0 || args[0].Type() != js.TypeObject {
			return result{Error: "files: expected an array"}.js()
		}
		var o Options
		if len(args) > 1 {
			o = options(args[1])
		}
		n := args[0].Length()
		if n > maxFiles {
			return convertFiles(make([]File, n), Options{Lang: o.Lang}).js()
		}
		files := make([]File, 0, n)
		for i := 0; i < n; i++ {
			f := args[0].Index(i)
			if f.Type() != js.TypeObject {
				continue
			}
			var x File
			if d := f.Get("dir"); d.Type() == js.TypeString {
				x.Dir = d.String()
			}
			if t := f.Get("text"); t.Type() == js.TypeString {
				x.Text = t.String()
			}
			files = append(files, x)
		}
		return convertFiles(files, o).js()
	}))
	js.Global().Set("htconvParseMap", js.FuncOf(func(_ js.Value, args []js.Value) any {
		get := func(i int) string {
			if i < len(args) {
				return str(args[i])
			}
			return ""
		}
		lang := get(3)
		mp, err := parseMap(get(0), get(1), get(2), lang)
		if err != nil {
			msg, _ := translate(err.Error(), lang)
			return js.ValueOf(map[string]any{"entries": 0, "error": msg})
		}
		return js.ValueOf(map[string]any{"entries": len(mp.Entries), "error": ""})
	}))
	js.Global().Set("htconvTranslate", js.FuncOf(func(_ js.Value, args []js.Value) any {
		var text, lang string
		if len(args) > 0 {
			text = str(args[0])
		}
		if len(args) > 1 {
			lang = str(args[1])
		}
		t, ok := translate(text, lang)
		return js.ValueOf(map[string]any{"text": t, "complete": ok})
	}))
	js.Global().Set("htconvTranslateOutput", js.FuncOf(func(_ js.Value, args []js.Value) any {
		var out, lang string
		if len(args) > 0 {
			out = str(args[0])
		}
		if len(args) > 1 {
			lang = str(args[1])
		}
		if lang == "" || lang == sourceLang {
			return out
		}
		return webrules.TranslateOutput(out, lang)
	}))
	js.Global().Set("htconvReady", true)
	select {}
}
