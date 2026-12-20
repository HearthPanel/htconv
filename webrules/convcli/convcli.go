// SPDX-License-Identifier: Apache-2.0

// Package convcli is the command line of the .htaccess ⇄ nginx rules converter: flags, reading site files and
// directories, output (text or JSON) and writing .htaccess. Messages, notes and output comments are in the language of
// --lang or the locale (dictionaries in the webrules/i18n package).
package convcli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/HearthPanel/htconv/webrules"
	"github.com/HearthPanel/htconv/webrules/i18n"
)

// MaxFile: .htaccess files and nginx directives over 4 MB are clearly not rules.
const MaxFile = 4 << 20

// Lang is a language code: the name of a dictionary i18n/<code>.json of the webrules package ("ru", "en", …).
type Lang = string

const (
	RU Lang = "ru"
	EN Lang = "en"
)

// msgs gives a command line message of one language (English when that language lacks it).
type msgs func(key string) string

func messages(lang Lang) msgs { return func(k string) string { return i18n.CLI(lang, k) } }

// flagDefaultRe is the flag package's "(default …)" note at the end of a flag description.
var flagDefaultRe = regexp.MustCompile(`(?m) \(default (.+)\)$`)

// printDefaults is fl.PrintDefaults with the "(default …)" note in the help language (format: "(по умолчанию %s)").
func printDefaults(fl *flag.FlagSet, format string) {
	out := fl.Output()
	var b strings.Builder
	fl.SetOutput(&b)
	fl.PrintDefaults()
	fl.SetOutput(out)
	fmt.Fprint(out, flagDefaultRe.ReplaceAllStringFunc(b.String(), func(s string) string {
		return " " + fmt.Sprintf(format, flagDefaultRe.FindStringSubmatch(s)[1])
	}))
}

// LangFromEnv picks the language by the locale (i18n.FromEnv): ru_RU.UTF-8 → ru; no locale, C / POSIX or a language
// without a dictionary → English, without a warning (--lang warns, a locale does not).
func LangFromEnv(getenv func(string) string) Lang { return i18n.FromEnv(getenv, i18n.Has) }

// Langs lists the available languages for the help: "en, ru".
func Langs() string { return strings.Join(i18n.Langs(), ", ") }

// langArg finds --lang in args before parsing, so that the flags help and errors are already in that language.
func langArg(args []string) (string, bool) {
	for i, a := range args {
		if a == "--" {
			break
		}
		for _, p := range []string{"--lang", "-lang"} {
			if a == p && i+1 < len(args) {
				return args[i+1], true
			}
			if v, ok := strings.CutPrefix(a, p+"="); ok {
				return v, true
			}
		}
	}
	return "", false
}

// PickLang applies --lang from args over the default: a language without a dictionary gives English and one warning
// line on stderr.
func PickLang(lang Lang, args []string, stderr io.Writer) Lang {
	v, ok := langArg(args)
	if !ok {
		return lang
	}
	if v = strings.ToLower(strings.TrimSpace(v)); i18n.Has(v) {
		return v
	}
	// in the language of the output that follows, not of the locale
	fmt.Fprintf(stderr, i18n.CLI(EN, "noLang")+"\n", v)
	return EN
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// Run parses flags and translates; name is the full command for the flags help ("hp-migrate rules convert",
// "htconv convert"); lang
// is the default language, --lang overrides it. Exit codes: 0 done, 1 read, parse or write error, 2 invalid arguments.
func Run(lang Lang, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	lang = PickLang(lang, args, stderr)
	m := messages(lang)
	tr := func(s string) string { t, _ := i18n.Text(s, lang); return t }
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() {
		fmt.Fprintf(fl.Output(), m("flagsUsage")+"\n", name)
		printDefaults(fl, m("flagDefault"))
	}
	fl.String("lang", "", fmt.Sprintf(m("lang"), Langs()))
	from := fl.String("from", "", m("from"))
	to := fl.String("to", "", m("to"))
	headersMore := fl.Bool("headers-more", false, m("headersMore"))
	target := fl.String("nginx", "", m("nginx"))
	panelAuth := fl.Bool("panel-auth", false, m("panelAuth"))
	phpPass := fl.String("php-pass", "", m("phpPass"))
	front := fl.String("front", "", m("front"))
	merge := fl.Bool("header-inherit-merge", false, m("merge"))
	var builtin multiFlag
	fl.Var(&builtin, "builtin-location", m("builtin"))
	var mapFiles multiFlag
	fl.Var(&mapFiles, "map", m("mapFlag"))
	layout := fl.String("layout", "single", m("layout"))
	outDir := fl.String("out", "", m("out"))
	asJSON := fl.Bool("json", false, m("json"))
	if err := fl.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fl.NArg() != 1 {
		fmt.Fprintln(stderr, m("needPath"))
		return 2
	}
	path := fl.Arg(0)
	var res webrules.Result
	switch {
	case *from == "apache" && *to == "nginx":
		dirs, err := loadHtaccess(m, path, stdin)
		if err != nil {
			fmt.Fprintln(stderr, tr(err.Error()))
			return 1
		}
		maps, code := loadMaps(m, tr, mapFiles, stderr)
		if code != 0 {
			return code
		}
		res = webrules.ToNginx(dirs, webrules.Options{FrontController: *front, HeadersMore: *headersMore, NginxTarget: *target, PanelAuth: *panelAuth, PHPPass: *phpPass, Maps: maps})
	case *from == "nginx" && *to == "apache":
		if len(mapFiles) > 0 {
			fmt.Fprintln(stderr, m("mapOnly"))
			return 2
		}
		text, name, err := readRules(m, path, stdin)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		ds, err := webrules.ParseNginx(text)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %s\n", name, tr(err.Error()))
			return 1
		}
		if *layout != "single" && *layout != "dirs" {
			fmt.Fprintln(stderr, m("layoutVal"))
			return 2
		}
		res = webrules.ToApache(ds, webrules.ApacheOptions{File: name, BuiltinRegex: builtin, HeaderInheritMerge: *merge, Split: *layout == "dirs"})
	default:
		fmt.Fprintln(stderr, m("dirs"))
		return 2
	}
	res = webrules.LocalizeResult(res, lang)
	if *outDir != "" {
		if *to != "apache" {
			fmt.Fprintln(stderr, m("outOnly"))
			return 2
		}
		if err := writeHtaccess(m, *outDir, res); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, n := range res.Notes {
			fmt.Fprintln(stderr, m("note"), n)
		}
		return 0
	}
	if *asJSON {
		type note struct {
			File string `json:"file"`
			Line int    `json:"line"`
			Text string `json:"text"`
			// Src is the source (Russian) note when text is a translation.
			Src string `json:"src,omitempty"`
		}
		out := struct {
			Text  string            `json:"text"`
			Files map[string]string `json:"files,omitempty"`
			Notes []note            `json:"notes"`
		}{Text: res.Text, Files: res.Files, Notes: []note{}}
		for _, n := range res.Notes {
			out.Notes = append(out.Notes, note{n.File, n.Line, n.Text, n.Src})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	fmt.Fprint(stdout, res.Text)
	for _, f := range sortedKeys(res.Files) {
		fmt.Fprintf(stdout, "\n# ---- %s ----\n%s", f, res.Files[f])
	}
	for _, n := range res.Notes {
		fmt.Fprintln(stderr, m("note"), n)
	}
	return 0
}

// loadMaps loads RewriteMap tables from --map NAME=[txt:|dbm:]FILE flags.
func loadMaps(m msgs, tr func(string) string, specs []string, stderr io.Writer) (map[string]*webrules.Map, int) {
	if len(specs) == 0 {
		return nil, 0
	}
	maps := map[string]*webrules.Map{}
	for _, sp := range specs {
		name, file, ok := strings.Cut(sp, "=")
		if !ok || name == "" || file == "" || file == "-" {
			fmt.Fprintf(stderr, m("mapVal")+"\n", sp)
			return nil, 2
		}
		kind := webrules.MapTxt
		for _, k := range []string{webrules.MapTxt, webrules.MapDbm} {
			if strings.HasPrefix(file, k+":") {
				kind, file = k, file[len(k)+1:]
			}
		}
		data, base, err := readRules(m, file, nil)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return nil, 1
		}
		mp, err := webrules.ParseMap(base, kind, data)
		if err != nil {
			fmt.Fprintln(stderr, tr(err.Error()))
			return nil, 1
		}
		maps[name] = mp
	}
	return maps, 0
}

// fileErr turns a missing or unreadable path into a message in the output language; other errors stay as they are.
func fileErr(m msgs, path string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf(m("notFound"), path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf(m("noAccess"), path)
	}
	return err
}

func readRules(m msgs, path string, stdin io.Reader) (string, string, error) {
	var r io.Reader = stdin
	name := "stdin"
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", "", fileErr(m, path, err)
		}
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.IsDir() {
			return "", "", fmt.Errorf(m("isDir"), path)
		}
		r, name = f, filepath.Base(path)
	}
	b, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return "", "", err
	}
	if len(b) > MaxFile {
		return "", "", fmt.Errorf(m("tooBig"), name, MaxFile)
	}
	return string(b), name, nil
}

// loadHtaccess loads a file (or "-") as the root .htaccess, a directory as all .htaccess inside (symlinks not followed).
func loadHtaccess(m msgs, path string, stdin io.Reader) ([]*webrules.Dir, error) {
	st := fs.FileInfo(nil)
	if path != "-" {
		var err error
		if st, err = os.Stat(path); err != nil {
			return nil, fileErr(m, path, err)
		}
	}
	load := func(file, dir, name string) (*webrules.Dir, error) {
		text, _, err := readRules(m, file, stdin)
		if err != nil {
			return nil, err
		}
		ds, err := webrules.ParseApache(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		return webrules.LoadApache(dir, name, ds), nil
	}
	if st == nil || !st.IsDir() {
		d, err := load(path, "/", ".htaccess")
		if err != nil {
			return nil, err
		}
		return []*webrules.Dir{d}, nil
	}
	var files []string
	err := filepath.WalkDir(path, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return fileErr(m, p, err)
		}
		if e.Type().IsRegular() && e.Name() == ".htaccess" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var dirs []*webrules.Dir
	for _, f := range files {
		rel, _ := filepath.Rel(path, filepath.Dir(f))
		dir := "/"
		name := ".htaccess"
		if rel != "." {
			dir = "/" + filepath.ToSlash(rel) + "/"
			name = filepath.ToSlash(rel) + "/.htaccess"
		}
		d, err := load(f, dir, name)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, d)
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf(m("noFiles"), path)
	}
	return dirs, nil
}

// localize puts the result into the output language: the "# …" comments of the text and files, and the notes.
func sortedKeys(m map[string]string) []string {
	var k []string
	for f := range m {
		k = append(k, f)
	}
	sort.Strings(k)
	return k
}

// writeHtaccess writes the root and subdirectory .htaccess files into the site directory. An existing file is left
// alone: rules are not merged silently; instead an error lists them and nothing is written.
func writeHtaccess(m msgs, root string, res webrules.Result) error {
	files := map[string]string{".htaccess": res.Text}
	for f, t := range res.Files {
		files[f] = t
	}
	var busy []string
	for _, f := range sortedKeys(files) {
		if strings.Contains(f, "..") || filepath.IsAbs(f) {
			return fmt.Errorf(m("outside"), f)
		}
		if _, err := os.Lstat(filepath.Join(root, f)); err == nil {
			busy = append(busy, f)
		}
	}
	if len(busy) > 0 {
		return fmt.Errorf(m("busy"), strings.Join(busy, ", "))
	}
	for _, f := range sortedKeys(files) {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		if _, err := fh.WriteString(files[f]); err != nil {
			fh.Close()
			return err
		}
		if err := fh.Close(); err != nil {
			return err
		}
	}
	return nil
}
