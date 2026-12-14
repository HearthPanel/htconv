// SPDX-License-Identifier: Apache-2.0

// Package convcli is the command line of the .htaccess ⇄ nginx rules converter: flags, reading site files and
// directories, output (text or JSON) and writing .htaccess. Messages are in Russian (RU) or English (EN).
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
	"sort"
	"strings"

	"github.com/HearthPanel/htconv/webrules"
)

// MaxFile: .htaccess files and nginx directives over 4 MB are clearly not rules.
const MaxFile = 4 << 20

// Lang is the message language: RU or EN.
type Lang int

const (
	RU Lang = iota
	EN
)

type msgs struct {
	from, to, headersMore, nginx, panelAuth, phpPass, front, merge, builtin, layout, out, json         string
	needPath, layoutVal, dirs, outOnly, note, tooBig, noFiles, outside, busy, mapFlag, mapVal, mapOnly string
	lang, langVal, notFound, noAccess, isDir                                                           string
}

var text = [...]msgs{
	RU: {
		from:        "apache (файл .htaccess или каталог сайта со всеми .htaccess) или nginx (директивы уровня server)",
		to:          "nginx или apache",
		headersMore: "в nginx назначения есть headers-more (more_set_headers); то же, что --nginx headers-more",
		nginx:       "nginx назначения: headers-more (модуль headers-more), merge (nginx.org 1.29.3+, add_header_inherit merge; по умолчанию) или plain (без модуля, до 1.29.3)",
		panelAuth:   "защиту паролем включают в панели хостинга: AuthType / AuthUserFile только в заметки",
		phpPass:     "PHP-FPM сайта назначения (значение fastcgi_pass, например unix:/run/php/site.sock): цели «скрипт.php/путь» получают свой location с PATH_INFO",
		front:       "фронт-контроллер сайта назначения, например /index.php: такой же FallbackResource не переводится",
		merge:       "в nginx источника add_header_inherit merge: заголовки server действуют и в location",
		builtin:     "регулярный location сервера-источника вне переводимого текста, например '\\.php$' (можно несколько)",
		layout:      "nginx → apache: single — один корневой .htaccess (директивы location внутри <If>), dirs — директивы простых location /каталог/ в .htaccess этих каталогов",
		out:         "каталог сайта, куда записать .htaccess (существующие не перезаписываются); без него — в вывод",
		json:        "вывод в JSON: {text, files, notes}",
		needPath:    "нужен один путь (или «-» — стандартный ввод)",
		layoutVal:   "--layout single или dirs",
		dirs:        "--from apache --to nginx или --from nginx --to apache",
		outOnly:     "--out — только для --to apache",
		note:        "заметка:",
		tooBig:      "%s: больше %d байт",
		noFiles:     "%s: файлов .htaccess нет",
		outside:     "%s: путь вне каталога сайта",
		busy:        "уже есть %s — не перезаписываю и не сливаю; перенесите правила вручную или выведите их без --out",
		mapFlag:     "таблица RewriteMap для ${ИМЯ:ключ}: ИМЯ=ФАЙЛ (txt) или ИМЯ=dbm:ФАЙЛ (текстовый исходник для httxt2dbm); можно несколько",
		mapVal:      "--map %q: нужно ИМЯ=ФАЙЛ или ИМЯ=dbm:ФАЙЛ",
		mapOnly:     "--map — только для --from apache --to nginx",
		lang:        "язык сообщений: ru или en (по умолчанию — по LC_ALL, LC_MESSAGES, LANG); заметки ядра пока только на русском",
		langVal:     "--lang ru или en",
		notFound:    "%s: нет такого файла или каталога",
		noAccess:    "%s: нет прав на чтение",
		isDir:       "%s: это каталог, нужен файл",
	},
	EN: {
		from:        "apache (an .htaccess file, or a site directory with all its .htaccess files) or nginx (server-level directives)",
		to:          "nginx or apache",
		headersMore: "the target nginx has headers-more (more_set_headers); same as --nginx headers-more",
		nginx:       "target nginx: headers-more (headers-more module), merge (nginx.org 1.29.3+, add_header_inherit merge; default) or plain (no module, before 1.29.3)",
		panelAuth:   "password protection is set up in the hosting panel: AuthType / AuthUserFile go to notes only",
		phpPass:     "PHP-FPM of the target site (fastcgi_pass value, e.g. unix:/run/php/site.sock): \"script.php/path\" targets get their own location with PATH_INFO",
		front:       "front controller of the target site, e.g. /index.php: the same FallbackResource is not converted",
		merge:       "the source nginx has add_header_inherit merge: server-level headers apply inside locations too",
		builtin:     "a regex location of the source server outside the converted text, e.g. '\\.php$' (repeatable)",
		layout:      "nginx → apache: single — one root .htaccess (location directives inside <If>), dirs — directives of plain location /dir/ go to that directory's .htaccess",
		out:         "site directory to write .htaccess files to (existing files are never overwritten); without it — standard output",
		json:        "JSON output: {text, files, notes}",
		needPath:    "exactly one path is needed (or \"-\" for standard input)",
		layoutVal:   "--layout single or dirs",
		dirs:        "--from apache --to nginx or --from nginx --to apache",
		outOnly:     "--out works only with --to apache",
		note:        "note:",
		tooBig:      "%s: larger than %d bytes",
		noFiles:     "%s: no .htaccess files",
		outside:     "%s: path outside the site directory",
		busy:        "%s already exist(s) — not overwriting or merging; move the rules by hand or print them without --out",
		mapFlag:     "RewriteMap table for ${NAME:key}: NAME=FILE (txt) or NAME=dbm:FILE (the text source for httxt2dbm); repeatable",
		mapVal:      "--map %q: expected NAME=FILE or NAME=dbm:FILE",
		mapOnly:     "--map works only with --from apache --to nginx",
		lang:        "message language: ru or en (default: from LC_ALL, LC_MESSAGES, LANG); converter notes are in Russian for now",
		langVal:     "--lang ru or en",
		notFound:    "%s: no such file or directory",
		noAccess:    "%s: permission denied",
		isDir:       "%s: is a directory, a file is needed",
	},
}

// LangFromEnv picks the language like other command line tools: the first set variable of LC_ALL, LC_MESSAGES,
// LANG; "ru…" gives RU, another locale EN, none (or C / POSIX) gives def.
func LangFromEnv(def Lang, getenv func(string) string) Lang {
	for _, v := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if l := getenv(v); l != "" {
			return parseLocale(l, def)
		}
	}
	return def
}

func parseLocale(l string, def Lang) Lang {
	l = strings.ToLower(l)
	switch {
	case strings.HasPrefix(l, "ru"):
		return RU
	case l == "c" || l == "posix" || strings.HasPrefix(l, "c.") || strings.HasPrefix(l, "posix."):
		return def
	}
	return EN
}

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

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// Run parses flags and translates; name is the command name for the flags help ("rules convert", "convert"); lang
// is the default language, --lang overrides it. Exit codes: 0 done, 1 read, parse or write error, 2 invalid arguments.
func Run(lang Lang, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if v, ok := langArg(args); ok {
		switch v {
		case "ru":
			lang = RU
		case "en":
			lang = EN
		default:
			fmt.Fprintln(stderr, text[lang].langVal)
			return 2
		}
	}
	m := text[lang]
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.String("lang", "", m.lang)
	from := fl.String("from", "", m.from)
	to := fl.String("to", "", m.to)
	headersMore := fl.Bool("headers-more", false, m.headersMore)
	target := fl.String("nginx", "", m.nginx)
	panelAuth := fl.Bool("panel-auth", false, m.panelAuth)
	phpPass := fl.String("php-pass", "", m.phpPass)
	front := fl.String("front", "", m.front)
	merge := fl.Bool("header-inherit-merge", false, m.merge)
	var builtin multiFlag
	fl.Var(&builtin, "builtin-location", m.builtin)
	var mapFiles multiFlag
	fl.Var(&mapFiles, "map", m.mapFlag)
	layout := fl.String("layout", "single", m.layout)
	outDir := fl.String("out", "", m.out)
	asJSON := fl.Bool("json", false, m.json)
	if err := fl.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fl.NArg() != 1 {
		fmt.Fprintln(stderr, m.needPath)
		return 2
	}
	path := fl.Arg(0)
	var res webrules.Result
	switch {
	case *from == "apache" && *to == "nginx":
		dirs, err := loadHtaccess(m, path, stdin)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		maps, code := loadMaps(m, mapFiles, stderr)
		if code != 0 {
			return code
		}
		res = webrules.ToNginx(dirs, webrules.Options{FrontController: *front, HeadersMore: *headersMore, NginxTarget: *target, PanelAuth: *panelAuth, PHPPass: *phpPass, Maps: maps})
	case *from == "nginx" && *to == "apache":
		if len(mapFiles) > 0 {
			fmt.Fprintln(stderr, m.mapOnly)
			return 2
		}
		text, name, err := readRules(m, path, stdin)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		ds, err := webrules.ParseNginx(text)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			return 1
		}
		if *layout != "single" && *layout != "dirs" {
			fmt.Fprintln(stderr, m.layoutVal)
			return 2
		}
		res = webrules.ToApache(ds, webrules.ApacheOptions{File: name, BuiltinRegex: builtin, HeaderInheritMerge: *merge, Split: *layout == "dirs"})
	default:
		fmt.Fprintln(stderr, m.dirs)
		return 2
	}
	if *outDir != "" {
		if *to != "apache" {
			fmt.Fprintln(stderr, m.outOnly)
			return 2
		}
		if err := writeHtaccess(m, *outDir, res); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, n := range res.Notes {
			fmt.Fprintln(stderr, m.note, n)
		}
		return 0
	}
	if *asJSON {
		type note struct {
			File string `json:"file"`
			Line int    `json:"line"`
			Text string `json:"text"`
		}
		out := struct {
			Text  string            `json:"text"`
			Files map[string]string `json:"files,omitempty"`
			Notes []note            `json:"notes"`
		}{Text: res.Text, Files: res.Files, Notes: []note{}}
		for _, n := range res.Notes {
			out.Notes = append(out.Notes, note{n.File, n.Line, n.Text})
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
		fmt.Fprintln(stderr, m.note, n)
	}
	return 0
}

// loadMaps loads RewriteMap tables from --map NAME=[txt:|dbm:]FILE flags.
func loadMaps(m msgs, specs []string, stderr io.Writer) (map[string]*webrules.Map, int) {
	if len(specs) == 0 {
		return nil, 0
	}
	maps := map[string]*webrules.Map{}
	for _, sp := range specs {
		name, file, ok := strings.Cut(sp, "=")
		if !ok || name == "" || file == "" || file == "-" {
			fmt.Fprintf(stderr, m.mapVal+"\n", sp)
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
			fmt.Fprintln(stderr, err)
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
		return fmt.Errorf(m.notFound, path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf(m.noAccess, path)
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
			return "", "", fmt.Errorf(m.isDir, path)
		}
		r, name = f, filepath.Base(path)
	}
	b, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return "", "", err
	}
	if len(b) > MaxFile {
		return "", "", fmt.Errorf(m.tooBig, name, MaxFile)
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
		return nil, fmt.Errorf(m.noFiles, path)
	}
	return dirs, nil
}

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
			return fmt.Errorf(m.outside, f)
		}
		if _, err := os.Lstat(filepath.Join(root, f)); err == nil {
			busy = append(busy, f)
		}
	}
	if len(busy) > 0 {
		return fmt.Errorf(m.busy, strings.Join(busy, ", "))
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
