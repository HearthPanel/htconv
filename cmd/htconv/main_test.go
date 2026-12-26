// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestConvertApacheDir(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "blog"), 0o755)
	os.WriteFile(filepath.Join(root, ".htaccess"), []byte("Redirect 301 /old /new\n"), 0o644)
	os.WriteFile(filepath.Join(root, "blog", ".htaccess"), []byte("RewriteEngine On\nRewriteRule ^a$ b [L]\n"), 0o644)
	var out, errb bytes.Buffer
	if code := run([]string{"convert", "--from", "apache", "--to", "nginx", root}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, want := range []string{"/old", "/new", "blog/.htaccess:2", "/blog/"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in output:\n%s", want, out.String())
		}
	}
}

func TestConvertStdinNginx(t *testing.T) {
	var out, errb bytes.Buffer
	in := strings.NewReader("location /old { return 301 /new; }\n")
	if code := run([]string{"convert", "--from", "nginx", "--to", "apache", "-"}, in, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "/new") {
		t.Errorf("output:\n%s", out.String())
	}
}

// The files are written inside the directory only: a link of the site's owner does not lead them elsewhere.
func TestOutStaysInside(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	if err := os.Symlink(other, filepath.Join(root, "stats")); err != nil {
		t.Skip(err)
	}
	var out, errb bytes.Buffer
	in := strings.NewReader("location /stats/ { charset utf-8; }\n")
	code := run([]string{"convert", "--from", "nginx", "--to", "apache", "--layout", "dirs", "--out", root, "-"}, in, &out, &errb)
	if fs, _ := os.ReadDir(other); code == 0 || len(fs) > 0 {
		t.Errorf("exit %d, %d files outside: %s", code, len(fs), errb.String())
	}
	in = strings.NewReader("location /docs/ { charset utf-8; }\n")
	if code := run([]string{"convert", "--from", "nginx", "--to", "apache", "--layout", "dirs", "--out", root, "-"}, in, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(root, "docs", ".htaccess")); err != nil {
		t.Error(err)
	}
}

func TestEnglishErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"convert", "--from", "apache", "--to", "nginx", t.TempDir()}, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "no .htaccess files") {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"convert"}, nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "exactly one path") {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
	if code := run([]string{"bogus"}, nil, &out, &errb); code != 2 {
		t.Errorf("exit %d", code)
	}
}

func init() { getenv = func(string) string { return "" } }

// TestLocale: a ru locale switches messages to Russian, --lang overrides the locale, a missing path is a clear error.
func TestLocale(t *testing.T) {
	defer func() { getenv = func(string) string { return "" } }()
	getenv = func(k string) string { return map[string]string{"LANG": "ru_RU.UTF-8"}[k] }
	var out, errb bytes.Buffer
	missing := filepath.Join(t.TempDir(), "nope")
	if code := run([]string{"convert", "--from", "apache", "--to", "nginx", missing}, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "нет такого файла") {
		t.Errorf("ru: exit %d, stderr %q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"convert", "--lang", "en", "--from", "apache", "--to", "nginx", missing}, nil, &out, &errb); code != 1 || errb.String() != missing+": no such file or directory\n" {
		t.Errorf("--lang en: exit %d, stderr %q", code, errb.String())
	}
	errb.Reset()
	// a language without a dictionary: one warning line (in the locale language), then English
	if code := run([]string{"convert", "--lang=de", "x"}, nil, &out, &errb); code != 2 || errb.String() != "no dictionary for language \"de\" — output in English\n--from apache --to nginx or --from nginx --to apache\n" {
		t.Errorf("--lang=de: exit %d, stderr %q", code, errb.String())
	}
}

// TestLangOutput: --lang translates notes and the comments of the output; the help lists the languages.
func TestLangOutput(t *testing.T) {
	f := filepath.Join(t.TempDir(), ".htaccess")
	os.WriteFile(f, []byte("AddType application/wasm .wasm\nRewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\nOptions -Indexes\n"), 0o644)
	for _, c := range []struct{ lang, note string }{
		{"en", "note: .htaccess:1: AddType application/wasm .wasm: already in nginx mime.types"},
		{"ru", "заметка: .htaccess:1: AddType application/wasm .wasm: уже есть в mime.types nginx"},
	} {
		var out, errb bytes.Buffer
		if code := run([]string{"convert", "--lang", c.lang, "--from", "apache", "--to", "nginx", f}, nil, &out, &errb); code != 0 || !strings.Contains(errb.String(), c.note) {
			t.Errorf("%s: exit %d, stderr %q", c.lang, code, errb.String())
		}
		if cyr := regexp.MustCompile(`[а-яё]`).MatchString(out.String() + errb.String()); cyr != (c.lang == "ru") {
			t.Errorf("%s: Cyrillic in output %v:\n%s%s", c.lang, cyr, out.String(), errb.String())
		}
	}
	var out, errb bytes.Buffer
	if run([]string{"--help"}, nil, &out, &errb); !strings.Contains(out.String(), "--lang en|ru") {
		t.Errorf("help: %q", out.String())
	}
	out.Reset()
	if run([]string{"--help", "--lang", "ru"}, nil, &out, &errb); !strings.Contains(out.String(), "перевод правил") {
		t.Errorf("help ru: %q", out.String())
	}
	errb.Reset()
	if run([]string{"convert", "-h"}, nil, &out, &errb); !strings.Contains(errb.String(), "notes and output comments: en, ru") {
		t.Errorf("convert -h: %q", errb.String())
	}
}

// Rules behind a symbolic link are not read, and the notes say so.
func TestLinkedRules(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(root, ".htaccess"), []byte("Redirect 301 /old /new\n"), 0o644)
	os.MkdirAll(filepath.Join(other, "logs", "a"), 0o755)
	os.MkdirAll(filepath.Join(other, "plain"), 0o755)
	os.WriteFile(filepath.Join(other, "logs", "a", ".htaccess"), []byte("Require all denied\n"), 0o644)
	os.MkdirAll(filepath.Join(root, "x"), 0o755)
	for l, to := range map[string]string{"logs": "logs", "plain": "plain", "x/.htaccess": "logs/a/.htaccess", "gone": "gone"} {
		if err := os.Symlink(filepath.Join(other, to), filepath.Join(root, l)); err != nil {
			t.Skip(err)
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"convert", "--from", "apache", "--to", "nginx", root}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, l := range []string{"logs", "x/.htaccess"} {
		if !strings.Contains(errb.String(), " "+l+": a symbolic link") {
			t.Errorf("no note about %s:\n%s", l, errb.String())
		}
	}
	if n := strings.Count(errb.String(), "a symbolic link"); n != 2 {
		t.Errorf("%d notes:\n%s", n, errb.String())
	}
}

// JSON holds UTF-8 only: a byte outside it in a regex becomes \xNN, which nginx compares as the same byte.
func TestJSONBytes(t *testing.T) {
	in := strings.NewReader("<Files \"\xe0\xf5.sql\">\nRequire all denied\n</Files>\nHeader set X-A \"\xe0\"\n")
	var out, errb bytes.Buffer
	if code := run([]string{"convert", "--from", "apache", "--to", "nginx", "--json", "-"}, in, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var r struct {
		Text  string
		Notes []struct{ Text string }
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Text, `\xe0\xf5`) || len(r.Notes) != 1 || !strings.Contains(r.Notes[0].Text, "outside UTF-8") {
		t.Errorf("%s\n%v", r.Text, r.Notes)
	}
}

// Errors carry names from the site: no control characters reach the terminal.
func TestErrorsPrintable(t *testing.T) {
	for _, a := range [][]string{{"apache", "nginx"}, {"nginx", "apache"}} {
		var out, errb bytes.Buffer
		in := strings.NewReader("\x1b[2Jx {\n<a\x1b[2J\n")
		if code := run([]string{"convert", "--from", a[0], "--to", a[1], "-"}, in, &out, &errb); code == 0 || strings.Contains(errb.String(), "\x1b") {
			t.Errorf("exit %d: %q", code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if run([]string{"convert", "--from", "apache", "--to", "nginx", "/no\x1b[2J"}, nil, &out, &errb); strings.Contains(errb.String(), "\x1b") {
		t.Errorf("%q", errb.String())
	}
}
