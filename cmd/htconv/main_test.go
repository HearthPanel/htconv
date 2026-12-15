// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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
