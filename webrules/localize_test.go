package webrules

import (
	"strings"
	"testing"
)

func TestLocalize(t *testing.T) {
	src := "AddType text/html .html .htm — типы и обработчики задаёт сервер назначения: проверьте вручную"
	notes := []Note{{File: ".htaccess", Line: 3, Text: src}, {Text: "совсем новая заметка без перевода"}}
	got := Localize(notes, "en")
	if got[0].Text != "AddType text/html .html .htm — types and handlers are set by the destination server: check manually" ||
		got[0].Src != src || got[0].Untranslated || got[0].File != ".htaccess" || got[0].Line != 3 {
		t.Errorf("note 0: %+v", got[0])
	}
	if !got[1].Untranslated || got[1].Src != notes[1].Text {
		t.Errorf("note 1: %+v", got[1])
	}
	if notes[0].Src != "" {
		t.Error("Localize changed its input")
	}
	// translating again from a localized note uses Src, not the English text
	if again := Localize(got, "en"); again[0].Text != got[0].Text || again[0].Src != src {
		t.Errorf("again: %+v", again[0])
	}
	if ru := Localize(notes, "ru"); ru[0].Text != src || ru[0].Src != "" {
		t.Errorf("ru: %+v", ru[0])
	}
	ds, err := ParseApache("AddType application/wasm .wasm\n")
	if err != nil {
		t.Fatal(err)
	}
	res := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	if len(res.Notes) == 0 {
		t.Fatal("no notes")
	}
	en := LocalizeResult(res, "en")
	if strings.ContainsAny(en.Text+en.Notes[0].Text, "абвгдеёжзийклмнопрстуфхцчшщъыьэюя") {
		t.Errorf("Cyrillic left: %q %q", en.Text, en.Notes[0].Text)
	}
	if !strings.Contains(strings.Join(Langs(), ","), "en") {
		t.Error("Langs without en")
	}
}
