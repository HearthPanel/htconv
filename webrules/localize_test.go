package webrules

import (
	"strings"
	"testing"
)

func TestLocalize(t *testing.T) {
	src := "AddType text/html .html .htm — types and handlers are set by the destination server: check manually"
	ruText := "AddType text/html .html .htm — типы и обработчики задаёт сервер назначения: проверьте вручную"
	notes := []Note{{File: ".htaccess", Line: 3, Text: src}, {Text: "a brand-new note without a translation"}}
	got := Localize(notes, "ru")
	if got[0].Text != ruText || got[0].Src != src || got[0].Untranslated || got[0].File != ".htaccess" || got[0].Line != 3 {
		t.Errorf("note 0: %+v", got[0])
	}
	if !got[1].Untranslated || got[1].Src != notes[1].Text || got[1].Text != notes[1].Text {
		t.Errorf("note 1: %+v", got[1])
	}
	if notes[0].Src != "" {
		t.Error("Localize changed its input")
	}
	// translating again from a localized note uses Src, not the Russian text
	if again := Localize(got, "ru"); again[0].Text != got[0].Text || again[0].Src != src {
		t.Errorf("again: %+v", again[0])
	}
	// English is the source language: notes stay as they are
	if en := Localize(notes, "en"); en[0].Text != src || en[0].Src != "" {
		t.Errorf("en: %+v", en[0])
	}
	ds, err := ParseApache("AddType application/wasm .wasm\n")
	if err != nil {
		t.Fatal(err)
	}
	res := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	if len(res.Notes) == 0 {
		t.Fatal("no notes")
	}
	const cyr = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
	if strings.ContainsAny(res.Text+res.Notes[0].Text, cyr) {
		t.Errorf("Cyrillic in the source output: %q %q", res.Text, res.Notes[0].Text)
	}
	ru := LocalizeResult(res, "ru")
	if !strings.ContainsAny(ru.Notes[0].Text, cyr) || ru.Notes[0].Untranslated {
		t.Errorf("note not translated into ru: %+v", ru.Notes[0])
	}
	if !strings.Contains(strings.Join(Langs(), ","), "en") {
		t.Error("Langs without en")
	}
}
