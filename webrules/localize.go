package webrules

import "github.com/HearthPanel/htconv/webrules/i18n"

// Langs returns the codes of the languages with a dictionary (see i18n/<lang>.json), sorted.
func Langs() []string { return i18n.Langs() }

// TranslateText translates one source-language message (a note or an error text) into lang.
// ok is false when part of the text had no translation and stays in the source language.
// An unknown lang falls back to English; the source language returns s unchanged.
func TranslateText(s, lang string) (string, bool) { return i18n.Text(s, lang) }

// TranslateOutput translates the comment lines (# …) of converted output into lang; directives stay as they are.
func TranslateOutput(out, lang string) string { return i18n.Output(out, lang) }

// Localize returns notes with Text translated into lang, the original in Src and Untranslated set
// when some of the text had no translation. For the source language the notes are returned as they are.
func Localize(notes []Note, lang string) []Note {
	if lang == i18n.Source || len(notes) == 0 {
		return notes
	}
	out := make([]Note, len(notes))
	for i, n := range notes {
		src := n.Text
		if n.Src != "" {
			src = n.Src
		}
		t, ok := i18n.Text(src, lang)
		n.Text, n.Src, n.Untranslated = t, src, !ok
		out[i] = n
	}
	return out
}

// LocalizeResult translates the notes, Text and Files of a conversion result into lang.
func LocalizeResult(res Result, lang string) Result {
	if lang == i18n.Source {
		return res
	}
	res.Text = i18n.Output(res.Text, lang)
	if res.Files != nil {
		files := make(map[string]string, len(res.Files))
		for f, t := range res.Files {
			files[f] = i18n.Output(t, lang)
		}
		res.Files = files
	}
	res.Notes = Localize(res.Notes, lang)
	return res
}
