// SPDX-License-Identifier: Apache-2.0
// Translation of core messages. The core (package webrules) writes notes, parse errors and comments in the output
// in Russian. tools/extract-messages.go collects all its strings with Cyrillic into core-messages.json (key + template with
// %s %d %v %q); here a note's text is matched against the templates, and the translation comes from notes/<lang>.json by key,
// with placeholders {0}, {1}… Substituted values that contain Cyrillic too (a nested error, a fragment) are translated the same way.

import catalog from '../i18n/core-messages.json'
import notesEn from '../i18n/notes/en.json'

export interface CoreMessage {
  key: string
  src: string
}

/** Note dictionaries by language; Russian is the core's source text. Unknown language — English. */
const NOTE_DICTS: Record<string, Record<string, string>> = { en: notesEn }
export const SOURCE_LANG = 'ru'

const CYR = /[Ѐ-ӿ]/
const VERB = /%(%|[sdvq])/g

interface Template {
  key: string
  re: RegExp
  literal: number // length of the constant part: longer templates are more precise
  args: number
}

/** Go format template → regular expression: %s %d %v %q become groups, %% is "%", the rest is literal. */
export function templateRegex(src: string): { re: RegExp; args: number; literal: number } {
  let out = ''
  let args = 0
  let literal = 0
  let last = 0
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  for (const m of src.matchAll(VERB)) {
    const lit = src.slice(last, m.index)
    out += esc(lit)
    literal += lit.length
    if (m[1] === '%') {
      out += '%'
      literal++
    } else {
      out += m[1] === 'd' ? '(-?\\d+)' : '(.*?)' // a value may be empty (e.g. a trailing hint)
      args++
    }
    last = m.index! + m[0].length
  }
  const tail = src.slice(last)
  out += esc(tail)
  literal += tail.length
  return { re: new RegExp('^' + out + '$', 's'), args, literal }
}

/** Number of placeholders in a core template (to check the dictionaries). */
export function verbCount(src: string): number {
  return [...src.matchAll(VERB)].filter((m) => m[1] !== '%').length
}

class Translator {
  private exact = new Map<string, string>()
  private templates: Template[] = []
  private fragments: { src: string; key: string }[] = []

  constructor(messages: CoreMessage[]) {
    for (const m of messages) {
      const { re, args, literal } = templateRegex(m.src)
      if (args === 0) {
        const plain = m.src.replace(/%%/g, '%')
        this.exact.set(plain, m.key)
        if (plain.length >= 6) this.fragments.push({ src: plain, key: m.key })
      } else {
        this.templates.push({ key: m.key, re, literal, args })
      }
    }
    this.templates.sort((a, b) => b.literal - a.literal)
    this.fragments.sort((a, b) => b.src.length - a.src.length)
  }

  /** Translates a core string into a language; complete = false — part of the text stayed in the core's language. */
  translate(text: string, lang: string, depth = 0): { text: string; complete: boolean } {
    if (lang === SOURCE_LANG || !CYR.test(text)) return { text, complete: true }
    const dict = NOTE_DICTS[lang] ?? NOTE_DICTS.en
    const key = this.exact.get(text)
    if (key && dict[key]) return { text: dict[key], complete: true }
    if (depth < 4) {
      for (const tpl of this.templates) {
        const m = tpl.re.exec(text)
        if (!m || !dict[tpl.key]) continue
        let complete = true
        const args = m.slice(1).map((a) => {
          const r = this.translate(a, lang, depth + 1)
          complete &&= r.complete
          return r.text
        })
        return { text: dict[tpl.key].replace(/\{(\d+)\}/g, (s, i: string) => args[Number(i)] ?? s), complete }
      }
      // a message with a known tail appended after a space (the core writes "… only 2xx" + " и 304")
      for (const [plain, k] of this.exact) {
        if (!dict[k] || text.length <= plain.length + 1 || !text.endsWith(' ' + plain)) continue
        const head = this.translate(text.slice(0, -plain.length - 1), lang, depth + 1)
        if (head.complete) return { text: head.text + ' ' + dict[k], complete: true }
      }
    }
    // compound text: translate the known pieces
    let out = text
    for (const f of this.fragments) {
      if (out.includes(f.src) && dict[f.key]) out = out.split(f.src).join(dict[f.key])
    }
    return { text: out, complete: !CYR.test(out) }
  }

  /** "# …" comments in the core output — into the interface language. */
  translateOutput(output: string, lang: string): string {
    if (lang === SOURCE_LANG || !CYR.test(output)) return output
    return output
      .split('\n')
      .map((line) => {
        const m = /^(\s*#\s?)(.*)$/.exec(line)
        if (!m || !CYR.test(m[2])) return line
        return m[1] + this.translate(m[2], lang).text
      })
      .join('\n')
  }
}

export const coreMessages = new Translator(catalog as CoreMessage[])
export const noteDictionaries = NOTE_DICTS
