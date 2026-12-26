// SPDX-License-Identifier: Apache-2.0
// Interface dictionaries: src/i18n/locales/<lang>.json, flat keys "section.name". English is the main and fallback language:
// a key missing from a language's dictionary is taken from English. New language: a dictionary file (with "lang.name",
// the language's own name for the switch) + a line in LANGS.

import en from './locales/en.json'
import ru from './locales/ru.json'

export type Dict = Record<string, string>

export const LANGS: { code: string; name: string; dict: Dict }[] = [
  { code: 'en', name: en['lang.name'], dict: en },
  { code: 'ru', name: ru['lang.name'], dict: ru },
]

export const DEFAULT_LANG = 'en'
const STORE_KEY = 'htconv.lang'

let current = DEFAULT_LANG

export function lang(): string {
  return current
}

/** Language from the browser's list (navigator.languages), otherwise English. */
export function detectLang(preferred: readonly string[]): string {
  for (const p of preferred) {
    const base = p.toLowerCase().split('-')[0]
    if (LANGS.some((l) => l.code === base)) return base
  }
  return DEFAULT_LANG
}

/** The language the user chose (with the switch or a link), otherwise null. */
export function savedLang(): string | null {
  try {
    const saved = localStorage.getItem(STORE_KEY)
    if (saved && LANGS.some((l) => l.code === saved)) return saved
  } catch {
    /* localStorage unavailable — not a problem */
  }
  return null
}


export function setLang(code: string, remember = false): void {
  current = LANGS.some((l) => l.code === code) ? code : DEFAULT_LANG
  if (remember) {
    try {
      localStorage.setItem(STORE_KEY, current)
    } catch {
      /* without saving */
    }
  }
}

function dictOf(code: string): Dict {
  return LANGS.find((l) => l.code === code)?.dict ?? en
}

/** String by key; {name} placeholders are replaced with values from vars. */
export function t(key: string, vars?: Record<string, string | number>): string {
  let s = dictOf(current)[key] ?? (en as Dict)[key] ?? key
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m))
  return s
}

/**
 * Translates markup: data-i18n — text, data-i18n-html — markup from the dictionary (our dictionaries only, no user
 * input), data-i18n-attr="aria-label:key;title:key" — attributes.
 */
export function applyI18n(root: ParentNode = document): void {
  // the built page already has its language's text: what is the same is not written again, so the browser does not
  // lay the whole page out anew on start
  root.querySelectorAll<HTMLElement>('[data-i18n]').forEach((el) => {
    const text = t(el.dataset.i18n!)
    if (el.textContent !== text) el.textContent = text
  })
  root.querySelectorAll<HTMLElement>('[data-i18n-html]').forEach((el) => {
    const html = t(el.dataset.i18nHtml!)
    if (el.innerHTML !== html) el.innerHTML = html
  })
  root.querySelectorAll<HTMLElement>('[data-i18n-attr]').forEach((el) => {
    for (const pair of el.dataset.i18nAttr!.split(';')) {
      const [attr, key] = pair.split(':')
      if (!attr || !key) continue
      const value = t(key.trim())
      if (el.getAttribute(attr.trim()) !== value) el.setAttribute(attr.trim(), value)
    }
  })
  if (typeof document !== 'undefined') document.documentElement.lang = current
}
