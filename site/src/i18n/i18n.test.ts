// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { detectLang, LANGS, setLang, t } from './i18n'

const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()

describe('interface dictionaries', () => {
  const en = LANGS.find((l) => l.code === 'en')!.dict
  for (const l of LANGS) {
    it(`${l.code}: same keys as English, same placeholders, no empty strings`, () => {
      expect(Object.keys(l.dict).sort()).toEqual(Object.keys(en).sort())
      for (const [k, v] of Object.entries(l.dict)) {
        expect(v.trim(), k).not.toBe('')
        expect(placeholders(v), k).toEqual(placeholders(en[k]))
      }
    })
  }

  it('every key used in HTML and code exists', () => {
    const root = resolve(import.meta.dirname, '../..')
    const files = ['index.html', 'how-it-works.html', 'supported.html', 'privacy.html', 'news.html', 'partials/header.html', 'partials/footer.html', 'partials/head.html']
    const keys = new Set<string>()
    for (const f of files) {
      const html = readFileSync(resolve(root, f), 'utf8')
      for (const m of html.matchAll(/data-i18n(?:-html)?="([^"]+)"/g)) keys.add(m[1])
      for (const m of html.matchAll(/data-i18n-attr="([^"]+)"/g)) for (const p of m[1].split(';')) keys.add(p.split(':')[1])
    }
    const code = readFileSync(resolve(root, 'src/converter.ts'), 'utf8')
    for (const m of code.matchAll(/\bt\('([\w.]+)'/g)) keys.add(m[1])
    for (const f of ['news-pages.ts', 'html-plugin.ts']) for (const m of readFileSync(resolve(root, f), 'utf8').matchAll(/\bneed\('([\w.]+)'\)/g)) keys.add(m[1])
    keys.add('footer.news')
    for (const d of ['apache2nginx', 'nginx2apache']) for (const p of ['conv.input.', 'conv.output.', 'conv.input.placeholder.']) keys.add(p + d)
    for (const id of ['wordpress', 'laravel', 'redirects', 'deny', 'cache']) keys.add(`examples.${id}`)
    for (const th of ['auto', 'light', 'dark']) keys.add(`theme.${th}`)
    const missing = [...keys].filter((k) => !(k in en))
    expect(missing).toEqual([])
  })

  it('t() substitutes values and falls back to English', () => {
    setLang('ru')
    expect(t('report.line', { line: 7 })).toBe('Строка 7')
    expect(t('no.such.key')).toBe('no.such.key')
    setLang('en')
    expect(t('report.notes.other', { count: 3 })).toContain('3 notes')
  })

  it('detectLang', () => {
    expect(detectLang(['ru-RU', 'en'])).toBe('ru')
    expect(detectLang(['de-DE', 'fr'])).toBe('en')
    expect(detectLang(['en-GB'])).toBe('en')
    expect(detectLang([])).toBe('en')
  })
})

