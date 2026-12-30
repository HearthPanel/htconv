// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { loadDict, loadSupport, renderHtml, supportHtml } from '../html-plugin'

const cfg = {
  donate: [
    { name: 'Ko-fi', url: 'https://ko-fi.com/example', lang: 'en' },
    { name: 'Boosty', url: 'https://boosty.to/example', lang: 'ru' },
  ],
  projects: [
    { id: 'migrate', name: 'hp-migrate', url: { en: 'https://example.org/m/', ru: 'https://example.net/m/' }, source: 'https://example.org/src' },
    { id: 'panel', name: 'HearthPanel', url: { en: 'https://example.org/hearth' } },
  ],
}

describe('support links', () => {
  it('puts the link for the page language first', () => {
    const en = supportHtml('footer', 'en', loadDict('en'), cfg)
    const ru = supportHtml('footer', 'ru', loadDict('ru'), cfg)
    expect(en.indexOf('Ko-fi')).toBeLessThan(en.indexOf('Boosty'))
    expect(ru.indexOf('Boosty')).toBeLessThan(ru.indexOf('Ko-fi'))
    expect(ru).toContain('Угостите кофе')
  })

  it('opens links safely and hides the report line until used', () => {
    const html = supportHtml('report', 'en', loadDict('en'), cfg)
    expect(html).toMatch(/^<p id="support" class="support-line" hidden>/)
    expect(html).toContain('rel="noopener noreferrer"')
  })

  it('our projects: the address and the description of the page language, English for a missing address', () => {
    const en = supportHtml('projects', 'en', loadDict('en'), cfg)
    const ru = supportHtml('projects', 'ru', loadDict('ru'), cfg)
    expect(en).toContain('<a href="https://example.org/m/" target="_blank" rel="noopener noreferrer">hp-migrate</a> — moves websites between')
    expect(en).toContain('<a href="https://example.org/src" target="_blank" rel="noopener noreferrer" aria-label="hp-migrate: GitHub">GitHub</a>')
    expect(ru).toContain('href="https://example.net/m/"')
    expect(ru).toContain('href="https://example.org/hearth"')
    expect(ru.match(/GitHub<\/a>/g)).toHaveLength(1)
  })

  it('the text of How it works links to the same hp-migrate page as the block', () => {
    // no such project in support.json: the text has no link either
    const url = loadSupport().projects.find((p) => p.id === 'migrate')?.url
    for (const lang of ['en', 'ru'] as const) {
      const text = loadDict(lang)['how.origin.p']
      if (url) expect(text).toContain(`href="${url[lang]}"`)
      else expect(text).not.toContain('hp-migrate')
    }
  })

  it('renders nothing without links', () => {
    const empty = { donate: [{ name: 'Ko-fi', url: '', lang: 'en' }], projects: [] }
    for (const kind of ['footer', 'report', 'projects']) expect(supportHtml(kind, 'en', loadDict('en'), empty)).toBe('')
  })

  it('support.json is valid', () => {
    const s = loadSupport()
    expect(Array.isArray(s.donate)).toBe(true)
    for (const p of s.projects) for (const u of [...Object.values(p.url), ...(p.source ? [p.source] : [])]) expect(u, p.id).toMatch(/^https:\/\/[^?#]+$/)
    for (const d of s.donate) if (d.url) expect(d.url, d.name).toMatch(/^https:\/\/[^?#]+$/)
  })

  it('a link without lang keeps the file order on every language', () => {
    const s = { donate: [
      { name: 'Ko-fi', url: 'https://ko-fi.com/example', lang: 'en' },
      { name: 'PayPal', url: 'https://paypal.me/example', lang: '' },
      { name: 'Boosty', url: '', lang: 'ru' },
    ], projects: [] }
    const en = supportHtml('footer', 'en', loadDict('en'), s)
    const ru = supportHtml('footer', 'ru', loadDict('ru'), s)
    for (const html of [en, ru]) {
      expect(html.indexOf('Ko-fi')).toBeLessThan(html.indexOf('PayPal'))
      expect(html).not.toContain('Boosty')
    }
  })

  it('source link only when the repository address is set', () => {
    const none = supportHtml('source', 'ru', loadDict('ru'), { ...cfg, source: '' })
    expect(none).toBe('<span>Исходный код: скоро</span>')
    expect(none).not.toContain('<a')
    const set = supportHtml('source', 'en', loadDict('en'), { ...cfg, source: 'https://github.com/HearthPanel/htconv' })
    expect(set).toContain('Source code: <a href="https://github.com/HearthPanel/htconv" target="_blank" rel="noopener noreferrer">GitHub</a>')
    expect(typeof (loadSupport().source ?? '')).toBe('string')
  })
})

describe('offline build', () => {
  const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8')
  it('drops the report form only offline', () => {
    const online = renderHtml(page, 'en', { base: '/', index: false })
    const offline = renderHtml(page, 'en', { base: '/', index: false, offline: true })
    expect(online).toContain('id="fb-cta"')
    expect(online).toContain('<dialog id="fb"')
    expect(offline).not.toMatch(/id="fb|fb-cta/)
    expect(offline).toContain('id="output"')
  })
})
