// SPDX-License-Identifier: Apache-2.0
// <lastmod> in sitemap.xml: the date moves only when a page's text changes — not on a rebuild or new /assets/ hashes.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DATES_FILE, allPages, LANG_CODES, newsFor, pageFile, renderHtml, sitemap } from '../html-plugin.ts'
import { pageHash, resolveDates, today, type DatesFile } from './sitemap-dates.ts'

const root = resolve(import.meta.dirname, '..')
// updateDates: a build without news drafts (preview shows them, and with them the footer's "News" link — other text)
const how = (base: string, lang: 'en' | 'ru' = 'en') =>
  renderHtml(readFileSync(resolve(root, 'how-it-works.html'), 'utf8'), lang, { base, index: base === '/', updateDates: true })

describe('page hash', () => {
  it('does not change with asset hashes, the base address or indexing', () => {
    const page = how('/preview/')
    const rebuilt = page.replace('</head>', '<script type="module" crossorigin src="/preview/assets/how-AbCd1234.js"></script>\n</head>')
    expect(pageHash(rebuilt)).toBe(pageHash(page))
    expect(pageHash(how('/'))).toBe(pageHash(page))
  })

  it('does not change with the inlined styles or the header language list', () => {
    const page = how('/')
    expect(page).toMatch(/<select id="lang" class="lang-select"><option/)
    const bare = page.replace(/(<select id="lang" class="lang-select">)[\s\S]*?(<\/select>)/, '$1$2')
    expect(pageHash(bare)).toBe(pageHash(page))
    expect(pageHash(page.replace('</head>', '<style>a{color:red}</style></head>'))).toBe(pageHash(page))
  })

  it('changes with the visible text, the title and the description', () => {
    const page = how('/')
    expect(pageHash(page.replace('<main', '<main data-x="1"'))).toBe(pageHash(page))
    expect(pageHash(page.replace(/(<h1[^>]*>)/, '$1New '))).not.toBe(pageHash(page))
    expect(pageHash(page.replace(/(<title[^>]*>)/, '$1New '))).not.toBe(pageHash(page))
    expect(pageHash(page.replace(/(name="description" content=")/, '$1New '))).not.toBe(pageHash(page))
  })

  it('differs between languages', () => {
    expect(pageHash(how('/', 'ru'))).not.toBe(pageHash(how('/', 'en')))
  })
})

describe('resolveDates', () => {
  const stored: DatesFile = {
    'index.html': { hash: 'a', date: '2026-12-01' },
    'ru/index.html': { hash: 'b', date: '2026-12-02' },
    'old.html': { hash: 'c', date: '2026-11-01' },
  }

  it('keeps the date of an unchanged page after a rebuild', () => {
    const r = resolveDates(stored, { 'index.html': 'a', 'ru/index.html': 'b' }, '2026-12-14')
    expect(r.changed).toEqual([])
    expect(r.dates['index.html'].date).toBe('2026-12-01')
    expect(r.dates['ru/index.html'].date).toBe('2026-12-02')
    expect(r.dates).not.toHaveProperty('old.html')
  })

  it('moves only the date of the changed page in the changed language', () => {
    const r = resolveDates(stored, { 'index.html': 'a', 'ru/index.html': 'B' }, '2026-12-14')
    expect(r.changed).toEqual(['ru/index.html'])
    expect(r.dates['ru/index.html']).toEqual({ hash: 'B', date: '2026-12-14' })
    expect(r.dates['index.html'].date).toBe('2026-12-01')
  })

  it('gives a new page its date from git, or today without one', () => {
    const r = resolveDates({}, { 'a.html': 'x', 'b.html': 'y' }, '2026-12-14', (f) => (f === 'a.html' ? '2026-12-10' : undefined))
    expect(r.dates['a.html'].date).toBe('2026-12-10')
    expect(r.dates['b.html'].date).toBe('2026-12-14')
  })

  it('today is YYYY-MM-DD', () => {
    expect(today(new Date(2026, 0, 5))).toBe('2026-01-05')
  })
})

describe('sitemap <lastmod>', () => {
  it('each address gets the date of its own language', () => {
    const xml = sitemap('/', { 'how-it-works.html': '2026-12-01', 'ru/how-it-works.html': '2026-12-09' })
    expect(xml).toContain('<loc>https://htconv.dev/how-it-works.html</loc>\n    <lastmod>2026-12-01</lastmod>')
    expect(xml).toContain('<loc>https://htconv.dev/ru/how-it-works.html</loc>\n    <lastmod>2026-12-09</lastmod>')
  })

  it('the committed dates file covers every page in every language', () => {
    const dates: DatesFile = JSON.parse(readFileSync(DATES_FILE, 'utf8'))
    // published news are in the root build, drafts are not
    const files = allPages(newsFor({ base: '/', index: true })).flatMap((p) => LANG_CODES.map((l) => pageFile(p, l))).sort()
    expect(Object.keys(dates).sort()).toEqual(files)
    for (const e of Object.values(dates)) expect(e.date).toMatch(/^\d{4}-\d{2}-\d{2}$/)
  })
})
