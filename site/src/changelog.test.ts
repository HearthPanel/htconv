// SPDX-License-Identifier: Apache-2.0
// The changelog page: CHANGELOG.md / CHANGELOG.ru.md parsed at build time, rendered, linked from the footer and the news.
import { describe, expect, it } from 'vitest'
import { changelogFeed, changeInline, changelogHtml, loadChangelog, parseChangelog, REPO_FILES } from '../changelog-pages.ts'
import { LANG_CODES, allPages, renderHtml } from '../html-plugin.ts'
import { readFileSync } from 'node:fs'
import { pageText } from './sitemap-dates.ts'

const sample = `**English** | [Русский](CHANGELOG.ru.md)

# Changelog

All notable changes … [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.1.0] - {{DATE}}

### Fixed

- one \`<If>\` item
  that goes on
  - nested **bold**
    and more
  - second nested
- see [README](README.md) and <https://htconv.dev>

## [1.0.0] - 2026-12-14

First public release.

### Added

- all

[Unreleased]: https://github.com/HearthPanel/htconv/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/HearthPanel/htconv/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/HearthPanel/htconv/releases/tag/v1.0.0
`

describe('changelog parsing', () => {
  const log = parseChangelog(sample)

  it('releases, dates, links; the switch and the intro of the file are skipped', () => {
    expect(log.releases.map((r) => [r.version, r.date, r.link])).toEqual([
      ['Unreleased', undefined, 'https://github.com/HearthPanel/htconv/compare/v1.1.0...HEAD'],
      ['1.1.0', undefined, 'https://github.com/HearthPanel/htconv/compare/v1.0.0...v1.1.0'],
      ['1.0.0', '2026-12-14', 'https://github.com/HearthPanel/htconv/releases/tag/v1.0.0'],
    ])
    expect(log.releases[2].intro).toEqual(['First public release.'])
  })

  it('items with continuation lines and nested items', () => {
    const [fixed] = log.releases[1].sections
    expect(fixed.name).toBe('Fixed')
    expect(fixed.items).toEqual([
      { text: 'one `<If>` item that goes on', children: ['nested **bold** and more', 'second nested'] },
      { text: 'see [README](README.md) and <https://htconv.dev>', children: [] },
    ])
  })

  it('the lines of an introduction are one paragraph up to an empty line', () => {
    const intro = parseChangelog('## [1.0.0]\n\nOne line\nand its end.\n\nAnother.\n\n### Fixed\n\n- x\n').releases[0].intro
    expect(intro).toEqual(['One line and its end.', 'Another.'])
  })

  it('bad lines stop the build', () => {
    expect(() => parseChangelog('## [1.0.0] - soon\n')).toThrow(/bad date/)
    expect(() => parseChangelog('## 1.0.0\n')).toThrow(/bad release heading/)
    expect(() => parseChangelog('## [1.0.0]\n\n- item\n')).toThrow(/outside a section/)
  })

  it('HTML: Unreleased is left out even with items', () => {
    const html = changelogHtml(parseChangelog(sample.replace('## [Unreleased]\n', '## [Unreleased]\n\n### Fixed\n\n- soon\n')), 'en')
    expect(html).not.toContain('Unreleased')
    expect(html).not.toContain('soon')
  })

  it('HTML: an empty Unreleased is left out, code is escaped, links go to the repository', () => {
    const html = changelogHtml(log, 'en')
    expect(html).not.toContain('Unreleased')
    expect(html).toContain('<section class="release" id="v1.1.0">')
    expect(html).toContain('<h2><a href="https://github.com/HearthPanel/htconv/compare/v1.0.0...v1.1.0" rel="noopener">1.1.0</a></h2>')
    expect(html).toContain('<time class="news-meta" datetime="2026-12-14">December 14, 2026</time>')
    expect(html).toContain('<code>&lt;If&gt;</code>')
    expect(html).toContain('<li>one <code>&lt;If&gt;</code> item that goes on\n<ul>\n<li>nested <strong>bold</strong> and more</li>')
    expect(html).toContain('<p>First public release.</p>')
    expect(changeInline('[README](README.md) <https://htconv.dev>')).toBe(
      `<a href="${REPO_FILES}README.md">README</a> <a href="https://htconv.dev" rel="noopener">https://htconv.dev</a>`,
    )
  })
})

describe('the feed of releases', () => {
  const need = (key: string) => key
  const feed = (src: string) => changelogFeed(parseChangelog(src), 'en', need, 'https://htconv.dev/', 'https://htconv.dev/favicon.svg')

  it('an entry per released version, newest first, linked to its place on the page', () => {
    const xml = feed(sample)
    expect(xml.match(/<entry>/g)).toHaveLength(parseChangelog(sample).releases.filter((r) => r.date).length)
    expect(xml.indexOf('<title>htconv 1.1.0</title>')).toBeLessThan(xml.indexOf('<title>htconv 1.0.0</title>'))
    expect(xml).toContain('<id>https://htconv.dev/changelog.html#v1.0.0</id>')
    expect(xml).toContain('<link rel="self" type="application/atom+xml" href="https://htconv.dev/changelog.xml"/>')
    expect(xml).toContain('&lt;p&gt;First public release.&lt;/p&gt;')
    expect(xml).not.toContain('Unreleased')
  })

  it('a version that is not dated yet is not announced', () => {
    expect(feed('## [2.0.0] - {{DATE}}\n\n### Fixed\n\n- soon\n\n' + sample.slice(sample.indexOf('## [1.1.0]')))).not.toContain('2.0.0')
  })
})

describe('the repository changelog', () => {
  const logs = LANG_CODES.map((l) => loadChangelog(l))

  it('every language has the same releases, dates, links and section count', () => {
    const shape = (i: number) => logs[i].releases.map((r) => [r.version, r.date, r.link, r.sections.length, r.sections.map((s) => s.items.length)])
    expect(logs[0].releases.length).toBeGreaterThan(3)
    for (let i = 1; i < logs.length; i++) expect(shape(i)).toEqual(shape(0))
  })

  it('the current version is on the page', () => {
    const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version as string
    for (const [i, l] of LANG_CODES.entries()) {
      expect(logs[i].releases.some((r) => r.version === version)).toBe(true)
      expect(changelogHtml(logs[i], l)).toContain(`id="v${version}"`)
    }
  })
})

describe('the changelog page', () => {
  const preview = { base: '/preview/', index: false }
  const src = readFileSync(new URL('../changelog.html', import.meta.url), 'utf8')

  it('is built in every language and is in the sitemap', () => {
    expect(allPages()).toContain('changelog')
    const ru = renderHtml(src, 'ru', preview)
    expect(ru).toContain('<h1 data-i18n="changelog.title">Журнал изменений</h1>')
    expect(ru).toContain('<h3>Исправлено</h3>')
    expect(ru).toContain('<link rel="canonical" href="https://htconv.dev/preview/ru/changelog.html">')
    expect(renderHtml(src, 'en', preview)).toContain('<h3>Fixed</h3>')
  })

  it('the footer links to it on every page; the link is not part of the page fingerprint', () => {
    const page = renderHtml(readFileSync(new URL('../privacy.html', import.meta.url), 'utf8'), 'en', preview)
    expect(page).toMatch(/<a href="changelog\.html" data-i18n="footer\.changelog" data-sitewide>Changelog<\/a>/)
    expect(pageText(page)).not.toContain('Changelog')
    expect(pageText(page.replace(/<a href="changelog\.html"[^>]*>Changelog<\/a> · /, ''))).toBe(pageText(page))
  })
})
