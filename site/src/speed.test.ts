// SPDX-License-Identifier: Apache-2.0
// First paint: the style sheet goes into the pages, and the header's language list is in the HTML (no shift on start).
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { inlineCss, localize, lowPriorityScripts, renderHtml } from '../html-plugin.ts'

const cfg = { base: '/preview/', index: false }
const asset = (fileName: string, source: string) => ({ type: 'asset', fileName, source })

describe('style sheet inside the pages', () => {
  it('replaces the <link> with <style> in every page and drops the file', () => {
    const link = '<link rel="stylesheet" crossorigin href="/preview/assets/site-abc.css">'
    const bundle: Record<string, ReturnType<typeof asset>> = {
      css: asset('assets/site-abc.css', 'a{color:red;background:url("data:image/svg+xml,%3Csvg%3E")}\n'),
      index: asset('index.html', `<head>${link}</head>`),
      news: asset('news.html', `<head>${link}</head>`),
      js: asset('assets/site.js', 'x'),
    }
    inlineCss(bundle, '/preview/')
    expect(bundle.css).toBeUndefined()
    for (const k of ['index', 'news'])
      expect(bundle[k].source).toBe('<head><style>a{color:red;background:url("data:image/svg+xml,%3Csvg%3E")}</style></head>')
    expect(bundle.js.source).toBe('x')
  })

  it('keeps the file when no page links it, refuses url() to other files and a closing </style>', () => {
    const kept = { css: asset('assets/other.css', 'b{}'), index: asset('index.html', '<head></head>') }
    inlineCss(kept, '/')
    expect(kept.css).toBeDefined()
    expect(() => inlineCss({ css: asset('assets/a.css', 'a{background:url(/img.png)}') }, '/')).toThrow(/other files/)
    expect(() => inlineCss({ css: asset('assets/a.css', 'a{content:"</style>"}') }, '/')).toThrow(/<style>/)
  })
})

describe('language list in the header', () => {
  const src = readFileSync(new URL('../privacy.html', import.meta.url), 'utf8')
  it('is in the HTML with the page language selected', () => {
    const en = renderHtml(src, 'en', cfg)
    expect(en).toContain('<select id="lang" class="lang-select"><option value="en" selected>English</option><option value="ru">Русский</option></select>')
    const ru = localize(en, 'ru', cfg)
    expect(ru).toContain('<select id="lang" class="lang-select"><option value="en">English</option><option value="ru" selected>Русский</option></select>')
  })
})

describe('scripts do not hold the first paint', () => {
  it('module script and modulepreload get fetchpriority="low", once', () => {
    const html = '<script type="module" crossorigin src="/assets/index-a.js"></script>\n<link rel="modulepreload" crossorigin href="/assets/site-b.js">'
    const low = lowPriorityScripts(html)
    expect(low).toBe('<script type="module" fetchpriority="low" crossorigin src="/assets/index-a.js"></script>\n<link rel="modulepreload" fetchpriority="low" crossorigin href="/assets/site-b.js">')
    expect(lowPriorityScripts(low)).toBe(low)
    expect(lowPriorityScripts('<script type="application/ld+json">{}</script><script>x</script>')).toBe('<script type="application/ld+json">{}</script><script>x</script>')
  })
})
