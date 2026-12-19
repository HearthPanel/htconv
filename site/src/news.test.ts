// SPDX-License-Identifier: Apache-2.0
// News: entries in news/*.md, their Markdown, pages, the Atom feed and the sitemap; drafts only in preview.
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { inlineMd, loadNews, markdown, nestLinks, newsDate, parseFrontMatter, type NewsPost } from '../news-pages.ts'
import { LANG_CODES, NEWS, allPages, feedOf, newsFor, pageFile, pageUrl, renderHtml, newsPageSource, sitemap } from '../html-plugin.ts'

const root = resolve(import.meta.dirname, '..')
const preview = { base: '/preview/', index: false }
const prod = { base: '/', index: true }
const post: NewsPost = { slug: 'x-1', date: '2026-12-20', draft: false, text: { en: { title: 'X', description: 'D', body: 'Hi' }, ru: { title: 'Икс', description: 'Д', body: 'Привет' } } }
const draft: NewsPost = { ...post, slug: 'y', date: undefined, draft: true }

describe('news Markdown', () => {
  it('front matter and body', () => {
    const { meta, body } = parseFrontMatter('---\ntitle: "A: b"\ndraft: true\n---\nText\n')
    expect(meta).toEqual({ title: 'A: b', draft: 'true' })
    expect(body).toBe('Text\n')
    expect(() => parseFrontMatter('no front matter')).toThrow(/front matter/)
  })

  it('inline: code, bold, links, escaping', () => {
    expect(inlineMd('a `<b>` **c** [d](/e.html) [f](https://g.h) <i>')).toBe(
      'a <code>&lt;b&gt;</code> <strong>c</strong> <a href="/e.html">d</a> <a href="https://g.h" rel="noopener">f</a> &lt;i&gt;',
    )
    // nothing inside `…` is markup
    expect(inlineMd('`**x** [y](z)`')).toBe('<code>**x** [y](z)</code>')
    expect(inlineMd('[a](/b)', (u) => `..${u}`)).toBe('<a href="../b">a</a>')
  })

  it('blocks: headings, paragraphs, lists with continued lines', () => {
    expect(markdown('## H\n\nOne\ntwo\n\n- a\n  b\n- c\n\n### S\nEnd')).toBe(
      '<h2>H</h2>\n<p>One two</p>\n<ul>\n<li>a b</li>\n<li>c</li>\n</ul>\n<h3>S</h3>\n<p>End</p>',
    )
  })

  it('date in the reader’s language', () => {
    expect(newsDate('2026-12-19', 'en')).toBe('December 19, 2026')
    expect(newsDate('2026-12-19', 'ru')).toMatch(/^19 декабря 2026/)
  })
})

describe('news entries', () => {
  it('every entry is in every language; checks of the files', () => {
    expect(NEWS.length).toBeGreaterThan(0)
    for (const p of NEWS) for (const l of LANG_CODES) expect(p.text[l]?.title, `${p.slug}/${l}`).toBeTruthy()
    const dir = mkdtempSync(join(tmpdir(), 'news-'))
    const file = (name: string, meta: string, body = 'Text') => writeFileSync(join(dir, name), `---\n${meta}\n---\n${body}\n`)
    file('a.en.md', 'title: A\ndescription: D\ndate: 2026-01-02')
    expect(() => loadNews(LANG_CODES, dir)).toThrow(/no a\.ru\.md/)
    file('a.ru.md', 'title: А\ndescription: Д')
    expect(() => loadNews(LANG_CODES, dir)).toThrow(/differ between languages/)
    file('a.ru.md', 'title: А\ndescription: Д\ndate: 2026-01-02')
    expect(loadNews(LANG_CODES, dir).map((p) => [p.slug, p.date, p.draft])).toEqual([['a', '2026-01-02', false]])
    file('b.en.md', 'title: B\ndescription: D')
    file('b.ru.md', 'title: Б\ndescription: Д')
    expect(() => loadNews(LANG_CODES, dir)).toThrow(/published entry needs a date/)
    file('b.en.md', 'title: B\ndescription: D\ndraft: true')
    file('b.ru.md', 'title: Б\ndescription: Д\ndraft: true')
    // drafts without a date first, then the newest
    expect(loadNews(LANG_CODES, dir).map((p) => p.slug)).toEqual(['b', 'a'])
  })

  it('drafts only in preview, dev and tests', () => {
    expect(newsFor(preview, [post, draft])).toEqual([post, draft])
    for (const cfg of [prod, { ...preview, offline: true }, { ...preview, updateDates: true }]) expect(newsFor(cfg, [post, draft])).toEqual([post])
  })

  it('addresses, built files and the sitemap', () => {
    expect(pageUrl('news', 'ru', '/')).toBe('https://htconv.dev/ru/news/')
    expect(pageFile('news', 'en')).toBe('news/index.html')
    expect(pageFile('news:x-1', 'ru')).toBe('ru/news/x-1.html')
    expect(allPages()).not.toContain('news')
    expect(allPages([post])).toEqual(expect.arrayContaining(['news', 'news:x-1']))
    const map = sitemap('/', {}, [post])
    expect(map).toContain('<loc>https://htconv.dev/ru/news/x-1.html</loc>')
    expect(map).toContain('hreflang="en" href="https://htconv.dev/news/"')
    expect(sitemap('/')).not.toContain('/news/')
  })
})

describe('news pages', () => {
  const src = readFileSync(resolve(root, 'news.html'), 'utf8')
  const slug = NEWS[0].slug

  it('list and entry: SEO head, links one level up, own title', () => {
    const list = nestLinks(renderHtml(src, 'ru', preview))
    expect(list).toContain('<link rel="canonical" href="https://htconv.dev/preview/ru/news/">')
    expect(list).toContain('type="application/atom+xml"')
    expect(list).toContain(`<a href="${slug}.html">`)
    expect(list).toContain('href="../how-it-works.html"')
    expect(list).toContain('<a href="../news/" data-i18n="footer.news">Новости</a>')
    expect(list).toContain('<a href="../news/" data-page="news" data-i18n="nav.news">Новости</a>')
    const page = nestLinks(renderHtml(newsPageSource(src, slug), 'en', preview))
    const t = NEWS[0].text.en
    expect(page).toContain(`<title>${t.title}</title>`)
    expect(page).toContain(`<link rel="canonical" href="https://htconv.dev/preview/news/${slug}.html">`)
    expect(page).toContain('hreflang="ru"')
    expect(page).toContain('<meta property="og:type" content="article">')
    expect(page).toContain('"@type":"BlogPosting"')
    expect(page).toContain('<a href="./">News</a>')
  })

  it('pages outside news/ link to it only when the build has entries', () => {
    const how = readFileSync(resolve(root, 'how-it-works.html'), 'utf8')
    expect(renderHtml(how, 'en', preview)).toContain('<a href="news/" data-i18n="footer.news">News</a>')
    expect(renderHtml(how, 'ru', preview)).toContain('<a href="news/" data-page="news" data-i18n="nav.news">Новости</a>')
    if (newsFor(prod).length === 0) {
      expect(renderHtml(how, 'en', prod)).not.toContain('footer.news')
      expect(renderHtml(how, 'en', prod)).not.toContain('nav.news')
    }
  })

  it('nestLinks: relative addresses go up, the rest stay', () => {
    const html = '<a href="./">a</a><a href="cms.html">b</a><a href="/x">c</a><a href="#m">d</a><a href="https://e">e</a><!--news--><a href="p.html">f</a><!--/news--><a href="?q">g</a>'
    expect(nestLinks(html)).toBe('<a href="../">a</a><a href="../cms.html">b</a><a href="/x">c</a><a href="#m">d</a><a href="https://e">e</a><!--news--><a href="p.html">f</a><!--/news--><a href="?q">g</a>')
  })

  it('Atom feed: absolute links, dates, escaped content', () => {
    const feed = feedOf([post, draft], 'ru', prod, '2026-12-21')
    expect(feed).toContain('<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="ru">')
    expect(feed).toContain('<link rel="self" type="application/atom+xml" href="https://htconv.dev/ru/news/feed.xml"/>')
    expect(feed).toContain('<id>https://htconv.dev/ru/news/x-1.html</id>')
    expect(feed).toContain('<published>2026-12-20T00:00:00Z</published>')
    // the newest of the dates; a draft without a date counts as the build day
    expect(feed).toContain('<updated>2026-12-21T00:00:00Z</updated>')
    expect(feed).toContain('<content type="html">&lt;p&gt;Привет&lt;/p&gt;</content>')
    expect(feed).toContain('<icon>https://htconv.dev/favicon.svg</icon>')
    const links = feedOf([{ ...post, text: { ...post.text, en: { ...post.text.en, body: '[a](/cms.html)' } } }], 'en', prod)
    expect(links).toContain('&lt;a href="https://htconv.dev/cms.html"&gt;')
  })
})
