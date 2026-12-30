// SPDX-License-Identifier: Apache-2.0
// News: news/<slug>.<lang>.md, one file per language, front matter (title, description, date — YYYY-MM-DD or ISO 8601
// with the time and the zone, 2026-12-19T13:21:56+02:00, that orders entries of one day; draft) and a small subset of
// Markdown (## / ### headings, paragraphs, "- " lists, **bold**, `code`, [text](url)). Pages: news/ (the list),
// news/<slug>.html (an entry), news/feed.xml (Atom); the same in ru/news/. A draft (draft: true) is built only in preview, dev and
// tests: the root build, the offline archive and npm run dates leave it out, and without published entries there are no news
// pages, no link and no feed at all.

import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { attr, esc } from './html-escape.ts'

const root = import.meta.dirname
const dir = resolve(root, 'news')

export const NEWS_SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/

export interface NewsText {
  title: string
  description: string
  /** Body as written, Markdown. */
  body: string
}

export interface NewsPost {
  slug: string
  /** YYYY-MM-DD as written (the day shown on the page); a draft may have none yet. */
  date?: string
  /** The moment of publication in UTC, 2026-12-19T11:21:56Z: the order and the feeds; midnight UTC for a date alone. */
  published?: string
  draft: boolean
  text: Record<string, NewsText>
}


/** Front matter (key: value lines between --- and ---) and the body after it. */
export function parseFrontMatter(src: string, name = 'news'): { meta: Record<string, string>; body: string } {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(src)
  if (!m) throw new Error(`${name}: no front matter (--- … ---)`)
  const meta: Record<string, string> = {}
  for (const line of m[1].split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue
    const kv = /^([a-z]+):\s*(.*)$/.exec(line)
    if (!kv) throw new Error(`${name}: bad front matter line "${line}"`)
    meta[kv[1]] = kv[2].trim().replace(/^"(.*)"$/, '$1')
  }
  return { meta, body: m[2] }
}

/**
 * Inline Markdown → HTML. link maps the address of [text](url): "/x" is an address on the site (the page decides how to
 * reach it), others go as they are; an outside link opens in a new tab.
 */
export function inlineMd(s: string, link: (url: string) => string = (u) => u): string {
  const parts: string[] = []
  // code first: nothing inside `…` is markup
  const re = /`([^`]+)`|\*\*(.+?)\*\*|\[([^\]]+)\]\(([^)\s]+)\)/g
  let pos = 0
  for (let m = re.exec(s); m; m = re.exec(s)) {
    parts.push(esc(s.slice(pos, m.index)))
    if (m[1] !== undefined) parts.push(`<code>${esc(m[1])}</code>`)
    else if (m[2] !== undefined) parts.push(`<strong>${inlineMd(m[2], link)}</strong>`)
    else {
      const url = m[4]
      const outside = /^[a-z]+:/i.test(url)
      parts.push(`<a href="${attr(outside ? url : link(url))}"${outside ? ' rel="noopener"' : ''}>${inlineMd(m[3], link)}</a>`)
    }
    pos = m.index + m[0].length
  }
  parts.push(esc(s.slice(pos)))
  return parts.join('')
}

/** Block Markdown → HTML: headings (## h2, ### h3), "- " lists (a line indented under an item continues it), paragraphs. */
export function markdown(src: string, link?: (url: string) => string): string {
  const out: string[] = []
  let para: string[] = []
  let list: string[] = []
  const flush = () => {
    if (para.length) out.push(`<p>${inlineMd(para.join(' '), link)}</p>`)
    if (list.length) out.push(`<ul>\n${list.map((li) => `<li>${inlineMd(li, link)}</li>`).join('\n')}\n</ul>`)
    para = []
    list = []
  }
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trimEnd()
    const h = /^(#{2,3})\s+(.*)$/.exec(line)
    const li = /^[-*]\s+(.*)$/.exec(line)
    if (!line.trim()) flush()
    else if (h) {
      flush()
      out.push(`<h${h[1].length}>${inlineMd(h[2], link)}</h${h[1].length}>`)
    } else if (li) {
      if (para.length) flush()
      list.push(li[1])
    } else if (list.length && /^\s/.test(line)) list[list.length - 1] += ` ${line.trim()}`
    else {
      if (list.length) flush()
      para.push(line.trim())
    }
  }
  flush()
  return out.join('\n')
}

const DATE_RE = /^(\d{4}-\d{2}-\d{2})(?:T([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))?$/

/**
 * A news date: YYYY-MM-DD (midnight UTC) or YYYY-MM-DDTHH:MM[:SS] with Z or ±HH:MM. Returns the day as written and the
 * moment in UTC (2026-12-19T11:21:56Z); undefined for anything else, a day that does not exist included.
 */
export function parseNewsDate(s: string): { date: string; published: string } | undefined {
  const m = DATE_RE.exec(s)
  if (!m) return undefined
  const day = new Date(`${m[1]}T00:00:00Z`)
  if (Number.isNaN(day.getTime()) || day.toISOString().slice(0, 10) !== m[1]) return undefined
  const at = m[2] === undefined ? day : new Date(`${m[1]}T${m[2]}:${m[3]}:${m[4] ?? '00'}${m[5]}`)
  return { date: m[1], published: at.toISOString().replace('.000Z', 'Z') }
}

/** All entries in news/, newest first by the moment of publication (drafts without a date first). Every entry is in every language and checked. */
export function loadNews(langs: readonly string[], from = dir): NewsPost[] {
  if (!existsSync(from)) return []
  const files = readdirSync(from).filter((f) => f.endsWith('.md'))
  const slugs = new Set<string>()
  for (const f of files) {
    const m = /^(.+)\.([a-z]{2})\.md$/.exec(f)
    if (!m || !NEWS_SLUG_RE.test(m[1])) throw new Error(`news: bad file name "${f}" (<slug>.<lang>.md)`)
    if (!langs.includes(m[2])) throw new Error(`news: ${f}: unknown language "${m[2]}"`)
    slugs.add(m[1])
  }
  const posts: NewsPost[] = []
  for (const slug of slugs) {
    let date: string | undefined
    let draft: boolean | undefined
    const text: Record<string, NewsText> = {}
    for (const lang of langs) {
      const file = `${slug}.${lang}.md`
      if (!files.includes(file)) throw new Error(`news: no ${file}`)
      const { meta, body } = parseFrontMatter(readFileSync(resolve(from, file), 'utf8'), file)
      for (const k of Object.keys(meta)) if (!['title', 'description', 'date', 'draft'].includes(k)) throw new Error(`news: ${file}: unknown key "${k}"`)
      if (!meta.title || !meta.description || !body.trim()) throw new Error(`news: ${file}: title, description and text are required`)
      if (meta.date && !parseNewsDate(meta.date))
        throw new Error(`news: ${file}: date is YYYY-MM-DD or YYYY-MM-DDTHH:MM[:SS] with Z or ±HH:MM`)
      if (meta.draft && !['true', 'false'].includes(meta.draft)) throw new Error(`news: ${file}: draft is true or false`)
      const d = meta.draft === 'true'
      if (draft !== undefined && (draft !== d || date !== (meta.date || undefined)))
        throw new Error(`news: ${slug}: date and draft differ between languages`)
      draft = d
      date = meta.date || undefined
      text[lang] = { title: meta.title, description: meta.description, body }
    }
    if (!draft && !date) throw new Error(`news: ${slug}: a published entry needs a date`)
    const when = date ? parseNewsDate(date)! : undefined
    posts.push({ slug, ...(when ?? {}), draft: draft!, text })
  }
  const key = (p: NewsPost) => p.published ?? '9999'
  return posts.sort((a, b) => key(b).localeCompare(key(a)) || a.slug.localeCompare(b.slug))
}

/** The moment of publication for the feeds and meta tags, 2026-12-19T11:21:56Z; day (midnight UTC) for a draft without a date. */
export function newsStamp(p: NewsPost, day?: string): string {
  return p.published ?? `${p.date ?? day}T00:00:00Z`
}

export function newsFile(slug: string): string {
  return `news/${slug}.html`
}

export function newsText(p: NewsPost, lang: string): NewsText {
  const t = p.text[lang]
  if (!t) throw new Error(`news: ${p.slug}: no text in ${lang}`)
  return t
}

/** The date as people read it in the language: "19 December 2026" in en; in ru the month is in the genitive plus the short word for "year" */
export function newsDate(date: string, lang: string): string {
  return new Intl.DateTimeFormat(lang, { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(`${date}T00:00:00Z`))
}

type Need = (key: string) => string

/** Link to the language's feed (relative to news/). */
const feedLinks = (need: Need) => `<a href="feed.xml" type="application/atom+xml">${esc(need('news.feed'))}</a>`

function stamp(p: NewsPost, lang: string, need: Need): string {
  const parts = []
  if (p.date) parts.push(`<time datetime="${p.date}">${esc(newsDate(p.date, lang))}</time>`)
  if (p.draft) parts.push(`<span class="news-draft">${esc(need('news.draft'))}</span>`)
  return parts.join(' ')
}

/** The list on news/ (links relative to news/). */
export function newsListHtml(posts: NewsPost[], lang: string, need: Need): string {
  const items = posts.map((p) => {
    const t = newsText(p, lang)
    return `<li><a href="${p.slug}.html">${esc(t.title)}</a><p class="news-meta">${stamp(p, lang, need)}</p><span>${esc(t.description)}</span></li>`
  })
  return `<ul class="cms-list news-list">\n${items.join('\n')}\n</ul>\n<p class="news-feed">${feedLinks(need)} · <a href="../changelog.html">${esc(need('news.changelog'))}</a></p>`
}

/** Site address "/x" from a page in news/: up one level, in the same language. */
export const fromNews = (url: string) => (url.startsWith('/') ? `..${url}` : url)

/** Content of an entry's page (inside <main>). */
export function newsPageHtml(p: NewsPost, lang: string, need: Need): string {
  const t = newsText(p, lang)
  return [
    `<p class="crumbs"><a href="../">htconv</a> › <a href="./">${esc(need('news.crumb'))}</a></p>`,
    '<article class="news-post">',
    `<h1>${esc(t.title)}</h1>`,
    `<p class="news-meta">${stamp(p, lang, need)}</p>`,
    markdown(t.body, fromNews),
    '</article>',
    `<p class="news-feed"><a href="./">${esc(need('news.all'))}</a> · ${feedLinks(need)} · <a href="../changelog.html">${esc(need('news.changelog'))}</a></p>`,
  ].join('\n')
}

export interface AtomFeed {
  lang: string
  title: string
  subtitle: string
  /** Address of the feed itself and of the page it follows. */
  self: string
  page: string
  icon: string
  updated: string
  entries: string[]
}

/** The frame of an Atom feed; entries are ready <entry> elements. */
export function atomFeed(f: AtomFeed): string {
  return [
    '<?xml version="1.0" encoding="utf-8"?>',
    `<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="${f.lang}">`,
    `  <title>${esc(f.title)}</title>`,
    `  <subtitle>${esc(f.subtitle)}</subtitle>`,
    `  <link rel="self" type="application/atom+xml" href="${attr(f.self)}"/>`,
    `  <link rel="alternate" type="text/html" href="${attr(f.page)}"/>`,
    `  <id>${esc(f.page)}</id>`,
    `  <updated>${f.updated}</updated>`,
    '  <author><name>HearthPanel</name></author>',
    `  <icon>${esc(f.icon)}</icon>`,
    ...f.entries,
    '</feed>',
    '',
  ].join('\n')
}

/**
 * Atom feed of a language. site: the address of the language's root (https://htconv.dev/ru/), icon: the site's icon,
 * day: <updated> of an entry without a date (a draft in preview).
 */
export function newsFeed(posts: NewsPost[], lang: string, need: Need, site: string, icon: string, day: string): string {
  const list = `${site}news/`
  const abs = (url: string) => (url.startsWith('/') ? `${site}${url.slice(1)}` : url)
  const time = (p: NewsPost) => newsStamp(p, day)
  const updated = posts.map(time).sort().at(-1) ?? `${day}T00:00:00Z`
  const entries = posts.map((p) => {
    const t = newsText(p, lang)
    const url = `${list}${p.slug}.html`
    return [
      '  <entry>',
      `    <title>${esc(t.title)}</title>`,
      `    <link rel="alternate" type="text/html" href="${attr(url)}"/>`,
      `    <id>${esc(url)}</id>`,
      p.date ? `    <published>${time(p)}</published>` : '',
      `    <updated>${time(p)}</updated>`,
      `    <summary>${esc(t.description)}</summary>`,
      `    <content type="html">${esc(markdown(t.body, abs))}</content>`,
      '  </entry>',
    ].filter(Boolean).join('\n')
  })
  return atomFeed({ lang, title: need('news.feed.title'), subtitle: need('meta.desc.news'), self: `${list}feed.xml`, page: list, icon, updated, entries })
}

/**
 * A page that sits in news/ — relative addresses of the shared header and footer (./, how-it-works.html) go one level up.
 * Addresses from the site root (/assets/…), anchors and outside links stay. The news block is left as it is: its links are
 * already relative to news/.
 */
export function nestLinks(html: string): string {
  const fix = (s: string) =>
    s.replace(/\b(href|src)="([^"]*)"/g, (m, a: string, url: string) => {
      if (url === '' || /^(?:\/|#|\?|[a-z][a-z0-9+.-]*:)/i.test(url)) return m
      return `${a}="../${url.replace(/^\.\//, '')}"`
    })
  const block = /<!--news-->[\s\S]*?<!--\/news-->/.exec(html)
  if (!block) return fix(html)
  return fix(html.slice(0, block.index)) + block[0] + fix(html.slice(block.index + block[0].length))
}
