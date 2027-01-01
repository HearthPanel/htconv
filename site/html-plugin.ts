// SPDX-License-Identifier: Apache-2.0
// HTML build. Inserts the shared parts (<!--@head-->, <!--@header-->, <!--@footer-->), the SEO head (<!--@seo-->:
// description, canonical, hreflang, Open Graph, JSON-LD) and dictionary text into elements with data-i18n / data-i18n-html /
// data-i18n-attr. Every page is built in every language: English at the base root, the others in <lang>/
// (en: /how-it-works.html, ru: /ru/how-it-works.html). A page reads without JS, and search engines get an address per language.

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import type { Plugin } from 'vite'
import type { ConvertResult } from './src/core/engine.ts'
import { formatDates, pageHash, resolveDates, today, type DatesFile } from './src/sitemap-dates.ts'
import { CMS_ID_RE, cmsEngine, cmsFile, cmsListHtml, cmsPageHtml, cmsRules, cmsText, convertCms, loadCms, plainText, type CmsPage } from './cms-pages.ts'
import { examplesFor } from './src/core/examples.ts'
import { CHANGELOG_FEED, changelogFeed, changelogFile, changelogHtml, loadChangelog } from './changelog-pages.ts'
import { loadNews, nestLinks, newsFeed, newsFile, newsListHtml, newsPageHtml, newsStamp, newsText, NEWS_SLUG_RE, type NewsPost } from './news-pages.ts'
import { attr, esc } from './html-escape.ts'

const root = import.meta.dirname

export const ORIGIN = 'https://htconv.dev'
export const LANG_CODES = ['en', 'ru'] as const
export type LangCode = (typeof LANG_CODES)[number]
const OG_LOCALE: Record<LangCode, string> = { en: 'en_US', ru: 'ru_RU' }

/** Page (data-page on body) → file. */
export const PAGES: Record<string, string> = {
  converter: '',
  how: 'how-it-works.html',
  supported: 'supported.html',
  privacy: 'privacy.html',
  cms: 'cms.html',
  changelog: 'changelog.html',
}

/** CMS pages (cms/*.json): page key "cms:<id>", address <id>-htaccess-to-nginx.html. */
export const CMS: CmsPage[] = loadCms()
/** Exact translations of the CMS rules: set by the plugin before pages are rendered (the core starts asynchronously). */
let cmsConv: Map<string, Record<string, ConvertResult>> | null = null

export async function prepareCms(): Promise<void> {
  cmsConv ??= await convertCms(CMS, LANG_CODES)
  firstConv ??= await convertFirst()
}

/** The converter page's first example and its translation in every language: they go into the fields of the built page,
 *  so the result is on screen before the .wasm is loaded (it is the page's largest element, its LCP). */
let firstConv: { input: string; output: Record<string, string> } | null = null

async function convertFirst(): Promise<{ input: string; output: Record<string, string> }> {
  const e = await cmsEngine()
  const input = examplesFor('apache2nginx')[0].text
  const output: Record<string, string> = {}
  for (const lang of LANG_CODES) {
    const r = e.convert('apache2nginx', input, { lang })
    if (r.error) throw new Error(`converter: the first example: line ${r.error.line}: ${r.error.message}`)
    output[lang] = r.output
  }
  return { input, output }
}

/** The fields of the converter page with the first example and its translation (before prepareCms — as they are). The leading
 *  line break is dropped by the HTML parser, so a text that starts with one keeps it. */
export function fillConverter(html: string, lang: LangCode, first = firstConv): string {
  if (!first) return html
  const fill = (id: string, text: string) => {
    html = html.replace(new RegExp(`(<textarea id="${id}"[^>]*>)[\\s\\S]*?(</textarea>)`), (_m, open: string, close: string) => `${open}\n${esc(text)}${close}`)
  }
  fill('input', first.input)
  fill('output', first.output[lang])
  return html
}

function cmsOf(page: string): CmsPage | undefined {
  return page.startsWith('cms:') ? CMS.find((p) => p.id === page.slice(4)) : undefined
}

/** News entries (news/*.md), drafts included: page key "news:<slug>", the list — "news". */
export const NEWS: NewsPost[] = loadNews(LANG_CODES)

/** Entries of a build: drafts only where nobody but us sees them (preview, dev, tests), not in the root build, the offline
 *  archive or npm run dates (their dates are not written). */
export function newsFor(cfg: SeoConfig, all = NEWS): NewsPost[] {
  const drafts = !cfg.index && !cfg.offline && !cfg.updateDates
  return all.filter((p) => drafts || !p.draft)
}

function newsOf(page: string): NewsPost | undefined {
  return page.startsWith('news:') ? NEWS.find((p) => p.slug === page.slice(5)) : undefined
}

/** All page keys: the sitemap and checks. news — the entries of the build: without them there are no news pages. */
export function allPages(news: NewsPost[] = []): string[] {
  return [...Object.keys(PAGES), ...CMS.map((p) => `cms:${p.id}`), ...(news.length ? ['news', ...news.map((p) => `news:${p.slug}`)] : [])]
}

/** Address of a page from the language's root: index ('' for the converter), cms/…, news/… */
function pagePath(page: string): string {
  const cms = cmsOf(page)
  if (cms) return cmsFile(cms.id)
  if (page === 'news') return 'news/'
  if (page.startsWith('news:')) return newsFile(page.slice(5))
  return PAGES[page] ?? ''
}

/** offline: the build for running without network (npm run offline): no report form, it has nowhere to send. */
/** updateDates: npm run dates — write the <lastmod> dates of changed pages into src/sitemap-dates.json. */
export type SeoConfig = { base: string; index: boolean; offline?: boolean; updateDates?: boolean }

export function loadDict(lang: LangCode): Record<string, string> {
  return JSON.parse(readFileSync(resolve(root, `src/i18n/locales/${lang}.json`), 'utf8'))
}

const plain = (s: string) => s.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')

export function pageUrl(page: string, lang: LangCode, base: string): string {
  return `${ORIGIN}${base}${lang === 'en' ? '' : `${lang}/`}${pagePath(page)}`
}

function needer(dict: Record<string, string>) {
  return (k: string) => {
    const v = dict[k]
    if (v === undefined) throw new Error(`i18n: no key "${k}"`)
    return v
  }
}

/** Title and description of a page: the <head> and llms.txt. */
function pageTexts(page: string, lang: LangCode, need: (key: string) => string): { title: string; desc: string } {
  const cms = cmsOf(page)
  const post = newsOf(page)
  if (cms) return cmsText(cms, lang)
  if (post) return { title: newsText(post, lang).title, desc: newsText(post, lang).description }
  return { title: need(`meta.title.${page}`), desc: need(`meta.desc.${page}`) }
}

/** The site for language models (llmstxt.org): its pages with descriptions, in English; the other languages have the same pages. */
export function llms(base: string, news: NewsPost[] = []): string {
  const need = needer(loadDict('en'))
  const line = (page: string) => {
    const { title, desc } = pageTexts(page, 'en', need)
    return `- [${title}](${pageUrl(page, 'en', base)}): ${desc}`
  }
  const pages = allPages(news)
  const group = (name: string, of: (page: string) => boolean) => `## ${name}\n\n${pages.filter(of).map(line).join('\n')}\n`
  const cms = (p: string) => p === 'cms' || p.startsWith('cms:')
  const isNews = (p: string) => p === 'news' || p.startsWith('news:')
  return [
    `# htconv\n\n> ${need('meta.desc.converter')}\n`,
    group('Converter', (p) => !cms(p) && !isNews(p)),
    group('Ready nginx rules for a CMS', cms),
    ...(news.length ? [group('News', isNews)] : []),
    `## Source code and the command-line program\n\n- [HearthPanel/htconv](https://github.com/HearthPanel/htconv)\n`,
  ].join('\n')
}

/** The <head> block for search engines and social networks. */
export function seoHead(page: string, lang: LangCode, dict: Record<string, string>, cfg: SeoConfig): string {
  const need = needer(dict)
  const url = pageUrl(page, lang, cfg.base)
  const cms = cmsOf(page)
  const post = newsOf(page)
  const { title, desc } = pageTexts(page, lang, need)
  const image = `${ORIGIN}${cfg.base}og.png`
  const site = `${ORIGIN}${cfg.base}${lang === 'en' ? '' : `${lang}/`}`
  const feedLink = (title: string, file: string) => `<link rel="alternate" type="application/atom+xml" title="${attr(need(title))}" href="${site}${file}">`
  const c: SeoCtx = { lang, base: cfg.base, url, title, desc, image, need }
  const lines = [
    cfg.index
      ? '<meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">'
      : '<meta name="robots" content="noindex, nofollow">',
    `<meta name="description" content="${attr(desc)}">`,
    `<link rel="canonical" href="${url}">`,
    ...hreflangLinks(page, cfg.base),
    ...ogTags(c, post),
    `<link rel="icon" href="${cfg.base}favicon.ico" sizes="48x48">`,
    `<link rel="icon" href="${cfg.base}favicon.svg" type="image/svg+xml">`,
    `<link rel="apple-touch-icon" href="${cfg.base}apple-touch-icon.png">`,
    `<link rel="manifest" href="${cfg.base}${lang === 'en' ? '' : `${lang}/`}manifest.webmanifest">`,
    ...(page === 'news' || post ? [feedLink('news.feed.title', 'news/feed.xml')] : []),
    ...(page === 'changelog' ? [feedLink('changelog.feed.title', CHANGELOG_FEED)] : []),
  ]
  if (page === 'converter') lines.push(ldScript(converterLd(c, dict)))
  if (cms) lines.push(ldScript(cmsLd(c, cms)))
  if (post) lines.push(ldScript(postLd(c, post)))
  return `<!--seo-->\n${lines.join('\n')}\n<!--/seo-->`
}

/** What the parts of the SEO head share: language, base path, page address and texts. */
interface SeoCtx {
  lang: LangCode
  base: string
  url: string
  title: string
  desc: string
  image: string
  need: (key: string) => string
}

/** hreflang alternates: one per language plus x-default (English). */
export function hreflangLinks(page: string, base: string): string[] {
  return [
    ...LANG_CODES.map((l) => `<link rel="alternate" hreflang="${l}" href="${pageUrl(page, l, base)}">`),
    `<link rel="alternate" hreflang="x-default" href="${pageUrl(page, 'en', base)}">`,
  ]
}

/** Open Graph and Twitter card tags; a news post is an article with its publication time. */
function ogTags(c: SeoCtx, post: ReturnType<typeof newsOf>): string[] {
  const { lang, url, title, desc, image, need } = c
  return [
    `<meta property="og:type" content="${post ? 'article' : 'website'}">`,
    ...(post?.date ? [`<meta property="article:published_time" content="${newsStamp(post)}">`] : []),
    '<meta property="og:site_name" content="htconv">',
    `<meta property="og:title" content="${attr(title)}">`,
    `<meta property="og:description" content="${attr(desc)}">`,
    `<meta property="og:url" content="${url}">`,
    `<meta property="og:image" content="${image}">`,
    '<meta property="og:image:width" content="1200">',
    '<meta property="og:image:height" content="630">',
    `<meta property="og:image:alt" content="${attr(need('meta.og.alt'))}">`,
    `<meta property="og:locale" content="${OG_LOCALE[lang]}">`,
    ...LANG_CODES.filter((l) => l !== lang).map((l) => `<meta property="og:locale:alternate" content="${OG_LOCALE[l]}">`),
    '<meta name="twitter:card" content="summary_large_image">',
    `<meta name="twitter:title" content="${attr(title)}">`,
    `<meta name="twitter:description" content="${attr(desc)}">`,
    `<meta name="twitter:image" content="${image}">`,
  ]
}

/** JSON-LD in a script tag; no </script> inside the JSON. */
export function ldScript(ld: object): string {
  return `<script type="application/ld+json">${JSON.stringify(ld).replace(/</g, '\\u003c')}</script>`
}

/** Converter page: the web application and the FAQ from the dictionary. */
function converterLd(c: SeoCtx, dict: Record<string, string>): object {
  const { lang, url, desc, image, need } = c
  const faq = Object.keys(dict)
    .filter((k) => /^faq\.q\d+$/.test(k))
    .sort((a, b) => Number(a.slice(5)) - Number(b.slice(5)))
    .map((q) => ({
      '@type': 'Question',
      name: plain(need(q)),
      acceptedAnswer: { '@type': 'Answer', text: plain(need(q.replace('.q', '.a'))) },
    }))
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'WebApplication',
        name: 'htconv',
        alternateName: need('meta.ld.name'),
        url,
        description: desc,
        inLanguage: lang,
        applicationCategory: 'DeveloperApplication',
        operatingSystem: 'Any (web browser)',
        browserRequirements: 'Requires WebAssembly',
        isAccessibleForFree: true,
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        license: 'https://www.apache.org/licenses/LICENSE-2.0',
        featureList: need('meta.ld.features').split('|'),
        author: { '@type': 'Organization', name: 'HearthPanel' },
        publisher: { '@type': 'Organization', name: 'HearthPanel' },
        image,
      },
      { '@type': 'FAQPage', inLanguage: lang, mainEntity: faq },
    ],
  }
}

/** CMS page: breadcrumbs and its FAQ. */
function cmsLd(c: SeoCtx, cms: NonNullable<ReturnType<typeof cmsOf>>): object {
  const { lang, base, url, need } = c
  const t = cmsText(cms, lang)
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'htconv', item: pageUrl('converter', lang, base) },
          { '@type': 'ListItem', position: 2, name: plain(need('cms.crumb')), item: pageUrl('cms', lang, base) },
          { '@type': 'ListItem', position: 3, name: cms.name, item: url },
        ],
      },
      {
        '@type': 'FAQPage',
        inLanguage: lang,
        mainEntity: t.faq.map(([q, a]) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: plainText(a) } })),
      },
    ],
  }
}

/** News post: breadcrumbs and the post itself. */
function postLd(c: SeoCtx, post: NonNullable<ReturnType<typeof newsOf>>): object {
  const { lang, base, url, title, desc, image, need } = c
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'htconv', item: pageUrl('converter', lang, base) },
          { '@type': 'ListItem', position: 2, name: need('news.crumb'), item: pageUrl('news', lang, base) },
          { '@type': 'ListItem', position: 3, name: title, item: url },
        ],
      },
      {
        '@type': 'BlogPosting',
        headline: title,
        description: desc,
        inLanguage: lang,
        url,
        mainEntityOfPage: url,
        ...(post.date ? { datePublished: newsStamp(post) } : {}),
        image,
        author: { '@type': 'Organization', name: 'HearthPanel' },
        publisher: { '@type': 'Organization', name: 'HearthPanel' },
      },
    ],
  }
}

/** End of the element opened by tag, starting at position from (after ">"): nested tags of the same name are accounted for. */
function closeOf(html: string, tag: string, from: number): number {
  const re = new RegExp(`<(/?)${tag}(?=[\\s>/])[^>]*>`, 'gi')
  re.lastIndex = from
  let depth = 1
  for (let m = re.exec(html); m; m = re.exec(html)) {
    if (m[1]) {
      if (--depth === 0) return m.index
    } else if (!m[0].endsWith('/>')) depth++
  }
  throw new Error(`html: no </${tag}> after ${from}`)
}

/** Dictionary text into data-i18n / data-i18n-html elements and data-i18n-attr attributes. Calling it again on a finished
 *  page replaces the text with another language. */
export function fillI18n(html: string, dict: Record<string, string>): string {
  const need = needer(dict)
  const open = /<(\w+)\b[^>]*\sdata-i18n(-html)?="([^"]+)"[^>]*>/g
  let out = ''
  let pos = 0
  for (let m = open.exec(html); m; m = open.exec(html)) {
    const start = m.index + m[0].length
    const end = closeOf(html, m[1], start)
    out += html.slice(pos, start) + (m[2] ? need(m[3]) : esc(need(m[3])))
    pos = end
    open.lastIndex = end
  }
  html = out + html.slice(pos)
  return html.replace(/<(\w+)([^>]*?)\sdata-i18n-attr="([^"]+)"([^>]*?)(\/?)>/g, (_m, tag: string, a1: string, spec: string, a2: string, close: string) => {
    let attrs = `${a1} data-i18n-attr="${spec}"${a2}`
    for (const pair of spec.split(';')) {
      const [name, key] = pair.split(':').map((s) => s.trim())
      const re = new RegExp(`\\s${name}="[^"]*"`)
      attrs = re.test(attrs) ? attrs.replace(re, ` ${name}="${attr(need(key))}"`) : `${attrs} ${name}="${attr(need(key))}"`
    }
    return `<${tag}${attrs}${close}>`
  })
}

function pageOf(html: string): string {
  const cms = /<body[^>]*\sdata-cms="([^"]+)"/.exec(html)?.[1]
  if (cms !== undefined) {
    if (!CMS.some((p) => p.id === cms)) throw new Error(`html: unknown data-cms "${cms}"`)
    return `cms:${cms}`
  }
  const post = /<body[^>]*\sdata-news="([^"]+)"/.exec(html)?.[1]
  if (post !== undefined) {
    if (!NEWS.some((p) => p.slug === post)) throw new Error(`html: unknown data-news "${post}"`)
    return `news:${post}`
  }
  const page = /<body[^>]*\sdata-page="([^"]+)"/.exec(html)?.[1]
  if (!page || !(page in PAGES || page === 'news')) throw new Error(`html: unknown data-page "${page}"`)
  return page
}

type Project = { id: string; name: string; url: { en: string } & Partial<Record<LangCode, string>>; source?: string }
type Support = { donate: { name: string; url: string; lang: string }[]; projects: Project[]; source?: string }

/** Support blocks from support.json: <!--@support:footer-->, <!--@support:report-->, <!--@support:projects-->,
 * <!--@support:source-->. Empty links are not output, without links the block is empty. The link of the page's own language goes first.
 * source is the repository address: while it is empty, "Source code: soon" is shown instead of a link. */
export function supportHtml(kind: string, lang: LangCode, dict: Record<string, string>, cfg: Support = loadSupport()): string {
  const need = needer(dict)
  const ext = (url: string, text: string, label?: string) =>
    `<a href="${attr(url)}" target="_blank" rel="noopener noreferrer"${label ? ` aria-label="${attr(label)}"` : ''}>${esc(text)}</a>`
  if (kind === 'source') {
    return cfg.source ? `<span>${esc(need('footer.source.link'))} ${ext(cfg.source, 'GitHub')}</span>` : `<span>${esc(need('footer.source'))}</span>`
  }
  if (kind === 'projects') {
    if (cfg.projects.length === 0) return ''
    const items = cfg.projects.map((p) => {
      const source = p.source ? ` · ${ext(p.source, 'GitHub', `${p.name}: GitHub`)}` : ''
      return `<li>${ext(p.url[lang] ?? p.url.en, p.name)} — ${esc(need(`projects.${p.id}`))}${source}</li>`
    })
    return `<section class="projects" aria-labelledby="projects-h"><h2 id="projects-h">${esc(need('projects.title'))}</h2><ul>${items.join('')}</ul></section>`
  }
  const links = cfg.donate.filter((d) => d.url).sort((a, b) => Number(b.lang === lang) - Number(a.lang === lang))
  if (links.length === 0) return ''
  const list = links.map((d) => ext(d.url, d.name)).join(' · ')
  if (kind === 'footer') return `<p class="support-footer">${esc(need('support.footer'))} ${list}</p>`
  if (kind === 'report') return `<p id="support" class="support-line" hidden>${esc(need('support.report'))} ${list}</p>`
  throw new Error(`support: unknown block "${kind}"`)
}

export function loadSupport(): Support {
  return JSON.parse(readFileSync(resolve(root, 'support.json'), 'utf8'))
}

/** Source page → finished page in language lang (the first build pass and dev mode). */
export function renderHtml(html: string, lang: LangCode, cfg: SeoConfig): string {
  const part = (name: string) => readFileSync(resolve(root, 'partials', `${name}.html`), 'utf8').trim()
  html = html.replace(/<!--@(head|header|footer)-->/g, (_, name: string) => part(name))
  const dict = loadDict(lang)
  html = html.replace('<!--@seo-->', seoHead(pageOf(html), lang, dict, cfg))
  html = html.replace(/<!--@support:(\w+)-->/g, (_, kind: string) => `<!--support:${kind}-->${supportHtml(kind, lang, dict)}<!--/support-->`)
  html = html.replace('<!--@cms-->', `<!--cms--><!--/cms-->`)
  html = html.replace('<!--@news-->', `<!--news--><!--/news-->`)
  html = html.replace('<!--@changelog-->', `<!--changelog--><!--/changelog-->`)
  // "News" in the header and the footer: only when the build has entries
  const news = newsFor(cfg).length > 0
  html = html.replace('<!--@news-nav-->', news ? '<a href="news/" data-page="news" data-i18n="nav.news"></a>' : '')
  html = html.replace('<!--@news-link-->', news ? '<a href="news/" data-i18n="footer.news"></a> · ' : '')
  if (cfg.offline) html = stripReport(html)
  return localize(html, lang, cfg, dict)
}

/** Offline build: without the "Wrong conversion?…" line and the report dialog — there is no receiver. */
export function stripReport(html: string): string {
  return html.replace(/\s*<p class="fb-cta"[^>]*>[\s\S]*?<\/p>/, '').replace(/\s*<dialog id="fb"[\s\S]*?<\/dialog>/, '')
}

/** Finished page (already with Vite's scripts) → the same page in another language. */
export function localize(html: string, lang: LangCode, cfg: SeoConfig, dict = loadDict(lang)): string {
  html = html.replace(/<html lang="[^"]*"/, `<html lang="${lang}"`)
  html = html.replace(/<!--seo-->[\s\S]*?<!--\/seo-->/, seoHead(pageOf(html), lang, dict, cfg))
  html = html.replace(/<!--support:(\w+)-->[\s\S]*?<!--\/support-->/g, (_, kind: string) => `<!--support:${kind}-->${supportHtml(kind, lang, dict)}<!--/support-->`)
  const page = pageOf(html)
  html = fillBlock(html, 'cms', () => cmsBlock(page, lang, dict))
  html = fillBlock(html, 'news', () => newsBlock(page, lang, dict, cfg))
  html = fillBlock(html, 'changelog', () => changelogHtml(loadChangelog(lang), lang, needer(dict)('changelog.feed')))
  html = fillI18n(html, dict)
  html = html.replace(/(<select id="lang" class="lang-select">)[\s\S]*?(<\/select>)/, (_, open: string, close: string) =>
    open + LANG_CODES.map((l) => `<option value="${l}"${l === lang ? ' selected' : ''}>${loadDict(l)['lang.name']}</option>`).join('') + close)
  if (page === 'converter') html = fillConverter(html, lang)
  const cms = cmsOf(page)
  const post = newsOf(page)
  // the list page's <title> is the template: a CMS page and a news entry have their own
  const own = cms ? cmsText(cms, lang).title : post ? newsText(post, lang).title : undefined
  if (own) html = html.replace(/<title[^>]*>[^<]*<\/title>/, `<title>${esc(own)}</title>`)
  return html
}

/** Replaces the content between <!--name--> and <!--/name--> with content() (called only when the markers exist). */
function fillBlock(html: string, name: 'changelog' | 'cms' | 'news', content: () => string): string {
  return html.replace(new RegExp(`<!--${name}-->[\\s\\S]*?<!--/${name}-->`), () => `<!--${name}-->\n${content()}\n<!--/${name}-->`)
}

/**
 * A subpage from the built (or source) list page (news.html, cms.html): the same header, styles and scripts, another
 * body. The body gets data-<list>="<id>", and the list's own heading and lead are removed (the subpage has its own).
 * id must already be checked against the list's id pattern.
 */
function subPageSource(listHtml: string, list: 'cms' | 'news', id: string): string {
  return listHtml
    .replace(new RegExp(`<body([^>]*)\\sdata-page="${list}"`), (_, rest: string) => `<body${rest} data-page="${list}" data-${list}="${id}"`)
    .replace(new RegExp(`\\s*<h1 data-i18n="${list}\\.title">[^<]*</h1>\\s*<p class="lead" data-i18n-html="${list}\\.lead">[\\s\\S]*?</p>`), '')
}

/** Content of the news block: the list on news/, the entry on its page. */
function newsBlock(page: string, lang: LangCode, dict: Record<string, string>, cfg: SeoConfig): string {
  if (page === 'news') return newsListHtml(newsFor(cfg), lang, needer(dict))
  const post = newsOf(page)
  return post ? newsPageHtml(post, lang, needer(dict)) : ''
}

/** An entry's page from the built (or source) news.html: the same header, styles and scripts, another body. */
export function newsPageSource(listHtml: string, slug: string): string {
  if (!NEWS_SLUG_RE.test(slug)) throw new Error(`news: bad slug "${slug}"`)
  return subPageSource(listHtml, 'news', slug)
}

/** Atom feed of a language for the releases of the changelog. */
export function changelogFeedOf(lang: LangCode, cfg: SeoConfig): string {
  const site = `${ORIGIN}${cfg.base}${lang === 'en' ? '' : `${lang}/`}`
  return changelogFeed(loadChangelog(lang), lang, needer(loadDict(lang)), site, `${ORIGIN}${cfg.base}favicon.svg`)
}

/** Atom feed of a language for the build's entries. */
export function feedOf(news: NewsPost[], lang: LangCode, cfg: SeoConfig, day = today()): string {
  const site = `${ORIGIN}${cfg.base}${lang === 'en' ? '' : `${lang}/`}`
  return newsFeed(news, lang, needer(loadDict(lang)), site, `${ORIGIN}${cfg.base}favicon.svg`, day)
}

/** Content of the CMS block: the list on cms.html, the page itself on a CMS page; empty on other pages. */
function cmsBlock(page: string, lang: LangCode, dict: Record<string, string>): string {
  if (page === 'cms') return cmsListHtml(CMS, lang)
  const cms = cmsOf(page)
  if (!cms) return ''
  const conv = cmsConv?.get(cms.id)?.[lang]
  if (!conv) throw new Error('cms: the core has not converted the rules yet (prepareCms)')
  return cmsPageHtml(cms, lang, needer(dict), conv, CMS)
}

/** A CMS page from the built (or source) cms.html: the same header, styles and scripts, another body. */
export function cmsPageSource(listHtml: string, id: string): string {
  if (!CMS_ID_RE.test(id)) throw new Error(`cms: bad id "${id}"`)
  return subPageSource(listHtml, 'cms', id)
}

/** Built file of a page in a language: index.html, ru/index.html, ru/wordpress-htaccess-to-nginx.html. */
export function pageFile(page: string, lang: LangCode): string {
  const path = pagePath(page)
  return `${lang === 'en' ? '' : `${lang}/`}${path === '' || path.endsWith('/') ? `${path}index.html` : path}`
}

/** dates: built file → <lastmod> date (src/sitemap-dates.json); a page without a date goes without <lastmod>. */
export function sitemap(base: string, dates: Record<string, string> = {}, news: NewsPost[] = []): string {
  const urls = allPages(news).flatMap((page) =>
    LANG_CODES.map((lang) => {
      const alts = [...LANG_CODES.map((l) => [l, pageUrl(page, l, base)]), ['x-default', pageUrl(page, 'en', base)]]
        .map(([l, href]) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${href}"/>`)
        .join('\n')
      const date = dates[pageFile(page, lang)]
      return `  <url>\n    <loc>${pageUrl(page, lang, base)}</loc>\n${date ? `    <lastmod>${date}</lastmod>\n` : ''}${alts}\n  </url>`
    }),
  )
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls.join('\n')}\n</urlset>\n`
}

export const DATES_FILE = resolve(root, 'src/sitemap-dates.json')

/** First date of a page that is not in the dates file yet: the last commit of its sources in git (none — undefined). */
export function gitDate(file: string): string | undefined {
  const name = file.replace(/^[a-z]{2}\//, '')
  const cms = CMS.find((p) => cmsFile(p.id) === name)
  const post = /^news\/([a-z0-9-]+)\.html$/.exec(name)?.[1]
  const sources = cms
    ? [`cms/${cms.id}.json`, `cms/${cms.id}.htaccess`]
    : name === 'news/index.html'
      ? ['news.html', 'news']
      : name === 'changelog.html'
        ? [name, ...LANG_CODES.map((l) => changelogFile(l))]
        : post
          ? LANG_CODES.map((l) => `news/${post}.${l}.md`)
          : [name]
  try {
    return execFileSync('git', ['log', '-1', '--format=%cs', '--', ...sources], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || undefined
  } catch {
    return undefined
  }
}

/**
 * Page hashes → sitemap dates. update (npm run dates): writes src/sitemap-dates.json. Otherwise the file is only read:
 * the root build (index) stops when a page is missing or changed — the dates must be committed before the deploy;
 * other builds (preview, e2e, offline) take a changed page's date as today and write nothing.
 */
export function sitemapDates(hashes: Record<string, string>, cfg: SeoConfig, day = today()): Record<string, string> {
  const stored: DatesFile = existsSync(DATES_FILE) ? JSON.parse(readFileSync(DATES_FILE, 'utf8')) : {}
  const { dates, changed } = resolveDates(stored, hashes, day, cfg.updateDates ? gitDate : undefined)
  const gone = Object.keys(stored).filter((f) => !(f in hashes))
  if (cfg.updateDates) {
    if (changed.length || gone.length) writeFileSync(DATES_FILE, formatDates(dates))
  } else if (cfg.index && (changed.length || gone.length)) {
    throw new Error(`src/sitemap-dates.json does not match the pages (${[...changed, ...gone].join(', ')}): run npm run dates and commit the file`)
  }
  return Object.fromEntries(Object.entries(dates).map(([f, e]) => [f, e.date]))
}

/** Manifest colors: splash background is Ivory (light theme), window bar is Graphite. */
export const APP_COLORS = { background: '#f8f5f0', theme: '#2b2f33' }

/** manifest.webmanifest of a language version: installing the site as an app (phone, computer). */
export function manifest(lang: LangCode, dict: Record<string, string>, base: string): string {
  const need = needer(dict)
  const start = `${base}${lang === 'en' ? '' : `${lang}/`}`
  const icon = (src: string, sizes: string, purpose = 'any') => ({ src: `${base}${src}`, sizes, type: 'image/png', purpose })
  return `${JSON.stringify({
    id: start,
    name: `htconv — ${need('meta.ld.name')}`,
    short_name: 'htconv',
    description: plain(need('meta.desc.converter')),
    lang,
    start_url: start,
    scope: start,
    display: 'standalone',
    background_color: APP_COLORS.background,
    theme_color: APP_COLORS.theme,
    categories: ['developer', 'utilities'],
    icons: [
      icon('icons/icon-192.png', '192x192'),
      icon('icons/icon-512.png', '512x512'),
      icon('icons/maskable-512.png', '512x512', 'maskable'),
      { src: `${base}favicon.svg`, sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
    ],
  }, null, 2)}\n`
}

/** The style sheet into the pages as <style>: it is small (about 5 KB compressed), and a <link> would hold the first paint
 * back by a request. Only data: URLs inside it, so it reads the same from any page. The file itself leaves the build. */
export function inlineCss(bundle: Record<string, { type: string; fileName: string; source?: string | Uint8Array }>, base: string): void {
  for (const [key, css] of Object.entries(bundle)) {
    if (css.type !== 'asset' || !css.fileName.endsWith('.css')) continue
    const text = String(css.source).trim()
    if (/url\((?!["']?data:)/.test(text)) throw new Error(`inlineCss: ${css.fileName} refers to other files`)
    if (text.includes('</style')) throw new Error(`inlineCss: ${css.fileName} closes <style>`)
    const link = new RegExp(`<link rel="stylesheet"(?: crossorigin)? href="${base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}${css.fileName}">`)
    let used = false
    for (const page of Object.values(bundle)) {
      if (page.type !== 'asset' || !page.fileName.endsWith('.html')) continue
      const html = String(page.source)
      if (!link.test(html)) continue
      page.source = html.replace(link, () => `<style>${text}</style>`)
      used = true
    }
    if (used) delete bundle[key]
  }
}

/** The page's scripts at low priority: the text, the example and its result are already in the HTML, the scripts only
 * bring the page to life. At the default (high) priority a module script in <head> counts as a request the first paint
 * waits for (Lighthouse: network dependency tree), and it competes with the page itself on a slow network. */
export function lowPriorityScripts(html: string): string {
  return html
    .replace(/<script type="module"(?![^>]*fetchpriority)/g, '<script type="module" fetchpriority="low"')
    .replace(/<link rel="modulepreload"(?![^>]*fetchpriority)/g, '<link rel="modulepreload" fetchpriority="low"')
}

export function htmlPages(cfg: SeoConfig): Plugin {
  const other = LANG_CODES.filter((l) => l !== 'en')
  return {
    name: 'htconv-html',
    transformIndexHtml: {
      order: 'pre',
      async handler(html, ctx) {
        await prepareCms()
        // in dev mode /preview/ru/… is served by the middleware below, the path tells the language
        const m = /^\/(?:[^?]*\/)?(ru)\//.exec(ctx.originalUrl ?? '')
        return renderHtml(html, (m?.[1] as LangCode) ?? 'en', cfg)
      },
    },
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        const url = req.url?.split('?')[0] ?? ''
        const rules = new RegExp(`^${cfg.base}cms/([a-z0-9-]+)\\.htaccess$`).exec(url)
        if (rules && CMS.some((p) => p.id === rules[1])) {
          res.setHeader('Content-Type', 'text/plain; charset=utf-8')
          return res.end(cmsRules(rules[1]))
        }
        if (url === `${cfg.base}cms/NOTICE.txt`) {
          res.setHeader('Content-Type', 'text/plain; charset=utf-8')
          return res.end(readFileSync(resolve(root, 'cms/NOTICE'), 'utf8'))
        }
        const m = new RegExp(`^${cfg.base}(?:(${other.join('|')})/)?(.*)$`).exec(url)
        if (!m) return next()
        if (m[2] === CHANGELOG_FEED) {
          res.setHeader('Content-Type', 'application/atom+xml; charset=utf-8')
          return res.end(changelogFeedOf((m[1] as LangCode | undefined) ?? 'en', cfg))
        }
        const news = /^news\/(?:(?:index\.html)?|([a-z0-9-]+)\.html|(feed\.xml))$/.exec(m[2])
        const posts = newsFor(cfg)
        if (news && posts.length) {
          const lang = (m[1] as LangCode | undefined) ?? 'en'
          if (news[2]) {
            res.setHeader('Content-Type', 'application/atom+xml; charset=utf-8')
            return res.end(feedOf(posts, lang, cfg))
          }
          if (news[1] && !posts.some((p) => p.slug === news[1])) return next()
          await prepareCms()
          let src = readFileSync(resolve(root, 'news.html'), 'utf8')
          if (news[1]) src = newsPageSource(src, news[1])
          const html = await server.transformIndexHtml(req.url!, src, req.originalUrl)
          res.setHeader('Content-Type', 'text/html; charset=utf-8')
          return res.end(nestLinks(html))
        }
        const file = m[2] === '' ? 'index.html' : m[2]
        const cms = CMS.find((p) => cmsFile(p.id) === file)
        if (!m[1] && !cms) return next()
        if (!cms && !Object.values(PAGES).includes(file) && file !== 'index.html') return next()
        await prepareCms()
        let src = readFileSync(resolve(root, cms ? 'cms.html' : file), 'utf8')
        if (cms) src = cmsPageSource(src, cms.id)
        const html = await server.transformIndexHtml(req.url!, src, req.originalUrl)
        res.setHeader('Content-Type', 'text/html; charset=utf-8')
        res.end(html)
      })
    },
    async buildStart() {
      await prepareCms()
    },
    // Vite puts HTML into the bundle in its own generateBundle — ours runs after it
    generateBundle: { order: 'post', handler(_opts, bundle) {
      // every page that goes into the build: its <lastmod> is taken from the hash of its text
      const hashes: Record<string, string> = {}
      const emit = (fileName: string, source: string) => {
        hashes[fileName] = pageHash(source)
        this.emitFile({ type: 'asset', fileName, source })
      }
      inlineCss(bundle, cfg.base)
      let newsHtml: string | undefined
      for (const [key, asset] of Object.entries(bundle)) {
        if (asset.type !== 'asset' || !asset.fileName.endsWith('.html') || asset.fileName.includes('/')) continue
        const en = lowPriorityScripts(String(asset.source))
        // news.html is the template of news/ and the entries' pages: it does not go out as it is
        if (asset.fileName === 'news.html') {
          newsHtml = en
          delete bundle[key]
          continue
        }
        asset.source = en
        hashes[asset.fileName] = pageHash(en)
        for (const lang of other) emit(`${lang}/${asset.fileName}`, localize(en, lang, cfg))
        if (asset.fileName !== 'cms.html') continue
        // CMS pages: built from the list page, so they get the same styles and scripts
        for (const p of CMS) {
          const src = cmsPageSource(en, p.id)
          for (const lang of LANG_CODES) emit(`${lang === 'en' ? '' : `${lang}/`}${cmsFile(p.id)}`, localize(src, lang, cfg))
        }
      }
      for (const lang of LANG_CODES) {
        this.emitFile({ type: 'asset', fileName: `${lang === 'en' ? '' : `${lang}/`}${CHANGELOG_FEED}`, source: changelogFeedOf(lang, cfg) })
      }
      const news = newsFor(cfg)
      if (newsHtml && news.length) {
        for (const lang of LANG_CODES) {
          const dir = lang === 'en' ? '' : `${lang}/`
          emit(`${dir}news/index.html`, nestLinks(localize(newsHtml, lang, cfg)))
          for (const p of news) emit(`${dir}${newsFile(p.slug)}`, nestLinks(localize(newsPageSource(newsHtml, p.slug), lang, cfg)))
          this.emitFile({ type: 'asset', fileName: `${dir}news/feed.xml`, source: feedOf(news, lang, cfg) })
        }
      }
      // standard rules for "Open in the converter" (the converter fetches them from the same address)
      for (const p of CMS) this.emitFile({ type: 'asset', fileName: `cms/${p.id}.htaccess`, source: cmsRules(p.id) })
      // the list of third-party files and their licenses ("See NOTICE" in each header); .txt so it opens as text
      this.emitFile({ type: 'asset', fileName: 'cms/NOTICE.txt', source: readFileSync(resolve(root, 'cms/NOTICE'), 'utf8') })
      for (const lang of LANG_CODES) {
        const fileName = `${lang === 'en' ? '' : `${lang}/`}manifest.webmanifest`
        this.emitFile({ type: 'asset', fileName, source: manifest(lang, loadDict(lang), cfg.base) })
      }
      this.emitFile({ type: 'asset', fileName: 'sitemap.xml', source: sitemap(cfg.base, sitemapDates(hashes, cfg), news) })
      if (cfg.index && cfg.base === '/') {
        this.emitFile({ type: 'asset', fileName: 'llms.txt', source: llms(cfg.base, news) })
        this.emitFile({ type: 'asset', fileName: 'robots.txt', source: `User-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}/sitemap.xml\n` })
      }
    } },
  }
}
