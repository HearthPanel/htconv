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
import { CMS_ID_RE, cmsFile, cmsListHtml, cmsPageHtml, cmsRules, cmsText, convertCms, loadCms, plainText, type CmsPage } from './cms-pages.ts'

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
}

/** CMS pages (cms/*.json): page key "cms:<id>", address <id>-htaccess-to-nginx.html. */
export const CMS: CmsPage[] = loadCms()
/** Exact translations of the CMS rules: set by the plugin before pages are rendered (the core starts asynchronously). */
let cmsConv: Map<string, Record<string, ConvertResult>> | null = null

export async function prepareCms(): Promise<void> {
  cmsConv ??= await convertCms(CMS, LANG_CODES)
}

function cmsOf(page: string): CmsPage | undefined {
  return page.startsWith('cms:') ? CMS.find((p) => p.id === page.slice(4)) : undefined
}

/** All page keys: the sitemap and checks. */
export function allPages(): string[] {
  return [...Object.keys(PAGES), ...CMS.map((p) => `cms:${p.id}`)]
}

/** offline: the build for running without network (npm run offline): no report form, it has nowhere to send. */
/** updateDates: npm run dates — write the <lastmod> dates of changed pages into src/sitemap-dates.json. */
export type SeoConfig = { base: string; index: boolean; offline?: boolean; updateDates?: boolean }

export function loadDict(lang: LangCode): Record<string, string> {
  return JSON.parse(readFileSync(resolve(root, `src/i18n/locales/${lang}.json`), 'utf8'))
}

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
const attr = (s: string) => esc(s).replace(/"/g, '&quot;')
const plain = (s: string) => s.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')

export function pageUrl(page: string, lang: LangCode, base: string): string {
  const cms = cmsOf(page)
  return `${ORIGIN}${base}${lang === 'en' ? '' : `${lang}/`}${cms ? cmsFile(cms.id) : (PAGES[page] ?? '')}`
}

function needer(dict: Record<string, string>) {
  return (k: string) => {
    const v = dict[k]
    if (v === undefined) throw new Error(`i18n: no key "${k}"`)
    return v
  }
}

/** The <head> block for search engines and social networks. */
export function seoHead(page: string, lang: LangCode, dict: Record<string, string>, cfg: SeoConfig): string {
  const need = needer(dict)
  const url = pageUrl(page, lang, cfg.base)
  const cms = cmsOf(page)
  const title = cms ? cmsText(cms, lang).title : need(`meta.title.${page}`)
  const desc = cms ? cmsText(cms, lang).desc : need(`meta.desc.${page}`)
  const image = `${ORIGIN}${cfg.base}og.png`
  const lines = [
    cfg.index
      ? '<meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">'
      : '<meta name="robots" content="noindex, nofollow">',
    `<meta name="description" content="${attr(desc)}">`,
    `<link rel="canonical" href="${url}">`,
    ...LANG_CODES.map((l) => `<link rel="alternate" hreflang="${l}" href="${pageUrl(page, l, cfg.base)}">`),
    `<link rel="alternate" hreflang="x-default" href="${pageUrl(page, 'en', cfg.base)}">`,
    '<meta property="og:type" content="website">',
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
    `<link rel="icon" href="${cfg.base}favicon.ico" sizes="48x48">`,
    `<link rel="icon" href="${cfg.base}favicon.svg" type="image/svg+xml">`,
    `<link rel="apple-touch-icon" href="${cfg.base}apple-touch-icon.png">`,
    `<link rel="manifest" href="${cfg.base}${lang === 'en' ? '' : `${lang}/`}manifest.webmanifest">`,
  ]
  if (page === 'converter') {
    const faq = Object.keys(dict)
      .filter((k) => /^faq\.q\d+$/.test(k))
      .sort((a, b) => Number(a.slice(5)) - Number(b.slice(5)))
      .map((q) => ({
        '@type': 'Question',
        name: plain(need(q)),
        acceptedAnswer: { '@type': 'Answer', text: plain(need(q.replace('.q', '.a'))) },
      }))
    const ld = {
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
    // no </script> inside the JSON
    lines.push(`<script type="application/ld+json">${JSON.stringify(ld).replace(/</g, '\\u003c')}</script>`)
  }
  if (cms) {
    const t = cmsText(cms, lang)
    const ld = {
      '@context': 'https://schema.org',
      '@graph': [
        {
          '@type': 'BreadcrumbList',
          itemListElement: [
            { '@type': 'ListItem', position: 1, name: 'htconv', item: pageUrl('converter', lang, cfg.base) },
            { '@type': 'ListItem', position: 2, name: plain(need('cms.crumb')), item: pageUrl('cms', lang, cfg.base) },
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
    lines.push(`<script type="application/ld+json">${JSON.stringify(ld).replace(/</g, '\\u003c')}</script>`)
  }
  return `<!--seo-->\n${lines.join('\n')}\n<!--/seo-->`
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
  const page = /<body[^>]*\sdata-page="([^"]+)"/.exec(html)?.[1]
  if (!page || !(page in PAGES)) throw new Error(`html: unknown data-page "${page}"`)
  return page
}

type Support = { donate: { name: string; url: string; lang: string }[]; panel: string; source?: string }

/** Support blocks from support.json: <!--@support:footer-->, <!--@support:report-->, <!--@support:panel-->,
 * <!--@support:source-->. Empty links are not output, without links the block is empty. The link of the page's own language goes first.
 * source is the repository address: while it is empty, "Source code: soon" is shown instead of a link. */
export function supportHtml(kind: string, lang: LangCode, dict: Record<string, string>, cfg: Support = loadSupport()): string {
  const need = needer(dict)
  const ext = (url: string, text: string) => `<a href="${attr(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>`
  if (kind === 'source') {
    return cfg.source ? `<span>${esc(need('footer.source.link'))} ${ext(cfg.source, 'GitHub')}</span>` : `<span>${esc(need('footer.source'))}</span>`
  }
  if (kind === 'panel') {
    return cfg.panel ? `<p class="support-hp">${need('support.panel').replace(/\{link\}/g, ext(cfg.panel, 'HearthPanel'))}</p>` : ''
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
  html = html.replace(/<!--cms-->[\s\S]*?<!--\/cms-->/, () => `<!--cms-->\n${cmsBlock(page, lang, dict)}\n<!--/cms-->`)
  html = fillI18n(html, dict)
  const cms = cmsOf(page)
  // the list page's <title> is the template: a CMS page has its own
  if (cms) html = html.replace(/<title[^>]*>[^<]*<\/title>/, `<title>${esc(cmsText(cms, lang).title)}</title>`)
  return html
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
  return listHtml
    .replace(/<body([^>]*)\sdata-page="cms"/, `<body$1 data-page="cms" data-cms="${id}"`)
    // the page has its own heading and lead
    .replace(/\s*<h1 data-i18n="cms\.title">[^<]*<\/h1>\s*<p class="lead" data-i18n-html="cms\.lead">[\s\S]*?<\/p>/, '')
}

/** Built file of a page in a language: index.html, ru/index.html, ru/wordpress-htaccess-to-nginx.html. */
export function pageFile(page: string, lang: LangCode): string {
  const cms = cmsOf(page)
  return `${lang === 'en' ? '' : `${lang}/`}${cms ? cmsFile(cms.id) : (PAGES[page] || 'index.html')}`
}

/** dates: built file → <lastmod> date (src/sitemap-dates.json); a page without a date goes without <lastmod>. */
export function sitemap(base: string, dates: Record<string, string> = {}): string {
  const urls = allPages().flatMap((page) =>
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
  const sources = cms ? [`cms/${cms.id}.json`, `cms/${cms.id}.htaccess`] : [name]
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

export function htmlPages(cfg: SeoConfig): Plugin {
  const other = LANG_CODES.filter((l) => l !== 'en')
  return {
    name: 'htconv-html',
    transformIndexHtml: {
      order: 'pre',
      handler(html, ctx) {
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
      for (const asset of Object.values(bundle)) {
        if (asset.type !== 'asset' || !asset.fileName.endsWith('.html') || asset.fileName.includes('/')) continue
        const en = String(asset.source)
        hashes[asset.fileName] = pageHash(en)
        for (const lang of other) emit(`${lang}/${asset.fileName}`, localize(en, lang, cfg))
        if (asset.fileName !== 'cms.html') continue
        // CMS pages: built from the list page, so they get the same styles and scripts
        for (const p of CMS) {
          const src = cmsPageSource(en, p.id)
          for (const lang of LANG_CODES) emit(`${lang === 'en' ? '' : `${lang}/`}${cmsFile(p.id)}`, localize(src, lang, cfg))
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
      this.emitFile({ type: 'asset', fileName: 'sitemap.xml', source: sitemap(cfg.base, sitemapDates(hashes, cfg)) })
      if (cfg.index && cfg.base === '/') {
        this.emitFile({ type: 'asset', fileName: 'robots.txt', source: `User-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}/sitemap.xml\n` })
      }
    } },
  }
}
