// SPDX-License-Identifier: Apache-2.0
// The changelog page (changelog.html, ru/changelog.html): built from CHANGELOG.md / CHANGELOG.<lang>.md of the repository
// on every build, so the site never differs from the file. The format is Keep a Changelog: "## [x.y.z] - date" releases,
// "### Added" sections, "- " items with "  - " nested ones, link definitions "[x.y.z]: url" at the end.
// [Unreleased] is left out: the site shows what was released, and the page does not change with every fix. A release
// still dated {{DATE}} (the export fills it in) is shown without a date.

import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { atomFeed, inlineMd, newsDate } from './news-pages.ts'
import { attr, esc } from './html-escape.ts'

const root = import.meta.dirname
/** Where the changelog is: the template of the public repository in the monorepo, else the repository's root. */
const PLACES = ['../scripts/htconv-export', '..']
/** Relative links of the changelog (README.md, CHANGELOG.md) point into the repository. */
export const REPO_FILES = 'https://github.com/HearthPanel/htconv/blob/main/'

export interface ChangeItem {
  text: string
  children: string[]
}

export interface ChangeSection {
  /** As written in the file, in its language (Added, or its translation). */
  name: string
  items: ChangeItem[]
}

export interface ChangeRelease {
  /** 0.3.1, or Unreleased. */
  version: string
  /** YYYY-MM-DD; none for Unreleased or a release still dated {{DATE}}. */
  date?: string
  /** The comparison (or tag) link from the definitions at the end. */
  link?: string
  /** Paragraphs before the first section ("First public release."). */
  intro: string[]
  sections: ChangeSection[]
}

export interface Changelog {
  releases: ChangeRelease[]
}


/** The changelog's file in a language: CHANGELOG.md for English, CHANGELOG.<lang>.md for the others. */
export function changelogFile(lang: string, from = root): string {
  const name = lang === 'en' ? 'CHANGELOG.md' : `CHANGELOG.${lang}.md`
  for (const dir of PLACES) {
    const f = resolve(from, dir, name)
    if (existsSync(f)) return f
  }
  throw new Error(`changelog: no ${name} in ${PLACES.join(', ')}`)
}

export function loadChangelog(lang: string, from = root): Changelog {
  return parseChangelog(readFileSync(changelogFile(lang, from), 'utf8'), lang)
}

/** CHANGELOG.md → releases. The language switch, the title and the paragraphs before the first release are skipped. */
export function parseChangelog(src: string, name = 'changelog'): Changelog {
  const releases: ChangeRelease[] = []
  const links = new Map<string, string>()
  let section: ChangeSection | undefined
  // the line that a continuation line belongs to: an item's text, a nested item or an intro paragraph
  let cont: ((s: string) => void) | undefined
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trimEnd()
    const rel = releases.at(-1)
    const def = /^\[([^\]]+)\]:\s+(\S+)$/.exec(line)
    const head = /^## \[([^\]]+)\](?:\s+-\s+(\S+))?$/.exec(line)
    if (def) {
      links.set(def[1], def[2])
      cont = undefined
    } else if (head) {
      const date = head[2] === '{{DATE}}' ? undefined : head[2]
      if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error(`${name}: bad date in "${line}"`)
      releases.push({ version: head[1], date, intro: [], sections: [] })
      section = undefined
      cont = undefined
    } else if (line.startsWith('## ')) {
      throw new Error(`${name}: bad release heading "${line}"`)
    } else if (!rel) {
      continue // the switch, the title and the intro of the file
    } else if (line.startsWith('### ')) {
      section = { name: line.slice(4).trim(), items: [] }
      rel.sections.push(section)
      cont = undefined
    } else if (!line.trim()) {
      cont = undefined
    } else if (/^- /.test(line)) {
      if (!section) throw new Error(`${name}: item outside a section in ${rel.version}`)
      const item: ChangeItem = { text: line.slice(2).trim(), children: [] }
      section.items.push(item)
      cont = (s) => (item.text += ` ${s}`)
    } else if (/^ {2}- /.test(line)) {
      const item = section?.items.at(-1)
      if (!item) throw new Error(`${name}: nested item without an item in ${rel.version}`)
      const i = item.children.push(line.slice(4).trim()) - 1
      cont = (s) => (item.children[i] += ` ${s}`)
    } else if (/^\s/.test(line) && cont) {
      cont(line.trim())
    } else if (!section) {
      // a paragraph of the release before its sections; its next lines, up to an empty one, continue it
      if (cont) {
        cont(line.trim())
        continue
      }
      const i = rel.intro.push(line.trim()) - 1
      cont = (s) => (rel.intro[i] += ` ${s}`)
    } else {
      throw new Error(`${name}: unexpected line in ${rel.version}: "${line}"`)
    }
  }
  for (const r of releases) r.link = links.get(r.version)
  return { releases }
}

/** Inline Markdown of the changelog: autolinks <https://…> as links, relative links into the repository. */
export function changeInline(s: string): string {
  const auto = s.replace(/<(https?:\/\/[^>\s]+)>/g, (_, url: string) => `[${url}](${url})`)
  return inlineMd(auto, (url) => (url.startsWith('/') || url.startsWith('#') ? url : `${REPO_FILES}${url}`))
}

/** What a visitor reads: Unreleased and empty releases are left out. */
const shown = (log: Changelog) =>
  log.releases.filter((r) => r.version !== 'Unreleased' && (r.intro.length || r.sections.some((s) => s.items.length)))

const releaseId = (r: ChangeRelease) => `v${r.version}`.replace(/[^A-Za-z0-9.-]/g, '-')

/** The text of a release without its heading. */
function releaseBody(r: ChangeRelease): string[] {
  const out = r.intro.map((p) => `<p>${changeInline(p)}</p>`)
  for (const s of r.sections) {
    if (!s.items.length) continue
    out.push(`<h3>${esc(s.name)}</h3>`, '<ul>')
    for (const it of s.items) {
      const nested = it.children.length ? `\n<ul>\n${it.children.map((c) => `<li>${changeInline(c)}</li>`).join('\n')}\n</ul>\n` : ''
      out.push(`<li>${changeInline(it.text)}${nested}</li>`)
    }
    out.push('</ul>')
  }
  return out
}

/** The releases as HTML (inside <main>), with the link to their feed above them. */
export function changelogHtml(log: Changelog, lang: string, feed = ''): string {
  const out = feed ? [`<p class="news-feed"><a href="${CHANGELOG_FEED}" type="application/atom+xml">${esc(feed)}</a></p>`] : []
  for (const r of shown(log)) {
    const name = r.link ? `<a href="${attr(r.link)}" rel="noopener">${esc(r.version)}</a>` : esc(r.version)
    const date = r.date ? ` <time class="news-meta" datetime="${r.date}">${esc(newsDate(r.date, lang))}</time>` : ''
    out.push(`<section class="release" id="${attr(releaseId(r))}">`, `<h2>${name}${date}</h2>`, ...releaseBody(r), '</section>')
  }
  return out.join('\n')
}

/** The feed next to the changelog page: every release, also those without an entry in the news. */
export const CHANGELOG_FEED = 'changelog.xml'

/** Atom feed of a language. site: the address of the language's root. A release without a date is not out yet and is left out. */
export function changelogFeed(log: Changelog, lang: string, need: (key: string) => string, site: string, icon: string): string {
  const page = `${site}changelog.html`
  const releases = shown(log).filter((r) => r.date)
  const entries = releases.map((r) => {
    const url = `${page}#${releaseId(r)}`
    const time = `${r.date}T00:00:00Z`
    return [
      '  <entry>',
      `    <title>htconv ${esc(r.version)}</title>`,
      `    <link rel="alternate" type="text/html" href="${attr(url)}"/>`,
      `    <id>${esc(url)}</id>`,
      `    <published>${time}</published>`,
      `    <updated>${time}</updated>`,
      `    <content type="html">${esc(releaseBody(r).join('\n'))}</content>`,
      '  </entry>',
    ].join('\n')
  })
  const updated = `${releases.map((r) => r.date!).sort().at(-1) ?? '1970-01-01'}T00:00:00Z`
  return atomFeed({ lang, title: need('changelog.feed.title'), subtitle: need('meta.desc.changelog'), self: `${site}${CHANGELOG_FEED}`, page, icon, updated, entries })
}
