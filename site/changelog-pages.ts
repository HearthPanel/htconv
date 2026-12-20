// SPDX-License-Identifier: Apache-2.0
// The changelog page (changelog.html, ru/changelog.html): built from CHANGELOG.md / CHANGELOG.<lang>.md of the repository
// on every build, so the site never differs from the file. The format is Keep a Changelog: "## [x.y.z] - date" releases,
// "### Added" sections, "- " items with "  - " nested ones, link definitions "[x.y.z]: url" at the end.
// [Unreleased] is left out: the site shows what was released, and the page does not change with every fix. A release
// still dated {{DATE}} (the export fills it in) is shown without a date.

import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { inlineMd, newsDate } from './news-pages.ts'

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

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
const attr = (s: string) => esc(s).replace(/"/g, '&quot;')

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
      // a paragraph of the release before its sections; the next lines of it continue it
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

/** The releases as HTML (inside <main>): what a visitor reads. Unreleased and empty releases are left out. */
export function changelogHtml(log: Changelog, lang: string): string {
  const out: string[] = []
  for (const r of log.releases) {
    const empty = !r.intro.length && !r.sections.some((s) => s.items.length)
    if (empty || r.version === 'Unreleased') continue
    const id = `v${r.version}`.replace(/[^A-Za-z0-9.-]/g, '-')
    const name = r.link ? `<a href="${attr(r.link)}" rel="noopener">${esc(r.version)}</a>` : esc(r.version)
    const date = r.date ? ` <time class="news-meta" datetime="${r.date}">${esc(newsDate(r.date, lang))}</time>` : ''
    out.push(`<section class="release" id="${attr(id)}">`, `<h2>${name}${date}</h2>`)
    for (const p of r.intro) out.push(`<p>${changeInline(p)}</p>`)
    for (const s of r.sections) {
      if (!s.items.length) continue
      out.push(`<h3>${esc(s.name)}</h3>`, '<ul>')
      for (const it of s.items) {
        const nested = it.children.length ? `\n<ul>\n${it.children.map((c) => `<li>${changeInline(c)}</li>`).join('\n')}\n</ul>\n` : ''
        out.push(`<li>${changeInline(it.text)}${nested}</li>`)
      }
      out.push('</ul>')
    }
    out.push('</section>')
  }
  return out.join('\n')
}
