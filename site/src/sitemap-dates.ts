// SPDX-License-Identifier: Apache-2.0
// <lastmod> of sitemap.xml: the date changes only when what a reader sees on the page changes. The fingerprint is the
// visible text of <body> plus <title> and meta description — without tags, attributes and scripts, so new /assets/ hashes,
// another base address or a rebuild do not move the date (search engines stop trusting lastmod that moves on every deploy).
// Dates are kept in src/sitemap-dates.json (built file → hash, date) and committed: npm run dates updates the file,
// the root build (HTCONV_INDEX=1) refuses to build when the file does not match the pages.

import { createHash } from 'node:crypto'

export type DateEntry = { hash: string; date: string }
export type DatesFile = Record<string, DateEntry>

const decode = (s: string) =>
  s.replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/&#(\d+);/g, (_, n: string) => String.fromCodePoint(Number(n))).replace(/&amp;/g, '&')

/** What the fingerprint is taken from: title, description and the visible text of the page. */
export function pageText(html: string): string {
  const title = /<title[^>]*>([\s\S]*?)<\/title>/.exec(html)?.[1] ?? ''
  const desc = /<meta\s+name="description"\s+content="([^"]*)"/.exec(html)?.[1] ?? ''
  const body = (/<body[^>]*>([\s\S]*)<\/body>/.exec(html)?.[1] ?? '')
    .replace(/<(script|style|template)\b[\s\S]*?<\/\1>/g, ' ')
    // the header's language list: the same on every page, not what the page says
    .replace(/<select id="lang"[\s\S]*?<\/select>/g, ' ')
    // links that every page's footer carries (data-sitewide): adding one is not a change of what each page says
    .replace(/<a\b[^>]*\sdata-sitewide\b[^>]*>[\s\S]*?<\/a>\s*·?/g, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
  const norm = (s: string) => decode(s).replace(/\s+/g, ' ').trim()
  return `${norm(title)}\n${norm(desc)}\n${norm(body)}`
}

export function pageHash(html: string): string {
  return createHash('sha256').update(pageText(html)).digest('hex').slice(0, 16)
}

/** Local date YYYY-MM-DD (W3C Datetime, the date part). */
export function today(now = new Date()): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())}`
}

export type Resolved = { dates: DatesFile; changed: string[] }

/**
 * Stored dates + page hashes → dates for the sitemap. A page whose hash is the stored one keeps its date; a changed page
 * gets `day`; a page not yet in the file gets firstDate(file) (its date in git) or `day`. Pages that are gone drop out.
 */
export function resolveDates(stored: DatesFile, hashes: Record<string, string>, day: string,
  firstDate: (file: string) => string | undefined = () => undefined): Resolved {
  const dates: DatesFile = {}
  const changed: string[] = []
  for (const file of Object.keys(hashes).sort()) {
    const hash = hashes[file]
    const old = stored[file]
    if (old?.hash === hash) dates[file] = old
    else {
      dates[file] = { hash, date: old ? day : (firstDate(file) ?? day) }
      changed.push(file)
    }
  }
  return { dates, changed }
}

export function formatDates(dates: DatesFile): string {
  const sorted: DatesFile = {}
  for (const k of Object.keys(dates).sort()) sorted[k] = { hash: dates[k].hash, date: dates[k].date }
  return `${JSON.stringify(sorted, null, 2)}\n`
}
