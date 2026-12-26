// SPDX-License-Identifier: Apache-2.0
// The "wrong conversion" report: what goes to the server and how to find in the rules what is better replaced before sending.
// No DOM — tested in Vitest. The report dialog is feedback-ui.ts.

import type { ConvertResult, Direction, NginxTarget, SiteFile } from './core/engine'

export type SensitiveKind = 'ip' | 'email' | 'domain' | 'path' | 'secret'

export interface Sensitive {
  kind: SensitiveKind
  value: string
  start: number
  end: number
}

// Domains that say nothing about the owner of the rules: RFC 2606 examples, addresses of the programs themselves.
const SAFE_DOMAINS = /(^|\.)(example\.(com|org|net)|example|test|invalid|localhost|apache\.org|nginx\.(org|com)|w3\.org|htconv\.dev)$/i
// File extensions that look like domains: style.css, index.php …
const FILE_EXT =
  /\.(php\d?|phtml|html?|css|js|mjs|json|xml|txt|md|ico|png|jpe?g|gif|svg|webp|avif|woff2?|ttf|eot|map|gz|br|zip|tar|log|conf|ini|inc|sql|bak|sh|py|pl|cgi|htaccess|htpasswd|webmanifest|pdf|mp4|webm|mp3|ogg)$/i
const TLD = /\.([a-z]{2,24}|xn--[a-z0-9-]{2,59})$/i

const RE: [SensitiveKind, RegExp][] = [
  ['email', /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g],
  // IPv6 in any form ("::", an IPv4 tail): runs of hex digits and colons, checked by isIpv6. Before IPv4 because of the tail.
  ['ip', /(?<![\w:.])(?=[0-9a-f]*:[0-9a-f]*:)[0-9a-f:]+(?:(?:\.\d{1,3}){3})?(?:\/\d{1,3})?(?![\w:])/gi],
  // The dots may be escaped as in a regular expression: ^85\.143\.22\.7$
  ['ip', /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\\?\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:\/\d{1,2})?\b/g],
  // Password files and paths inside home/site directories: they reveal the server layout.
  ['path', /(?:\/(?:home|srv|var\/www|usr\/local\/www|opt|etc)(?:\/[\w.@~+-]+)+)/g],
  ['secret', /\b(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}\b/g],
  ['domain', /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})\b/gi],
]

/** Finds in the text what may point to the person's site or server. Overlaps are not repeated. */
export function findSensitive(text: string): Sensitive[] {
  const found: Sensitive[] = []
  const taken = (s: number, e: number) => found.some((f) => s < f.end && e > f.start)
  for (const [kind, re] of RE) {
    for (const m of text.matchAll(re)) {
      // a socket is often named after the site (shop.ru.sock) or after PHP (php8.4-fpm.sock): the name without .sock tells which
      const value = kind === 'domain' ? m[0].replace(/\.sock$/i, '') : m[0]
      const start = m.index!
      const end = start + value.length
      if (taken(start, end)) continue
      if (kind === 'domain' && !isDomain(value, text, start)) continue
      if (kind === 'ip' && ((value.includes(':') && !isIpv6(value)) || isHarmlessIp(value))) continue
      found.push({ kind, value, start, end })
    }
  }
  return found.sort((a, b) => a.start - b.start)
}

function isDomain(value: string, text: string, start: number): boolean {
  if (SAFE_DOMAINS.test(value) || FILE_EXT.test(value) || !TLD.test(value)) return false
  // A domain written as a regular expression (shop\.ru) is found by findEscapedDomains; its tail after "\" is left alone.
  if (start > 0 && text[start - 1] === '\\') return false
  // Names of Apache/nginx variables and modules: mod_rewrite.c, $request_uri.host — not domains.
  if (/\.(c|so)$/i.test(value)) return false
  return true
}

/** Eight groups, or fewer with one "::"; an IPv4 tail counts as two. A time (12:30:45) is not an address. */
function isIpv6(value: string): boolean {
  const [addr, mask] = value.split('/')
  if (mask !== undefined && Number(mask) > 128) return false
  const halves = addr.replace(/(?:\d{1,3}\.){3}\d{1,3}$/, '0:0').split('::')
  const groups = halves.flatMap((h) => (h === '' ? [] : h.split(':')))
  if (halves.length > 2 || !groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8
}

function isHarmlessIp(value: string): boolean {
  const ip = value.split('/')[0].replaceAll('\\', '')
  // Loopback, "any address", documentation addresses — these can stay.
  return /^(127\.|0\.0\.0\.0$|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:0?db8:)/i.test(ip) || ip === '::1' || ip === '::'
}

/** Finds domains written as a regular expression too: ^(www\.)?shop\.ru$ → shop\.ru. */
export function findEscapedDomains(text: string): Sensitive[] {
  const out: Sensitive[] = []
  const re = /(?:[a-z0-9-]+\\\.)+(?:[a-z]{2,24})\b/gi
  for (const m of text.matchAll(re)) {
    const plain = m[0].replaceAll('\\.', '.')
    if (SAFE_DOMAINS.test(plain) || FILE_EXT.test(plain)) continue
    out.push({ kind: 'domain', value: m[0], start: m.index!, end: m.index! + m[0].length })
  }
  return out
}

/** Everything found: plain and escaped domains, without overlaps. */
export function scan(text: string): Sensitive[] {
  const escaped = findEscapedDomains(text)
  const rest = findSensitive(text).filter((f) => !escaped.some((e) => f.start < e.end && f.end > e.start))
  return [...escaped, ...rest].sort((a, b) => a.start - b.start)
}

/**
 * Replaces what was found with placeholders, the same value the same way (the rules stay consistent):
 * domains → example.com, site2.example.com…; IP → 192.0.2.N; e-mail → user@example.com; paths → /path/N; secrets → SECRET.
 */
export function maskSensitive(text: string, items = scan(text)): string {
  return createMasker()(text, items)
}

/** Masker for several texts at once (rules and attached files): the same value gets the same placeholder in all of them. */
export function createMasker(): (text: string, items?: Sensitive[]) => string {
  const seen = new Map<string, string>()
  const count: Record<SensitiveKind, number> = { ip: 0, email: 0, domain: 0, path: 0, secret: 0 }
  const next = (kind: SensitiveKind, key: string, make: (n: number) => string): string => {
    let p = seen.get(`${kind}:${key}`)
    if (!p) seen.set(`${kind}:${key}`, (p = make(++count[kind])))
    return p
  }
  const placeholder = (s: Sensitive): string => {
    const value = s.value.replaceAll('\\.', '.').toLowerCase()
    switch (s.kind) {
      case 'domain': {
        // Subdomains are kept: www.shop.ru and shop.ru → www.example.com and example.com.
        const labels = value.split('.')
        const base = labels.slice(-2).join('.')
        const prefix = labels.slice(0, -2).join('.')
        const p = next('domain', base, (n) => (n === 1 ? 'example.com' : `site${n}.example.com`))
        return prefix ? `${prefix}.${p}` : p
      }
      case 'ip': {
        const [addr, mask] = value.split('/')
        const p = next('ip', addr, (n) => (addr.includes(':') ? `2001:db8::${n.toString(16)}` : `192.0.2.${n}`))
        return mask ? `${p}/${mask}` : p
      }
      case 'email':
        return next('email', value, (n) => (n === 1 ? 'user@example.com' : `user${n}@example.com`))
      case 'path':
        return next('path', value, (n) =>
          /htpasswd|htgroup/i.test(value) ? `/path/to/.htpasswd${n > 1 ? n : ''}` : `/path/${n}`,
        )
      default:
        return next('secret', value, (n) => (n === 1 ? 'SECRET' : `SECRET${n}`))
    }
  }
  return (text: string, items = scan(text)): string => {
    let out = ''
    let pos = 0
    for (const s of [...items].sort((a, b) => a.start - b.start)) {
      if (s.start < pos) continue
      out += text.slice(pos, s.start) + escapeLike(placeholder(s), s.value)
      pos = s.end
    }
    return out + text.slice(pos)
  }
}

// If the original domain was written as a regular expression (shop\.ru), the placeholder is written the same way.
function escapeLike(p: string, original: string): string {
  return original.includes('\\.') ? p.replaceAll('.', '\\.') : p
}

/** An attached text file: a RewriteMap table, an nginx .conf, one more .htaccess. */
export interface Attachment {
  name: string
  text: string
}

// Limits for attached files (the report server checks the same; its request body is up to 1 MB).
export const MAX_FILES = 5
export const MAX_FILE_BYTES = 64 * 1024
export const MAX_FILES_BYTES = 192 * 1024
const MAX_FILE_NAME = 100

export const byteLength = (s: string): number => new TextEncoder().encode(s).length

/** File name for the report: without directories and control characters, up to 100 characters, not repeating the taken ones. */
export function attachName(file: string, taken: Iterable<string>): string {
  // eslint-disable-next-line no-control-regex
  let base = (file.split(/[\\/]/).pop() ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim()
  if (base === '' || base === '.' || base === '..') base = 'file.txt'
  base = [...base].slice(0, MAX_FILE_NAME - 4).join('')
  const used = new Set(taken)
  if (!used.has(base)) return base
  const dot = base.lastIndexOf('.')
  const [stem, ext] = dot > 0 ? [base.slice(0, dot), base.slice(dot)] : [base, '']
  for (let n = 2; ; n++) {
    const name = `${stem}-${n}${ext}`
    if (!used.has(name)) return name
  }
}

export interface FeedbackContext {
  direction: Direction
  nginxTarget: NginxTarget
  headerInheritMerge: boolean
  /** PHP fastcgi_pass (already checked); empty — not set. */
  phpPass: string
  input: string
  output: string
  result: ConvertResult | null
  /** RewriteMap tables loaded into the converter (file name and text) — offered to attach. */
  maps: Attachment[]
  coreVersion: string
  lang: string
}

export interface FeedbackForm {
  input: string
  /** The PHP address as it goes to the report: ctx.phpPass, or a placeholder after masking. */
  phpPass: string
  comment: string
  expected: string
  siteUrl: string
  allowSiteCheck: boolean
  email: string
  consent: boolean
  website: string
  elapsedMs: number
  files: Attachment[]
}

/**
 * What was sent differs from what was converted: the rules or the PHP address were edited or masked, or a table of the
 * converter was removed, edited or not attached. The result and notes hold the original values (a table goes into the
 * result line by line), so they are not sent.
 */
export function resultWithheld(ctx: FeedbackContext, form: Pick<FeedbackForm, 'input' | 'phpPass' | 'files'>): boolean {
  const tables = ctx.maps.some((m) => !form.files.some((f) => f.text === m.text))
  return form.input !== ctx.input || (ctx.direction === 'apache2nginx' && form.phpPass !== ctx.phpPass) || tables
}

/** Body of POST …/api/report (fields as the report server expects them). */
export function buildSubmission(ctx: FeedbackContext, form: FeedbackForm): Record<string, unknown> {
  const res = ctx.result
  const edited = resultWithheld(ctx, form)
  const site = form.siteUrl.trim()
  return {
    direction: ctx.direction,
    nginxTarget: ctx.direction === 'apache2nginx' ? ctx.nginxTarget : '',
    headerInheritMerge: ctx.direction === 'nginx2apache' && ctx.headerInheritMerge,
    phpPass: ctx.direction === 'apache2nginx' ? form.phpPass : '',
    input: form.input,
    // Edited input, PHP address or tables: the result is no longer from them, let the developer get it again with the same core version.
    output: edited ? '' : ctx.output,
    // The note's file (several .htaccess) goes at the start of the text: the receiver stores notes without a file field.
    // Notes and the error go in the core's original text (src), whatever the page's language: the developer looks them up in the code.
    notes: edited ? [] : (res?.notes ?? []).map((n) => ({ line: n.line, text: (n.file ? `${n.file}: ` : '') + (n.src ?? n.text) })),
    error: edited ? '' : (res?.error?.src ?? res?.error?.message ?? ''),
    coreVersion: ctx.coreVersion,
    lang: ctx.lang,
    comment: form.comment.trim(),
    expected: form.expected.trim(),
    siteUrl: site,
    allowSiteCheck: site !== '' && form.allowSiteCheck,
    email: form.email.trim(),
    consent: form.consent,
    attachments: form.files.map((f) => ({ name: f.name, text: f.text })),
    website: form.website,
    elapsedMs: Math.round(form.elapsedMs),
  }
}

/** Directory marker when several .htaccess files go into the report as one text. The report server parses it too. */
export const FILE_MARK = '# htconv-file: '

/** Several .htaccess files as one text: each is preceded by a line "# htconv-file: /blog/". A single root file goes as is. */
export function joinFiles(files: SiteFile[]): string {
  if (files.length === 1 && files[0].dir === '/') return files[0].text
  return files.map((f) => `${FILE_MARK}${f.dir}\n${f.text.replace(/\n*$/, '')}\n`).join('\n')
}

/** Back to files; text without markers is a single root .htaccess. Lines before the first marker are dropped. */
export function splitFiles(text: string): SiteFile[] {
  const lines = text.split('\n')
  if (!lines.some((l) => l.startsWith(FILE_MARK))) return [{ dir: '/', text }]
  const out: SiteFile[] = []
  for (const line of lines) {
    if (line.startsWith(FILE_MARK)) out.push({ dir: line.slice(FILE_MARK.length).trim(), text: '' })
    else if (out.length) out[out.length - 1].text += (out[out.length - 1].text ? '\n' : '') + line
  }
  for (const f of out) f.text = f.text.replace(/\n*$/, '') + '\n'
  return out
}

/** Translation key for the server's answer. */
export function errorKey(status: number, code: string): string {
  if (status === 429) return 'fb.err.rate'
  if (status === 413) return 'fb.err.body.size'
  if (status === 400 && FIELD_CODES.has(code)) return `fb.err.${code}`
  if (status === 0) return 'fb.err.network'
  return 'fb.err.server'
}

const FIELD_CODES = new Set(['consent', 'email', 'siteUrl', 'input.empty', 'input.size', 'text.size', 'encoding',
  'files.count', 'files.name', 'files.binary', 'files.size'])
