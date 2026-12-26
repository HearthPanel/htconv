// SPDX-License-Identifier: Apache-2.0
// RewriteMap tables on the page: which tables the rules use (${name:key} references and RewriteMap lines), which name
// and kind a loaded file gets, and which tables are still missing. The tables themselves are read by the core (htconvParseMap);
// the files never leave the browser.

import { MAP_NAME_RE, type MapKind } from './engine'

/** A RewriteMap line: kind (txt, dbm, int, rnd, prg, dbd…) and the table path on the source server. */
export interface MapDecl {
  kind: string
  path: string
}

export interface MapUse {
  /** Names from ${name:…} references, in order of appearance, without repeats. */
  refs: string[]
  /** RewriteMap lines by name (the first one wins). */
  decls: Map<string, MapDecl>
}

/** Kinds the converter translates from a file; int:, rnd:, prg:, dbd: have no file to load. */
export const FILE_KINDS: readonly string[] = ['txt', 'dbm']

const REF = /\$\{([^\s{}:|$%\\]{1,100}):/g
const DECL = /^\s*RewriteMap\s+(\S+)\s+([A-Za-z]+):(\S+)/i

/** Which tables the rules use. Comment lines are skipped. */
export function mapUse(texts: string | readonly string[]): MapUse {
  const refs: string[] = []
  const decls = new Map<string, MapDecl>()
  for (const text of typeof texts === 'string' ? [texts] : texts) {
    for (const line of text.split('\n')) {
      if (/^\s*#/.test(line)) continue
      const d = DECL.exec(line)
      if (d && !decls.has(d[1])) decls.set(d[1], { kind: d[2].toLowerCase(), path: d[3] })
      for (const m of line.matchAll(REF)) if (!refs.includes(m[1])) refs.push(m[1])
    }
  }
  return { refs, decls }
}

/** File name without directories and the last extension: "/etc/apache2/redirs.txt" → "redirs". */
export function stem(path: string): string {
  const base = path.split(/[\\/]/).pop() ?? ''
  const dot = base.lastIndexOf('.')
  return dot > 0 ? base.slice(0, dot) : base
}

/**
 * Name for a loaded file: wanted (the "Load «name»" button), else the table whose RewriteMap path has the same file name
 * (for dbm: the same stem — the text source of map.dbm is usually map.txt), else a referenced table with the file's stem,
 * else the only referenced table still without a file, else the stem itself (with "-2", "-3"… if taken). Taken names are skipped.
 */
export function guessName(file: string, use: MapUse, taken: ReadonlySet<string>, wanted = ''): string {
  if (wanted && !taken.has(wanted)) return wanted
  const base = file.split(/[\\/]/).pop() ?? file
  const free = (n: string) => !taken.has(n)
  for (const [name, d] of use.decls) {
    if (!free(name) || !FILE_KINDS.includes(d.kind)) continue
    const p = d.path.split(/[\\/]/).pop() ?? ''
    if (p === base || (d.kind === 'dbm' && stem(p) === stem(base))) return name
  }
  const s = stem(base)
  if (use.refs.includes(s) && free(s)) return s
  const open = missingMaps(use, taken)
  if (open.length === 1) return open[0]
  let clean = s.replace(/[\s{}:|$%\\]+/g, '_').slice(0, 90)
  if (!MAP_NAME_RE.test(clean)) clean = 'map'
  let name = clean
  for (let i = 2; taken.has(name); i++) name = `${clean}-${i}`
  return name
}

/** Kind for a table: from its RewriteMap line, else by extension (.dbm, .db → dbm), else txt. */
export function guessKind(name: string, file: string, use: MapUse): MapKind {
  const d = use.decls.get(name)
  if (d && (d.kind === 'txt' || d.kind === 'dbm')) return d.kind
  return /\.(dbm|db)$/i.test(file) ? 'dbm' : 'txt'
}

/** Referenced tables without a loaded file; tables declared with int:, rnd:, prg:, dbd: are not offered (no file to load). */
export function missingMaps(use: MapUse, loaded: ReadonlySet<string>): string[] {
  return use.refs.filter((n) => {
    if (loaded.has(n)) return false
    const d = use.decls.get(n)
    return !d || FILE_KINDS.includes(d.kind)
  })
}

/** Table name from the core's note "… RewriteMap «name» is not converted: there is no table …" (its English source); null — another note. */
export function missingMapNote(text: string): string | null {
  return /RewriteMap «([^»]+)» is not converted: there is no table/.exec(text)?.[1] ?? null
}

/** A binary file (a built DBM, an archive): the core needs the text source. */
export function looksBinary(text: string): boolean {
  return text.includes('\0')
}
