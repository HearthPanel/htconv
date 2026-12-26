// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { guessKind, guessName, looksBinary, mapUse, missingMapNote, missingMaps, stem } from './maps'

const RULES = `RewriteEngine On
# RewriteMap old txt:/etc/old.txt
RewriteMap lower int:tolower
RewriteMap redirs txt:/etc/apache2/redirs.txt
RewriteMap prices dbm:/var/maps/prices.dbm
RewriteRule ^old/(.*)$ \${redirs:$1|/} [R=301,L]
RewriteRule ^p/(.*)$ /price?v=\${prices:\${lower:$1}} [L]
RewriteRule ^x/(.*)$ \${other:$1} [L]
`

describe('mapUse', () => {
  it('finds references (nested too) and RewriteMap lines, skips comments', () => {
    const u = mapUse(RULES)
    expect(u.refs).toEqual(['redirs', 'prices', 'lower', 'other'])
    expect([...u.decls.keys()]).toEqual(['lower', 'redirs', 'prices'])
    expect(u.decls.get('prices')).toEqual({ kind: 'dbm', path: '/var/maps/prices.dbm' })
  })
  it('several files of a site', () => {
    expect(mapUse(['RewriteRule ^a ${a:1}', 'RewriteRule ^b ${b:1} [L]\nRewriteRule ^c ${a:2}']).refs).toEqual(['a', 'b'])
  })
})

describe('missingMaps', () => {
  it('referenced tables without a file; int: and other built-in kinds are not offered', () => {
    const u = mapUse(RULES)
    expect(missingMaps(u, new Set())).toEqual(['redirs', 'prices', 'other'])
    expect(missingMaps(u, new Set(['redirs', 'other']))).toEqual(['prices'])
  })
})

describe('guessName / guessKind', () => {
  const u = mapUse(RULES)
  it('by the RewriteMap path', () => {
    expect(guessName('redirs.txt', u, new Set())).toBe('redirs')
    // dbm: the text source has the same stem
    expect(guessName('prices.txt', u, new Set())).toBe('prices')
    expect(guessKind('prices', 'prices.txt', u)).toBe('dbm')
    expect(guessKind('redirs', 'redirs.txt', u)).toBe('txt')
  })
  it('by the reference name, then the only missing table, then the stem', () => {
    expect(guessName('other.map', u, new Set())).toBe('other')
    expect(guessName('table.txt', u, new Set(['redirs', 'prices']))).toBe('other')
    expect(guessName('my table{1}.txt', mapUse(''), new Set())).toBe('my_table_1_')
    expect(guessKind('x', 'x.dbm', mapUse(''))).toBe('dbm')
  })
  it('the wanted name ("Load «name»" button) wins unless taken', () => {
    expect(guessName('whatever.txt', u, new Set(), 'other')).toBe('other')
    expect(guessName('redirs.txt', u, new Set(['redirs', 'prices']), 'redirs')).toBe('other')
    expect(guessName('redirs.txt', mapUse(''), new Set(['redirs']), 'redirs')).toBe('redirs-2')
  })
  it('stem', () => {
    expect(stem('/etc/apache2/redirs.txt')).toBe('redirs')
    expect(stem('C:\\maps\\a.b.txt')).toBe('a.b')
    expect(stem('.hidden')).toBe('.hidden')
  })
})

describe('notes', () => {
  it('the core note about a missing table gives its name', () => {
    expect(missingMapNote('RewriteRule ${redirs:$1|/}: RewriteMap «redirs» is not converted: there is no table — give the converter its file')).toBe('redirs')
    expect(missingMapNote('RewriteMap directive is not converted: move it by hand')).toBeNull()
  })
  it('binary files', () => {
    expect(looksBinary('a\0b')).toBe(true)
    expect(looksBinary('a b\n')).toBe(false)
  })
})
