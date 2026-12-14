// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { existsSync, readFileSync } from 'node:fs'
import { APP_COLORS, LANG_CODES, loadDict, manifest, seoHead } from '../html-plugin'

const pub = (f: string) => new URL(`../public/${f}`, import.meta.url)

describe('icons and manifest', () => {
  it('links favicon, apple-touch-icon and the manifest of the page language', () => {
    const en = seoHead('converter', 'en', loadDict('en'), { base: '/', index: true })
    expect(en).toContain('<link rel="icon" href="/favicon.ico" sizes="48x48">')
    expect(en).toContain('<link rel="icon" href="/favicon.svg" type="image/svg+xml">')
    expect(en).toContain('<link rel="apple-touch-icon" href="/apple-touch-icon.png">')
    expect(en).toContain('<link rel="manifest" href="/manifest.webmanifest">')
    const ru = seoHead('how', 'ru', loadDict('ru'), { base: '/preview/', index: false })
    expect(ru).toContain('<link rel="manifest" href="/preview/ru/manifest.webmanifest">')
    expect(ru).not.toContain('data:')
  })

  it('manifest per language: standalone, start at its own root, icons exist', () => {
    for (const lang of LANG_CODES) {
      const m = JSON.parse(manifest(lang, loadDict(lang), '/'))
      const start = lang === 'en' ? '/' : `/${lang}/`
      expect(m).toMatchObject({ lang, start_url: start, scope: start, display: 'standalone', short_name: 'htconv' })
      expect(m.background_color).toBe(APP_COLORS.background)
      expect(m.theme_color).toBe(APP_COLORS.theme)
      expect(m.name).toMatch(/^htconv — /)
      expect(m.description).not.toMatch(/[<>]/)
      const sizes = m.icons.map((i: { sizes: string; purpose: string }) => `${i.sizes}:${i.purpose}`)
      expect(sizes).toEqual(expect.arrayContaining(['192x192:any', '512x512:any', '512x512:maskable']))
      for (const i of m.icons) expect(existsSync(pub(i.src.slice(1))), i.src).toBe(true)
    }
  })

  it('favicon.ico holds 16, 32 and 48 px images', () => {
    const ico = readFileSync(pub('favicon.ico'))
    expect(ico.readUInt16LE(2)).toBe(1)
    const n = ico.readUInt16LE(4)
    expect([...Array(n)].map((_, i) => ico.readUInt8(6 + 16 * i))).toEqual([16, 32, 48])
  })

  it('PNG icons have the declared size', () => {
    const size = (f: string) => {
      const b = readFileSync(pub(f))
      return [b.readUInt32BE(16), b.readUInt32BE(20)]
    }
    expect(size('apple-touch-icon.png')).toEqual([180, 180])
    expect(size('icons/icon-192.png')).toEqual([192, 192])
    expect(size('icons/icon-512.png')).toEqual([512, 512])
    expect(size('icons/maskable-512.png')).toEqual([512, 512])
    expect(size('og.png')).toEqual([1200, 630])
  })
})
