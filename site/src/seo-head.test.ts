import { describe, expect, it } from 'vitest'
import { hreflangLinks, LANG_CODES, ldScript, seoHead, loadDict } from '../html-plugin'

describe('seo head parts', () => {
  it('hreflang: one link per language plus x-default in English', () => {
    const links = hreflangLinks('how', '/')
    expect(links).toHaveLength(LANG_CODES.length + 1)
    expect(links.at(-1)).toBe('<link rel="alternate" hreflang="x-default" href="https://htconv.dev/how-it-works.html">')
  })

  it('JSON-LD: no "<" inside the script', () => {
    expect(ldScript({ a: '</script><b>' })).toBe('<script type="application/ld+json">{"a":"\\u003c/script>\\u003cb>"}</script>')
  })

  it('head keeps the order: robots, hreflang, Open Graph, Twitter, icons, then JSON-LD', () => {
    const h = seoHead('converter', 'ru', loadDict('ru'), { base: '/', index: true })
    const at = (s: string) => h.indexOf(s)
    for (const s of ['name="robots"', 'hreflang="x-default"', 'og:type', 'og:locale:alternate', 'twitter:image', 'rel="manifest"', 'application/ld+json']) {
      expect(at(s), s).toBeGreaterThan(-1)
    }
    expect(at('name="robots"')).toBeLessThan(at('hreflang="x-default"'))
    expect(at('hreflang="x-default"')).toBeLessThan(at('og:type'))
    expect(at('twitter:image')).toBeLessThan(at('rel="manifest"'))
    expect(at('rel="manifest"')).toBeLessThan(at('application/ld+json'))
    expect(h.match(/application\/ld\+json/g)).toHaveLength(1)
  })
})
