import { describe, expect, it } from 'vitest'
import { attr, esc } from '../html-escape.ts'

describe('html-escape', () => {
  it('esc escapes &, < and > and leaves quotes', () => {
    expect(esc(`a & <b> "c" 'd'`)).toBe(`a &amp; &lt;b&gt; "c" 'd'`)
  })
  it('esc escapes & first, so entities are not double-decoded', () => {
    expect(esc('&lt;')).toBe('&amp;lt;')
  })
  it('attr also escapes double quotes', () => {
    expect(attr(`x="<y>" & 'z'`)).toBe(`x=&quot;&lt;y&gt;&quot; &amp; 'z'`)
  })
  it('empty string stays empty', () => {
    expect(esc('')).toBe('')
    expect(attr('')).toBe('')
  })
})
