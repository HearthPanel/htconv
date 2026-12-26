import { describe, expect, it } from 'vitest'
import { MAX_FILE_BYTES, MAX_FILES, MAX_FILES_BYTES } from '../feedback'
import { Attachments, kb, limitSkip, textSkip, totalBytes } from './attachments'

describe('limits', () => {
  it('limitSkip: the number of files, then the file size', () => {
    expect(limitSkip({ name: 'a.conf', size: 10 }, MAX_FILES - 1)).toBeNull()
    expect(limitSkip({ name: 'a.conf', size: 10 }, MAX_FILES)).toEqual({ key: 'fb.files.tooMany', params: { name: 'a.conf', n: MAX_FILES } })
    expect(limitSkip({ name: 'a.conf', size: MAX_FILE_BYTES + 1 }, 0)).toEqual({
      key: 'fb.files.tooBig',
      params: { name: 'a.conf', n: MAX_FILE_BYTES / 1024 },
    })
  })

  it('textSkip: binary text and the size of all files together', () => {
    expect(textSkip('a', 'ok', [])).toBeNull()
    expect(textSkip('a', 'x\0y', [])).toEqual({ key: 'fb.files.binary', params: { name: 'a' } })
    const big = [{ name: 'b', text: 'x'.repeat(MAX_FILES_BYTES - 2) }]
    expect(textSkip('a', 'xx', big)).toBeNull()
    expect(textSkip('a', 'xxx', big)).toEqual({ key: 'fb.files.tooBigAll', params: { name: 'a', n: MAX_FILES_BYTES / 1024 } })
  })

  it('totalBytes counts UTF-8 bytes; kb is at least 1', () => {
    expect(totalBytes([{ name: 'a', text: 'я' }, { name: 'b', text: 'ab' }])).toBe(4)
    expect([kb(0), kb(1024), kb(1025)]).toEqual([1, 1, 2])
  })
})

describe('Attachments', () => {
  it('tables go with the report only with the checkbox; names stay unique', () => {
    let withConv = false
    const att = new Attachments(() => withConv)
    att.reset([{ name: 'map.txt', text: 'a 1' }, { name: 'dir/map.txt', text: 'b 2' }])
    expect(att.conv.map((f) => f.name)).toEqual(['map.txt', 'map-2.txt'])
    expect(att.list()).toEqual([])
    att.add('map.txt', 'mine')
    expect(att.list().map((f) => f.name)).toEqual(['map-3.txt'])
    withConv = true
    expect(att.list().map((f) => f.name)).toEqual(['map-3.txt', 'map.txt', 'map-2.txt'])
  })

  it('remove tells when no tables are left; reset forgets uploads', () => {
    const att = new Attachments(() => true)
    att.reset([{ name: 'm', text: '' }])
    const up = att.add('u', '')
    expect(att.remove(up)).toBe(false)
    expect(att.remove(att.conv[0])).toBe(true)
    att.add('u', '')
    att.reset([])
    expect(att.list()).toEqual([])
  })

  it('mask changes uploads and tables', () => {
    const att = new Attachments(() => false)
    att.reset([{ name: 'm', text: 'secret' }])
    att.add('u', 'secret')
    att.mask((s) => s.replace('secret', '***'))
    expect([...att.uploads, ...att.conv].map((f) => f.text)).toEqual(['***', '***'])
  })
})
