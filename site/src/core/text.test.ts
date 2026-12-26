// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { readText } from './text'

const blob = (...bytes: number[]) => new Blob([new Uint8Array(bytes)])

describe('readText', () => {
  it('reads UTF-8, with or without a byte order mark', async () => {
    expect(await readText(new Blob(['<Files "r\u00e9sum\u00e9.xls">\n']))).toBe('<Files "r\u00e9sum\u00e9.xls">\n')
    expect(await readText(blob(0xef, 0xbb, 0xbf, 0x41))).toBe('A')
  })

  it('refuses another encoding instead of damaging the names in it', async () => {
    // "r\u00e9sum\u00e9" in ISO-8859-1
    expect(await readText(blob(0x72, 0xe9, 0x73, 0x75, 0x6d, 0xe9))).toBeNull()
  })

  it('leaves a binary file to the message about binary files', async () => {
    expect(await readText(blob(0xff, 0, 0x61))).toContain('\0')
  })
})
