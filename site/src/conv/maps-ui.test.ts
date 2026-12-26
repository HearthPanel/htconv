import { describe, expect, it } from 'vitest'
import { checkedNames, pickTables } from './maps-ui'

describe('checkedNames', () => {
  it('keeps valid names trimmed; an invalid or repeated name is null, the first wins', () => {
    expect(checkedNames([' prices ', 'bad name', 'prices', 'other', ''])).toEqual(['prices', null, null, 'other', null])
  })
})

describe('pickTables', () => {
  it('takes rows with a valid name and without a read error', () => {
    const row = (name: string, error = '') => ({ name, kind: 'txt', file: `${name}.txt`, text: 'a b', error })
    expect(pickTables([row('one'), row('two', 'binary'), row('one'), row('3 x'), row('four')])).toEqual([
      { name: 'one', kind: 'txt', file: 'one.txt', text: 'a b' },
      { name: 'four', kind: 'txt', file: 'four.txt', text: 'a b' },
    ])
  })
})
