// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { createUsage, inputKey, type ConvEvent } from './usage'

const ev: ConvEvent = { d: 'apache2nginx', l: 'en', s: 'own', r: 'ok' }

function fakeTimers() {
  let n = 0
  const due = new Map<number, () => void>()
  return {
    timers: {
      set: (fn: () => void) => {
        due.set(++n, fn)
        return n
      },
      clear: (id: unknown) => void due.delete(id as number),
    },
    tick() {
      const fns = [...due.values()]
      due.clear()
      for (const f of fns) f()
    },
    get waiting() {
      return due.size
    },
  }
}

describe('createUsage', () => {
  it('does not count before the person acts', () => {
    const sent: ConvEvent[] = []
    const t = fakeTimers()
    const u = createUsage((e) => sent.push(e), t.timers)
    u.note('a', ev)
    t.tick()
    expect(sent).toEqual([])
  })

  it('sends after the result settles, once per input', () => {
    const sent: ConvEvent[] = []
    const t = fakeTimers()
    const u = createUsage((e) => sent.push(e), t.timers)
    u.arm()
    u.note('a', ev)
    expect(sent).toEqual([])
    t.tick()
    expect(sent).toEqual([ev])
    u.note('a', ev)
    t.tick()
    expect(sent).toHaveLength(1)
    u.note('b', { ...ev, r: 'notes' })
    t.tick()
    expect(sent).toHaveLength(2)
    expect(sent[1].r).toBe('notes')
  })

  it('counts only the last of quick edits; an empty result cancels', () => {
    const sent: ConvEvent[] = []
    const t = fakeTimers()
    const u = createUsage((e) => sent.push(e), t.timers)
    u.arm()
    u.note('a', ev)
    u.note('ab', ev)
    expect(t.waiting).toBe(1)
    u.note('abc', null)
    expect(t.waiting).toBe(0)
    t.tick()
    expect(sent).toEqual([])
  })

  it('flush sends the waiting event at once', () => {
    const sent: ConvEvent[] = []
    const t = fakeTimers()
    const u = createUsage((e) => sent.push(e), t.timers)
    u.arm()
    u.flush()
    expect(sent).toEqual([])
    u.note('a', ev)
    u.flush()
    expect(sent).toEqual([ev])
    t.tick()
    expect(sent).toHaveLength(1)
  })
})

describe('inputKey', () => {
  it('tells inputs apart and is stable', () => {
    expect(inputKey(['a', 'b'])).toBe(inputKey(['a', 'b']))
    expect(inputKey(['a', 'b'])).not.toBe(inputKey(['ab']))
    expect(inputKey(['apache2nginx', 'x'])).not.toBe(inputKey(['nginx2apache', 'x']))
  })
})
