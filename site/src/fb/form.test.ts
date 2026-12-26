import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Sensitive } from '../feedback'
import { createCountdown, ctaState, uniqueSensitive } from './form'

describe('createCountdown', () => {
  afterEach(() => vi.useRealTimers())

  it('ticks every second, holds while paused, ends at zero', () => {
    vi.useFakeTimers()
    const ticks: number[] = []
    const end = vi.fn()
    const c = createCountdown(3, (n) => ticks.push(n), end)
    c.start()
    vi.advanceTimersByTime(1000)
    c.pause(true)
    vi.advanceTimersByTime(5000)
    c.pause(false)
    expect(ticks).toEqual([3, 2])
    vi.advanceTimersByTime(1000)
    expect(end).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1000)
    expect(ticks).toEqual([3, 2, 1])
    expect(end).toHaveBeenCalledTimes(1)
    c.stop()
  })

  it('stop ends without end(); start again counts from the beginning', () => {
    vi.useFakeTimers()
    const ticks: number[] = []
    const end = vi.fn()
    const c = createCountdown(2, (n) => ticks.push(n), end)
    c.start()
    c.stop()
    vi.advanceTimersByTime(5000)
    expect(end).not.toHaveBeenCalled()
    c.start()
    vi.advanceTimersByTime(1000)
    expect(ticks).toEqual([2, 2, 1])
    c.stop()
  })
})

it('uniqueSensitive keeps the first of each kind and value', () => {
  const s = (kind: Sensitive['kind'], value: string, start: number): Sensitive => ({ kind, value, start, end: start + value.length })
  const list = [s('ip', '10.0.0.1', 0), s('domain', 'a.ru', 10), s('ip', '10.0.0.1', 20), s('email', 'a.ru', 30)]
  expect(uniqueSensitive(list)).toEqual([list[0], list[1], list[3]])
})

it('ctaState', () => {
  expect(ctaState(false, false)).toEqual({ hidden: true, kind: '', key: 'fb.cta.text' })
  expect(ctaState(true, true)).toEqual({ hidden: false, kind: 'warn', key: 'fb.cta.issues' })
})
