import { afterEach, describe, expect, it, vi } from 'vitest'
import { Flags, crashResult, createRunner, createSwitchQueue, planSwitch, type SwitchState } from './run'

/** A promise resolved from outside. */
function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>((r) => (resolve = r))
  return { promise, resolve }
}

describe('createRunner', () => {
  afterEach(() => vi.useRealTimers())

  it('a run that a newer one overtook is stale and drops its answer', async () => {
    const drawn: number[] = []
    const gates = [deferred(), deferred()]
    let n = 0
    const r = createRunner(async (stale) => {
      const mine = n++
      await gates[mine].promise
      if (!stale()) drawn.push(mine)
    })
    const first = r.run()
    const second = r.run()
    expect(r.current()).toBe(second)
    gates[1].resolve()
    await second
    gates[0].resolve() // the older answer comes later
    await first
    expect(drawn).toEqual([1])
  })

  it('schedule runs once after a quiet delay; run cancels a scheduled run', async () => {
    vi.useFakeTimers()
    const work = vi.fn(async () => {})
    const r = createRunner(work, 200)
    r.schedule()
    vi.advanceTimersByTime(150)
    r.schedule()
    vi.advanceTimersByTime(150)
    expect(work).not.toHaveBeenCalled()
    vi.advanceTimersByTime(50)
    expect(work).toHaveBeenCalledTimes(1)
    r.schedule()
    void r.run()
    vi.advanceTimersByTime(500)
    expect(work).toHaveBeenCalledTimes(2)
  })
})

describe('crashResult', () => {
  it('is an error result without the earlier translation', () => {
    const r = crashResult(new RangeError('too deep'), (e) => `crash: ${e}`)
    expect(r).toEqual({ output: '', notes: [], error: { message: 'crash: too deep', src: 'the converter failed on this text: too deep', line: 0 } })
  })
})

describe('createSwitchQueue', () => {
  it('goes on after a failed run and after a failed switch', async () => {
    const applied: string[] = []
    const q = createSwitchQueue<string>({
      current: () => Promise.reject(new Error('core')),
      edits: () => 0,
      apply: (n) => {
        applied.push(n)
        if (n === 'bad') throw new Error('switch')
      },
    })
    await q('a')
    await expect(q('bad')).rejects.toThrow('switch')
    await q('b')
    expect(applied).toEqual(['a', 'bad', 'b'])
  })

  it('a switch waits for the run in progress and sees the answer it draws', async () => {
    const run = deferred()
    let answer = 'old'
    const seen: string[] = []
    const q = createSwitchQueue<string>({ current: () => run.promise, edits: () => 0, apply: () => seen.push(answer) })
    const done = q('swap')
    await Promise.resolve()
    expect(seen).toEqual([])
    answer = 'new'
    run.resolve()
    await done
    expect(seen).toEqual(['new'])
  })

  it('an edit while waiting makes the switch typed', async () => {
    const run = deferred()
    let edits = 0
    const typed: boolean[] = []
    const q = createSwitchQueue<string>({ current: () => run.promise, edits: () => edits, apply: (_n, t) => typed.push(t) })
    const a = q('a')
    edits++
    run.resolve()
    await a
    await q('b')
    expect(typed).toEqual([true, false])
  })

  // the race of runs and switches: a second switch must wait for the run the first switch started,
  // so current() is read when its turn comes, not when it is queued
  it('switches run in order, each after the run the one before it started', async () => {
    const log: string[] = []
    let current: Promise<void> = Promise.resolve()
    const runs: ReturnType<typeof deferred>[] = []
    const startRun = (name: string) => {
      const d = deferred()
      runs.push(d)
      current = d.promise.then(() => void log.push(`drawn ${name}`))
    }
    startRun('typing')
    const q = createSwitchQueue<string>({
      current: () => current,
      edits: () => 0,
      apply: (next) => {
        log.push(`switch ${next}`)
        startRun(next)
      },
    })
    const first = q('to-nginx')
    const second = q('back')
    await Promise.resolve()
    expect(log).toEqual([])
    runs[0].resolve()
    await first
    expect(log).toEqual(['drawn typing', 'switch to-nginx'])
    await new Promise((r) => setTimeout(r, 0))
    expect(log).toEqual(['drawn typing', 'switch to-nginx']) // the second waits for the first switch's run
    runs[1].resolve()
    await second
    expect(log).toEqual(['drawn typing', 'switch to-nginx', 'drawn to-nginx', 'switch back'])
  })
})

describe('planSwitch', () => {
  const base: SwitchState = {
    direction: 'apache2nginx',
    origin: null,
    input: 'RewriteEngine On',
    output: 'location / {}',
    usable: true,
    multi: false,
  }

  it('same direction and typed text', () => {
    expect(planSwitch(base, 'apache2nginx', false)).toEqual({ kind: 'same' })
    expect(planSwitch(base, 'nginx2apache', true)).toEqual({ kind: 'typed' })
  })

  it('carries the result over and remembers the way back', () => {
    expect(planSwitch(base, 'nginx2apache', false)).toEqual({
      kind: 'carry',
      input: 'location / {}',
      origin: { dir: 'apache2nginx', input: 'RewriteEngine On', carried: 'location / {}', multi: false },
    })
    expect(planSwitch({ ...base, usable: false }, 'nginx2apache', false)).toMatchObject({ kind: 'carry', input: '' })
  })

  it('goes back to the original input while the carried text is unchanged', () => {
    const origin = { dir: 'apache2nginx' as const, input: 'RewriteEngine On', carried: 'location / {}', multi: false }
    const there: SwitchState = { ...base, direction: 'nginx2apache', origin, input: 'location / {}', output: 'x' }
    expect(planSwitch(there, 'apache2nginx', false)).toEqual({ kind: 'back', input: 'RewriteEngine On' })
    expect(planSwitch({ ...there, origin: { ...origin, multi: true } }, 'apache2nginx', false)).toEqual({ kind: 'back', input: null })
    // edited after the switch: a normal carry
    expect(planSwitch({ ...there, input: 'location /a {}' }, 'apache2nginx', false)).toMatchObject({ kind: 'carry', input: 'x' })
  })
})

describe('Flags', () => {
  it('joins notes of one line; without several files everything goes to the single field', () => {
    const one = new Flags(false)
    one.add('/a/.htaccess', 2, 'first')
    one.add(undefined, 2, 'second')
    one.add(undefined, 0, 'no line')
    expect([...one.get('')]).toEqual([[2, 'first\nsecond']])
    const many = new Flags(true)
    many.add('/a/.htaccess', 3, 'x')
    expect([...many.get('/a/.htaccess')]).toEqual([[3, 'x']])
    expect(many.get('').size).toBe(0)
  })
})
