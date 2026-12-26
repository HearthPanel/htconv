// SPDX-License-Identifier: Apache-2.0
// Parts of the report dialog: the "Report sent" countdown, the list of sensitive values, the call to action under the result.

import type { Sensitive } from '../feedback'

/**
 * Counts seconds down to end(); tick(left) shows what is left. pause(true) holds the count (the pointer is over the
 * dialog). stop() ends it without end().
 */
export function createCountdown(seconds: number, tick: (left: number) => void, end: () => void) {
  let timer: ReturnType<typeof setInterval> | undefined
  let left = 0
  let paused = false
  return {
    start(): void {
      clearInterval(timer)
      left = seconds
      tick(left)
      timer = setInterval(() => {
        if (paused) return
        left--
        if (left <= 0) end()
        else tick(left)
      }, 1000)
    },
    stop(): void {
      clearInterval(timer)
      timer = undefined
      paused = false
    },
    pause(on: boolean): void {
      paused = on
    },
  }
}

/** Each value once (kind and value), in the order found. */
export function uniqueSensitive(list: Sensitive[]): Sensitive[] {
  const seen = new Set<string>()
  return list.filter((s) => {
    const k = `${s.kind}:${s.value}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}

/** The "wrong conversion?" line under the result: shown once there is a result, a warning when it has notes or an error. */
export function ctaState(hasIssues: boolean, hasInput: boolean): { hidden: boolean; kind: '' | 'warn'; key: 'fb.cta.issues' | 'fb.cta.text' } {
  return { hidden: !hasInput, kind: hasIssues ? 'warn' : '', key: hasIssues ? 'fb.cta.issues' : 'fb.cta.text' }
}
