// SPDX-License-Identifier: Apache-2.0
// Conversion counter: after a conversion the person started, the page sends one short event to the site's own
// receiver (POST /api/e): direction, page language, where the text came from (own / example / CMS) and the outcome.
// The rules text, its hash, identifiers, cookies and localStorage are never sent. The offline build has no counter.

import type { Direction } from './core/engine'

export const ENDPOINT = '/api/e'

/** own — the person's text; ex:<id> — an example from the list; cms:<id> — a CMS page's .htaccess. */
export type Source = 'own' | `ex:${string}` | `cms:${string}`

export interface ConvEvent {
  d: Direction
  l: 'en' | 'ru'
  s: Source
  r: 'ok' | 'notes' | 'error'
}

/** A conversion is counted when its result has stood this long without changes (the converter runs on every keystroke). */
export const SETTLE_MS = 1500

/** FNV-1a hash of the conversion input; kept only in page memory, to skip the same text twice. */
export function inputKey(parts: string[]): string {
  let h1 = 0x811c9dc5
  let h2 = 0x01000193
  const s = parts.join('\u0000')
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    h1 = Math.imul(h1 ^ c, 0x01000193)
    h2 = Math.imul(h2 ^ c, 0x5bd1e995)
  }
  return (h1 >>> 0).toString(16) + (h2 >>> 0).toString(16)
}

export interface Usage {
  /** The person has done something in the converter: from now on conversions are counted. */
  arm(): void
  /** A conversion has run: key — inputKey of what was converted, ev — the event, or null when there is no result. */
  note(key: string, ev: ConvEvent | null): void
  /** Sends the waiting event at once (the page is being left). */
  flush(): void
}

type Timers = {
  set: (fn: () => void, ms: number) => unknown
  clear: (id: unknown) => void
}

const realTimers: Timers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (id) => clearTimeout(id as ReturnType<typeof setTimeout>),
}

/**
 * The automatic first conversion (the example shown on load) is not counted: only after arm(). A conversion is sent
 * when it has stood SETTLE_MS; the same input as the last sent one is not sent again.
 */
export function createUsage(send: (ev: ConvEvent) => void, timers: Timers = realTimers, delay = SETTLE_MS): Usage {
  let armed = false
  let lastSent = ''
  let pending: { key: string; ev: ConvEvent } | null = null
  let timer: unknown

  const fire = () => {
    timers.clear(timer)
    timer = undefined
    const p = pending
    pending = null
    if (!p || p.key === lastSent) return
    lastSent = p.key
    send(p.ev)
  }

  return {
    arm() {
      armed = true
    },
    note(key, ev) {
      timers.clear(timer)
      timer = undefined
      pending = null
      if (!armed || !ev) return
      pending = { key, ev }
      timer = timers.set(fire, delay)
    },
    flush: fire,
  }
}

/** Same checks as the report: own Origin (same-site fetch), the X-HTConv header, JSON. keepalive — survives leaving the page. */
export function sendEvent(ev: ConvEvent): void {
  fetch(ENDPOINT, {
    method: 'POST',
    keepalive: true,
    credentials: 'omit',
    headers: { 'Content-Type': 'application/json', 'X-HTConv': '1' },
    body: JSON.stringify(ev),
  }).catch(() => {})
}
