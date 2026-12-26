// SPDX-License-Identifier: Apache-2.0
// Calls into the core: conversion runs (the latest wins), the delayed run while typing, and direction switches that
// wait for the run before them.

import { PHP_PASS_RE, type ConvertResult, type Direction, type NginxTarget } from '../core/engine'
import { lang, t } from '../i18n/i18n'
import { siteFiles } from './cards'
import { dom } from './dom'
import { mapTables } from './maps-ui'
import { hooks, multi, st, type Origin } from './state'

/**
 * Runs work so that only the latest run counts: stale() turns true once a newer run has started, and work must then
 * drop its answer. schedule() runs after delay ms of quiet; run() runs now and cancels a scheduled run.
 * current() is the latest run (a direction switch waits for it).
 */
export function createRunner(work: (stale: () => boolean) => Promise<void>, delay = 200) {
  let seq = 0
  let timer: ReturnType<typeof setTimeout> | undefined
  let current: Promise<void> = Promise.resolve()
  function run(): Promise<void> {
    clearTimeout(timer)
    const mine = ++seq
    current = work(() => mine !== seq)
    return current
  }
  return {
    run,
    schedule(): void {
      clearTimeout(timer)
      timer = setTimeout(run, delay)
    },
    current: (): Promise<void> => current,
  }
}

/**
 * Direction switches run one after another, each after the run before it has drawn its answer: so a switch carries
 * the answer for the current text, not an older one. typed — the person edited the text after the click (edits() changed
 * while waiting): the text is already meant for the new direction. current() is read when the switch's turn comes,
 * after the switch before it has started its own run.
 */
export function createSwitchQueue<T>(deps: { current(): Promise<void>; edits(): number; apply(next: T, typed: boolean): void }) {
  let chain: Promise<void> = Promise.resolve()
  return (next: T): Promise<void> => {
    const at = deps.edits()
    const mine = chain
      .then(() => deps.current())
      .catch(() => {}) // a run that failed has shown its error: the switch still goes on
      .then(() => deps.apply(next, at !== deps.edits()))
    chain = mine.catch(() => {})
    return mine
  }
}

export interface SwitchState {
  direction: Direction
  origin: Origin | null
  input: string
  output: string
  /** The output holds a usable translation: a result without an error, or the one the built page came with. */
  usable: boolean
  multi: boolean
}

/**
 * What a direction switch does with the fields.
 * same — the direction is already set; typed — keep the text (typed after the click), forget the origin;
 * back — on the way back, while the carried-over text has not been edited, the original input returns (input null: it
 * was several files, the cards show again); carry — the result becomes the input (empty if there is no result), and
 * origin remembers the way back.
 */
export type SwitchPlan =
  | { kind: 'same' }
  | { kind: 'typed' }
  | { kind: 'back'; input: string | null }
  | { kind: 'carry'; input: string; origin: Origin }

export function planSwitch(s: SwitchState, next: Direction, typed: boolean): SwitchPlan {
  if (next === s.direction) return { kind: 'same' }
  if (typed) return { kind: 'typed' }
  if (s.origin && s.origin.dir === next && s.input === s.origin.carried) return { kind: 'back', input: s.origin.multi ? null : s.origin.input }
  const carry = s.usable ? s.output : ''
  return { kind: 'carry', input: carry, origin: { dir: s.direction, input: s.input, carried: carry, multi: s.multi } }
}

/** Flagged lines per file; key '' is the single field (and every note when not in several-files mode). */
export class Flags {
  private byFile = new Map<string, Map<number, string>>()
  constructor(private multi: boolean) {}
  add(file: string | undefined, line: number, text: string): void {
    if (!line) return
    const key = this.multi ? (file ?? '') : ''
    let m = this.byFile.get(key)
    if (!m) this.byFile.set(key, (m = new Map()))
    m.set(line, m.has(line) ? `${m.get(line)}\n${text}` : text)
  }
  get(key: string): Map<number, string> {
    return this.byFile.get(key) ?? new Map()
  }
}

/** fastcgi_pass from the field: only what looks like an address, otherwise empty (the field is highlighted). */
export function phpPass(): string {
  const v = dom.optPhp.value.trim()
  const ok = v === '' || PHP_PASS_RE.test(v)
  dom.optPhp.setAttribute('aria-invalid', String(!ok))
  dom.phpErr.hidden = ok
  return ok ? v : ''
}

/**
 * What is shown when the core itself failed on the text (not a parse error): an error result, so that the earlier
 * translation, which is of another text, does not stay on the page as if it were the current one.
 */
export function crashResult(err: unknown, message: (error: string) => string): ConvertResult {
  const error = err instanceof Error ? err.message : String(err)
  return { output: '', notes: [], error: { message: message(error), src: `the converter failed on this text: ${error}`, line: 0 } }
}

/** One conversion of the current input with the current options; stale — a newer run has started (createRunner). */
export async function convertNow(stale: () => boolean): Promise<void> {
  st.prerendered = false
  const engine = st.engine
  if (!engine) return hooks.render()
  await Promise.all(st.mapRows.map((r) => r.check))
  if (stale()) return
  const opts = { lang: lang(), nginxTarget: dom.optNginx.value as NginxTarget, headerInheritMerge: dom.optInherit.checked, phpPass: phpPass(), maps: mapTables() }
  let bad = false
  let res: Promise<ConvertResult | null>
  if (multi()) {
    const files = siteFiles()
    bad = files === null
    res = !files || files.length === 0 ? Promise.resolve(null) : engine.convertFiles(files, opts)
  } else {
    const text = dom.input.value
    res = text.trim() === '' ? Promise.resolve(null) : engine.convert(st.direction, text, opts)
  }
  const out = await res.catch((err: unknown) => crashResult(err, (error) => t('conv.crashed', { error })))
  // the text changed while the core was working: the newer request draws its own answer
  if (stale()) return
  st.dirsBad = bad
  st.last = out
  st.flash = ''
  hooks.render()
  hooks.count(opts)
}
