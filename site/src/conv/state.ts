// SPDX-License-Identifier: Apache-2.0
// Shared state of the converter page and hooks between its modules (set by converter.ts).

import type { ConvertResult, Direction } from '../core/engine'
import type { AsyncEngine } from '../core/remote'
import type { Editor } from '../editor'

export type Mode = 'single' | 'multi'

/** A file card in several-files mode. */
export interface Card {
  li: HTMLLIElement
  dir: HTMLInputElement
  err: HTMLElement
  editor: Editor
}

/** A loaded RewriteMap table: the row in the list and the check result of the core. */
export interface MapRow {
  li: HTMLLIElement
  name: HTMLInputElement
  kind: HTMLSelectElement
  info: HTMLElement
  err: HTMLElement
  file: string
  text: string
  entries: number
  error: string
  /** The table's check by the core (checkRow); a run waits for it. */
  check: Promise<void>
  checkSeq: number
}

/** Where a direction switch came from: the way back shows the original input, not a translation of a translation. */
export interface Origin {
  dir: Direction
  input: string
  carried: string
  multi: boolean
}

export const st = {
  engine: null as AsyncEngine | null,
  /** The output field still holds the translation the built page came with (see fillConverter in html-plugin.ts). */
  prerendered: true,
  loadError: '',
  direction: 'apache2nginx' as Direction,
  last: null as ConvertResult | null,
  /** A short status message (copied, downloaded) shown instead of the result summary. */
  flash: '',
  mode: 'single' as Mode,
  cards: [] as Card[],
  cardSeq: 0,
  /** Directories are wrong: the core is not called until they are fixed. */
  dirsBad: false,
  mapRows: [] as MapRow[],
  mapSeq: 0,
  /** The table name the next loaded file gets ("Load «name»" button). */
  wantedMap: '',
  /** The .htaccess a CMS page put into the input (?cms=…), to tell "CMS" from "own text". */
  cmsText: null as { id: string; text: string } | null,
  /** Text edits by the person: a switch that waited for the core does not overwrite what they typed after the click. */
  edits: 0,
  origin: null as Origin | null,
}

/** Several-files mode exists only for .htaccess → nginx. */
export function multi(): boolean {
  return st.direction === 'apache2nginx' && st.mode === 'multi'
}

/** Actions other modules call back into; converter.ts sets them at start. */
export const hooks = {
  run: (): Promise<void> => Promise.resolve(),
  schedule: (): void => {},
  render: (): void => {},
  /** A finished run, for the conversion counter (usage.ts). */
  count: (_opts: object): void => {},
}
