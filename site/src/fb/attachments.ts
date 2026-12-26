// SPDX-License-Identifier: Apache-2.0
// Report attachments: files the person attached and the converter's RewriteMap tables (sent only with the checkbox),
// the limits on them, and the list in the dialog.

import { MAX_FILE_BYTES, MAX_FILES, MAX_FILES_BYTES, attachName, byteLength, type Attachment } from '../feedback'
import { looksBinary } from '../core/maps'
import { readText } from '../core/text'
import { t } from '../i18n/i18n'

/** Why a file is not attached: a dictionary key with parameters. */
export interface Skip {
  key: 'fb.files.tooMany' | 'fb.files.tooBig' | 'fb.files.binary' | 'fb.files.encoding' | 'fb.files.tooBigAll'
  params: { name: string; n?: number }
}

export const totalBytes = (list: Attachment[]): number => list.reduce((n, f) => n + byteLength(f.text), 0)
/** Size in KB for the list, at least 1. */
export const kb = (n: number): number => Math.max(1, Math.ceil(n / 1024))

/** Checks before reading a file: the number of files and its size. count — files attached now. */
export function limitSkip(file: { name: string; size: number }, count: number): Skip | null {
  if (count >= MAX_FILES) return { key: 'fb.files.tooMany', params: { name: file.name, n: MAX_FILES } }
  if (file.size > MAX_FILE_BYTES) return { key: 'fb.files.tooBig', params: { name: file.name, n: MAX_FILE_BYTES / 1024 } }
  return null
}

/** Checks of the read text: not binary, and all files together within MAX_FILES_BYTES. */
export function textSkip(name: string, text: string, all: Attachment[]): Skip | null {
  if (looksBinary(text)) return { key: 'fb.files.binary', params: { name } }
  if (totalBytes(all) + byteLength(text) > MAX_FILES_BYTES) return { key: 'fb.files.tooBigAll', params: { name, n: MAX_FILES_BYTES / 1024 } }
  return null
}

/** Attached files and the converter's tables; withConv — the "attach the tables" checkbox. */
export class Attachments {
  uploads: Attachment[] = []
  conv: Attachment[] = []
  constructor(private withConv: () => boolean) {}

  /** What goes with the report. */
  list(): Attachment[] {
    return [...this.uploads, ...(this.withConv() ? this.conv : [])]
  }

  /** A new report: no uploads, the tables of the converter (names made unique). */
  reset(maps: { name: string; text: string }[]): void {
    this.uploads = []
    this.conv = []
    for (const m of maps) this.conv.push({ name: attachName(m.name, this.conv.map((f) => f.name)), text: m.text })
  }

  /** Adds an upload; its name does not repeat a name in the list or among the tables. */
  add(name: string, text: string): Attachment {
    const f = { name: attachName(name, [...this.list().map((x) => x.name), ...this.conv.map((x) => x.name)]), text }
    this.uploads.push(f)
    return f
  }

  /** Removes a file; true — no tables left (the checkbox goes off). */
  remove(f: Attachment): boolean {
    this.uploads = this.uploads.filter((x) => x !== f)
    this.conv = this.conv.filter((x) => x !== f)
    return this.conv.length === 0
  }

  /** Masks every file, the tables too (one masker: the same value gets the same placeholder everywhere). */
  mask(mask: (text: string) => string): void {
    for (const f of [...this.uploads, ...this.conv]) f.text = mask(f.text)
  }
}

/** A file row in the dialog: name and size, the text under a fold, a remove button. */
export function fileItem(f: Attachment, onRemove: () => void): HTMLLIElement {
  const li = document.createElement('li')
  li.className = 'fb-file'
  const det = document.createElement('details')
  const sum = document.createElement('summary')
  const code = document.createElement('code')
  code.textContent = f.name
  const meta = document.createElement('span')
  meta.className = 'fb-file-meta'
  meta.textContent = ` · ${t('fb.files.size', { n: kb(byteLength(f.text)) })}`
  sum.append(code, meta)
  const pre = document.createElement('pre')
  pre.textContent = f.text
  det.append(sum, pre)
  const rm = document.createElement('button')
  rm.type = 'button'
  rm.className = 'icon-btn'
  rm.textContent = '✕'
  rm.title = rm.ariaLabel = t('fb.files.remove', { name: f.name })
  rm.addEventListener('click', onRemove)
  li.append(det, rm)
  return li
}

/** Reads files from the picker into att; returns the status line (added, skipped and why). */
export async function addFiles(att: Attachments, list: FileList): Promise<string> {
  const skipped: string[] = []
  let added = 0
  for (const file of Array.from(list)) {
    const all = att.list()
    let skip = limitSkip(file, all.length)
    if (!skip) {
      const text = await readText(file)
      skip = text === null ? { key: 'fb.files.encoding', params: { name: file.name } } : textSkip(file.name, text, all)
      if (text !== null && !skip) {
        att.add(file.name, text)
        added++
      }
    }
    if (skip) skipped.push(t(skip.key, skip.params))
  }
  return [added ? t('fb.files.added', { n: added }) : '', ...skipped].filter(Boolean).join(' ')
}
