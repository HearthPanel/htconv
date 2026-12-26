// SPDX-License-Identifier: Apache-2.0
// What the converter page shows: direction and mode, the result, notes with line links, status, copy and download.

import { cleanDir, fileName, type Direction } from '../core/engine'
import { examplesFor } from '../core/examples'
import { missingMapNote } from '../core/maps'
import { lang, t } from '../i18n/i18n'
import { editorFor } from './cards'
import { dom } from './dom'
import { drawMaps, mapLoadButton } from './maps-ui'
import { Flags } from './run'
import { hooks, multi, st } from './state'

const FILE_NAME: Record<Direction, string> = { apache2nginx: 'nginx-rules.conf', nginx2apache: '.htaccess' }

export function setDirection(d: Direction): void {
  st.direction = d
  document.querySelectorAll<HTMLInputElement>('input[name="direction"]').forEach((r) => (r.checked = r.value === d))
  document.querySelectorAll<HTMLElement>('[data-for]').forEach((el) => (el.hidden = el.dataset.for !== d))
  const inLabel = dom.inputLabel
  const outLabel = dom.outputLabel
  inLabel.dataset.i18n = `conv.input.${d}`
  inLabel.textContent = t(inLabel.dataset.i18n)
  outLabel.dataset.i18n = `conv.output.${d}`
  outLabel.textContent = t(outLabel.dataset.i18n)
  dom.input.textarea.dataset.i18nAttr = `placeholder:conv.input.placeholder.${d}`
  dom.input.textarea.placeholder = t(`conv.input.placeholder.${d}`)
  fillExamples()
  applyMode()
}

/** Shows the single field or the file cards. */
export function applyMode(): void {
  const m = multi()
  document.querySelectorAll<HTMLInputElement>('input[name="mode"]').forEach((r) => (r.checked = r.value === st.mode))
  dom.inputEditor.hidden = m
  dom.filesWrap.hidden = !m
  const inLabel = dom.inputLabel
  if (m) {
    inLabel.dataset.i18n = 'conv.input.files'
    inLabel.removeAttribute('for')
  } else {
    inLabel.dataset.i18n = `conv.input.${st.direction}`
    inLabel.htmlFor = 'input'
  }
  inLabel.textContent = t(inLabel.dataset.i18n)
}

function fillExamples(): void {
  dom.examples.replaceChildren(new Option(t('conv.examples.pick'), ''))
  for (const ex of examplesFor(st.direction)) dom.examples.add(new Option(t(`examples.${ex.id}`), ex.id))
}

export function setStatus(text: string, kind: '' | 'ok' | 'warn' | 'error' = ''): void {
  dom.status.textContent = text
  dom.status.dataset.kind = kind
}

function applyFlags(flags: Flags): void {
  dom.input.setFlags(flags.get(''))
  for (const c of st.cards) c.editor.setFlags(flags.get(fileName(cleanDir(c.dir.value) ?? '')))
}

/** Draws the latest result: output, notes, flagged lines, status, the table rows. */
export function draw(): void {
  drawMaps()
  dom.notes.replaceChildren()
  const flags = new Flags(multi())
  dom.copy.disabled = dom.download.disabled = true
  const last = st.last

  if (!st.engine) {
    // the built page brings the first example's translation in the page's language: it stays until the core is loaded,
    // unless the input changed, the language differs or the core failed to load
    if (st.loadError || !st.prerendered || lang() !== document.documentElement.lang) dom.output.value = ''
    applyFlags(flags)
    return setStatus(st.loadError ? t('conv.loadFailed', { error: st.loadError }) : t('conv.loading'), st.loadError ? 'error' : '')
  }
  if (!last) {
    dom.output.value = ''
    applyFlags(flags)
    return st.dirsBad ? setStatus(t('conv.file.dirCheck'), 'error') : setStatus(t('conv.empty'))
  }
  if (last.error) {
    const msg = last.error.message
    const file = multi() ? last.error.file : undefined
    flags.add(file, last.error.line, msg)
    applyFlags(flags)
    dom.output.value = ''
    setStatus(file ? t('report.errorIn', { file, message: msg }) : t('report.error', { message: msg }), 'error')
    if (last.error.line) dom.notes.append(noteItem(last.error.line, msg, true, file))
    return
  }

  if (dom.output.value !== last.output) dom.output.value = last.output
  dom.copy.disabled = dom.download.disabled = dom.output.value === ''
  for (const n of last.notes) {
    const file = multi() ? n.file : undefined
    flags.add(file, n.line, n.text)
    dom.notes.append(noteItem(n.line, n.text, !n.untranslated, file, n.src ?? n.text))
  }
  applyFlags(flags)
  const count = last.notes.length
  if (st.flash) setStatus(st.flash, 'ok')
  else if (count === 0) setStatus(t('report.ok'), 'ok')
  else setStatus(count === 1 ? t('report.notes.one') : t('report.notes.other', { count }), 'warn')
}

function noteItem(line: number, text: string, complete: boolean, file?: string, raw = text): HTMLLIElement {
  const li = document.createElement('li')
  if (line) {
    const b = document.createElement('button')
    b.type = 'button'
    b.className = 'note-line'
    b.textContent = file ? t('report.fileLine', { file, line }) : t('report.line', { line })
    b.setAttribute('aria-label', file ? t('report.gotoFile', { file, line }) : t('report.goto', { line }))
    b.addEventListener('click', () => editorFor(file).gotoLine(line))
    li.append(b)
  } else {
    const s = document.createElement('span')
    s.className = 'note-line general'
    s.textContent = file ?? t('report.general')
    li.append(s)
  }
  const span = document.createElement('span')
  span.className = 'note-text'
  span.textContent = text
  if (!complete) {
    span.lang = 'ru'
    span.title = t('report.untranslated')
  }
  li.append(span)
  const missing = missingMapNote(text) ?? missingMapNote(raw)
  if (missing !== null && st.direction === 'apache2nginx') li.append(' ', mapLoadButton(missing))
  return li
}

// The "buy a coffee" line appears only after copy or download: the person got something useful. Without links it is not in the HTML.
function thank(): void {
  document.getElementById('support')?.removeAttribute('hidden')
}

function announce(text: string): void {
  st.flash = text
  setStatus(text, 'ok')
  setTimeout(() => {
    if (st.flash === text) {
      st.flash = ''
      hooks.render()
    }
  }, 2500)
}

export async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(dom.output.value)
    announce(t('conv.copied'))
    thank()
  } catch {
    dom.output.textarea.focus()
    dom.output.textarea.select()
    setStatus(t('conv.copyFailed'), 'warn')
  }
}

export function download(): void {
  const name = FILE_NAME[st.direction]
  const url = URL.createObjectURL(new Blob([dom.output.value], { type: 'text/plain;charset=utf-8' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  announce(t('conv.downloaded', { file: name }))
  thank()
}
