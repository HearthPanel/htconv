// SPDX-License-Identifier: Apache-2.0
// The converter page. The core (WebAssembly) loads after the page is shown, in a Web Worker (core/remote.ts); conversion
// runs on every text change, with a short delay. The rules text never leaves the page (the worker is part of it).

import wasmUrl from './wasm/htconv.wasm?url'
import {
  MAP_NAME_RE,
  MAX_MAPS,
  MAX_MAP_BYTES,
  PHP_PASS_RE,
  cleanDir,
  fileName,
  type ConvertResult,
  type Direction,
  type MapKind,
  type MapTable,
  type NginxTarget,
  type SiteFile,
} from './core/engine'
import { examplesFor } from './core/examples'
import type { AsyncEngine } from './core/remote'
import { startRemote } from './core/start'
import { guessKind, guessName, looksBinary, mapUse, missingMapNote, missingMaps, type MapUse } from './core/maps'
import { Editor } from './editor'
import { joinFiles } from './feedback'
import { initFeedback } from './feedback-ui'
import { lang, t } from './i18n/i18n'
import { initSite } from './site'
import { createUsage, inputKey, sendEvent, type ConvEvent, type Source } from './usage'

const $ = <T extends HTMLElement>(sel: string) => document.querySelector<T>(sel)!

const input = new Editor($('#input-editor'))
const output = new Editor($('#output-editor'))
const statusEl = $('#status')
const notesEl = $<HTMLOListElement>('#notes')
const examplesEl = $<HTMLSelectElement>('#examples')
const copyBtn = $<HTMLButtonElement>('#copy')
const downloadBtn = $<HTMLButtonElement>('#download')
const optNginx = $<HTMLSelectElement>('#opt-nginx')
const optInherit = $<HTMLInputElement>('#opt-inherit')
const optPhp = $<HTMLInputElement>('#opt-php')
const phpErr = $('#php-err')
const filesWrap = $('#files-wrap')
const filesEl = $<HTMLOListElement>('#files')
const fileAddBtn = $<HTMLButtonElement>('#file-add')
const folderInput = $<HTMLInputElement>('#folder-input')
const folderStatus = $('#folder-status')
const mapsList = $<HTMLUListElement>('#maps-list')
const mapsMissing = $('#maps-missing')
const mapsStatus = $('#maps-status')
const mapInput = $<HTMLInputElement>('#map-input')

/** No more files than the core accepts (maxFiles in htconv-wasm); more is a job for htconv convert. */
const MAX_FILES = 200
/** An .htaccess larger than this is most likely not an .htaccess; such files are not taken from a folder. */
const MAX_FILE_BYTES = 512 * 1024

type Mode = 'single' | 'multi'
interface Card {
  li: HTMLLIElement
  dir: HTMLInputElement
  err: HTMLElement
  editor: Editor
}

let engine: AsyncEngine | null = null
/** Number of the latest conversion request: an older answer that comes later is dropped. */
let runSeq = 0
/** The output field still holds the translation the built page came with (see fillConverter in html-plugin.ts). */
let prerendered = true
let loadError = ''
let direction: Direction = 'apache2nginx'
let last: ConvertResult | null = null
let timer: ReturnType<typeof setTimeout> | undefined
let flash = ''
let mode: Mode = 'single'
let cards: Card[] = []
let cardSeq = 0
/** Directories are wrong: the core is not called until they are fixed. */
let dirsBad = false

/** A loaded RewriteMap table: the row in the list and the check result of the core. */
interface MapRow {
  li: HTMLLIElement
  name: HTMLInputElement
  kind: HTMLSelectElement
  info: HTMLElement
  err: HTMLElement
  file: string
  text: string
  entries: number
  error: string
  /** The table's check by the core (checkRow); run() waits for it. */
  check: Promise<void>
  checkSeq: number
}
let mapRows: MapRow[] = []
let mapSeq = 0
/** The table name the next loaded file gets ("Load «name»" button). */
let wantedMap = ''

// offline build has no report: there is no receiver, the form code is not bundled
const feedback = __HTCONV_OFFLINE__ ? { update() {} } : initFeedback({
  context: () => ({
    direction,
    nginxTarget: optNginx.value as NginxTarget,
    headerInheritMerge: optInherit.checked,
    phpPass: phpPass(),
    input: multi() ? joinFiles(siteFiles(false) ?? []) : input.value,
    output: last && !last.error ? last.output : '',
    result: last,
    maps: mapTables().map((m) => ({ name: m.file || m.name, text: m.text })),
  }),
})

// Conversion counter (no counter in the offline build: no requests outside the folder). See usage.ts.
const usage = __HTCONV_OFFLINE__ ? null : createUsage(sendEvent)
/** The .htaccess a CMS page put into the input (?cms=…), to tell "CMS" from "own text". */
let cmsText: { id: string; text: string } | null = null

function source(): Source {
  if (multi()) return 'own'
  const text = input.value
  if (direction === 'apache2nginx' && cmsText && cmsText.text === text) return `cms:${cmsText.id}`
  const ex = examplesFor(direction).find((e) => e.text === text)
  return ex ? `ex:${ex.id}` : 'own'
}

function countConversion(opts: object): void {
  if (!usage) return
  const texts = multi() ? cards.map((c) => `${c.dir.value}\u0001${c.editor.value}`) : [input.value]
  const key = inputKey([direction, mode, JSON.stringify(opts), ...texts])
  const ev: ConvEvent | null = last
    ? { d: direction, l: lang() === 'ru' ? 'ru' : 'en', s: source(), r: last.error ? 'error' : last.notes.length ? 'notes' : 'ok' }
    : null
  usage.note(key, ev)
}

const FILE_NAME: Record<Direction, string> = { apache2nginx: 'nginx-rules.conf', nginx2apache: '.htaccess' }

/** Several-files mode exists only for .htaccess → nginx. */
function multi(): boolean {
  return direction === 'apache2nginx' && mode === 'multi'
}

function setDirection(d: Direction): void {
  direction = d
  document.querySelectorAll<HTMLInputElement>('input[name="direction"]').forEach((r) => (r.checked = r.value === d))
  document.querySelectorAll<HTMLElement>('[data-for]').forEach((el) => (el.hidden = el.dataset.for !== d))
  const inLabel = $('#input-label')
  const outLabel = $('#output-label')
  inLabel.dataset.i18n = `conv.input.${d}`
  inLabel.textContent = t(inLabel.dataset.i18n)
  outLabel.dataset.i18n = `conv.output.${d}`
  outLabel.textContent = t(outLabel.dataset.i18n)
  input.textarea.dataset.i18nAttr = `placeholder:conv.input.placeholder.${d}`
  input.textarea.placeholder = t(`conv.input.placeholder.${d}`)
  fillExamples()
  applyMode()
}

/** Shows the single field or the file cards. */
function applyMode(): void {
  const m = multi()
  document.querySelectorAll<HTMLInputElement>('input[name="mode"]').forEach((r) => (r.checked = r.value === mode))
  $('#input-editor').hidden = m
  filesWrap.hidden = !m
  const inLabel = $<HTMLLabelElement>('#input-label')
  if (m) {
    inLabel.dataset.i18n = 'conv.input.files'
    inLabel.removeAttribute('for')
  } else {
    inLabel.dataset.i18n = `conv.input.${direction}`
    inLabel.htmlFor = 'input'
  }
  inLabel.textContent = t(inLabel.dataset.i18n)
}

/**
 * One file → several: the field's text goes to the root card (created if there are no cards).
 * Several → one: the field gets the text of the root (or first) card. The other cards wait for the return.
 */
function setMode(next: Mode): void {
  if (next === mode) return
  if (next === 'multi') {
    if (cards.length === 0) addCard('/', input.value)
    else rootCard().editor.value = input.value
  } else if (cards.length) {
    input.value = rootCard().editor.value
  }
  mode = next
  applyMode()
  run()
}

function rootCard(): Card {
  return cards.find((c) => cleanDir(c.dir.value) === '/') ?? cards[0] ?? addCard('/', '')
}

function addCard(dir: string, text: string): Card {
  const id = `file-${++cardSeq}`
  const li = document.createElement('li')
  li.className = 'file-card'
  li.innerHTML = `<div class="file-head">
      <label for="${id}-dir"></label>
      <input type="text" id="${id}-dir" spellcheck="false" autocomplete="off" autocapitalize="off" maxlength="300" aria-describedby="${id}-err">
      <span class="file-suffix">.htaccess</span>
      <button type="button" class="icon-btn file-remove">
        <svg aria-hidden="true" viewBox="0 0 24 24" width="18" height="18"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
      </button>
      <span class="opt-err" id="${id}-err" role="status" hidden></span>
    </div>
    <div class="editor">
      <div class="gutter" aria-hidden="true"></div>
      <div class="code">
        <div class="backdrop" aria-hidden="true"></div>
        <textarea spellcheck="false" autocapitalize="off" autocomplete="off" wrap="off"></textarea>
      </div>
    </div>`
  const card: Card = {
    li,
    dir: li.querySelector('input')!,
    err: li.querySelector('.opt-err')!,
    editor: new Editor(li.querySelector('.editor')!),
  }
  card.dir.value = dir
  card.editor.value = text
  labelCard(card)
  card.dir.addEventListener('input', () => {
    labelCard(card)
    schedule()
  })
  card.editor.textarea.addEventListener('input', () => {
    edits++
    schedule()
  })
  li.querySelector('.file-remove')!.addEventListener('click', () => removeCard(card))
  filesEl.append(li)
  cards.push(card)
  fileAddBtn.disabled = cards.length >= MAX_FILES
  return card
}

/** Card labels: the directory field, the remove button and the rules field — with the file name (for screen readers). */
function labelCard(c: Card): void {
  const name = fileName(cleanDir(c.dir.value) ?? c.dir.value)
  c.li.querySelector('label')!.textContent = t('conv.file.dir')
  c.dir.placeholder = t('conv.file.dir.placeholder')
  const rm = c.li.querySelector<HTMLButtonElement>('.file-remove')!
  rm.title = t('conv.file.remove')
  rm.setAttribute('aria-label', t('conv.file.remove.named', { file: name }))
  c.editor.textarea.setAttribute('aria-label', name)
  c.editor.textarea.placeholder = t('conv.input.placeholder.apache2nginx')
}

/** The last card is cleared, not removed: without a card there is nothing to convert. */
function removeCard(c: Card): void {
  if (cards.length === 1) {
    c.editor.value = ''
    c.dir.value = '/'
    labelCard(c)
  } else {
    c.li.remove()
    cards = cards.filter((x) => x !== c)
    fileAddBtn.disabled = false
  }
  run()
}

function resetCards(files: SiteFile[]): void {
  for (const c of cards) c.li.remove()
  cards = []
  for (const f of files.length ? files : [{ dir: '/', text: '' }]) addCard(f.dir, f.text)
}

/**
 * Card files with checked directories. A wrong or repeated directory: highlighted at the field, and null.
 * Empty cards are not converted, but their directories are checked too.
 */
function siteFiles(mark = true): SiteFile[] | null {
  const seen = new Set<string>()
  const out: SiteFile[] = []
  let ok = true
  for (const c of cards) {
    const blank = c.dir.value.trim() === ''
    const dir = blank ? null : cleanDir(c.dir.value)
    let err = ''
    // a new card: while it is empty, an empty directory is not an error
    if (blank) err = c.editor.value.trim() === '' ? '' : t('conv.file.dirEmpty')
    else if (dir === null) err = t('conv.file.dirInvalid')
    else if (seen.has(dir)) err = t('conv.file.dirDup', { file: fileName(dir) })
    if (dir !== null) seen.add(dir)
    if (mark) {
      c.dir.setAttribute('aria-invalid', String(err !== ''))
      c.err.textContent = err
      c.err.hidden = err === ''
    }
    if (err) ok = false
    else if (dir !== null && c.editor.value.trim() !== '') out.push({ dir, text: c.editor.value })
  }
  return ok ? out : null
}

function cardFor(file: string | undefined): Card | undefined {
  return file ? cards.find((c) => fileName(cleanDir(c.dir.value) ?? '') === file) : undefined
}

function editorFor(file: string | undefined): Editor {
  return (multi() && cardFor(file)?.editor) || input
}

/** Site folder from disk: all .htaccess files are taken, the directory is the path inside the chosen folder. Files never leave the browser. */
async function loadFolder(list: FileList): Promise<void> {
  const found = [...list].filter((f) => f.name === '.htaccess')
  if (found.length === 0) return folderNote(t('conv.folder.none'))
  if (found.length > MAX_FILES) return folderNote(t('conv.folder.tooMany', { count: found.length, max: MAX_FILES }))
  let skipped = 0
  const files: SiteFile[] = []
  for (const f of found) {
    const parts = (f.webkitRelativePath || f.name).split('/').slice(1, -1)
    const dir = cleanDir('/' + parts.join('/'))
    if (dir === null || f.size > MAX_FILE_BYTES) {
      skipped++
      continue
    }
    files.push({ dir, text: await f.text() })
  }
  files.sort((a, b) => (a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0))
  if (files.length === 0) return folderNote(t('conv.folder.none'))
  resetCards(files)
  folderNote(
    t('conv.folder.loaded', { count: files.length }) + (skipped ? ' ' + t('conv.folder.skipped', { count: skipped }) : ''),
  )
  run()
}

function folderNote(text: string): void {
  folderStatus.textContent = text
}

// — RewriteMap tables —

/** Rules texts of the current mode (for ${name:…} references). */
function rulesTexts(): string[] {
  return multi() ? cards.map((c) => c.editor.value) : [input.value]
}

function currentUse(): MapUse {
  return mapUse(rulesTexts())
}

/** Checked name of a row: null — not allowed or already used by a row above. */
function rowName(r: MapRow): string | null {
  const n = r.name.value.trim()
  if (!MAP_NAME_RE.test(n)) return null
  for (const x of mapRows) {
    if (x === r) break
    if (x.name.value.trim() === n) return null
  }
  return n
}

/** Tables for the core: rows with a valid name and without a read error. Only for .htaccess → nginx. */
function mapTables(): MapTable[] {
  if (direction !== 'apache2nginx') return []
  const out: MapTable[] = []
  for (const r of mapRows) {
    const name = rowName(r)
    if (name !== null && !r.error) out.push({ name, kind: r.kind.value as MapKind, file: r.file, text: r.text })
  }
  return out
}

function checkRow(r: MapRow): Promise<void> {
  const seq = ++r.checkSeq
  if (looksBinary(r.text)) {
    r.entries = 0
    r.error = t('conv.maps.binary', { file: r.file })
    r.check = Promise.resolve()
  } else if (engine) {
    r.check = engine.parseMap(r.kind.value as MapKind, r.file, r.text, lang()).then((res) => {
      if (seq !== r.checkSeq) return
      r.entries = res.entries
      r.error = res.error
    })
  }
  return r.check
}

function labelRow(r: MapRow): void {
  r.li.querySelector<HTMLLabelElement>('.map-name-label')!.textContent = t('conv.maps.name')
  r.kind.setAttribute('aria-label', t('conv.maps.kind'))
  r.kind.options[0].text = t('conv.maps.kind.txt')
  r.kind.options[1].text = t('conv.maps.kind.dbm')
  const rm = r.li.querySelector<HTMLButtonElement>('.map-remove')!
  rm.title = t('conv.maps.remove')
  rm.setAttribute('aria-label', t('conv.maps.remove.named', { file: r.file }))
  r.info.textContent = r.error ? r.file : t('conv.maps.entries', { file: r.file, count: r.entries })
  const name = r.name.value.trim()
  let err = r.error
  if (!err && !MAP_NAME_RE.test(name)) err = t('conv.maps.nameInvalid')
  else if (!err && rowName(r) === null) err = t('conv.maps.nameDup', { name })
  r.name.setAttribute('aria-invalid', String(err !== '' && !r.error))
  r.err.textContent = err
  r.err.hidden = err === ''
}

function addMapRow(file: string, text: string, name: string, kind: MapKind): MapRow {
  const id = `map-${++mapSeq}`
  const li = document.createElement('li')
  li.className = 'map-row'
  li.innerHTML = `<label class="map-name-label" for="${id}-name"></label>
    <input type="text" id="${id}-name" class="map-name" spellcheck="false" autocomplete="off" autocapitalize="off" maxlength="100" aria-describedby="${id}-err">
    <select class="map-kind"><option value="txt"></option><option value="dbm"></option></select>
    <span class="map-info"></span>
    <button type="button" class="icon-btn map-remove">
      <svg aria-hidden="true" viewBox="0 0 24 24" width="18" height="18"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
    </button>
    <span class="opt-err" id="${id}-err" role="status" hidden></span>`
  const r: MapRow = {
    li,
    name: li.querySelector('.map-name')!,
    kind: li.querySelector('.map-kind')!,
    info: li.querySelector('.map-info')!,
    err: li.querySelector('.opt-err')!,
    file,
    text,
    entries: 0,
    error: '',
    check: Promise.resolve(),
    checkSeq: 0,
  }
  r.name.value = name
  r.kind.value = kind
  r.name.addEventListener('input', schedule)
  r.kind.addEventListener('change', () => {
    checkRow(r)
    run()
  })
  li.querySelector('.map-remove')!.addEventListener('click', () => {
    li.remove()
    mapRows = mapRows.filter((x) => x !== r)
    mapNote('')
    run()
    $<HTMLButtonElement>('#map-add').focus()
  })
  mapsList.append(li)
  mapRows.push(r)
  checkRow(r)
  return r
}

/** Table files from disk: read here, in the browser; the name comes from the rules (RewriteMap, ${name:…}). */
async function loadMaps(list: FileList): Promise<void> {
  const use = currentUse()
  const notes: string[] = []
  let added = 0
  for (const f of [...list]) {
    if (mapRows.length >= MAX_MAPS) {
      notes.push(t('conv.maps.tooMany', { max: MAX_MAPS }))
      break
    }
    if (f.size > MAX_MAP_BYTES) {
      notes.push(t('conv.maps.tooBig', { file: f.name, max: MAX_MAP_BYTES / 1024 / 1024 }))
      continue
    }
    const taken = new Set(mapRows.map((r) => r.name.value.trim()))
    const name = guessName(f.name, use, taken, wantedMap)
    wantedMap = ''
    addMapRow(f.name, await f.text(), name, guessKind(name, f.name, use))
    added++
  }
  if (added) notes.unshift(t('conv.maps.loaded', { count: added }))
  mapNote(notes.join(' '))
  run()
}

function mapNote(text: string): void {
  mapsStatus.textContent = text
}

/** "Load «name»": the next file gets this name. */
function mapLoadButton(name: string): HTMLButtonElement {
  const b = document.createElement('button')
  b.type = 'button'
  b.className = 'btn btn-sm map-load'
  b.textContent = t('conv.maps.loadNamed', { name })
  b.addEventListener('click', () => {
    wantedMap = name
    mapInput.click()
  })
  return b
}

/** Rows (labels, errors) and the "table is not loaded" notice for references without a file. */
function drawMaps(): void {
  for (const r of mapRows) labelRow(r)
  const loaded = new Set(mapTables().map((m) => m.name))
  const use = currentUse()
  const missing = direction === 'apache2nginx' ? missingMaps(use, loaded) : []
  mapsMissing.replaceChildren()
  mapsMissing.hidden = missing.length === 0
  for (const name of missing) {
    const p = document.createElement('p')
    p.className = 'map-missing'
    p.append(t('conv.maps.missing', { ref: '${' + name + ':…}', name }), ' ', mapLoadButton(name))
    mapsMissing.append(p)
  }
  // tables nothing refers to: a hint at the row (the name may be mistyped)
  for (const r of mapRows) {
    const n = rowName(r)
    if (n !== null && !r.error && use.refs.length && !use.refs.includes(n) && r.err.hidden) {
      r.err.textContent = t('conv.maps.unused', { ref: '${' + n + ':…}' })
      r.err.hidden = false
    }
  }
}

function fillExamples(): void {
  examplesEl.replaceChildren(new Option(t('conv.examples.pick'), ''))
  for (const ex of examplesFor(direction)) examplesEl.add(new Option(t(`examples.${ex.id}`), ex.id))
}

/** fastcgi_pass from the field: only what looks like an address, otherwise empty (the field is highlighted). */
function phpPass(): string {
  const v = optPhp.value.trim()
  const ok = v === '' || PHP_PASS_RE.test(v)
  optPhp.setAttribute('aria-invalid', String(!ok))
  phpErr.hidden = ok
  return ok ? v : ''
}

/** The latest run: a direction switch waits for it, so it carries the answer for the current text, not an older one. */
let current: Promise<void> = Promise.resolve()

function run(): Promise<void> {
  current = convertNow()
  return current
}

async function convertNow(): Promise<void> {
  clearTimeout(timer)
  prerendered = false
  const seq = ++runSeq
  if (!engine) return render()
  await Promise.all(mapRows.map((r) => r.check))
  if (seq !== runSeq) return
  const opts = { lang: lang(), nginxTarget: optNginx.value as NginxTarget, headerInheritMerge: optInherit.checked, phpPass: phpPass(), maps: mapTables() }
  let bad = false
  let res: Promise<ConvertResult | null>
  if (multi()) {
    const files = siteFiles()
    bad = files === null
    res = !files || files.length === 0 ? Promise.resolve(null) : engine.convertFiles(files, opts)
  } else {
    const text = input.value
    res = text.trim() === '' ? Promise.resolve(null) : engine.convert(direction, text, opts)
  }
  const out = await res
  // the text changed while the core was working: the newer request draws its own answer
  if (seq !== runSeq) return
  dirsBad = bad
  last = out
  flash = ''
  render()
  countConversion(opts)
}

function schedule(): void {
  clearTimeout(timer)
  timer = setTimeout(run, 200)
}

function setStatus(text: string, kind: '' | 'ok' | 'warn' | 'error' = ''): void {
  statusEl.textContent = text
  statusEl.dataset.kind = kind
}

function render(): void {
  draw()
  feedback.update(!!last && (!!last.error || last.notes.length > 0), !!engine && !!last)
}

/** Flagged lines per file; key '' is the single field. */
class Flags {
  private byFile = new Map<string, Map<number, string>>()
  add(file: string | undefined, line: number, text: string): void {
    if (!line) return
    const key = multi() ? (file ?? '') : ''
    let m = this.byFile.get(key)
    if (!m) this.byFile.set(key, (m = new Map()))
    m.set(line, m.has(line) ? `${m.get(line)}\n${text}` : text)
  }
  apply(): void {
    input.setFlags(this.byFile.get('') ?? new Map())
    for (const c of cards) c.editor.setFlags(this.byFile.get(fileName(cleanDir(c.dir.value) ?? '')) ?? new Map())
  }
}

function draw(): void {
  drawMaps()
  notesEl.replaceChildren()
  const flags = new Flags()
  copyBtn.disabled = downloadBtn.disabled = true

  if (!engine) {
    // the built page brings the first example's translation in the page's language: it stays until the core is loaded,
    // unless the input changed, the language differs or the core failed to load
    if (loadError || !prerendered || lang() !== document.documentElement.lang) output.value = ''
    flags.apply()
    return setStatus(loadError ? t('conv.loadFailed', { error: loadError }) : t('conv.loading'), loadError ? 'error' : '')
  }
  if (!last) {
    output.value = ''
    flags.apply()
    return dirsBad ? setStatus(t('conv.file.dirCheck'), 'error') : setStatus(t('conv.empty'))
  }
  if (last.error) {
    const msg = last.error.message
    const file = multi() ? last.error.file : undefined
    flags.add(file, last.error.line, msg)
    flags.apply()
    output.value = ''
    setStatus(file ? t('report.errorIn', { file, message: msg }) : t('report.error', { message: msg }), 'error')
    if (last.error.line) notesEl.append(noteItem(last.error.line, msg, true, file))
    return
  }

  if (output.value !== last.output) output.value = last.output
  copyBtn.disabled = downloadBtn.disabled = output.value === ''
  for (const n of last.notes) {
    const file = multi() ? n.file : undefined
    flags.add(file, n.line, n.text)
    notesEl.append(noteItem(n.line, n.text, !n.untranslated, file, n.src ?? n.text))
  }
  flags.apply()
  const count = last.notes.length
  if (flash) setStatus(flash, 'ok')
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
  if (missing !== null && direction === 'apache2nginx') li.append(' ', mapLoadButton(missing))
  return li
}

// The "buy a coffee" line appears only after copy or download: the person got something useful. Without links it is not in the HTML.
function thank(): void {
  document.getElementById('support')?.removeAttribute('hidden')
}

function announce(text: string): void {
  flash = text
  setStatus(text, 'ok')
  setTimeout(() => {
    if (flash === text) {
      flash = ''
      render()
    }
  }, 2500)
}

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(output.value)
    announce(t('conv.copied'))
    thank()
  } catch {
    output.textarea.focus()
    output.textarea.select()
    setStatus(t('conv.copyFailed'), 'warn')
  }
}

function download(): void {
  const name = FILE_NAME[direction]
  const url = URL.createObjectURL(new Blob([output.value], { type: 'text/plain;charset=utf-8' }))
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

// — events —
initSite(() => {
  setDirection(direction)
  for (const c of cards) labelCard(c)
  void Promise.all(mapRows.map(checkRow)).then(render)
  render()
})
setDirection(direction)
input.value = examplesFor('apache2nginx')[0].text

// ?cms=<id> comes from the "Open in the converter" button of a CMS page: the standard .htaccess of that CMS is put
// into the input instead of the example. The parameter is removed so that a reload or a shared link shows the page as usual.
const cmsId = new URLSearchParams(location.search).get('cms')
if (cmsId !== null) {
  const url = new URL(location.href)
  url.searchParams.delete('cms')
  history.replaceState(history.state, '', url)
  if (/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(cmsId)) {
    fetch(`${import.meta.env.BASE_URL}cms/${cmsId}.htaccess`)
      .then((r) => (r.ok ? r.text() : Promise.reject(new Error(String(r.status)))))
      .then((text) => {
        if (multi()) setMode('single')
        if (direction !== 'apache2nginx') setDirection('apache2nginx')
        input.value = text
        cmsText = { id: cmsId, text }
        usage?.arm()
        run()
      })
      .catch(() => {})
  }
}

// Switching the direction swaps the fields: the result becomes the input. If there is no result
// (parse error), the input is cleared — text in the other config language is not useful here.
// A back-conversion is not an exact copy of the source (the $hp_… helper variables emulate Apache), so
// on the way back, while the carried-over text has not been edited, the original input is shown, not a translation of a translation.
// Coming from several-files mode the cards stay in place (hidden) and show again on such a return.
// If the carried-over text was edited, it comes back as one file — "One file" mode, the cards wait.
let origin: { dir: Direction; input: string; carried: string; multi: boolean } | null = null
let switches: Promise<void> = Promise.resolve()
/** Text edits by the person: a switch that waited for the core does not overwrite what they typed after the click. */
let edits = 0

/** Switches run one after another, each after the run before it has drawn its answer. */
function switchDirection(next: Direction | 'swap'): void {
  const at = edits
  switches = switches
    .then(() => current)
    .then(() => switchNow(next === 'swap' ? (direction === 'apache2nginx' ? 'nginx2apache' : 'apache2nginx') : next, at !== edits))
}

function switchNow(next: Direction, typed = false): void {
  if (next === direction) return setDirection(direction)
  if (typed) {
    // typed after the click: the text is already meant for the new direction
    origin = null
    if (next === 'apache2nginx') mode = 'single'
    setDirection(next)
    return void run()
  }
  if (origin && origin.dir === next && input.value === origin.carried) {
    const back = origin
    origin = null
    setDirection(next)
    if (!back.multi) input.value = back.input
    return void run()
  }
  const carry = (last && !last.error) || prerendered ? output.value : ''
  origin = { dir: direction, input: input.value, carried: carry, multi: multi() }
  if (next === 'apache2nginx') mode = 'single'
  setDirection(next)
  input.value = carry
  void run()
}
document.querySelectorAll<HTMLInputElement>('input[name="direction"]').forEach((r) =>
  r.addEventListener('change', () => {
    if (r.checked) switchDirection(r.value as Direction)
  }),
)
$('#swap').addEventListener('click', () => switchDirection('swap'))
examplesEl.addEventListener('change', () => {
  const ex = examplesFor(direction).find((e) => e.id === examplesEl.value)
  if (ex) {
    if (multi()) rootCard().editor.value = ex.text
    else input.value = ex.text
    run()
  }
  examplesEl.value = ''
})
$('#clear').addEventListener('click', () => {
  if (multi()) {
    resetCards([])
    folderNote('')
    run()
    return cards[0].editor.textarea.focus()
  }
  input.value = ''
  run()
  input.textarea.focus()
})
document.querySelectorAll<HTMLInputElement>('input[name="mode"]').forEach((r) =>
  r.addEventListener('change', () => {
    if (r.checked) setMode(r.value as Mode)
  }),
)
fileAddBtn.addEventListener('click', () => {
  const c = addCard('', '')
  c.dir.focus()
  run()
})
$('#folder-open').addEventListener('click', () => folderInput.click())
folderInput.addEventListener('change', () => {
  if (folderInput.files?.length) void loadFolder(folderInput.files)
  folderInput.value = ''
})
$('#map-add').addEventListener('click', () => {
  wantedMap = ''
  mapInput.click()
})
mapInput.addEventListener('change', () => {
  if (mapInput.files?.length) void loadMaps(mapInput.files)
  mapInput.value = ''
})
input.textarea.addEventListener('input', () => {
  edits++
  schedule()
})
optNginx.addEventListener('change', run)
optInherit.addEventListener('change', run)
optPhp.addEventListener('input', schedule)
copyBtn.addEventListener('click', () => void copy())
downloadBtn.addEventListener('click', download)

// Counting starts with the person's first action in the converter (not the example shown on load).
if (usage) {
  for (const sel of ['.toolbar', '.options', '.panes']) {
    const el = document.querySelector(sel)
    for (const type of ['input', 'change', 'click']) el?.addEventListener(type, () => usage.arm(), true)
  }
  addEventListener('pagehide', () => usage.flush())
}

render()
startRemote(wasmUrl, () => new Worker(new URL('./core/engine-worker.ts', import.meta.url), { type: 'module' }))
  .then((e) => {
    engine = e
    for (const r of mapRows) void checkRow(r)
    void run()
  })
  .catch((err: unknown) => {
    loadError = err instanceof Error ? err.message : String(err)
    render()
  })
