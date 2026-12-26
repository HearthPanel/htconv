// SPDX-License-Identifier: Apache-2.0
// Several-files mode: a card per .htaccess (directory + rules), a site folder from disk.

import { cleanDir, fileName, type SiteFile } from '../core/engine'
import { readText } from '../core/text'
import { Editor } from '../editor'
import { t } from '../i18n/i18n'
import { dom } from './dom'
import { hooks, multi, st, type Card } from './state'

/** No more files than the core accepts (maxFiles in htconv-wasm); more is a job for htconv convert. */
export const MAX_FILES = 200
/** An .htaccess larger than this is most likely not an .htaccess; such files are not taken from a folder. */
export const MAX_FILE_BYTES = 512 * 1024

/** A dictionary key with parameters: the error text is made where it is shown. */
export interface DirError {
  key: 'conv.file.dirEmpty' | 'conv.file.dirInvalid' | 'conv.file.dirDup'
  params?: { file: string }
}

/**
 * Checks card directories. errors[i] is the error of card i (null — none); files are the cards to convert (with a
 * directory and non-empty rules), null if any directory is wrong. Empty cards are not converted, but their directories
 * are checked too; while a card is empty, an empty directory is not an error (a new card).
 */
export function checkDirs(cards: { dir: string; text: string }[]): { errors: (DirError | null)[]; files: SiteFile[] | null } {
  const seen = new Set<string>()
  const files: SiteFile[] = []
  const errors: (DirError | null)[] = []
  for (const c of cards) {
    const blank = c.dir.trim() === ''
    const dir = blank ? null : cleanDir(c.dir)
    let err: DirError | null = null
    if (blank) err = c.text.trim() === '' ? null : { key: 'conv.file.dirEmpty' }
    else if (dir === null) err = { key: 'conv.file.dirInvalid' }
    else if (seen.has(dir)) err = { key: 'conv.file.dirDup', params: { file: fileName(dir) } }
    if (dir !== null) seen.add(dir)
    errors.push(err)
    if (!err && dir !== null && c.text.trim() !== '') files.push({ dir, text: c.text })
  }
  return { errors, files: errors.some((e) => e) ? null : files }
}

/** A file picked from a site folder: path is webkitRelativePath (the chosen folder first). */
export interface FolderEntry {
  name: string
  path: string
  size: number
}

/**
 * Which files of a site folder to read: every .htaccess; the directory is the path inside the chosen folder. Files with
 * a bad path or larger than MAX_FILE_BYTES are skipped. none — no .htaccess; tooMany — more than MAX_FILES.
 */
export function pickFolder(list: FolderEntry[]):
  | { error: 'none' }
  | { error: 'tooMany'; count: number }
  | { error?: undefined; picks: { index: number; dir: string }[]; skipped: number } {
  const found = list.map((f, index) => ({ f, index })).filter(({ f }) => f.name === '.htaccess')
  if (found.length === 0) return { error: 'none' }
  if (found.length > MAX_FILES) return { error: 'tooMany', count: found.length }
  let skipped = 0
  const picks: { index: number; dir: string }[] = []
  for (const { f, index } of found) {
    const parts = (f.path || f.name).split('/').slice(1, -1)
    const dir = cleanDir('/' + parts.join('/'))
    if (dir === null || f.size > MAX_FILE_BYTES) {
      skipped++
      continue
    }
    picks.push({ index, dir })
  }
  return { picks, skipped }
}

/** Files ordered by directory (byte order, as the core sorts them). */
export function sortByDir(files: SiteFile[]): SiteFile[] {
  return files.sort((a, b) => (a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0))
}

export function rootCard(): Card {
  return st.cards.find((c) => cleanDir(c.dir.value) === '/') ?? st.cards[0] ?? addCard('/', '')
}

const TRASH_ICON =
  '<svg aria-hidden="true" viewBox="0 0 24 24" width="18" height="18"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'

export function addCard(dir: string, text: string): Card {
  const id = `file-${++st.cardSeq}`
  const li = document.createElement('li')
  li.className = 'file-card'
  li.innerHTML = `<div class="file-head">
      <label for="${id}-dir"></label>
      <input type="text" id="${id}-dir" spellcheck="false" autocomplete="off" autocapitalize="off" maxlength="300" aria-describedby="${id}-err">
      <span class="file-suffix">.htaccess</span>
      <button type="button" class="icon-btn file-remove">
        ${TRASH_ICON}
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
    hooks.schedule()
  })
  card.editor.textarea.addEventListener('input', () => {
    st.edits++
    hooks.schedule()
  })
  li.querySelector('.file-remove')!.addEventListener('click', () => removeCard(card))
  dom.files.append(li)
  st.cards.push(card)
  dom.fileAdd.disabled = st.cards.length >= MAX_FILES
  return card
}

/** Card labels: the directory field, the remove button and the rules field — with the file name (for screen readers). */
export function labelCard(c: Card): void {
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
  if (st.cards.length === 1) {
    c.editor.value = ''
    c.dir.value = '/'
    labelCard(c)
  } else {
    c.li.remove()
    st.cards = st.cards.filter((x) => x !== c)
    dom.fileAdd.disabled = false
  }
  void hooks.run()
}

export function resetCards(files: SiteFile[]): void {
  for (const c of st.cards) c.li.remove()
  st.cards = []
  for (const f of files.length ? files : [{ dir: '/', text: '' }]) addCard(f.dir, f.text)
}

/** Card files with checked directories (checkDirs); mark — show the errors at the fields. */
export function siteFiles(mark = true): SiteFile[] | null {
  const { errors, files } = checkDirs(st.cards.map((c) => ({ dir: c.dir.value, text: c.editor.value })))
  if (mark) {
    st.cards.forEach((c, i) => {
      const e = errors[i]
      const err = e ? t(e.key, e.params) : ''
      c.dir.setAttribute('aria-invalid', String(err !== ''))
      c.err.textContent = err
      c.err.hidden = err === ''
    })
  }
  return files
}

function cardFor(file: string | undefined): Card | undefined {
  return file ? st.cards.find((c) => fileName(cleanDir(c.dir.value) ?? '') === file) : undefined
}

/** The editor a note's line points to: the file's card, or the single field. */
export function editorFor(file: string | undefined): Editor {
  return (multi() && cardFor(file)?.editor) || dom.input
}

/** Rules texts of the current mode (for ${name:…} references). */
export function rulesTexts(): string[] {
  return multi() ? st.cards.map((c) => c.editor.value) : [dom.input.value]
}

/** Site folder from disk: all .htaccess files are taken, the directory is the path inside the chosen folder. Files never leave the browser. */
export async function loadFolder(list: FileList): Promise<void> {
  const all = [...list]
  const pick = pickFolder(all.map((f) => ({ name: f.name, path: f.webkitRelativePath, size: f.size })))
  if (pick.error === 'none') return folderNote(t('conv.folder.none'))
  if (pick.error === 'tooMany') return folderNote(t('conv.folder.tooMany', { count: pick.count, max: MAX_FILES }))
  const files: SiteFile[] = []
  const foreign: string[] = []
  for (const p of pick.picks) {
    const text = await readText(all[p.index])
    if (text === null) foreign.push(fileName(p.dir))
    else files.push({ dir: p.dir, text })
  }
  sortByDir(files)
  const encoding = foreign.length ? t('conv.folder.encoding', { files: foreign.sort().join(', ') }) : ''
  if (files.length === 0) return folderNote(encoding || t('conv.folder.none'))
  resetCards(files)
  folderNote(
    [t('conv.folder.loaded', { count: files.length }), pick.skipped ? t('conv.folder.skipped', { count: pick.skipped }) : '', encoding].filter(Boolean).join(' '),
  )
  void hooks.run()
}

export function folderNote(text: string): void {
  dom.folderStatus.textContent = text
}
