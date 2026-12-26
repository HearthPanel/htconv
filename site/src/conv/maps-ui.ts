// SPDX-License-Identifier: Apache-2.0
// RewriteMap tables: rows of loaded files, their check by the core, and notices for tables the rules need.

import { MAP_NAME_RE, MAX_MAPS, MAX_MAP_BYTES, type MapKind, type MapTable } from '../core/engine'
import { guessKind, guessName, looksBinary, mapUse, missingMaps, type MapUse } from '../core/maps'
import { readText } from '../core/text'
import { lang, t } from '../i18n/i18n'
import { rulesTexts } from './cards'
import { dom } from './dom'
import { hooks, st, type MapRow } from './state'

/** Checked table names, row by row: null — not allowed, or already used by a row above. */
export function checkedNames(names: string[]): (string | null)[] {
  const seen = new Set<string>()
  return names.map((raw) => {
    const n = raw.trim()
    if (!MAP_NAME_RE.test(n)) return null
    if (seen.has(n)) return null
    seen.add(n)
    return n
  })
}

/** Tables for the core: rows with a valid name and without a read error. */
export function pickTables(rows: { name: string; kind: string; file: string; text: string; error: string }[]): MapTable[] {
  const names = checkedNames(rows.map((r) => r.name))
  const out: MapTable[] = []
  rows.forEach((r, i) => {
    const name = names[i]
    if (name !== null && !r.error) out.push({ name, kind: r.kind as MapKind, file: r.file, text: r.text })
  })
  return out
}

function currentUse(): MapUse {
  return mapUse(rulesTexts())
}

/** Checked name of a row (checkedNames). */
function rowName(r: MapRow): string | null {
  return checkedNames(st.mapRows.map((x) => x.name.value))[st.mapRows.indexOf(r)] ?? null
}

/** Tables for the core. Only for .htaccess → nginx. */
export function mapTables(): MapTable[] {
  if (st.direction !== 'apache2nginx') return []
  return pickTables(st.mapRows.map((r) => ({ name: r.name.value, kind: r.kind.value, file: r.file, text: r.text, error: r.error })))
}

/** Checks a table with the core (a run waits for r.check); an older answer that comes later is dropped. */
export function checkRow(r: MapRow): Promise<void> {
  const seq = ++r.checkSeq
  if (looksBinary(r.text)) {
    r.entries = 0
    r.error = t('conv.maps.binary', { file: r.file })
    r.check = Promise.resolve()
  } else if (st.engine) {
    r.check = st.engine.parseMap(r.kind.value as MapKind, r.file, r.text, lang()).then(
      (res) => {
        if (seq !== r.checkSeq) return
        r.entries = res.entries
        r.error = res.error
      },
      // the core failed on the table: it is not used, the other tables and the rules still convert
      (err: unknown) => {
        if (seq !== r.checkSeq) return
        r.entries = 0
        r.error = t('conv.crashed', { error: err instanceof Error ? err.message : String(err) })
      },
    )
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
  const id = `map-${++st.mapSeq}`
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
  r.name.addEventListener('input', () => hooks.schedule())
  r.kind.addEventListener('change', () => {
    void checkRow(r)
    void hooks.run()
  })
  li.querySelector('.map-remove')!.addEventListener('click', () => {
    li.remove()
    st.mapRows = st.mapRows.filter((x) => x !== r)
    mapNote('')
    void hooks.run()
    dom.mapAdd.focus()
  })
  dom.mapsList.append(li)
  st.mapRows.push(r)
  void checkRow(r)
  return r
}

/** Table files from disk: read here, in the browser; the name comes from the rules (RewriteMap, ${name:…}). */
export async function loadMaps(list: FileList): Promise<void> {
  const use = currentUse()
  const notes: string[] = []
  let added = 0
  for (const f of [...list]) {
    if (st.mapRows.length >= MAX_MAPS) {
      notes.push(t('conv.maps.tooMany', { max: MAX_MAPS }))
      break
    }
    if (f.size > MAX_MAP_BYTES) {
      notes.push(t('conv.maps.tooBig', { file: f.name, max: MAX_MAP_BYTES / 1024 / 1024 }))
      continue
    }
    const text = await readText(f)
    if (text === null) {
      notes.push(t('conv.maps.encoding', { file: f.name }))
      continue
    }
    const taken = new Set(st.mapRows.map((r) => r.name.value.trim()))
    const name = guessName(f.name, use, taken, st.wantedMap)
    st.wantedMap = ''
    addMapRow(f.name, text, name, guessKind(name, f.name, use))
    added++
  }
  if (added) notes.unshift(t('conv.maps.loaded', { count: added }))
  mapNote(notes.join(' '))
  void hooks.run()
}

function mapNote(text: string): void {
  dom.mapsStatus.textContent = text
}

/** Opens the file picker for a table; name — the name the next loaded file gets ('' — from the rules). */
export function pickMap(name: string): void {
  st.wantedMap = name
  dom.mapInput.click()
}

/** "Load «name»": the next file gets this name. */
export function mapLoadButton(name: string): HTMLButtonElement {
  const b = document.createElement('button')
  b.type = 'button'
  b.className = 'btn btn-sm map-load'
  b.textContent = t('conv.maps.loadNamed', { name })
  b.addEventListener('click', () => pickMap(name))
  return b
}

/** Rows (labels, errors) and the "table is not loaded" notice for references without a file. */
export function drawMaps(): void {
  for (const r of st.mapRows) labelRow(r)
  const loaded = new Set(mapTables().map((m) => m.name))
  const use = currentUse()
  const missing = st.direction === 'apache2nginx' ? missingMaps(use, loaded) : []
  dom.mapsMissing.replaceChildren()
  dom.mapsMissing.hidden = missing.length === 0
  for (const name of missing) {
    const p = document.createElement('p')
    p.className = 'map-missing'
    p.append(t('conv.maps.missing', { ref: '${' + name + ':…}', name }), ' ', mapLoadButton(name))
    dom.mapsMissing.append(p)
  }
  // tables nothing refers to: a hint at the row (the name may be mistyped)
  for (const r of st.mapRows) {
    const n = rowName(r)
    if (n !== null && !r.error && use.refs.length && !use.refs.includes(n) && r.err.hidden) {
      r.err.textContent = t('conv.maps.unused', { ref: '${' + n + ':…}' })
      r.err.hidden = false
    }
  }
}

/** Labels of all rows in the page's language, with a fresh check (error texts come from the core in that language). */
export function relabelMaps(): Promise<void> {
  return Promise.all(st.mapRows.map(checkRow)).then(() => {})
}
