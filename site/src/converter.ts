// SPDX-License-Identifier: Apache-2.0
// The converter page. The core (WebAssembly) loads after the page is shown, in a Web Worker (core/remote.ts); conversion
// runs on every text change, with a short delay. The rules text never leaves the page (the worker is part of it).
// The parts live in conv/: dom (elements), state (shared state), cards (several files), maps-ui (RewriteMap tables),
// run (calls into the core, direction switches), view (what the page shows). Here they are wired to the page's events.

import wasmUrl from './wasm/htconv.wasm?url'
import { type Direction, type NginxTarget } from './core/engine'
import { examplesFor } from './core/examples'
import { startRemote } from './core/start'
import { addCard, folderNote, labelCard, loadFolder, resetCards, rootCard, siteFiles } from './conv/cards'
import { dom } from './conv/dom'
import { checkRow, loadMaps, mapTables, pickMap, relabelMaps } from './conv/maps-ui'
import { convertNow, createRunner, createSwitchQueue, phpPass, planSwitch } from './conv/run'
import { hooks, multi, st, type Mode } from './conv/state'
import { applyMode, copy, download, draw, setDirection } from './conv/view'
import { joinFiles } from './feedback'
import { initFeedback } from './feedback-ui'
import { lang } from './i18n/i18n'
import { initSite } from './site'
import { createUsage, inputKey, sendEvent, type ConvEvent, type Source } from './usage'

// the editors are made in page order: the input first
const { input, output } = dom

// offline build has no report: there is no receiver, the form code is not bundled
const feedback = __HTCONV_OFFLINE__ ? { update() {} } : initFeedback({
  context: () => ({
    direction: st.direction,
    nginxTarget: dom.optNginx.value as NginxTarget,
    headerInheritMerge: dom.optInherit.checked,
    phpPass: phpPass(),
    input: multi() ? joinFiles(siteFiles(false) ?? []) : input.value,
    output: st.last && !st.last.error ? st.last.output : '',
    result: st.last,
    maps: mapTables().map((m) => ({ name: m.file || m.name, text: m.text })),
  }),
})

// Conversion counter (no counter in the offline build: no requests outside the folder). See usage.ts.
const usage = __HTCONV_OFFLINE__ ? null : createUsage(sendEvent)

function source(): Source {
  if (multi()) return 'own'
  const text = input.value
  if (st.direction === 'apache2nginx' && st.cmsText && st.cmsText.text === text) return `cms:${st.cmsText.id}`
  const ex = examplesFor(st.direction).find((e) => e.text === text)
  return ex ? `ex:${ex.id}` : 'own'
}

function countConversion(opts: object): void {
  if (!usage) return
  const texts = multi() ? st.cards.map((c) => `${c.dir.value}\u0001${c.editor.value}`) : [input.value]
  const key = inputKey([st.direction, st.mode, JSON.stringify(opts), ...texts])
  const last = st.last
  const ev: ConvEvent | null = last
    ? { d: st.direction, l: lang() === 'ru' ? 'ru' : 'en', s: source(), r: last.error ? 'error' : last.notes.length ? 'notes' : 'ok' }
    : null
  usage.note(key, ev)
}

function render(): void {
  draw()
  const last = st.last
  feedback.update(!!last && (!!last.error || last.notes.length > 0), !!st.engine && !!last)
}

const runner = createRunner(convertNow)
const run = runner.run
const schedule = runner.schedule
hooks.run = run
hooks.schedule = schedule
hooks.render = render
hooks.count = countConversion

/**
 * One file → several: the field's text goes to the root card (created if there are no cards).
 * Several → one: the field gets the text of the root (or first) card. The other cards wait for the return.
 */
function setMode(next: Mode): void {
  if (next === st.mode) return
  if (next === 'multi') {
    if (st.cards.length === 0) addCard('/', input.value)
    else rootCard().editor.value = input.value
  } else if (st.cards.length) {
    input.value = rootCard().editor.value
  }
  st.mode = next
  applyMode()
  void run()
}

// — events —
initSite(() => {
  setDirection(st.direction)
  for (const c of st.cards) labelCard(c)
  void relabelMaps().then(render)
  render()
})
setDirection(st.direction)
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
        if (st.direction !== 'apache2nginx') setDirection('apache2nginx')
        input.value = text
        st.cmsText = { id: cmsId, text }
        usage?.arm()
        void run()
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
// See planSwitch and createSwitchQueue in conv/run.ts.
const switchDirection = createSwitchQueue<Direction | 'swap'>({
  current: runner.current,
  edits: () => st.edits,
  apply: (next, typed) => switchNow(next === 'swap' ? (st.direction === 'apache2nginx' ? 'nginx2apache' : 'apache2nginx') : next, typed),
})

function switchNow(next: Direction, typed: boolean): void {
  const plan = planSwitch(
    { direction: st.direction, origin: st.origin, input: input.value, output: output.value, usable: (!!st.last && !st.last.error) || st.prerendered, multi: multi() },
    next,
    typed,
  )
  if (plan.kind === 'same') return setDirection(st.direction)
  if (plan.kind === 'back') {
    st.origin = null
    setDirection(next)
    if (plan.input !== null) input.value = plan.input
    return void run()
  }
  st.origin = plan.kind === 'carry' ? plan.origin : null
  if (next === 'apache2nginx') st.mode = 'single'
  setDirection(next)
  if (plan.kind === 'carry') input.value = plan.input
  void run()
}

document.querySelectorAll<HTMLInputElement>('input[name="direction"]').forEach((r) =>
  r.addEventListener('change', () => {
    if (r.checked) void switchDirection(r.value as Direction)
  }),
)
dom.swap.addEventListener('click', () => void switchDirection('swap'))
dom.examples.addEventListener('change', () => {
  const ex = examplesFor(st.direction).find((e) => e.id === dom.examples.value)
  if (ex) {
    if (multi()) rootCard().editor.value = ex.text
    else input.value = ex.text
    void run()
  }
  dom.examples.value = ''
})
dom.clear.addEventListener('click', () => {
  if (multi()) {
    resetCards([])
    folderNote('')
    void run()
    return st.cards[0].editor.textarea.focus()
  }
  input.value = ''
  void run()
  input.textarea.focus()
})
document.querySelectorAll<HTMLInputElement>('input[name="mode"]').forEach((r) =>
  r.addEventListener('change', () => {
    if (r.checked) setMode(r.value as Mode)
  }),
)
dom.fileAdd.addEventListener('click', () => {
  const c = addCard('', '')
  c.dir.focus()
  void run()
})
dom.folderOpen.addEventListener('click', () => dom.folderInput.click())
dom.folderInput.addEventListener('change', () => {
  if (dom.folderInput.files?.length) void loadFolder(dom.folderInput.files)
  dom.folderInput.value = ''
})
dom.mapAdd.addEventListener('click', () => pickMap(''))
dom.mapInput.addEventListener('change', () => {
  if (dom.mapInput.files?.length) void loadMaps(dom.mapInput.files)
  dom.mapInput.value = ''
})
input.textarea.addEventListener('input', () => {
  st.edits++
  schedule()
})
dom.optNginx.addEventListener('change', run)
dom.optInherit.addEventListener('change', run)
dom.optPhp.addEventListener('input', schedule)
dom.copy.addEventListener('click', () => void copy())
dom.download.addEventListener('click', download)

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
    st.engine = e
    for (const r of st.mapRows) void checkRow(r)
    void run()
  })
  .catch((err: unknown) => {
    st.loadError = err instanceof Error ? err.message : String(err)
    render()
  })
