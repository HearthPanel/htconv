// SPDX-License-Identifier: Apache-2.0
// The "wrong conversion" dialog. Sending happens only on the person's button press and only of what they see in the dialog;
// without sending nothing goes to the server.

import coreVersionRaw from './wasm/core-version.txt?raw'
import {
  attachName, buildSubmission, byteLength, createMasker, errorKey, scan,
  MAX_FILE_BYTES, MAX_FILES, MAX_FILES_BYTES,
  type Attachment, type FeedbackContext, type Sensitive,
} from './feedback'
import { looksBinary } from './core/maps'
import { lang, t } from './i18n/i18n'

const coreVersion = coreVersionRaw.trim()
// The receiver is the site's background process, route /api/ (shared by the root and /preview/).
const ENDPOINT = '/api/report'
const AUTO_CLOSE_S = 6

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T

export interface FeedbackHost {
  context(): Omit<FeedbackContext, 'coreVersion' | 'lang'>
}

export function initFeedback(host: FeedbackHost): { update(hasIssues: boolean, hasInput: boolean): void } {
  const dialog = $<HTMLDialogElement>('fb')
  const form = $<HTMLFormElement>('fb-form')
  const cta = $('fb-cta')
  const openBtn = $<HTMLButtonElement>('fb-open')
  const inputEl = $<HTMLTextAreaElement>('fb-input')
  const comment = $<HTMLTextAreaElement>('fb-comment')
  const expected = $<HTMLTextAreaElement>('fb-expected')
  const site = $<HTMLInputElement>('fb-site')
  const siteCheck = $<HTMLInputElement>('fb-site-check')
  const email = $<HTMLInputElement>('fb-email')
  const website = $<HTMLInputElement>('fb-website')
  const consent = $<HTMLInputElement>('fb-consent')
  const sensBox = $('fb-sens')
  const sensList = $<HTMLUListElement>('fb-sens-list')
  const editedNote = $('fb-edited')
  const preview = $('fb-preview')
  const status = $('fb-status')
  const sendBtn = $<HTMLButtonElement>('fb-send')
  const done = $('fb-done')
  const doneText = $('fb-done-text')
  const doneTimer = $('fb-done-timer')
  const convWrap = $('fb-conv-wrap')
  const conv = $<HTMLInputElement>('fb-conv')
  const convLabel = $('fb-conv-label')
  const fileList = $<HTMLUListElement>('fb-file-list')
  const fileInput = $<HTMLInputElement>('fb-file-input')
  const filesStatus = $('fb-files-status')

  // Files the person attached, and the converter's RewriteMap tables (sent only with the checkbox).
  let uploads: Attachment[] = []
  let convFiles: Attachment[] = []

  let ctx: FeedbackContext | null = null
  let openedAt = 0
  let sending = false
  let sent = false
  // After sending: the "Report sent" screen and closing after AUTO_CLOSE_S seconds; while the pointer is over the dialog, the countdown pauses.
  let left = 0
  let timer: number | undefined
  let hovered = false

  const fullContext = (): FeedbackContext => ({ ...host.context(), coreVersion, lang: lang() })

  const formValues = () => ({
    input: inputEl.value,
    comment: comment.value,
    expected: expected.value,
    siteUrl: site.value,
    allowSiteCheck: siteCheck.checked,
    email: email.value,
    consent: consent.checked,
    website: website.value,
    elapsedMs: performance.now() - openedAt,
    files: files(),
  })

  const files = (): Attachment[] => [...uploads, ...(conv.checked ? convFiles : [])]
  const totalBytes = (list: Attachment[]) => list.reduce((n, f) => n + byteLength(f.text), 0)
  const kb = (n: number) => Math.max(1, Math.ceil(n / 1024))

  function drawFiles(): void {
    convWrap.hidden = convFiles.length === 0
    convLabel.textContent = t('fb.files.conv', { n: convFiles.length })
    fileList.replaceChildren(
      ...files().map((f) => {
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
        rm.addEventListener('click', () => {
          uploads = uploads.filter((x) => x !== f)
          convFiles = convFiles.filter((x) => x !== f)
          if (convFiles.length === 0) conv.checked = false
          filesStatus.textContent = ''
          filesChanged()
          attachBtn.focus()
        })
        li.append(det, rm)
        return li
      }),
    )
  }

  async function addFiles(list: FileList): Promise<void> {
    const skipped: string[] = []
    let added = 0
    for (const file of Array.from(list)) {
      const all = files()
      if (all.length >= MAX_FILES) {
        skipped.push(t('fb.files.tooMany', { name: file.name, n: MAX_FILES }))
        continue
      }
      if (file.size > MAX_FILE_BYTES) {
        skipped.push(t('fb.files.tooBig', { name: file.name, n: MAX_FILE_BYTES / 1024 }))
        continue
      }
      const text = await file.text()
      if (looksBinary(text)) {
        skipped.push(t('fb.files.binary', { name: file.name }))
        continue
      }
      if (totalBytes(all) + byteLength(text) > MAX_FILES_BYTES) {
        skipped.push(t('fb.files.tooBigAll', { name: file.name, n: MAX_FILES_BYTES / 1024 }))
        continue
      }
      uploads.push({ name: attachName(file.name, [...all.map((f) => f.name), ...convFiles.map((f) => f.name)]), text })
      added++
    }
    filesStatus.textContent = [added ? t('fb.files.added', { n: added }) : '', ...skipped].filter(Boolean).join(' ')
    filesChanged()
  }

  // The file list is redrawn only when files change: typing elsewhere must not fold an open preview.
  function filesChanged(): void {
    drawFiles()
    refresh()
  }

  function setStatus(text: string, kind: '' | 'ok' | 'warn' | 'error' = ''): void {
    status.textContent = text
    status.dataset.kind = kind
  }

  function refresh(): void {
    if (!ctx) return
    const found: Sensitive[] = [inputEl.value, ...files().map((f) => f.text)].flatMap((text) => scan(text))
    sensList.replaceChildren(
      ...unique(found).map((s) => {
        const li = document.createElement('li')
        const code = document.createElement('code')
        code.textContent = s.value
        li.append(t(`fb.sens.${s.kind}`), ': ', code)
        return li
      }),
    )
    sensBox.hidden = found.length === 0
    editedNote.hidden = inputEl.value === ctx.input
    siteCheck.disabled = site.value.trim() === ''
    preview.textContent = JSON.stringify(buildSubmission(ctx, formValues()), null, 2)
  }

  function showForm(): void {
    window.clearInterval(timer)
    timer = undefined
    hovered = false
    done.hidden = true
    form.hidden = false
  }

  function tickText(): void {
    doneTimer.textContent = t('fb.done.timer', { n: left })
  }

  function showDone(text: string): void {
    doneText.textContent = text
    form.hidden = true
    done.hidden = false
    done.focus()
    left = AUTO_CLOSE_S
    tickText()
    timer = window.setInterval(() => {
      if (hovered) return
      left--
      if (left <= 0) dialog.close()
      else tickText()
    }, 1000)
  }

  function open(): void {
    showForm()
    ctx = fullContext()
    if (!sent || inputEl.dataset.source !== ctx.input) {
      inputEl.value = ctx.input
      inputEl.dataset.source = ctx.input
      uploads = []
      convFiles = []
      for (const m of ctx.maps) convFiles.push({ name: attachName(m.name, convFiles.map((f) => f.name)), text: m.text })
      conv.checked = false
      filesStatus.textContent = ''
      sent = false
      sendBtn.disabled = false
      setStatus('')
    }
    for (const el of [site, email, comment]) el.removeAttribute('aria-invalid')
    openedAt = performance.now()
    filesChanged()
    dialog.showModal()
    comment.focus()
  }

  async function send(): Promise<void> {
    if (!ctx || sending || sent) return
    for (const el of [site, email, comment, inputEl]) el.removeAttribute('aria-invalid')
    if (inputEl.value.trim() === '') return fail(inputEl, 'fb.err.input.empty')
    if (site.value.trim() !== '' && !site.checkValidity()) return fail(site, 'fb.err.siteUrl')
    if (email.value.trim() !== '' && !email.checkValidity()) return fail(email, 'fb.err.email')
    if (totalBytes(files()) > MAX_FILES_BYTES) return fail(attachBtn, 'fb.err.files.size')
    if (!consent.checked) return fail(consent, 'fb.err.consent')

    sending = true
    sendBtn.disabled = true
    setStatus(t('fb.sending'))
    let statusCode = 0
    let code = ''
    try {
      const res = await fetch(ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-HTConv': '1' },
        body: JSON.stringify(buildSubmission(ctx, formValues())),
        credentials: 'omit',
        cache: 'no-store',
      })
      statusCode = res.status
      const body = (await res.json().catch(() => ({}))) as { id?: string; error?: string }
      if (res.status === 201 && body.id) {
        sent = true
        const text = t(email.value.trim() ? 'fb.sent.email' : 'fb.sent', { id: body.id })
        setStatus(text, 'ok')
        showDone(text)
        return
      }
      code = body.error ?? ''
    } catch {
      statusCode = 0
    } finally {
      sending = false
      if (!sent) sendBtn.disabled = false
    }
    setStatus(t(errorKey(statusCode, code)), 'error')
  }

  function fail(el: HTMLElement, key: string): void {
    el.setAttribute('aria-invalid', 'true')
    setStatus(t(key), 'error')
    el.focus()
  }

  openBtn.addEventListener('click', open)
  $('fb-close').addEventListener('click', () => dialog.close())
  $('fb-cancel').addEventListener('click', () => dialog.close())
  $('fb-done-close').addEventListener('click', () => dialog.close())
  dialog.addEventListener('close', showForm)
  // a click on the modal backdrop is addressed to the dialog too — so we watch the card itself
  done.addEventListener('pointerenter', () => (hovered = true))
  done.addEventListener('pointerleave', () => (hovered = false))
  const attachBtn = $<HTMLButtonElement>('fb-attach')
  attachBtn.addEventListener('click', () => fileInput.click())
  fileInput.addEventListener('change', () => {
    const list = fileInput.files
    if (list?.length) void addFiles(list).finally(() => (fileInput.value = ''))
  })
  $('fb-mask').addEventListener('click', () => {
    // One masker for the rules and every file: the same domain gets the same placeholder everywhere.
    const mask = createMasker()
    inputEl.value = mask(inputEl.value)
    for (const f of [...uploads, ...convFiles]) f.text = mask(f.text)
    filesChanged()
    inputEl.focus()
  })
  conv.addEventListener('change', filesChanged)
  form.addEventListener('input', refresh)
  form.addEventListener('change', refresh)
  form.addEventListener('submit', (e) => {
    e.preventDefault()
    void send()
  })

  return {
    update(hasIssues: boolean, hasInput: boolean) {
      cta.hidden = !hasInput
      cta.dataset.kind = hasIssues ? 'warn' : ''
      const span = cta.querySelector<HTMLElement>('span')!
      span.dataset.i18n = hasIssues ? 'fb.cta.issues' : 'fb.cta.text'
      span.textContent = t(span.dataset.i18n)
      if (dialog.open) refresh()
    },
  }
}

function unique(list: Sensitive[]): Sensitive[] {
  const seen = new Set<string>()
  return list.filter((s) => {
    const k = `${s.kind}:${s.value}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}
