// SPDX-License-Identifier: Apache-2.0
// The "wrong conversion" dialog. Sending happens only on the person's button press and only of what they see in the dialog;
// without sending nothing goes to the server.
// The parts live in fb/: attachments (files and tables), send (the check and the request), form (countdown, lists).

import coreVersionRaw from './wasm/core-version.txt?raw'
import { buildSubmission, createMasker, errorKey, resultWithheld, scan, type FeedbackContext, type Sensitive } from './feedback'
import { Attachments, addFiles, fileItem, totalBytes } from './fb/attachments'
import { ctaState, createCountdown, uniqueSensitive } from './fb/form'
import { checkSend, postReport, type SendField } from './fb/send'
import { lang, t } from './i18n/i18n'

const coreVersion = coreVersionRaw.trim()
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
  const attachBtn = $<HTMLButtonElement>('fb-attach')

  const att = new Attachments(() => conv.checked)
  let ctx: FeedbackContext | null = null
  let phpPass = '' // the PHP address for the report: from the converter, or its placeholder
  let openedAt = 0
  let sending = false
  let sent = false
  // After sending: the "Report sent" screen and closing after AUTO_CLOSE_S seconds; while the pointer is over the dialog, the countdown pauses.
  const countdown = createCountdown(
    AUTO_CLOSE_S,
    (n) => (doneTimer.textContent = t('fb.done.timer', { n })),
    () => dialog.close(),
  )

  const fullContext = (): FeedbackContext => ({ ...host.context(), coreVersion, lang: lang() })

  const formValues = () => ({
    input: inputEl.value,
    phpPass,
    comment: comment.value,
    expected: expected.value,
    siteUrl: site.value,
    allowSiteCheck: siteCheck.checked,
    email: email.value,
    consent: consent.checked,
    website: website.value,
    elapsedMs: performance.now() - openedAt,
    files: att.list(),
  })

  // — attachments —
  function drawFiles(): void {
    convWrap.hidden = att.conv.length === 0
    convLabel.textContent = t('fb.files.conv', { n: att.conv.length })
    fileList.replaceChildren(
      ...att.list().map((f) =>
        fileItem(f, () => {
          if (att.remove(f)) conv.checked = false
          filesStatus.textContent = ''
          filesChanged()
          attachBtn.focus()
        }),
      ),
    )
  }

  // The file list is redrawn only when files change: typing elsewhere must not fold an open preview.
  function filesChanged(): void {
    drawFiles()
    refresh()
  }

  // — form —
  function setStatus(text: string, kind: '' | 'ok' | 'warn' | 'error' = ''): void {
    status.textContent = text
    status.dataset.kind = kind
  }

  function refresh(): void {
    if (!ctx) return
    const values = formValues()
    // everything that is sent, except the site and the email: those the person gives on purpose
    const php = ctx.direction === 'apache2nginx' ? phpPass : ''
    const found: Sensitive[] = [values.input, php, values.comment, values.expected, ...values.files.map((f) => f.text)].flatMap((text) => scan(text))
    sensList.replaceChildren(
      ...uniqueSensitive(found).map((s) => {
        const li = document.createElement('li')
        const code = document.createElement('code')
        code.textContent = s.value
        li.append(t(`fb.sens.${s.kind}`), ': ', code)
        return li
      }),
    )
    sensBox.hidden = found.length === 0
    editedNote.hidden = !resultWithheld(ctx, values)
    siteCheck.disabled = site.value.trim() === ''
    preview.textContent = JSON.stringify(buildSubmission(ctx, values), null, 2)
  }

  function showForm(): void {
    countdown.stop()
    done.hidden = true
    form.hidden = false
  }

  function showDone(text: string): void {
    doneText.textContent = text
    form.hidden = true
    done.hidden = false
    done.focus()
    countdown.start()
  }

  function open(): void {
    showForm()
    ctx = fullContext()
    if (!sent || inputEl.dataset.source !== ctx.input) {
      inputEl.value = ctx.input
      inputEl.dataset.source = ctx.input
      phpPass = ctx.phpPass
      att.reset(ctx.maps)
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

  // — sending —
  const fields: Record<SendField, HTMLElement> = { input: inputEl, site, email, files: attachBtn, consent }

  async function send(): Promise<void> {
    if (!ctx || sending || sent) return
    for (const el of [site, email, comment, inputEl]) el.removeAttribute('aria-invalid')
    const bad = checkSend({
      input: inputEl.value,
      site: { value: site.value, valid: site.value.trim() === '' || site.checkValidity() },
      email: { value: email.value, valid: email.value.trim() === '' || email.checkValidity() },
      filesBytes: totalBytes(att.list()),
      consent: consent.checked,
    })
    if (bad) return fail(fields[bad.field], bad.key)

    sending = true
    sendBtn.disabled = true
    setStatus(t('fb.sending'))
    const res = await postReport(buildSubmission(ctx, formValues()))
    sending = false
    if ('id' in res) {
      sent = true
      const text = t(email.value.trim() ? 'fb.sent.email' : 'fb.sent', { id: res.id })
      setStatus(text, 'ok')
      showDone(text)
      return
    }
    sendBtn.disabled = false
    setStatus(t(errorKey(res.status, res.code)), 'error')
  }

  function fail(el: HTMLElement, key: string): void {
    el.setAttribute('aria-invalid', 'true')
    setStatus(t(key), 'error')
    el.focus()
  }

  // — events —
  openBtn.addEventListener('click', open)
  $('fb-close').addEventListener('click', () => dialog.close())
  $('fb-cancel').addEventListener('click', () => dialog.close())
  $('fb-done-close').addEventListener('click', () => dialog.close())
  dialog.addEventListener('close', showForm)
  // a click on the modal backdrop is addressed to the dialog too — so we watch the card itself
  done.addEventListener('pointerenter', () => countdown.pause(true))
  done.addEventListener('pointerleave', () => countdown.pause(false))
  attachBtn.addEventListener('click', () => fileInput.click())
  fileInput.addEventListener('change', () => {
    const list = fileInput.files
    if (list?.length)
      void addFiles(att, list)
        .then((note) => {
          filesStatus.textContent = note
          filesChanged()
        })
        .finally(() => (fileInput.value = ''))
  })
  $('fb-mask').addEventListener('click', () => {
    // One masker for the rules, the texts and every file: the same domain gets the same placeholder everywhere.
    const mask = createMasker()
    for (const el of [inputEl, comment, expected]) el.value = mask(el.value)
    phpPass = mask(phpPass)
    att.mask(mask)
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
      const s = ctaState(hasIssues, hasInput)
      cta.hidden = s.hidden
      cta.dataset.kind = s.kind
      const span = cta.querySelector<HTMLElement>('span')!
      span.dataset.i18n = s.key
      span.textContent = t(span.dataset.i18n)
      if (dialog.open) refresh()
    },
  }
}
