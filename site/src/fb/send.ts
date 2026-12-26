// SPDX-License-Identifier: Apache-2.0
// Sending a report: the form check before sending and the request to the receiver.

import { MAX_FILES_BYTES } from '../feedback'

// The receiver is the site's background process, route /api/ (shared by the root and /preview/).
export const ENDPOINT = '/api/report'

/** Form values the check needs; valid — the browser's check of the field (type=url, type=email). */
export interface SendCheck {
  input: string
  site: { value: string; valid: boolean }
  email: { value: string; valid: boolean }
  filesBytes: number
  consent: boolean
}

export type SendField = 'input' | 'site' | 'email' | 'files' | 'consent'

/** The first problem that stops sending: the field to highlight and the message key; null — can send. */
export function checkSend(v: SendCheck): { field: SendField; key: string } | null {
  if (v.input.trim() === '') return { field: 'input', key: 'fb.err.input.empty' }
  if (v.site.value.trim() !== '' && !v.site.valid) return { field: 'site', key: 'fb.err.siteUrl' }
  if (v.email.value.trim() !== '' && !v.email.valid) return { field: 'email', key: 'fb.err.email' }
  if (v.filesBytes > MAX_FILES_BYTES) return { field: 'files', key: 'fb.err.files.size' }
  if (!v.consent) return { field: 'consent', key: 'fb.err.consent' }
  return null
}

/** The receiver's answer: the report id, or the HTTP status (0 — no answer) and the error code for errorKey. */
export type SendResult = { id: string } | { status: number; code: string }

export async function postReport(body: unknown, doFetch: typeof fetch = (...a) => fetch(...a)): Promise<SendResult> {
  try {
    const res = await doFetch(ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-HTConv': '1' },
      body: JSON.stringify(body),
      credentials: 'omit',
      cache: 'no-store',
    })
    const answer = (await res.json().catch(() => ({}))) as { id?: string; error?: string }
    if (res.status === 201 && answer.id) return { id: answer.id }
    return { status: res.status, code: answer.error ?? '' }
  } catch {
    return { status: 0, code: '' }
  }
}
