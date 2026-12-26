import { describe, expect, it, vi } from 'vitest'
import { MAX_FILES_BYTES } from '../feedback'
import { ENDPOINT, checkSend, postReport, type SendCheck } from './send'

describe('checkSend', () => {
  const ok: SendCheck = { input: 'x', site: { value: '', valid: true }, email: { value: '', valid: true }, filesBytes: 0, consent: true }

  it('passes a filled form; an empty site or email is not checked', () => {
    expect(checkSend(ok)).toBeNull()
    expect(checkSend({ ...ok, site: { value: ' ', valid: false }, email: { value: '', valid: false } })).toBeNull()
  })

  it('reports the first problem in field order', () => {
    expect(checkSend({ ...ok, input: '  ', consent: false })).toEqual({ field: 'input', key: 'fb.err.input.empty' })
    expect(checkSend({ ...ok, site: { value: 'x', valid: false }, consent: false })).toEqual({ field: 'site', key: 'fb.err.siteUrl' })
    expect(checkSend({ ...ok, email: { value: 'x', valid: false } })).toEqual({ field: 'email', key: 'fb.err.email' })
    expect(checkSend({ ...ok, filesBytes: MAX_FILES_BYTES + 1 })).toEqual({ field: 'files', key: 'fb.err.files.size' })
    expect(checkSend({ ...ok, consent: false })).toEqual({ field: 'consent', key: 'fb.err.consent' })
  })
})

describe('postReport', () => {
  const reply = (status: number, body: string) => vi.fn(async () => new Response(body, { status }))

  it('posts JSON with the marker header, without cookies', async () => {
    const f = reply(201, '{"id":"R1"}')
    expect(await postReport({ a: 1 }, f)).toEqual({ id: 'R1' })
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe(ENDPOINT)
    expect(init).toMatchObject({ method: 'POST', body: '{"a":1}', credentials: 'omit', cache: 'no-store' })
    expect(init.headers).toEqual({ 'Content-Type': 'application/json', 'X-HTConv': '1' })
  })

  it('an error answer gives the status and code; no answer gives status 0', async () => {
    expect(await postReport({}, reply(429, '{"error":"rate"}'))).toEqual({ status: 429, code: 'rate' })
    expect(await postReport({}, reply(201, '{}'))).toEqual({ status: 201, code: '' })
    expect(await postReport({}, reply(502, '<html>'))).toEqual({ status: 502, code: '' })
    expect(await postReport({}, vi.fn(async () => Promise.reject(new TypeError('offline'))))).toEqual({ status: 0, code: '' })
  })
})
