// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { startEngine, type Engine } from './engine'
import { EXAMPLES } from './examples'
import { connect, serve, type Port, type Reply, type Request } from './remote'
import { startLocal, startRemote } from './start'

const wasm = fileURLToPath(new URL('../wasm/htconv.wasm', import.meta.url))
const execJs = fileURLToPath(new URL('../wasm/wasm_exec.js', import.meta.url))

let engine: Engine

beforeAll(async () => {
  if (!existsSync(wasm)) throw new Error('src/wasm/htconv.wasm is missing: run npm run wasm')
  await import(/* @vite-ignore */ execJs)
  engine = await startEngine(readFileSync(wasm))
})

afterEach(() => vi.unstubAllGlobals())

/** A worker in memory: messages go both ways asynchronously, as with postMessage. */
function fakeWorker(start: (url: string) => Promise<Engine>) {
  const onMessage: ((e: MessageEvent<Reply>) => void)[] = []
  const sent: Request[] = []
  const handle = serve((r) => setTimeout(() => onMessage.forEach((fn) => fn({ data: r } as MessageEvent<Reply>))), start)
  const port: Port = {
    postMessage(msg: Request) {
      sent.push(msg)
      setTimeout(() => handle(structuredClone(msg)))
    },
    addEventListener(type: string, fn: never) {
      if (type === 'message') onMessage.push(fn)
    },
    terminate: vi.fn(),
  }
  return { port, sent }
}

describe('core in a worker', () => {
  it('starts with the .wasm address and converts the same as the core in the page', async () => {
    const { port, sent } = fakeWorker(async () => engine)
    const remote = await connect(port, '/assets/htconv.wasm')
    expect(sent[0]).toEqual({ type: 'start', url: '/assets/htconv.wasm' })
    const text = EXAMPLES[0].text
    expect(await remote.convert('apache2nginx', text, { lang: 'en' })).toEqual(engine.convert('apache2nginx', text, { lang: 'en' }))
    expect(await remote.parseMap('txt', 'm.txt', 'a b\nc d\n')).toEqual({ entries: 2, error: '' })
    expect(await remote.translate('строка 1: x', 'en')).toEqual(engine.translate('строка 1: x', 'en'))
  })

  it('answers each call by its number, even when the answers come in another order', async () => {
    const { port } = fakeWorker(async () => engine)
    const remote = await connect(port, 'x')
    const [a, b] = await Promise.all([remote.convert('apache2nginx', 'Redirect 301 /a /b'), remote.convert('apache2nginx', 'Redirect 301 /c /d')])
    expect(a.output).toContain('/b')
    expect(b.output).toContain('/d')
  })

  it('a core that failed to load rejects the start with its error', async () => {
    const { port } = fakeWorker(() => Promise.reject(new Error('HTTP 404')))
    await expect(connect(port, 'x')).rejects.toThrow('HTTP 404')
  })

  it('an error inside a call rejects only that call', async () => {
    const bad = { ...engine, convert: () => { throw new Error('boom') } } as Engine
    const { port } = fakeWorker(async () => bad)
    const remote = await connect(port, 'x')
    await expect(remote.convert('apache2nginx', 'x')).rejects.toThrow('boom')
    expect((await remote.parseMap('txt', 'm', 'a b')).entries).toBe(1)
  })
})

describe('without a worker', () => {
  const wasmResponse = () => new Response(readFileSync(wasm), { headers: { 'content-type': 'application/wasm' } })

  it('the core is loaded in the page when the browser is idle', async () => {
    const fetchMock = vi.fn(async () => wasmResponse())
    vi.stubGlobal('fetch', fetchMock)
    let idle: (() => void) | undefined
    const started = startLocal('/assets/htconv.wasm', ((fn: () => void) => (idle = fn)) as never)
    await new Promise((r) => setTimeout(r, 10))
    expect(fetchMock).not.toHaveBeenCalled()
    idle!()
    const e = await started
    expect(fetchMock).toHaveBeenCalledWith('/assets/htconv.wasm')
    expect((await e.convert('apache2nginx', EXAMPLES[0].text)).output).toBe(engine.convert('apache2nginx', EXAMPLES[0].text).output)
  })

  it('a worker that cannot be made gives the core in the page', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => wasmResponse()))
    const e = await startRemote('/assets/htconv.wasm', () => {
      throw new Error('no Worker')
    })
    expect((await e.parseMap('txt', 'm', 'a b')).entries).toBe(1)
  })

  it('a worker that fails to start falls back to the page, a core that fails to load does not', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => wasmResponse()))
    const broken = fakeWorker(() => Promise.reject(new Error('SyntaxError: import')))
    const e = await startRemote('x', () => broken.port)
    expect(broken.port.terminate).toHaveBeenCalled()
    expect((await e.parseMap('txt', 'm', 'a b')).entries).toBe(1)
    const missing = fakeWorker(() => Promise.reject(new Error('HTTP 404')))
    await expect(startRemote('x', () => missing.port)).rejects.toThrow('HTTP 404')
  })
})
