// SPDX-License-Identifier: Apache-2.0
// The core off the main thread: the page talks to a Web Worker (engine-worker.ts) that compiles and runs the .wasm.
// Compiling 6 MB of WebAssembly and starting the Go runtime take a few hundred milliseconds on a phone; in a worker
// they do not block taps, scrolling or typing. Calls go by postMessage and come back as Promises.
// Starting it, and the fallback to the page itself, are in start.ts.

import type { ConvertOptions, ConvertResult, Direction, Engine, MapKind, SiteFile } from './engine'

/** The core's functions, answered asynchronously. */
export interface AsyncEngine {
  convert(direction: Direction, text: string, options?: ConvertOptions): Promise<ConvertResult>
  convertFiles(files: SiteFile[], options?: ConvertOptions): Promise<ConvertResult>
  parseMap(kind: MapKind, file: string, text: string, lang?: string): Promise<{ entries: number; error: string }>
  translate(text: string, lang: string): Promise<{ text: string; complete: boolean }>
  translateOutput(output: string, lang: string): Promise<string>
}

/** A running core: its functions and a way to end it. stop() rejects the calls still waiting with StoppedError. */
export interface Running {
  engine: AsyncEngine
  stop(): void
}

/** The call was not answered because its core was stopped, not because of the call itself. */
export class StoppedError extends Error {}

export type Method = keyof Engine

/** Page → worker. */
export type Request = { type: 'start'; url: string } | { type: 'call'; id: number; method: Method; args: unknown[] }

/** Worker → page. */
export type Reply =
  | { type: 'ready' }
  | { type: 'failed'; error: string }
  | { type: 'result'; id: number; value: unknown }
  | { type: 'error'; id: number; error: string }

/** The part of a Worker the client needs: tests give a fake one. */
export interface Port {
  postMessage(msg: Request): void
  addEventListener(type: 'message', fn: (e: MessageEvent<Reply>) => void): void
  addEventListener(type: 'error', fn: (e: ErrorEvent) => void): void
  terminate?(): void
}

const METHODS: Method[] = ['convert', 'convertFiles', 'parseMap', 'translate', 'translateOutput']

/** Same calls on an engine in this thread. */
export function local(e: Engine): AsyncEngine {
  const out = {} as Record<Method, (...a: unknown[]) => Promise<unknown>>
  for (const m of METHODS) out[m] = async (...a) => (e[m] as (...x: unknown[]) => unknown)(...a)
  return out as unknown as AsyncEngine
}

/**
 * A core that is replaced after a failed call. A parser that ran out of stack leaves the Go runtime broken: it may refuse
 * every later call or answer wrongly, so the next call goes to a new core. Calls that only waited behind the failed one
 * are asked again.
 */
export function restarting(first: Running, launch: () => Promise<Running>): AsyncEngine {
  let current = Promise.resolve(first)
  const replace = (failed: Promise<Running>) => {
    if (failed !== current) return
    current = launch()
    current.catch(() => {}) // the next call reports it
  }
  const out = {} as Record<Method, (...a: unknown[]) => Promise<unknown>>
  for (const m of METHODS)
    out[m] = async (...args) => {
      for (;;) {
        const from = current
        let core: Running
        try {
          core = await from
        } catch (err) {
          replace(from)
          throw err
        }
        try {
          return await (core.engine[m] as (...a: unknown[]) => Promise<unknown>)(...args)
        } catch (err) {
          replace(from)
          core.stop()
          if (!(err instanceof StoppedError)) throw err
        }
      }
    }
  return out as unknown as AsyncEngine
}

/** Starts the core in the worker behind port: resolves when it is ready, rejects with the load error. */
export function connect(port: Port, wasmUrl: string): Promise<Running> {
  let next = 0
  const pending = new Map<number, { ok: (v: unknown) => void; fail: (e: Error) => void }>()
  return new Promise((resolve, reject) => {
    let started = false
    let stopped = false
    const fail = (err: Error) => {
      if (!started) reject(err)
      for (const p of pending.values()) p.fail(err)
      pending.clear()
    }
    port.addEventListener('message', (e: MessageEvent<Reply>) => {
      const m = e.data
      if (m.type === 'ready') {
        started = true
        const out = {} as Record<Method, (...a: unknown[]) => Promise<unknown>>
        for (const method of METHODS)
          out[method] = (...args) =>
            new Promise((ok, fail) => {
              if (stopped) return fail(new StoppedError('core is stopped'))
              const id = ++next
              pending.set(id, { ok, fail })
              port.postMessage({ type: 'call', id, method, args })
            })
        const stop = () => {
          stopped = true
          port.terminate?.()
          fail(new StoppedError('core is stopped'))
        }
        resolve({ engine: out as unknown as AsyncEngine, stop })
      } else if (m.type === 'failed') {
        fail(new Error(m.error))
      } else {
        const p = pending.get(m.id)
        if (!p) return
        pending.delete(m.id)
        if (m.type === 'result') p.ok(m.value)
        else p.fail(new Error(m.error))
      }
    })
    port.addEventListener('error', (e: ErrorEvent) => fail(new Error(e.message || 'worker failed')))
    port.postMessage({ type: 'start', url: wasmUrl })
  })
}

/** Handles the page's requests inside the worker: start loads the core (start), calls go to it. */
export function serve(post: (r: Reply) => void, start: (url: string) => Promise<Engine>): (req: Request) => void {
  let engine: Engine | null = null
  return (req) => {
    if (req.type === 'start') {
      start(req.url).then(
        (e) => {
          engine = e
          post({ type: 'ready' })
        },
        (err: unknown) => post({ type: 'failed', error: err instanceof Error ? err.message : String(err) }),
      )
      return
    }
    try {
      if (!engine) throw new Error('core is not started')
      const value = (engine[req.method] as (...a: unknown[]) => unknown)(...req.args)
      post({ type: 'result', id: req.id, value })
    } catch (err) {
      post({ type: 'error', id: req.id, error: err instanceof Error ? err.message : String(err) })
    }
  }
}
