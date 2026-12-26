// SPDX-License-Identifier: Apache-2.0
// Starting the core for the page: in a Web Worker (remote.ts, engine-worker.ts); if a worker cannot be started, the core
// is loaded in the page itself once the browser is idle or on the first input, so that compiling it does not
// compete with the page's own start. Kept apart from remote.ts: the worker does not need this code.

import { startEngine } from './engine'
import { connect, local, restarting, type AsyncEngine, type Port, type Running } from './remote'

/** The core in this thread, loaded when the browser is idle (or on the first input, whichever is first). */
export function startLocal(wasmUrl: string, idle = globalThis.requestIdleCallback): Promise<AsyncEngine> {
  return new Promise<void>((go) => {
    if (typeof idle === 'function') idle(() => go(), { timeout: 3000 })
    else setTimeout(go, 0)
    globalThis.addEventListener?.('input', () => go(), { once: true, capture: true })
  })
    .then(() => import('../wasm/wasm_exec.js'))
    .then(() => startEngine(fetch(wasmUrl)))
    .then(local)
}

/**
 * The core for the page: in a worker made by makeWorker, else (no Worker, or it failed to start) in the page. After a call
 * that crashed the core a new one is started the same way.
 */
export async function startRemote(wasmUrl: string, makeWorker: () => Port): Promise<AsyncEngine> {
  const launch = () => startOnce(wasmUrl, makeWorker)
  return restarting(await launch(), launch)
}

async function startOnce(wasmUrl: string, makeWorker: () => Port): Promise<Running> {
  const inPage = async (): Promise<Running> => ({ engine: await startLocal(wasmUrl), stop: () => {} })
  let port: Port
  try {
    port = makeWorker()
  } catch {
    return inPage()
  }
  try {
    return await connect(port, wasmUrl)
  } catch (err) {
    port.terminate?.()
    // the core itself failed to load (HTTP error, bad file): the page would fail the same way
    if (err instanceof Error && /^HTTP \d|converter did not start/.test(err.message)) throw err
    return inPage()
  }
}
