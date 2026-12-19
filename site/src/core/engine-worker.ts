// SPDX-License-Identifier: Apache-2.0
// Web Worker of the core: compiles and runs the .wasm off the page's main thread (see remote.ts).
import '../wasm/wasm_exec.js'
import { startEngine } from './engine'
import { serve, type Reply, type Request } from './remote'

const handle = serve(
  (r: Reply) => postMessage(r),
  (url) => startEngine(fetch(url)),
)
addEventListener('message', (e: MessageEvent<Request>) => handle(e.data))
