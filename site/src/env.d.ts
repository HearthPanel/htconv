// SPDX-License-Identifier: Apache-2.0
/** true in the offline build (npm run offline): define in vite.config.ts. */
declare const __HTCONV_OFFLINE__: boolean
/** Go's wasm_exec.js: sets globalThis.Go, exports nothing. */
declare module '*/wasm_exec.js' {}
