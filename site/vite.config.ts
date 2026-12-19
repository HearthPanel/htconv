/// <reference types="vitest/config" />
import { resolve } from 'node:path'
import { defineConfig } from 'vite'
import { htmlPages } from './html-plugin.ts'

// The site is built for the base address: /preview/ — hidden development, at launch — /.
const base = process.env.HTCONV_BASE ?? '/preview/'
// Indexing by search engines only when launched at the root (HTCONV_INDEX=1); preview is always noindex.
const index = process.env.HTCONV_INDEX === '1'
// Offline archive (npm run offline): without the report form and without outside requests.
const offline = process.env.HTCONV_OFFLINE === '1'
// npm run dates: write the <lastmod> dates of changed pages into src/sitemap-dates.json (committed with the change).
const updateDates = process.env.HTCONV_DATES === 'update'

export default defineConfig({
  base,
  plugins: [htmlPages({ base, index, offline, updateDates })],
  define: { __HTCONV_OFFLINE__: JSON.stringify(offline) },
  // the core's worker (src/core/engine-worker.ts) is an ES module: remote.ts loads wasm_exec.js on demand
  worker: { format: 'es' },
  build: {
    target: 'es2022',
    assetsInlineLimit: 0,
    rollupOptions: {
      input: {
        index: resolve(import.meta.dirname, 'index.html'),
        how: resolve(import.meta.dirname, 'how-it-works.html'),
        supported: resolve(import.meta.dirname, 'supported.html'),
        privacy: resolve(import.meta.dirname, 'privacy.html'),
        cms: resolve(import.meta.dirname, 'cms.html'),
        news: resolve(import.meta.dirname, 'news.html'),
        changelog: resolve(import.meta.dirname, 'changelog.html'),
      },
    },
  },
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
})
