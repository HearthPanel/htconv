// SPDX-License-Identifier: Apache-2.0
// e2e: the built site (npm run build) under vite preview. Locally — the installed Chrome: PW_CHANNEL=chrome.
import { defineConfig, devices } from '@playwright/test'

const port = 5191

export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  use: {
    baseURL: `http://127.0.0.1:${port}/preview/`,
    channel: process.env.PW_CHANNEL || undefined,
  },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], channel: process.env.PW_CHANNEL || undefined } },
    { name: 'mobile', use: { ...devices['Pixel 7'], channel: process.env.PW_CHANNEL || undefined } },
  ],
  webServer: {
    command: `npx vite preview --port ${port} --strictPort --host 127.0.0.1`,
    url: `http://127.0.0.1:${port}/preview/`,
    reuseExistingServer: false,
  },
})
