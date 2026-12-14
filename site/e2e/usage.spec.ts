// SPDX-License-Identifier: Apache-2.0
// Conversion counter: one short event per conversion the person started, without the rules text.
import { expect, test, type Page } from '@playwright/test'

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('htconv.lang', 'en'))
})

async function watch(page: Page) {
  const events: Record<string, unknown>[] = []
  const headers: Record<string, string>[] = []
  await page.route('**/api/e', async (route) => {
    events.push(route.request().postDataJSON())
    headers.push(route.request().headers())
    await route.fulfill({ status: 204 })
  })
  return { events, headers }
}

const settle = (page: Page) => page.waitForTimeout(2200)

test('the example on load is not counted; own text is, once', async ({ page }) => {
  const { events, headers } = await watch(page)
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await settle(page)
  expect(events).toEqual([])

  const text = 'Redirect 301 /old /new\nphp_flag engine off\n'
  await page.locator('#input').fill(text)
  await expect.poll(() => events.length, { timeout: 5000 }).toBe(1)
  expect(events[0]).toEqual({ d: 'apache2nginx', l: 'en', s: 'own', r: 'notes' })
  expect(Object.keys(events[0]).sort()).toEqual(['d', 'l', 'r', 's'])
  expect(headers[0]['x-htconv']).toBe('1')
  expect(headers[0]['cookie']).toBeUndefined()

  // the same text again is not counted
  await page.locator('#input').fill('x')
  await page.locator('#input').fill(text)
  await settle(page)
  expect(events).toHaveLength(1)
})

test('example from the list and parse error', async ({ page }) => {
  const { events } = await watch(page)
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#examples').selectOption('redirects')
  await expect.poll(() => events.length, { timeout: 5000 }).toBe(1)
  expect(events[0]).toMatchObject({ s: 'ex:redirects', d: 'apache2nginx' })

  await page.locator('#input').fill('<IfModule mod_rewrite.c>\nRewriteEngine On\n')
  await expect.poll(() => events.length, { timeout: 5000 }).toBe(2)
  expect(events[1]).toMatchObject({ s: 'own', r: 'error' })
})

test('"Open in the converter" from a CMS page is counted as that CMS', async ({ page }) => {
  const { events } = await watch(page)
  await page.goto('./ru/?cms=wordpress')
  await expect(page.locator('#input')).toHaveValue(/BEGIN WordPress/)
  await expect.poll(() => events.length, { timeout: 5000 }).toBe(1)
  expect(events[0]).toMatchObject({ d: 'apache2nginx', l: 'ru', s: 'cms:wordpress' })
})
