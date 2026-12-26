// SPDX-License-Identifier: Apache-2.0
// First paint: no style sheet request, the header does not shift on start, the converter's start forces no layout,
// scripts are not requests the first paint waits for.
import { expect, test } from '@playwright/test'

const pages = ['', 'how-it-works.html', 'ru/', 'ru/privacy.html', 'news/', 'cms/wordpress.html', 'changelog.html']

for (const path of pages) {
  test(`styles are inside the page, no shift on start: /${path}`, async ({ page }) => {
    const css: string[] = []
    page.on('request', (r) => {
      if (r.resourceType() === 'stylesheet') css.push(r.url())
    })
    await page.addInitScript(() => {
      const w = window as unknown as { shift: number }
      w.shift = 0
      new PerformanceObserver((l) => {
        for (const e of l.getEntries() as unknown as { value: number; hadRecentInput: boolean }[]) if (!e.hadRecentInput) w.shift += e.value
      }).observe({ type: 'layout-shift', buffered: true })
    })
    await page.goto(path)
    await expect(page.locator('style').first()).toBeAttached()
    await expect(page.locator('link[rel="stylesheet"]')).toHaveCount(0)
    await expect(page.locator('#lang option')).toHaveCount(2)
    await page.waitForTimeout(500)
    expect(css).toEqual([])
    expect(await page.evaluate(() => (window as unknown as { shift: number }).shift)).toBeLessThan(0.001)
  })
}

test('the language list is there without JS', async ({ browser }) => {
  const ctx = await browser.newContext({ javaScriptEnabled: false })
  const page = await ctx.newPage()
  await page.goto(new URL('ru/', test.info().project.use.baseURL!).href)
  await expect(page.locator('#lang option')).toHaveText(['English', 'Русский'])
  await expect(page.locator('#lang')).toHaveValue('ru')
  // styles applied: the header is a flex row, not the browser's defaults
  expect(await page.locator('.site-header').evaluate((e) => getComputedStyle(e).display)).toBe('flex')
  await ctx.close()
})

for (const path of ['', 'ru/', 'news/', 'ru/cms/wordpress.html']) {
  test(`scripts at low priority: /${path}`, async ({ request }) => {
    const html = await (await request.get(path)).text()
    const modules = html.match(/<script type="module"[^>]*>|<link rel="modulepreload"[^>]*>/g) ?? []
    expect(modules.length).toBeGreaterThan(0)
    for (const m of modules) expect(m).toContain('fetchpriority="low"')
  })
}
