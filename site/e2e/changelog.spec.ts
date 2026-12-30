// SPDX-License-Identifier: Apache-2.0
// The changelog page: built from CHANGELOG.md / CHANGELOG.ru.md, linked from the footer and the news.
import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'

const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version as string

const langs = [
  { lang: 'en', dir: '', name: 'Changelog', fixed: 'Fixed', feed: 'Atom feed' },
  { lang: 'ru', dir: 'ru/', name: 'Журнал изменений', fixed: 'Исправлено', feed: 'Лента Atom' },
]

for (const l of langs) {
  test.describe(l.lang, () => {
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((lang) => localStorage.setItem('htconv.lang', lang), l.lang)
    })

    test('footer link → changelog with the current version', async ({ page }) => {
      await page.goto(`./${l.dir}how-it-works.html`)
      await page.locator('.site-footer a', { hasText: l.name }).click()
      await expect(page).toHaveURL(new RegExp(`/preview/${l.dir}changelog\\.html$`))
      await expect(page.locator('h1')).toHaveText(l.name)
      await expect(page).toHaveTitle(new RegExp(`^${l.name}: .* \\| htconv$`))
      const release = page.locator(`section.release[id="v${version}"]`)
      await expect(release).toBeVisible()
      await expect(release.locator('h2 a')).toHaveText(version)
      await expect(release.locator('h2 a')).toHaveAttribute('href', new RegExp(`/compare/v[0-9.]+\\.\\.\\.v${version.replace(/\./g, '\\.')}$`))
      await expect(release.locator('h3').first()).toBeVisible()
      await expect(page.locator('h3', { hasText: l.fixed }).first()).toBeVisible()
      await expect(page.locator('section.release', { hasText: 'Unreleased' })).toHaveCount(0)
      await expect(page.locator('.site-footer a', { hasText: l.name })).toHaveAttribute('href', 'changelog.html')
    })

    test('the feed of releases is linked from the page', async ({ page, request }) => {
      await page.goto(`./${l.dir}changelog.html`)
      await expect(page.locator('link[type="application/atom+xml"]')).toHaveAttribute('href', `https://htconv.dev/preview/${l.dir}changelog.xml`)
      await expect(page.locator('main a[type="application/atom+xml"]')).toHaveAttribute('href', 'changelog.xml')
      const feed = await (await request.get(`./${l.dir}changelog.xml`)).text()
      expect(feed).toContain(`<id>https://htconv.dev/preview/${l.dir}changelog.html#v0.4.0</id>`)
      const parsed = await page.evaluate((x) => new DOMParser().parseFromString(x, 'application/xml').querySelector('parsererror')?.textContent ?? '', feed)
      expect(parsed).toBe('')
    })

    test('the news lead to the changelog', async ({ page }) => {
      await page.goto(`./${l.dir}news/`)
      const link = page.locator('.news-feed a', { hasText: l.name })
      await expect(link).toHaveAttribute('href', '../changelog.html')
      await expect(page.locator('.news-feed a', { hasText: l.feed })).toBeVisible()
      await link.click()
      await expect(page).toHaveURL(new RegExp(`/preview/${l.dir}changelog\\.html$`))
    })

    test('380px: no sideways scroll', async ({ page }) => {
      await page.setViewportSize({ width: 380, height: 800 })
      await page.goto(`./${l.dir}changelog.html`)
      await expect(page.locator(`section.release[id="v${version}"]`)).toBeVisible()
      const [scroll, client] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
      expect(scroll).toBeLessThanOrEqual(client)
      await page.screenshot({ path: `test-results/changelog-${l.lang}-380-${test.info().project.name}.png`, fullPage: true })
    })
  })
}
