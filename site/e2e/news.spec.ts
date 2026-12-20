// SPDX-License-Identifier: Apache-2.0
// News (preview build: drafts are shown and marked; htconv-0-3 is published).
import { readdirSync } from 'node:fs'
import { expect, test } from '@playwright/test'

const slugs = [...new Set(readdirSync(new URL('../news/', import.meta.url)).filter((f) => f.endsWith('.md')).map((f) => f.replace(/\.[a-z]{2}\.md$/, '')))]
const first = 'htconv-0-3'

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('htconv.lang', 'en'))
})

test('footer link → news list → entry, and back', async ({ page }) => {
  await page.goto('./how-it-works.html')
  await page.locator('.site-footer a', { hasText: 'News' }).click()
  await expect(page).toHaveURL(/\/preview\/news\/$/)
  await expect(page).toHaveTitle(/^News — htconv/)
  await expect(page.locator('h1')).toHaveText('News')
  const items = page.locator('.news-list li')
  await expect(items).toHaveCount(slugs.length)
  const card = items.filter({ has: page.locator(`a[href="${first}.html"]`) })
  await expect(card.locator('time')).toHaveAttribute('datetime', '2026-12-19')
  await expect(card.locator('.news-draft')).toHaveCount(0)
  // the header of a page in news/ still leads to the site's pages
  await expect(page.locator('.site-nav a[data-page="how"]')).toHaveAttribute('href', '../how-it-works.html')
  await card.locator('a').click()
  await expect(page).toHaveURL(new RegExp(`/preview/news/${first}\\.html$`))
  await expect(page.locator('h1')).toHaveText("htconv 0.3: what's new since the first release")
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', `https://htconv.dev/preview/news/${first}.html`)
  await expect(page.locator('meta[property="og:type"]')).toHaveAttribute('content', 'article')
  await expect(page.locator('article p strong').first()).toBeVisible()
  await page.screenshot({ path: `test-results/news-entry-${test.info().project.name}.png`, fullPage: true })
  await page.locator('.crumbs a', { hasText: 'htconv' }).click()
  await expect(page).toHaveURL(/\/preview\/$/)
})

test('"News" in the header of every page and language, current on the news pages', async ({ page }) => {
  for (const [dir, name] of [['', 'News'], ['ru/', 'Новости']]) {
    for (const p of ['', 'how-it-works.html', 'supported.html', 'cms.html', 'privacy.html']) {
      await page.goto(`./${dir}${p}`)
      const item = page.locator('.site-nav a[data-page="news"]')
      await expect(item).toHaveText(name)
      await expect(item).toHaveAttribute('href', 'news/')
      await expect(item).not.toHaveAttribute('aria-current', 'page')
    }
    // on a narrow screen the header's links are behind the menu button
    if (await page.locator('#menu-btn').isVisible()) await page.locator('#menu-btn').click()
    await page.locator('.site-nav a[data-page="news"]').click()
    await expect(page).toHaveURL(new RegExp(`/preview/${dir}news/$`))
    await expect(page.locator('.site-nav a[data-page="news"]')).toHaveAttribute('aria-current', 'page')
    await expect(page.locator('.site-nav [aria-current]')).toHaveCount(1)
    await page.goto(`./${dir}news/${first}.html`)
    await expect(page.locator('.site-nav a[data-page="news"]')).toHaveAttribute('aria-current', 'page')
    await expect(page.locator('.site-nav a[data-page="news"]')).toHaveAttribute('href', '../news/')
  }
})

test('"News" in the menu at 380px', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 800 })
  await page.goto('./ru/how-it-works.html')
  const item = page.locator('.site-nav a[data-page="news"]')
  await expect(item).toBeHidden()
  await page.locator('#menu-btn').click()
  await expect(item).toBeVisible()
  const box = await item.boundingBox()
  expect(box && box.x >= 0 && box.x + box.width <= 380).toBe(true)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(380)
  await page.screenshot({ path: `test-results/news-menu-380-${test.info().project.name}.png` })
  await item.click()
  await expect(page).toHaveURL(/\/preview\/ru\/news\/$/)
})

test('Russian entry, language switch and links inside the text', async ({ page }) => {
  await page.goto(`./ru/news/${first}.html`)
  await expect(page.locator('html')).toHaveAttribute('lang', 'ru')
  await expect(page.locator('h1')).toHaveText('htconv 0.3: что нового с первой версии')
  await expect(page.locator('.news-meta time')).toHaveAttribute('datetime', '2026-12-19')
  await expect(page.locator('.news-draft')).toHaveCount(0)
  // "/" in the text is the converter of the same language; outside links open safely
  await expect(page.locator('article a', { hasText: 'Ko-fi' })).toHaveAttribute('rel', 'noopener')
  await expect(page.locator('article a', { hasText: 'Открыть конвертер' })).toHaveAttribute('href', '../')
  await page.locator('article a', { hasText: 'Открыть конвертер' }).click()
  await expect(page).toHaveURL(/\/preview\/ru\/$/)
  await page.goto(`./ru/news/${first}.html`)
  await page.locator('#lang').selectOption('en')
  await expect(page).toHaveURL(new RegExp(`/preview/news/${first}\\.html$`))
})

test('newer entries first: list and feed of every language (0.3.1 above 0.3 of the same day)', async ({ page, request }) => {
  for (const dir of ['', 'ru/']) {
    await page.goto(`./${dir}news/`)
    const order = await page.locator('.news-list li a').evaluateAll((as) => as.map((a) => a.getAttribute('href')))
    expect(order.indexOf('htconv-0-3-1.html')).toBeGreaterThanOrEqual(0)
    expect(order.indexOf('htconv-0-3-1.html')).toBeLessThan(order.indexOf('htconv-0-3.html'))
    const feed = await (await request.get(`./${dir}news/feed.xml`)).text()
    expect(feed.indexOf('/htconv-0-3-1.html')).toBeLessThan(feed.indexOf('/htconv-0-3.html'))
    const stamps = [...feed.matchAll(/<published>([^<]+)<\/published>/g)].map((m) => m[1])
    expect(new Set(stamps).size).toBe(stamps.length)
  }
})

test('Atom feed of every language, linked from the pages', async ({ page, request }) => {
  for (const dir of ['', 'ru/']) {
    await page.goto(`./${dir}news/`)
    const href = await page.locator('link[type="application/atom+xml"]').getAttribute('href')
    expect(href).toBe(`https://htconv.dev/preview/${dir}news/feed.xml`)
    const feed = await (await request.get(`./${dir}news/feed.xml`)).text()
    expect(feed).toContain('<feed xmlns="http://www.w3.org/2005/Atom"')
    for (const s of slugs) expect(feed).toContain(`<id>https://htconv.dev/preview/${dir}news/${s}.html</id>`)
    await page.locator('.news-feed a[type="application/atom+xml"]').click()
    await expect(page).toHaveURL(new RegExp(`/preview/${dir}news/feed\\.xml$`))
  }
})

test('news pages are in the sitemap with hreflang', async ({ request }) => {
  const map = await (await request.get('./sitemap.xml')).text()
  for (const u of ['news/', 'ru/news/', `news/${first}.html`, `ru/news/${first}.html`]) expect(map).toContain(`<loc>https://htconv.dev/preview/${u}</loc>`)
})
