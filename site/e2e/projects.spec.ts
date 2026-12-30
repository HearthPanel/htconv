// SPDX-License-Identifier: Apache-2.0
// The "Our projects" block above the footer text and the support links under it: every page, both languages, both themes, phones included.
// The projects are the ones of support.json; with an empty list there is no block and no link to them anywhere.
import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'

type Project = { id: string; name: string; url: Record<string, string>; source?: string }

const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'))
const projects: Project[] = read('../support.json').projects
const migrate = projects.find((p) => p.id === 'migrate')

const langs = ['en', 'ru'].map((lang) => ({
  lang,
  base: lang === 'en' ? '' : `${lang}/`,
  title: read(`../src/i18n/locales/${lang}.json`)['projects.title'] as string,
}))

for (const l of langs) {
  for (const scheme of ['light', 'dark'] as const) {
    test(`our projects: /${l.base} ${scheme}`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme })
      for (const path of ['', 'how-it-works.html', 'wordpress-htaccess-to-nginx.html', 'changelog.html', 'news/', 'news/htconv-0-4.html']) {
        await page.goto(l.base + path)
        const block = page.getByRole('region', { name: l.title })
        await expect(block, path).toHaveCount(projects.length > 0 ? 1 : 0)
        for (const p of projects) {
          await expect(block.getByRole('link', { name: p.name, exact: true })).toHaveAttribute('href', p.url[l.lang] ?? p.url.en)
          if (p.source) await expect(block.getByRole('link', { name: `${p.name}: GitHub` })).toHaveAttribute('href', p.source)
        }
        const support = page.locator('.support-footer')
        await expect(support, path).toBeVisible()
        await expect(support.getByRole('link', { name: 'Ko-fi' })).toBeVisible()
        await expect(support.getByRole('link', { name: 'PayPal' })).toBeVisible()
        const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
        expect(wide, `horizontal scroll on ${path}`).toBeLessThanOrEqual(0)
      }
    })
  }

  test(`the text links to the site mover only together with the block: /${l.base}how-it-works.html`, async ({ page }) => {
    await page.goto(`${l.base}how-it-works.html`)
    const link = page.locator('main').getByRole('link', { name: 'hp-migrate' })
    await expect(link).toHaveCount(migrate ? 1 : 0)
    if (migrate) await expect(link).toHaveAttribute('href', migrate.url[l.lang] ?? migrate.url.en)
  })
}
