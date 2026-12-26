// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'

const HTACCESS = `RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
php_value upload_max_filesize 64M
`

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('htconv.lang', 'en'))
})

test('paste .htaccess → nginx with a note on the line that is not converted', async ({ page }) => {
  const requests: string[] = []
  page.on('request', (r) => requests.push(r.method() + ' ' + r.url()))
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill(HTACCESS)
  const out = page.locator('#output')
  await expect(out).toHaveValue(/return 301 "https:\/\/\$\{http_host\}\$\{hp_ru\}";/)
  await expect(out).toHaveValue(/# \.htaccess:3/)
  // two notes: %2F in the redirected path (line 3) and php_value (line 4)
  await expect(page.locator('#status')).toHaveText(/2 notes/)
  await expect(page.locator('#notes li')).toHaveCount(2)
  await expect(page.locator('#notes li').first()).toContainText('%2F')
  const note = page.locator('#notes li').filter({ hasText: 'php_value' })
  await expect(note).toContainText('Line 4')
  await expect(note).toContainText('php_value')
  await expect(page.locator('#input-editor .gutter .flag')).toHaveText(['3', '4'])
  // go to line
  await note.getByRole('button').click()
  const sel = await page.locator('#input').evaluate((el: HTMLTextAreaElement) => el.value.slice(el.selectionStart, el.selectionEnd))
  expect(sel).toBe('php_value upload_max_filesize 64M')
  // the rules text does not go to the network: only GET of static files (the counter's POST /api/e carries no text,
  // see usage.spec.ts)
  expect(requests.filter((r) => !r.startsWith('GET ') && !r.endsWith('/api/e'))).toEqual([])
  await page.screenshot({ path: `test-results/converter-${test.info().project.name}.png`, fullPage: true })
})

test('fastcgi_pass field: PATH_INFO location, invalid value ignored', async ({ page }) => {
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill('RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ index.php/$1 [L]\n')
  const out = page.locator('#output')
  await expect(page.locator('#notes')).toContainText('PATH_INFO')
  const php = page.getByLabel('fastcgi_pass of your PHP')
  await php.fill('unix:/run/php/php8.4-fpm.sock')
  // the field does not widen the page on a phone
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await expect(out).toHaveValue(/fastcgi_pass unix:\/run\/php\/php8\.4-fpm\.sock;/)
  await expect(out).toHaveValue(/# \/index\.php\/path: Apache runs the script with PATH_INFO/)
  await expect(page.locator('#notes')).not.toContainText('PATH_INFO')
  await expect(page.locator('#php-err')).toBeHidden()
  await php.fill('php; evil')
  await expect(page.locator('#php-err')).toBeVisible()
  await expect(php).toHaveAttribute('aria-invalid', 'true')
  await expect(out).not.toHaveValue(/fastcgi_pass|evil/)
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await expect(php).toBeHidden()
})

test('nginx → .htaccess and swap back', async ({ page }) => {
  await page.goto('./')
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await page.locator('#input').fill('location / {\n    try_files $uri $uri/ /index.php?$args;\n}\n')
  await expect(page.locator('#output')).toHaveValue(/RewriteRule/)
  await expect(page.locator('#status')).toHaveText(/Nothing needs your attention|note/)
  await page.locator('#swap').click()
  await expect(page.locator('input[value="apache2nginx"]')).toBeChecked()
  await expect(page.locator('#input')).toHaveValue(/RewriteRule/)
  await expect(page.locator('#output')).toHaveValue(/\S/)
})

test('direction switch swaps the fields, or clears input after a parse error', async ({ page }) => {
  await page.goto('./')
  await expect(page.locator('#output')).toHaveValue(/\S/)
  const out = await page.locator('#output').inputValue()
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await expect(page.locator('#input')).toHaveValue(out)
  await expect(page.locator('#output')).toHaveValue(/\S/)
  // there and back without edits — the original input, not a translation of a translation
  const original = await page.locator('#input').inputValue()
  await page.getByRole('radio', { name: '.htaccess → nginx' }).check()
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await expect(page.locator('#input')).toHaveValue(original)
  await page.locator('#swap').click()
  await page.locator('#swap').click()
  await expect(page.locator('#input')).toHaveValue(original)
  await page.locator('#input').fill('location / {\n')
  await expect(page.locator('#status')).toHaveText(/Couldn't read the input/)
  await page.getByRole('radio', { name: '.htaccess → nginx' }).check()
  await expect(page.locator('#input')).toHaveValue('')
  // back again — the input with the error is in place and can be fixed
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await expect(page.locator('#input')).toHaveValue('location / {\n')
})

test('examples, parse error and Russian UI', async ({ page }) => {
  await page.goto('./')
  await page.locator('#examples').selectOption('redirects')
  await expect(page.locator('#output')).toHaveValue(/permanent;|return 301/)
  await page.locator('#input').fill('<IfModule mod_rewrite.c>\nRewriteEngine On\n')
  await expect(page.locator('#status')).toHaveText(/Couldn't read the input/)
  // the language is a separate address /ru/: the page is already in Russian in the HTML (for search engines), the choice is remembered
  await page.locator('#lang').selectOption('ru')
  await expect(page).toHaveURL(/\/preview\/ru\/$/)
  await expect(page.locator('html')).toHaveAttribute('lang', 'ru')
  await expect(page.locator('#status')).toHaveText(/Готово/)
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', 'https://htconv.dev/preview/ru/')
  await page.goto('./')
  await expect(page.locator('html')).toHaveAttribute('lang', 'en')
  await expect(page.locator('#lang-hint')).toBeHidden()
})

test('the first example and its translation come with the page, before the core is loaded', async ({ page }) => {
  // the .wasm is held back until the fields are checked: what is on screen is the built page itself
  let release = () => {}
  const held = new Promise<void>((r) => (release = r))
  await page.route('**/*.wasm', async (route) => {
    await held
    await route.continue()
  })
  await page.goto('./')
  const out = page.locator('#output')
  await expect(page.locator('#status')).toHaveText(/Loading/)
  await expect(page.locator('#input')).toHaveValue(/^# BEGIN WordPress\n/)
  await expect(out).toHaveValue(/^# \.ht\* files are denied/)
  const built = await out.inputValue()
  release()
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  // the core gives the same translation: the field does not change
  expect(await out.inputValue()).toBe(built)
  // the Russian page brings the Russian translation
  await page.goto('ru/')
  await expect(out).toHaveValue(/^# \.ht\* закрыты/)
})

test('the core runs in a Web Worker: the .wasm is loaded and compiled off the page', async ({ page }) => {
  const worker = page.waitForEvent('worker')
  await page.goto('./')
  expect((await worker).url()).toMatch(/engine-worker/)
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill('Redirect 301 /old /new')
  await expect(page.locator('#output')).toHaveValue(/rewrite "\^\/old/)
  // the page's own scripts do not carry the Go runtime: wasm_exec.js is in the worker's bundle
  expect(await page.evaluate(() => typeof (globalThis as { Go?: unknown }).Go)).toBe('undefined')
})

test('without Web Workers the core is loaded in the page and converts as usual', async ({ page }) => {
  await page.addInitScript(() => {
    // a browser that cannot make the worker
    ;(globalThis as { Worker?: unknown }).Worker = function () {
      throw new Error('no workers here')
    }
  })
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill('Redirect 301 /old /new')
  await expect(page.locator('#output')).toHaveValue(/rewrite "\^\/old/)
  expect(await page.evaluate(() => typeof (globalThis as { Go?: unknown }).Go)).toBe('function')
})

test('a late answer of the core does not overwrite a newer one', async ({ page }) => {
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  const input = page.locator('#input')
  // two quick changes: only the last text's translation stays
  await input.fill('Redirect 301 /first /a')
  await input.fill('Redirect 301 /second /b')
  await expect(page.locator('#output')).toHaveValue(/rewrite "\^\/second/)
  await page.waitForTimeout(400)
  await expect(page.locator('#output')).not.toHaveValue(/\/first/)
})

test('a text that crashes the core leaves no earlier result behind, and the next text converts', async ({ page }) => {
  // the parsers have limits now, so the crash is played: the worker answers this text the way it answers a failed call
  await page.addInitScript(() => {
    const W = window.Worker
    window.Worker = class extends W {
      postMessage(msg: { type: string; id?: number }) {
        if (msg.type === 'call' && JSON.stringify(msg).includes('crash-the-core')) {
          const data = { type: 'error', id: msg.id, error: 'Maximum call stack size exceeded' }
          setTimeout(() => this.dispatchEvent(new MessageEvent('message', { data })))
        } else super.postMessage(msg)
      }
    } as typeof Worker
  })
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  const input = page.locator('#input')
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await input.fill('location = /old { return 301 /new; }')
  await expect(page.locator('#output')).toHaveValue(/\/new/)
  await expect(page.locator('#copy')).toBeEnabled()
  await input.fill('location = /crash-the-core { return 301 /x; }')
  await expect(page.locator('#status')).toHaveText(/The converter failed on this text/, { timeout: 30_000 })
  await expect(page.locator('#output')).toHaveValue('')
  await expect(page.locator('#copy')).toBeDisabled()
  await expect(page.locator('#download')).toBeDisabled()
  await input.fill('location = /a { return 301 /b; }')
  await expect(page.locator('#output')).toHaveValue(/\/b/, { timeout: 15_000 })
  // a direction switch still works
  await page.getByRole('radio', { name: '.htaccess → nginx' }).check()
  await expect(input).toHaveValue(/\/b/)
})

test('blocks nested too deep are an ordinary error, not a crash', async ({ page }) => {
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  // set directly: typing 800 KB takes minutes
  await page.locator('#input').evaluate((el: HTMLTextAreaElement) => {
    el.value = 'a{'.repeat(400_000)
    el.dispatchEvent(new Event('input', { bubbles: true }))
  })
  await expect(page.locator('body')).toContainText(/more than 64 nested blocks/, { timeout: 15_000 })
  await expect(page.locator('body')).not.toContainText(/The converter failed on this text/)
  await expect(page.locator('#output')).toHaveValue('')
})

test('a direction switch while the core is busy carries the fresh answer and keeps text typed after the click', async ({ page }) => {
  // every answer of the core comes 600 ms late
  await page.addInitScript(() => {
    const W = window.Worker
    window.Worker = class extends W {
      addEventListener(type: string, fn: EventListenerOrEventListenerObject, o?: boolean | AddEventListenerOptions) {
        const f = typeof fn === 'function' ? fn : fn.handleEvent.bind(fn)
        const late = (e: Event) => {
          if ((e as MessageEvent).data?.type === 'result') setTimeout(() => f.call(this, e), 600)
          else f.call(this, e)
        }
        super.addEventListener(type, type === 'message' ? late : f, o)
      }
    } as typeof Worker
  })
  await page.goto('./')
  const input = page.locator('#input')
  // the core is up: this answer comes from it, not from the page HTML
  await input.fill('Redirect 301 /warm /new')
  await expect(page.locator('#output')).toHaveValue(/rewrite "\^\/warm/, { timeout: 15000 })
  await input.fill('Redirect 301 /fresh /new')
  await page.waitForTimeout(300)
  await page.locator('#swap').click()
  await expect(page.locator('input[value="nginx2apache"]')).toBeChecked()
  await expect(input).toHaveValue(/rewrite "\^\/fresh/)
  // back, then a new text typed right after the click is not replaced by the carried answer
  await page.getByRole('radio', { name: '.htaccess → nginx' }).check()
  await expect(input).toHaveValue('Redirect 301 /fresh /new')
  await input.fill('Redirect 301 /busy /new')
  await page.waitForTimeout(300)
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await input.fill('location /typed { return 301 /new; }')
  await expect(page.locator('#output')).toHaveValue(/RewriteRule.*\/new/, { timeout: 10000 })
  await expect(input).toHaveValue('location /typed { return 301 /new; }')
  await expect(page.locator('input[value="nginx2apache"]')).toBeChecked()
})

test('Russian pages are prerendered and offered to Russian browsers', async ({ page, request }) => {
  const html = await (await request.get('ru/supported.html')).text()
  expect(html).toContain('<html lang="ru"')
  expect(html).toContain('Что поддерживается')
  expect(html).toContain('hreflang="en" href="https://htconv.dev/preview/supported.html"')
  const sitemap = await (await request.get('sitemap.xml')).text()
  // 5 pages and the CMS pages, each in 2 languages
  expect(sitemap.match(/<loc>/g)?.length).toBeGreaterThanOrEqual(14)
  for (const u of ['ru/how-it-works.html', 'cms.html', 'ru/wordpress-htaccess-to-nginx.html']) expect(sitemap).toContain(`<loc>https://htconv.dev/preview/${u}</loc>`)
  // every address has its <lastmod> (src/sitemap-dates.json), right after <loc>
  expect(sitemap.match(/<lastmod>\d{4}-\d{2}-\d{2}<\/lastmod>/g)?.length).toBe(sitemap.match(/<loc>/g)?.length)
  await page.addInitScript(() => {
    localStorage.removeItem('htconv.lang')
    Object.defineProperty(navigator, 'languages', { get: () => ['ru-RU', 'en'] })
  })
  await page.goto('how-it-works.html')
  const hint = page.locator('#lang-hint')
  if (test.info().project.name === 'desktop') {
    await expect(hint).toHaveAccessibleName('Эта страница на русском')
    await hint.click()
    await expect(page).toHaveURL(/\/preview\/ru\/how-it-works\.html$/)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Как это работает')
  }
})

// "This page in …": where the header is tight it is the language code (full text in the name and the tooltip),
// so the six links take at most two lines; from 1281 px the full text
for (const [browser, path, short, full] of [
  ['ru-RU', 'how-it-works.html', 'RU', 'Эта страница на русском'],
  ['en-US', 'ru/how-it-works.html', 'EN', 'This page in English'],
]) {
  test(`language hint keeps the header links on at most two lines (${browser} browser)`, async ({ page }) => {
    test.skip(test.info().project.name === 'mobile', 'the links are behind the menu button on phones')
    await page.addInitScript((l) => {
      localStorage.removeItem('htconv.lang')
      Object.defineProperty(navigator, 'languages', { get: () => [l, l.slice(0, 2)] })
    }, browser)
    await page.goto(path)
    const hint = page.locator('#lang-hint')
    for (const w of [821, 860, 900, 1015, 1100, 1180, 1240, 1280, 1300]) {
      await page.setViewportSize({ width: w, height: 400 })
      await expect(hint).toBeVisible()
      await expect(hint).toHaveAccessibleName(full)
      await expect(hint).toHaveAttribute('title', full)
      await expect(hint.locator(w <= 1280 ? '.lang-hint-short' : '.lang-hint-full')).toHaveText(w <= 1280 ? short : full)
      await expect(hint.locator(w <= 1280 ? '.lang-hint-full' : '.lang-hint-short')).toBeHidden()
      const rows = await page.locator('.site-nav a').evaluateAll((as) => new Set(as.map((a) => Math.round(a.getBoundingClientRect().top))).size)
      expect(rows, `${path} at ${w}px`).toBeLessThanOrEqual(2)
      expect(await page.evaluate(() => document.documentElement.scrollWidth), `${path} at ${w}px`).toBeLessThanOrEqual(w)
    }
    await page.setViewportSize({ width: 821, height: 400 })
    await page.screenshot({ path: `test-results/lang-hint-821-${browser}.png` })
  })
}

test('structured data on the converter page', async ({ page }) => {
  await page.goto('./')
  const ld = JSON.parse((await page.locator('script[type="application/ld+json"]').textContent())!)
  const types = ld['@graph'].map((n: { '@type': string }) => n['@type'])
  expect(types).toEqual(['WebApplication', 'FAQPage'])
  expect(ld['@graph'][1].mainEntity).toHaveLength(8)
  await expect(page.locator('meta[property="og:image"]')).toHaveAttribute('content', 'https://htconv.dev/preview/og.png')
  await expect(page.locator('.faq-item')).toHaveCount(8)
})

test('opening a FAQ answer does not move the other column', async ({ page }) => {
  test.skip(test.info().project.name === 'mobile', 'one column on phones')
  await page.goto('./')
  const right = page.locator('.faq-col').nth(1).locator('.faq-item').nth(1)
  const box = () => right.evaluate((el) => { const r = el.getBoundingClientRect(); return { top: r.top - el.closest('.faq')!.getBoundingClientRect().top, height: r.height } })
  const before = await box()
  await page.locator('.faq-col').first().locator('summary').first().click()
  await expect(page.locator('.faq-item').first()).toHaveAttribute('open', '')
  expect(await box()).toEqual(before)
})

test('selects and checkboxes are styled, not native', async ({ page }) => {
  await page.goto('./')
  const look = (sel: string) =>
    page.locator(sel).evaluate((el) => {
      const cs = getComputedStyle(el)
      return { appearance: cs.appearance, bg: cs.backgroundColor, w: el.getBoundingClientRect().width }
    })
  for (const sel of ['#lang', '#examples', '#opt-nginx']) expect((await look(sel)).appearance).toMatch(/^(none|base-select)$/)
  await page.locator('.toolbar').screenshot({ path: `test-results/controls-${test.info().project.name}.png` })
  await page.locator('#direction label').nth(1).click()
  const box = page.locator('#opt-inherit')
  await expect(box).toBeVisible()
  expect((await look('#opt-inherit')).appearance).toBe('none')
  expect((await look('#opt-inherit')).w).toBe(18)
  const accent = await page.evaluate(() => {
    const d = document.createElement('div')
    d.style.color = 'var(--accent)'
    document.body.append(d)
    const c = getComputedStyle(d).color
    d.remove()
    return c
  })
  await page.getByText('Source nginx uses').click()
  await expect(box).toBeChecked()
  await expect.poll(async () => (await look('#opt-inherit')).bg).toBe(accent)
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.locator('main').screenshot({ path: `test-results/controls-dark-${test.info().project.name}.png` })
})

test('burger menu on narrow screens', async ({ page }) => {
  test.skip(test.info().project.name !== 'mobile', 'only on mobile')
  await page.goto('supported.html')
  const nav = page.locator('#site-nav')
  const btn = page.locator('#menu-btn')
  await expect(nav).toBeHidden()
  await expect(btn).toHaveAttribute('aria-expanded', 'false')
  await btn.click()
  await expect(nav).toBeVisible()
  await expect(btn).toHaveAttribute('aria-expanded', 'true')
  await page.screenshot({ path: `test-results/menu-${test.info().project.name}.png` })
  await page.keyboard.press('Escape')
  await expect(nav).toBeHidden()
  await expect(btn).toBeFocused()
  await btn.click()
  await nav.getByRole('link', { name: 'Privacy' }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Privacy')
})

test('content pages and theme', async ({ page }) => {
  for (const [path, h] of [['how-it-works.html', 'How it works'], ['supported.html', "What's supported"], ['privacy.html', 'Privacy']]) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(h)
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', /noindex/)
  }
  await page.locator('#theme').click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.locator('#theme').click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.goto('./')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.locator('#status')).toHaveText(/Converted/)
  await page.screenshot({ path: `test-results/converter-dark-${test.info().project.name}.png`, fullPage: true })
})

test('several .htaccess: directory per file, notes point to the file', async ({ page }) => {
  const requests: string[] = []
  page.on('request', (r) => requests.push(r.method() + ' ' + r.url()))
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill('RewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n')
  await page.getByRole('radio', { name: 'Several files' }).check()
  await expect(page.locator('#input-editor')).toBeHidden()
  const cards = page.locator('#files .file-card')
  await expect(cards).toHaveCount(1)
  await expect(cards.first().getByRole('textbox', { name: 'Directory' })).toHaveValue('/')
  await expect(cards.first().getByRole('textbox', { name: '/.htaccess' })).toHaveValue(/RewriteRule \^old\$/)

  await page.getByRole('button', { name: 'Add file' }).click()
  await expect(cards).toHaveCount(2)
  const second = cards.nth(1)
  // an empty new card is not an error
  await expect(page.locator('#status')).not.toHaveText(/Fix the file directories/)
  await second.getByRole('textbox', { name: 'Directory' }).fill('blog')
  await second.locator('textarea').fill('RewriteEngine On\nRewriteRule . index.php [L]\nphp_flag engine off\n')
  const out = page.locator('#output')
  await expect(out).toHaveValue(/# \/blog\/\.htaccess:2/)
  await expect(out).toHaveValue(/# \/\.htaccess:2/)
  const note = page.locator('#notes li', { hasText: 'php_flag' })
  await expect(note.getByRole('button')).toHaveText('/blog/.htaccess, line 3')
  // only line 3 (php_flag): ". → index.php" rewrites index.php to itself on the second pass, Apache ignores that — no loop
  await expect(second.locator('.gutter .flag')).toHaveText(['3'])
  await note.getByRole('button').click()
  const sel = await second.locator('textarea').evaluate((el: HTMLTextAreaElement) => el.value.slice(el.selectionStart, el.selectionEnd))
  expect(sel).toBe('php_flag engine off')
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.screenshot({ path: `test-results/converter-files-${test.info().project.name}.png`, fullPage: true })

  // wrong and repeated directory: highlighted, no conversion
  const dir = second.getByRole('textbox', { name: 'Directory' })
  await dir.fill('/../etc/')
  await expect(dir).toHaveAttribute('aria-invalid', 'true')
  await expect(page.locator('#status')).toHaveText(/Fix the file directories/)
  await expect(out).toHaveValue('')
  await dir.fill('/')
  await expect(second).toContainText('/.htaccess is already listed above')
  await dir.fill('/blog/')
  await expect(dir).toHaveAttribute('aria-invalid', 'false')

  // back to one file: the root card's text
  await page.getByRole('radio', { name: 'One file' }).check()
  await expect(page.locator('#input')).toHaveValue(/RewriteRule \^old\$/)
  await expect(out).not.toHaveValue(/blog/)
  expect(requests.filter((r) => !r.startsWith('GET ') && !r.endsWith('/api/e'))).toEqual([])
})

test('folder upload keeps the directory structure', async ({ page }, info) => {
  const fs = await import('node:fs')
  const path = await import('node:path')
  const root = info.outputPath('site')
  for (const [dir, text] of [
    ['', 'RewriteEngine On\nRewriteRule ^a$ /b [R=301,L]\n'],
    ['blog', 'RewriteEngine On\nRewriteRule . index.php [L]\n'],
    ['blog/wp-admin', 'Require all denied\n'],
    ['img', ''],
  ]) {
    fs.mkdirSync(path.join(root, dir), { recursive: true })
    if (text) fs.writeFileSync(path.join(root, dir, '.htaccess'), text)
  }
  fs.writeFileSync(path.join(root, 'img', 'logo.png'), 'x')
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.getByRole('radio', { name: 'Several files' }).check()
  await page.locator('#folder-input').setInputFiles(root)
  await expect(page.locator('#folder-status')).toHaveText('.htaccess files loaded: 3.')
  const dirs = page.locator('#files .file-card').getByRole('textbox', { name: 'Directory' })
  await expect(dirs).toHaveCount(3)
  expect(await dirs.evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value))).toEqual(['/', '/blog/', '/blog/wp-admin/'])
  await expect(page.locator('#output')).toHaveValue(/# \/blog\/wp-admin\/\.htaccess:1/)
})

test('RewriteMap tables: notice and note offer the file, loaded table becomes a map block, nothing is sent', async ({ page }) => {
  const requests: string[] = []
  page.on('request', (r) => requests.push(r.method() + ' ' + r.url()))
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await expect(page.locator('#maps-hint')).toContainText('only in your browser')
  await page.locator('#input').fill('RewriteEngine On\nRewriteMap redirs txt:/etc/apache2/redirs.txt\nRewriteRule ^old/(.*)$ ${redirs:$1|/} [R=301,L]\nRewriteRule ^x/(.*)$ ${other:$1} [L]\n')
  const missing = page.locator('#maps-missing .map-missing')
  await expect(missing).toHaveCount(2)
  await expect(missing.first()).toContainText('the table “redirs” is not loaded')
  // the core note about the missing table has its own load button
  const noteBtn = page.locator('#notes').getByRole('button', { name: 'Load “redirs”' })
  await expect(noteBtn).toBeVisible()

  // file name matches the RewriteMap path → name redirs
  await page.locator('#map-input').setInputFiles({ name: 'redirs.txt', mimeType: 'text/plain', buffer: Buffer.from('# old → new\nold1 /new1\nold2 /new2\n') })
  await expect(page.locator('#maps-status')).toHaveText('Tables loaded: 1.')
  const row = page.locator('#maps-list .map-row')
  await expect(row).toHaveCount(1)
  await expect(row.getByRole('textbox', { name: 'Name' })).toHaveValue('redirs')
  await expect(row.locator('.map-info')).toHaveText('redirs.txt · keys: 2')
  await expect(page.locator('#output')).toHaveValue(/map "\$\{hp_r\d+_1\}" \$hp_map_redirs \{/)
  await expect(missing).toHaveCount(1)
  await expect(page.locator('#notes')).not.toContainText('RewriteMap «redirs» is not converted')

  // "Load «other»": the next file gets this name whatever it is called
  const chooser = page.waitForEvent('filechooser')
  await missing.getByRole('button', { name: 'Load “other”' }).click()
  await (await chooser).setFiles({ name: 'list.txt', mimeType: 'text/plain', buffer: Buffer.from('a /b\n') })
  await expect(row).toHaveCount(2)
  await expect(row.nth(1).getByRole('textbox', { name: 'Name' })).toHaveValue('other')
  await expect(page.locator('#maps-missing')).toBeHidden()
  await expect(page.locator('#output')).toHaveValue(/\$hp_map_other/)

  // a binary file is refused at the row; a mistyped name is pointed out
  await page.locator('#map-input').setInputFiles({ name: 'prices.dbm', mimeType: 'application/octet-stream', buffer: Buffer.from([0x61, 0, 0x62]) })
  await expect(row.nth(2).locator('.opt-err')).toContainText('binary file')
  await row.nth(1).getByRole('textbox', { name: 'Name' }).fill('othr')
  await expect(row.nth(1).locator('.opt-err')).toContainText('no ${othr:…} reference')
  await expect(page.locator('#maps-missing')).toContainText('“other” is not loaded')
  await row.nth(1).getByRole('button', { name: 'Remove table list.txt' }).click()
  await expect(row).toHaveCount(2)

  // nginx → .htaccess has no tables
  await page.getByRole('radio', { name: 'nginx → .htaccess' }).check()
  await expect(page.locator('#maps')).toBeHidden()
  expect(requests.filter((r) => !r.startsWith('GET ') && !r.endsWith('/api/e'))).toEqual([])
})

test('RewriteMap tables in Russian', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('htconv.lang', 'ru'))
  await page.goto('./ru/')
  await expect(page.locator('#status')).not.toHaveText(/Загружаем/)
  await expect(page.locator('#maps-hint')).toContainText('только в вашем браузере и никуда не отправляются')
  await page.locator('#input').fill('RewriteEngine On\nRewriteRule ^old/(.*)$ ${redirs:$1} [R=301,L]\n')
  await expect(page.locator('#maps-missing')).toContainText('таблица «redirs» не загружена')
  await page.locator('#map-input').setInputFiles({ name: 'table.txt', mimeType: 'text/plain', buffer: Buffer.from('old1 /new1\n') })
  await expect(page.locator('#maps-list .map-row').getByRole('textbox', { name: 'Имя' })).toHaveValue('redirs')
  await expect(page.locator('#maps-list .map-info')).toHaveText('table.txt · ключей: 1')
})

test('files that are not in UTF-8 are named and not loaded', async ({ page }, info) => {
  const root = info.outputPath('old-site')
  mkdirSync(join(root, 'docs'), { recursive: true })
  writeFileSync(join(root, '.htaccess'), 'Redirect 301 /a /b\n')
  // a name with "\u00e9" in ISO-8859-1
  writeFileSync(join(root, 'docs/.htaccess'), Buffer.concat([Buffer.from('<Files "'), Buffer.from([0x72, 0xe9, 0x73, 0x75, 0x6d, 0xe9]), Buffer.from('.xls">\nRequire all denied\n</Files>\n')]))
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.getByRole('radio', { name: 'Several files' }).check()
  await page.locator('#folder-input').setInputFiles(root)
  await expect(page.locator('#folder-status')).toContainText('.htaccess files loaded: 1. Not loaded, not in UTF-8: /docs/.htaccess.')
  await expect(page.locator('.file-card')).toHaveCount(1)
  await page.locator('#map-input').setInputFiles({ name: 'names.txt', mimeType: 'text/plain', buffer: Buffer.from([0xee, 0xf2, 0x20, 0xf7]) })
  await expect(page.locator('#maps-status')).toHaveText('names.txt is not in UTF-8 — not loaded. Save it in UTF-8 and load it again.')
})
