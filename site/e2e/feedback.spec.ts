// SPDX-License-Identifier: Apache-2.0
import { expect, test } from '@playwright/test'

const RULES = `RewriteEngine On
RewriteCond %{HTTP_HOST} ^www\\.shop-moy\\.ru$ [NC]
RewriteRule ^(.*)$ https://shop-moy.ru/$1 [R=301,L]
Require ip 85.143.22.7
php_value upload_max_filesize 64M
`

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('htconv.lang', 'en'))
})

test('report a wrong conversion: placeholders, preview and sending', async ({ page }) => {
  let body: Record<string, unknown> | null = null
  let headers: Record<string, string> = {}
  await page.route('**/api/report', async (route) => {
    body = route.request().postDataJSON()
    headers = route.request().headers()
    await route.fulfill({ status: 201, contentType: 'application/json', body: '{"id":"20261214-120000-abcdef"}' })
  })
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill(RULES)
  await expect(page.locator('#status')).toHaveText(/note/)
  // with notes the invitation is more prominent
  await expect(page.locator('#fb-cta')).toHaveAttribute('data-kind', 'warn')

  await page.getByRole('button', { name: 'Report a wrong conversion' }).click()
  const dialog = page.getByRole('dialog', { name: 'Report a wrong conversion' })
  await expect(dialog).toBeVisible()
  await expect(page.locator('#fb-input')).toHaveValue(RULES)

  // findings and replacement with placeholders
  const sens = page.locator('#fb-sens')
  await expect(sens).toBeVisible()
  await expect(sens).toContainText('shop-moy.ru')
  await expect(sens).toContainText('85.143.22.7')
  await page.getByRole('button', { name: 'Replace with placeholders' }).click()
  await expect(page.locator('#fb-input')).toHaveValue(/\^www\\\.example\\\.com\$/)
  await expect(page.locator('#fb-input')).toHaveValue(/https:\/\/example\.com\/\$1/)
  await expect(page.locator('#fb-input')).toHaveValue(/Require ip 192\.0\.2\.1/)
  await expect(sens).toBeHidden()
  await expect(page.locator('#fb-edited')).toBeVisible()

  await page.locator('#fb-comment').fill('Expected 302')
  // permission to check the site — only with the site address
  await expect(page.locator('#fb-site-check')).toBeDisabled()
  await page.locator('#fb-site').fill('https://example.com/')
  await expect(page.locator('#fb-site-check')).toBeEnabled()
  await page.locator('#fb-site-check').check()

  // not sent without consent
  await page.getByRole('button', { name: 'Send' }).click()
  await expect(page.locator('#fb-status')).toHaveText(/Tick the agreement/)
  expect(body).toBeNull()

  // the preview shows what will be sent
  await page.locator('.fb-preview summary').click()
  await expect(page.locator('#fb-preview')).toContainText('"comment": "Expected 302"')
  await expect(page.locator('#fb-preview')).not.toContainText('shop-moy')

  await page.locator('#fb-consent').check()
  await page.getByRole('button', { name: 'Send' }).click()
  // "sent" screen: tick, number, countdown; the dialog closes by itself
  await expect(page.locator('#fb-done')).toBeVisible()
  await expect(page.locator('#fb-done-title')).toHaveText('Report sent')
  await expect(page.locator('#fb-done-text')).toHaveText(/Report 20261214-120000-abcdef received/)
  await expect(page.locator('#fb-done-timer')).toHaveText(/close in \d s/)
  await expect(page.locator('#fb-done')).toBeFocused()
  await page.screenshot({ path: `test-results/feedback-done-${test.info().project.name}.png`, fullPage: false })
  await page.mouse.move(0, 0)
  await expect(page.locator('#fb')).not.toBeVisible({ timeout: 9000 })
  // the same rules opened again — the form is marked as sent, cannot be sent twice
  await page.locator('#fb-open').click()
  await expect(page.locator('#fb-form')).toBeVisible()
  await expect(page.locator('#fb-status')).toHaveText(/Report 20261214-120000-abcdef received/)
  await expect(page.getByRole('button', { name: 'Send' })).toBeDisabled()
  expect(headers['x-htconv']).toBe('1')
  expect(body).toMatchObject({
    direction: 'apache2nginx',
    comment: 'Expected 302',
    siteUrl: 'https://example.com/',
    allowSiteCheck: true,
    consent: true,
    website: '',
    output: '', // the input was edited — the result is not sent
  })
  expect(JSON.stringify(body)).not.toContain('shop-moy')
  // the commit of the core, or its version when there is no git history
  expect(String(body!.coreVersion)).toMatch(/^(?:[0-9a-f]{7,}|\d+\.\d+\.\d+)$/)
  await page.screenshot({ path: `test-results/feedback-${test.info().project.name}.png`, fullPage: false })
})

test('report shows server errors and keeps the form', async ({ page }) => {
  await page.route('**/api/report', (route) =>
    route.fulfill({ status: 429, contentType: 'application/json', body: '{"error":"rate"}', headers: { 'Retry-After': '3600' } }),
  )
  await page.goto('./')
  await expect(page.locator('#output')).toHaveValue(/\S/)
  await page.getByRole('button', { name: 'Report a wrong conversion' }).click()
  await page.locator('#fb-consent').check()
  await page.getByRole('button', { name: 'Send' }).click()
  await expect(page.locator('#fb-status')).toHaveText(/Too many reports/)
  await expect(page.getByRole('button', { name: 'Send' })).toBeEnabled()
  await page.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByRole('dialog')).toBeHidden()
})

test('no request leaves the page until the report is sent', async ({ page }) => {
  const requests: string[] = []
  page.on('request', (r) => requests.push(r.method() + ' ' + r.url()))
  await page.goto('./')
  await expect(page.locator('#output')).toHaveValue(/\S/)
  await page.getByRole('button', { name: 'Report a wrong conversion' }).click()
  await page.locator('#fb-comment').fill('text')
  await page.locator('#fb-close').click()
  expect(requests.filter((r) => !r.startsWith('GET '))).toEqual([])
})

test('report with attached files: limits, preview, removal, converter tables, masking', async ({ page }) => {
  let body: Record<string, unknown> | null = null
  await page.route('**/api/report', async (route) => {
    body = route.request().postDataJSON()
    await route.fulfill({ status: 201, contentType: 'application/json', body: '{"id":"20261214-130000-abcdef"}' })
  })
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill('RewriteEngine On\nRewriteMap redirs txt:/etc/apache2/redirs.txt\nRewriteRule ^old/(.*)$ ${redirs:$1|/} [R=301,L]\n')
  await page.locator('#map-input').setInputFiles({ name: 'redirs.txt', mimeType: 'text/plain', buffer: Buffer.from('old1 /new1\nold2 /new2\n') })
  await expect(page.locator('#maps-status')).toHaveText('Tables loaded: 1.')

  await page.getByRole('button', { name: 'Report a wrong conversion' }).click()
  await expect(page.locator('#fb-files-hint')).toContainText('Up to 5 files')
  const list = page.locator('#fb-file-list .fb-file')
  await expect(list).toHaveCount(0)

  // the converter tables: a checkbox, off by default
  await expect(page.locator('#fb-conv-wrap')).toBeVisible()
  await expect(page.locator('#fb-conv-label')).toContainText('(1)')
  await page.locator('#fb-conv').check()
  await expect(list).toHaveCount(1)
  await expect(list.first().locator('code')).toHaveText('redirs.txt')

  // own files: text accepted, binary and too big refused
  const chooser = page.waitForEvent('filechooser')
  await page.getByRole('button', { name: 'Attach file…' }).click()
  await (await chooser).setFiles([
    { name: 'site.conf', mimeType: 'text/plain', buffer: Buffer.from('server { server_name shop-moy.ru; }\n') },
    { name: 'blob.dbm', mimeType: 'application/octet-stream', buffer: Buffer.from([0x61, 0, 0x62]) },
    { name: 'huge.txt', mimeType: 'text/plain', buffer: Buffer.alloc(65 * 1024, 'a') },
  ])
  await expect(list).toHaveCount(2)
  const status = page.locator('#fb-files-status')
  await expect(status).toContainText('Files attached: 1.')
  await expect(status).toContainText('blob.dbm is not attached: it is a binary file')
  await expect(status).toContainText('huge.txt is not attached: larger than 64 KB')

  // preview of the file content
  const conf = list.filter({ hasText: 'site.conf' })
  await conf.locator('summary').click()
  await expect(conf.locator('pre')).toHaveText(/server_name shop-moy\.ru/)
  // personal data in a file is found and replaced with placeholders
  await expect(page.locator('#fb-sens')).toContainText('shop-moy.ru')
  await page.getByRole('button', { name: 'Replace with placeholders' }).click()
  await expect(conf.locator('pre')).toHaveText(/server_name example\.com/)

  // removal of an own file; one more attached instead
  await page.getByRole('button', { name: 'Remove site.conf' }).click()
  await expect(list).toHaveCount(1)
  await page.locator('#fb-file-input').setInputFiles({ name: 'other.htaccess', mimeType: 'text/plain', buffer: Buffer.from('Redirect 301 /a /b\n') })
  await expect(list).toHaveCount(2)

  await page.locator('.fb-files').screenshot({ path: `test-results/feedback-files-form-${test.info().project.name}.png` })
  await page.locator('.fb-preview summary').click()
  await expect(page.locator('#fb-preview')).toContainText('"attachments"')
  await expect(page.locator('#fb-preview')).toContainText('other.htaccess')
  await page.locator('#fb-consent').check()
  await page.getByRole('button', { name: 'Send' }).click()
  await expect(page.locator('#fb-done')).toBeVisible()
  expect(body!.attachments).toEqual([
    { name: 'other.htaccess', text: 'Redirect 301 /a /b\n' },
    { name: 'redirs.txt', text: 'old1 /new1\nold2 /new2\n' },
  ])
})

test('report: server refusal of files is shown in Russian', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('htconv.lang', 'ru'))
  await page.route('**/api/report', (route) =>
    route.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"files.binary"}' }),
  )
  await page.goto('./')
  await expect(page.locator('#output')).toHaveValue(/\S/)
  await page.locator('#fb-open').click()
  await page.locator('#fb-file-input').setInputFiles({ name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from('x\n') })
  await expect(page.locator('#fb-file-list .fb-file')).toHaveCount(1)
  await page.locator('#fb-consent').check()
  await page.locator('#fb-send').click()
  await expect(page.locator('#fb-status')).toHaveText(/двоичный|UTF-8/)
})

test('the report does not carry a table that is not attached, and the PHP address is masked too', async ({ page }) => {
  await page.goto('./')
  await expect(page.locator('#status')).not.toHaveText(/Loading/)
  await page.locator('#input').fill('RewriteEngine On\nRewriteRule ^u/(.*)$ ${users:$1|/} [R=301,L]\n')
  await page.locator('#map-input').setInputFiles({ name: 'users.txt', mimeType: 'text/plain', buffer: Buffer.from('anna https://anna.shop-moy.ru/\n') })
  await expect(page.locator('#output')).toHaveValue(/anna\.shop-moy\.ru/)
  await page.locator('#opt-php').fill('10.1.2.3:9000')
  await page.getByRole('button', { name: 'Report a wrong conversion' }).click()
  const preview = page.locator('#fb-preview')
  await expect(preview).not.toContainText('anna')
  await expect(page.locator('#fb-edited')).toBeVisible()
  // the address of PHP is checked and masked like the rest
  await expect(page.locator('#fb-sens')).toContainText('10.1.2.3')
  await page.getByRole('button', { name: 'Replace with placeholders' }).click()
  await expect(page.locator('#fb-sens')).toBeHidden()
  await expect(preview).toContainText('192.0.2.1:9000')
  await expect(preview).not.toContainText('10.1.2.3')
  // the attached table: masked with the rest, its original lines are nowhere
  await page.locator('#fb-conv').check()
  await expect(preview).toContainText('anna.example.com')
  await expect(preview).not.toContainText('shop-moy')
})
