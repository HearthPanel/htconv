// SPDX-License-Identifier: Apache-2.0
// CMS pages: every page has texts in every language, its rules convert, and the pages are in the sitemap with hreflang.
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { CMS_ID_RE, cmsFile, cmsHeader, cmsNotice, cmsRules, convertCms } from '../cms-pages.ts'
import { CMS, LANG_CODES, cmsPageSource, localize, prepareCms, renderHtml, sitemap } from '../html-plugin.ts'

const cfg = { base: '/', index: true }

/**
 * What a short config answers to a path, chosen as nginx does: an exact location, then the longest prefix with ^~, then the
 * first regex, then the longest prefix; locations inside the chosen one come first. Rewrites are not followed.
 */
function closed(conf: string, path: string): boolean {
  return /^\s*(?:deny all|return 40[34]);\s*$/.test(locationFor(conf, path) ?? '')
}
function locationFor(conf: string, path: string): string | undefined {
  const list: { op: string; at: string; body: string }[] = []
  for (const m of conf.matchAll(/^location (?:(=|~\*|~|\^~) )?("[^"]*"|\S+) \{(?:\n([\s\S]*?)^| .*)\}/gm))
    list.push({ op: m[1] ?? '', at: m[2].replace(/^"|"$/g, ''), body: (m[3] ?? '').replace(/^ {4}/gm, '') })
  const regex = list.find((l) => l.op.startsWith('~') && new RegExp(l.at, l.op === '~*' ? 'i' : '').test(path))
  const exact = list.find((l) => l.op === '=' && l.at === path)
  if (exact) return exact.body
  const prefix = list.filter((l) => (l.op === '' || l.op === '^~') && path.startsWith(l.at)).sort((x, y) => y.at.length - x.at.length)[0]
  const nested = prefix && locationFor(prefix.body, path)
  if (nested !== undefined || prefix?.op === '^~') return nested ?? prefix.body
  return regex ? (locationFor(regex.body, path) ?? regex.body) : prefix?.body
}

// What Apache closes with the original files (the root .htaccess, the small ones in folders and its own rule for .ht*).
const CLOSED: Record<string, string[]> = {
  dokuwiki: ['/data/pages/a.txt', '/conf/users.auth.php'],
  drupal: ['/modules/x/x.module', '/x.yml.orig', '/sites/default/settings.php~', '/sites/default/settings.php.bak', '/index.php.swp', '/#settings.php#', '/CVS/Entries', '/CVS/Entries.Log', '/CVS/Root'],
  grav: ['/user/accounts/admin.yaml', '/logs/grav.log'],
  joomla: ['/images/a.php'],
  laravel: ['/.env'],
  magento: ['/media/customer/a.jpg', '/cron.php'],
  nextcloud: ['/data/nextcloud.log', '/config/config.php'],
  opencart: ['/system/storage/logs/error.log', '/system/storage/a.jpg', '/catalog/a.twig', '/a.txt'],
  phpbb: ['/config.php', '/cache/production/a.php', '/store/backup.sql.gz', '/files/a_1'],
  prestashop: ['/app/config/parameters.php', '/var/logs/prod.log', '/config/settings.inc.php', '/download/0123456789abcdef', '/translations/a.png', '/vendor/autoload.php', '/modules/x/lib/vendor/a.php', '/themes/x/templates/a.tpl', '/modules/x/config.yml', '/img/a.php', '/img/p/a.phtml'],
  shopware: [],
  typo3: ['/fileadmin/_temp_/a.txt', '/#LocalConfiguration.php#', '/typo3conf/#ext_localconf.php#', '/a.php~'],
  wordpress: [],
}
const OPEN: Record<string, string[]> = {
  drupal: ['/', '/node/1', '/Templates', '/core/misc/drupal.js', '/index.php', '/core/install.php'],
  opencart: ['/', '/robots.txt', '/image/a.jpg', '/index.php'],
  phpbb: ['/', '/viewtopic.php', '/styles/prosilver/theme/a.css', '/images/a.gif'],
  prestashop: ['/', '/index.php', '/img/p/1/1.jpg', '/themes/classic/assets/css/theme.css', '/modules/x/views/js/a.js', '/js/a.js', '/en/content/1-app'],
  shopware: ['/', '/media/a.svg', '/theme/a/css/all.css', '/index.php'],
  typo3: ['/', '/fileadmin/a.jpg', '/typo3/main'],
}

describe('CMS pages', () => {
  it('the short configs close what the original files close', () => {
    expect(CMS.map((p) => p.id).sort()).toEqual(Object.keys(CLOSED).sort())
    for (const p of CMS) {
      const ht = p.id === 'nextcloud' ? ['/.htaccess'] : ['/.htaccess', '/media/.htaccess', '/a/.htpasswd']
      for (const path of [...ht, ...CLOSED[p.id]]) expect(closed(p.short, path), `${p.id} ${path}`).toBe(true)
      for (const path of OPEN[p.id] ?? []) expect(closed(p.short, path), `${p.id} ${path}`).toBe(false)
    }
  })


  it('have texts in every language and valid ids', () => {
    expect(CMS.length).toBeGreaterThan(0)
    for (const p of CMS) {
      expect(p.id).toMatch(CMS_ID_RE)
      expect(p.source.url).toMatch(/^https:\/\//)
      for (const lang of LANG_CODES) {
        const t = p.text[lang]
        expect(t, `${p.id}/${lang}`).toBeDefined()
        expect(t.title.length, `${p.id}/${lang} title`).toBeLessThanOrEqual(75)
        expect(t.desc.length, `${p.id}/${lang} desc`).toBeLessThanOrEqual(170)
        expect(t.points.length).toBeGreaterThan(0)
        expect(t.faq.length).toBeGreaterThan(0)
      }
      // the same number of points and questions in every language
      expect(new Set(LANG_CODES.map((l) => p.text[l].points.length)).size).toBe(1)
      expect(new Set(LANG_CODES.map((l) => p.text[l].faq.length)).size).toBe(1)
    }
  })

  it('third-party files name their source, version and license; NOTICE lists them all', () => {
    const licenses = ['GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later', 'AGPL-3.0-or-later', 'OSL-3.0', 'MIT']
    for (const p of CMS) {
      expect(p.source.version, p.id).toMatch(/\S/)
      expect(licenses, p.id).toContain(p.source.license)
      expect(cmsRules(p.id).startsWith(cmsHeader(p)), p.id).toBe(true)
    }
    // after changing a source: UPDATE_NOTICE=1 npx vitest run src/cms.test.ts
    const notice = resolve(import.meta.dirname, '../cms/NOTICE')
    if (process.env.UPDATE_NOTICE) writeFileSync(notice, cmsNotice(CMS))
    expect(readFileSync(notice, 'utf8')).toBe(cmsNotice(CMS))
  })

  it('rules convert without errors', async () => {
    const conv = await convertCms(CMS, LANG_CODES)
    for (const p of CMS) {
      for (const lang of LANG_CODES) expect(conv.get(p.id)?.[lang]?.output, `${p.id} ${lang}`).toMatch(/\S/)
      expect(cmsRules(p.id)).not.toMatch(/\r/)
    }
  })

  it('are in the sitemap with every language', () => {
    const xml = sitemap('/')
    for (const p of CMS) {
      expect(xml).toContain(`https://htconv.dev/${cmsFile(p.id)}`)
      expect(xml).toContain(`hreflang="ru" href="https://htconv.dev/ru/${cmsFile(p.id)}"`)
    }
  })

  it('render with own title, hreflang and no untranslated keys', async () => {
    await prepareCms()
    const list = readFileSync(resolve(import.meta.dirname, '../cms.html'), 'utf8')
    const p = CMS[0]
    // as in the build: the page is rendered in English, the other languages are made from it
    const en = renderHtml(cmsPageSource(list, p.id), 'en', cfg)
    for (const lang of LANG_CODES) {
      const html = lang === 'en' ? en : localize(en, lang, cfg)
      expect(html).toContain(`<title>${p.text[lang].title}</title>`)
      expect(html).toContain(`<h1>${p.text[lang].h1}</h1>`)
      expect(html).toContain(`hreflang="ru"`)
      // a key left as text means a missing translation
      expect(html).not.toMatch(/>\s*(?:cms|nav|meta|faq)\.[a-z.]+\s*</)
      expect(html.match(/<h1/g)).toHaveLength(1)
    }
  })

  it('English pages have no Russian left from the core output and notes', async () => {
    await prepareCms()
    const list = readFileSync(resolve(import.meta.dirname, '../cms.html'), 'utf8')
    const left: string[] = []
    for (const p of CMS) {
      const main = renderHtml(cmsPageSource(list, p.id), 'en', cfg).replace(/^[\s\S]*<main[^>]*>|<\/main>[\s\S]*$/g, '')
      for (const l of main.split('\n')) if (/[А-Яа-яЁё]/.test(l)) left.push(`${p.id}: ${l}`)
    }
    expect(left).toEqual([])
  })
})
