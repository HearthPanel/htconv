// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import {
  attachName, buildSubmission, byteLength, createMasker, errorKey, joinFiles, maskSensitive, scan, splitFiles,
  type FeedbackContext, type FeedbackForm,
} from './feedback'
import { loadDict } from '../html-plugin'

const kinds = (text: string) => scan(text).map((s) => `${s.kind}:${s.value}`)

describe('scan', () => {
  it('finds what points to the site or server', () => {
    const text = [
      'RewriteCond %{HTTP_HOST} ^(www\\.)?shop-moy\\.ru$ [NC]',
      'RewriteRule ^(.*)$ https://shop-moy.ru/$1 [R=301,L]',
      'Require ip 85.143.22.7 10.0.0.0/8',
      'AuthUserFile /home/user/.htpasswd',
      'Header set X-Token "a8F3kQ9zL2mN7pR4tV6wY1bC5dE0gH2jK"',
      'ErrorDocument 404 mailto:admin@shop-moy.ru',
    ].join('\n')
    expect(kinds(text)).toEqual([
      'domain:shop-moy\\.ru',
      'domain:shop-moy.ru',
      'ip:85.143.22.7',
      'ip:10.0.0.0/8',
      'path:/home/user/.htpasswd',
      'secret:a8F3kQ9zL2mN7pR4tV6wY1bC5dE0gH2jK',
      'email:admin@shop-moy.ru',
    ])
  })

  it('leaves files, examples and service addresses alone', () => {
    const text = [
      'RewriteRule ^index\\.php$ - [L]',
      'RewriteRule . /index.php [L]',
      '<IfModule mod_rewrite.c>',
      'Redirect 301 /old https://example.com/new',
      'Require ip 127.0.0.1 192.0.2.10',
      'location ~* \\.(css|js)$ { expires 30d; }',
      'ExpiresByType image/webp "access plus 1 month"',
    ].join('\n')
    expect(kinds(text)).toEqual([])
  })
})

describe('scan: addresses', () => {
  it('finds IPv6 in every written form', () => {
    const found = ['2a01:4f8:c0c:1234::1', '2a01:4f8:5::/48', '2a01:4f8:0:0:0:0:0:1', 'fe80::1', '::ffff:85.143.22.7', '2A01::B:C']
    for (const ip of found) expect(kinds(`Require ip ${ip}`), ip).toEqual([`ip:${ip}`])
    expect(kinds('listen [2a01:4f8::7]:443;')).toEqual(['ip:2a01:4f8::7'])
    expect(kinds('allow 2a01:4f8::7;')).toEqual(['ip:2a01:4f8::7'])
  })

  it('is not misled by what only looks like IPv6', () => {
    for (const s of ['12:30:45', '::1', '::', 'listen [::]:80', '2001:db8::5', '1:2:3', 'a:b:c:d:e:f:1:2:3', 'std::map', '%{TIME_HOUR}:00:00', '1::2::3', '::/200'])
      expect(kinds(s), s).toEqual([])
  })

  it('finds IPv4 with escaped dots and replaces it the same way', () => {
    expect(kinds('RewriteCond %{REMOTE_ADDR} ^85\\.143\\.22\\.7$')).toEqual(['ip:85\\.143\\.22\\.7'])
    expect(kinds('^127\\.0\\.0\\.1$')).toEqual([])
    expect(maskSensitive('^85\\.143\\.22\\.7$ 85.143.22.7')).toBe('^192\\.0\\.2\\.1$ 192.0.2.1')
  })

  it('finds a site in a socket name, but not the version of PHP', () => {
    expect(kinds('unix:/run/php/php8.4-fpm.sock')).toEqual([])
    expect(maskSensitive('unix:/run/php/shop.ru.sock')).toBe('unix:/run/php/example.com.sock')
  })
})

describe('maskSensitive', () => {
  it('nothing is found in the text after masking', () => {
    const masked = maskSensitive('Require ip 2a01:4f8::7/64 85.1.2.3\nRedirect / https://shop.ru/')
    expect(masked).toBe('Require ip 2001:db8::1/64 192.0.2.2\nRedirect / https://example.com/')
    expect(kinds(masked)).toEqual([])
  })

  it('replaces consistently and keeps regex escaping', () => {
    const text = 'RewriteCond %{HTTP_HOST} ^shop\\.ru$\nRewriteRule ^ https://shop.ru/ [R=301]\nRequire ip 85.1.2.3/24\n'
    expect(maskSensitive(text)).toBe(
      'RewriteCond %{HTTP_HOST} ^example\\.com$\nRewriteRule ^ https://example.com/ [R=301]\nRequire ip 192.0.2.1/24\n',
    )
  })

  it('keeps subdomains', () => {
    expect(maskSensitive('^www\\.shop\\.ru$ https://shop.ru/ cdn.shop.ru')).toBe('^www\\.example\\.com$ https://example.com/ cdn.example.com')
  })

  it('numbers different values', () => {
    expect(maskSensitive('a.ru b.ru a.ru /home/x/.htpasswd')).toBe('example.com site2.example.com example.com /path/to/.htpasswd')
  })
})

const ctx: FeedbackContext = {
  direction: 'apache2nginx',
  nginxTarget: 'merge',
  headerInheritMerge: true,
  phpPass: 'unix:/run/php/a.sock',
  input: 'RewriteRule ^a$ /b [R]\n',
  output: 'location = /a { return 302 /b; }\n',
  result: { output: 'x', notes: [{ line: 1, text: 'заметка' }] },
  maps: [],
  coreVersion: 'abc123',
  lang: 'ru',
}
const form: FeedbackForm = {
  input: ctx.input,
  phpPass: ctx.phpPass,
  comment: '  нужен 301 ',
  expected: '',
  siteUrl: '',
  allowSiteCheck: true,
  email: ' a@b.ru ',
  consent: true,
  website: '',
  elapsedMs: 4200.4,
  files: [],
}

describe('buildSubmission', () => {
  it('sends the result with the original input', () => {
    const s = buildSubmission(ctx, form)
    expect(s).toMatchObject({ output: ctx.output, comment: 'нужен 301', email: 'a@b.ru', allowSiteCheck: false, elapsedMs: 4200 })
    expect(s.notes).toEqual([{ line: 1, text: 'заметка' }])
  })

  it('a note of one of several files starts with the file name', () => {
    const res = { output: 'x', notes: [{ line: 2, text: 'заметка', file: '/blog/.htaccess' }] }
    expect(buildSubmission({ ...ctx, result: res }, form).notes).toEqual([{ line: 2, text: '/blog/.htaccess: заметка' }])
  })

  it('drops the result when the input was edited', () => {
    const s = buildSubmission(ctx, { ...form, input: 'RewriteRule ^c$ /d [R]\n', siteUrl: 'https://x.ru' })
    expect(s).toMatchObject({ output: '', notes: [], error: '', allowSiteCheck: true })
  })

  it('a masked PHP address goes instead of the real one, and the result with the real one does not go', () => {
    const real = { ...ctx, phpPass: '10.1.2.3:9000' }
    expect(buildSubmission(real, { ...form, phpPass: real.phpPass }).output).toBe(ctx.output)
    const s = buildSubmission(real, { ...form, phpPass: maskSensitive(real.phpPass) })
    expect(s).toMatchObject({ phpPass: '192.0.2.1:9000', output: '', notes: [], error: '' })
    expect(JSON.stringify(s)).not.toContain('10.1.2.3')
  })

  it('sends only the options of the chosen direction', () => {
    expect(buildSubmission(ctx, form)).toMatchObject({ nginxTarget: 'merge', headerInheritMerge: false, phpPass: 'unix:/run/php/a.sock' })
    expect(buildSubmission({ ...ctx, direction: 'nginx2apache' }, form)).toMatchObject({ nginxTarget: '', headerInheritMerge: true, phpPass: '' })
  })
})

describe('errorKey', () => {
  it('maps every key to a translation', () => {
    const en = loadDict('en')
    const ru = loadDict('ru')
    const cases: [number, string][] = [
      [400, 'consent'], [400, 'email'], [400, 'siteUrl'], [400, 'input.empty'], [400, 'input.size'],
      [400, 'text.size'], [400, 'encoding'], [400, 'json'], [400, 'files.count'], [400, 'files.name'],
      [400, 'files.binary'], [400, 'files.size'], [413, 'size'], [429, 'rate'], [0, ''], [502, ''],
    ]
    for (const [status, code] of cases) {
      const key = errorKey(status, code)
      expect(en[key], key).toBeTruthy()
      expect(ru[key], key).toBeTruthy()
    }
  })
})

describe('dictionaries', () => {
  it('have the same feedback keys', () => {
    const en = Object.keys(loadDict('en')).filter((k) => k.startsWith('fb.')).sort()
    const ru = Object.keys(loadDict('ru')).filter((k) => k.startsWith('fb.')).sort()
    expect(ru).toEqual(en)
    expect(en.length).toBeGreaterThan(20)
  })
})

describe('joinFiles / splitFiles', () => {
  it('one root file is sent as is', () => {
    expect(joinFiles([{ dir: '/', text: 'A\n' }])).toBe('A\n')
    expect(splitFiles('A\n')).toEqual([{ dir: '/', text: 'A\n' }])
  })

  it('several files round-trip through markers', () => {
    const files = [
      { dir: '/', text: 'RewriteEngine On\n\n' },
      { dir: '/blog/', text: 'Options -Indexes' },
    ]
    const joined = joinFiles(files)
    expect(joined).toBe('# htconv-file: /\nRewriteEngine On\n\n# htconv-file: /blog/\nOptions -Indexes\n')
    expect(splitFiles(joined)).toEqual([
      { dir: '/', text: 'RewriteEngine On\n' },
      { dir: '/blog/', text: 'Options -Indexes\n' },
    ])
  })
})

describe('attached files', () => {
  it('go to the report as name and text', () => {
    const files = [{ name: 'redirs.txt', text: '/a /b\n' }]
    expect(buildSubmission(ctx, form).attachments).toEqual([])
    expect(buildSubmission(ctx, { ...form, files }).attachments).toEqual(files)
  })

  it('without a table of the converter the result does not go either', () => {
    const maps = [{ name: 'users.txt', text: '/a /private\n' }]
    const withMap = { ...ctx, maps }
    expect(buildSubmission(withMap, { ...form, files: maps }).output).toBe(ctx.output)
    for (const files of [[], [{ name: 'users.txt', text: '/a /b\n' }]]) {
      const sent = buildSubmission(withMap, { ...form, files })
      expect(sent.output).toBe('')
      expect(sent.notes).toEqual([])
    }
  })

  it('a masked table keeps its original lines out of the result', () => {
    const maps = [{ name: 'users.txt', text: 'a https://shop.ru/\n' }]
    const output = 'map $x $y { a https://shop.ru/; }'
    const files = [{ name: 'users.txt', text: maskSensitive(maps[0].text) }]
    expect(JSON.stringify(buildSubmission({ ...ctx, maps, output }, { ...form, files }))).not.toContain('shop.ru')
  })

  it('names lose directories and control characters and do not repeat', () => {
    expect(attachName('C:\\site\\redirs.txt', [])).toBe('redirs.txt')
    expect(attachName('/etc/apache2/a\nb.txt', [])).toBe('ab.txt')
    expect(attachName('redirs.txt', ['redirs.txt'])).toBe('redirs-2.txt')
    expect(attachName('.htaccess', ['.htaccess'])).toBe('.htaccess-2')
    expect(attachName('..', [])).toBe('file.txt')
    expect([...attachName('я'.repeat(300), [])].length).toBeLessThanOrEqual(100)
  })

  it('one masker keeps placeholders consistent across the rules and the files', () => {
    const mask = createMasker()
    expect(mask('RewriteCond %{HTTP_HOST} ^b.ru$\nRedirect / https://a.ru/')).toBe(
      'RewriteCond %{HTTP_HOST} ^example.com$\nRedirect / https://site2.example.com/',
    )
    expect(mask('/x https://a.ru/y\n/z https://b.ru/ 10.1.2.3')).toBe('/x https://site2.example.com/y\n/z https://example.com/ 192.0.2.1')
  })

  it('size is counted in bytes, errors of files have keys', () => {
    expect(byteLength('я')).toBe(2)
    expect(errorKey(400, 'files.binary')).toBe('fb.err.files.binary')
    expect(errorKey(400, 'files.size')).toBe('fb.err.files.size')
    expect(errorKey(413, 'size')).toBe('fb.err.body.size')
  })
})
