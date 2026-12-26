// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { beforeAll, describe, expect, it } from 'vitest'
import { cleanDir, normalize, PHP_PASS_RE, startEngine, type Engine } from './engine'
import { EXAMPLES } from './examples'

const wasm = fileURLToPath(new URL('../wasm/htconv.wasm', import.meta.url))
const execJs = fileURLToPath(new URL('../wasm/wasm_exec.js', import.meta.url))

let engine: Engine

beforeAll(async () => {
  if (!existsSync(wasm)) throw new Error('src/wasm/htconv.wasm is missing: run npm run wasm')
  await import(/* @vite-ignore */ execJs)
  engine = await startEngine(readFileSync(wasm))
})

describe('normalize', () => {
  it('sorts notes by line, notes without a line go last, keeps the parse error', () => {
    const r = normalize({ output: 'x', notes: [{ line: 0, text: 'a' }, { line: 5, text: 'b' }, { line: 2, text: 'c' }], error: 'boom', errorLine: 3 })
    expect(r.notes.map((n) => n.text)).toEqual(['c', 'b', 'a'])
    expect(r.error).toEqual({ message: 'boom', line: 3 })
  })
})

describe('convert', () => {
  it('.htaccess of WordPress → nginx front controller', () => {
    const r = engine.convert('apache2nginx', EXAMPLES[0].text)
    expect(r.error).toBeUndefined()
    expect(r.output).toMatch(/index\.php/)
    expect(r.output).toMatch(/-[fe] "\$\{request_filename\}"|try_files/)
  })

  it('redirects keep their status codes', () => {
    const r = engine.convert('apache2nginx', 'Redirect 301 /old /new\nRedirect 302 /a /b\n')
    expect(r.output).toMatch(/\/new\$1" permanent;/)
    expect(r.output).toMatch(/\/b\$1" redirect;/)
  })

  it('nginx → .htaccess', () => {
    const r = engine.convert('nginx2apache', 'rewrite ^/old$ /new permanent;\n')
    expect(r.error).toBeUndefined()
    expect(r.output).toMatch(/RewriteRule/)
    expect(r.output).toMatch(/R=301/)
  })

  it('reports what is not converted with the source line', () => {
    const r = engine.convert('apache2nginx', 'RewriteEngine On\nphp_value upload_max_filesize 64M\n')
    const n = r.notes.find((x) => x.line === 2)
    expect(n).toBeDefined()
    expect(n!.text).not.toMatch(/[Ѐ-ӿ]/)
    expect(engine.translate(n!.text, 'ru').complete).toBe(true)
    const ru = engine.convert('apache2nginx', 'RewriteEngine On\nphp_value upload_max_filesize 64M\n', { lang: 'ru' }).notes.find((x) => x.line === 2)!
    expect(ru.text).toMatch(/[Ѐ-ӿ]/)
    expect(ru.src).toBe(n!.text)
    expect(ru.untranslated).toBeUndefined()
  })

  it('parse errors come with a line number', () => {
    const r = engine.convert('nginx2apache', 'location / {\n  return 301 /x\n}\n')
    expect(r.error).toBeDefined()
    expect(r.error!.line).toBeGreaterThan(0)
    expect(r.error!.message).toMatch(/^line \d+: /)
    expect(engine.translate(r.error!.message, 'ru').complete).toBe(true)
    const ru = engine.convert('nginx2apache', 'location / {\n  return 301 /x\n}\n', { lang: 'ru' }).error!
    expect(ru.line).toBe(r.error!.line)
    expect(ru.message).toMatch(/^строка \d+: /)
    expect(ru.src).toBe(r.error!.message)
  })

  it('the core translates notes, comments and errors: en and no lang as is, unknown language — English, ru explicit', () => {
    const text = 'php_value upload_max_filesize 64M\n'
    const en = engine.convert('apache2nginx', text)
    expect(engine.convert('apache2nginx', text, { lang: 'en' })).toEqual(en)
    expect(engine.convert('apache2nginx', text, { lang: 'de' })).toEqual(en)
    const ru = engine.convert('apache2nginx', text, { lang: 'ru' })
    expect(ru.notes[0].text).toMatch(/[Ѐ-ӿ]/)
    expect(engine.translateOutput(en.output, 'ru')).toBe(ru.output)
    expect(engine.translate(en.notes[0].text, 'en')).toEqual({ text: en.notes[0].text, complete: true })
  })

  it('every example converts without a parse error and every note has a Russian translation', () => {
    for (const ex of EXAMPLES) {
      const r = engine.convert(ex.direction, ex.text)
      expect(r.error, `${ex.direction}/${ex.id}`).toBeUndefined()
      expect(r.output, `${ex.direction}/${ex.id} output`).not.toMatch(/[Ѐ-ӿ]/)
      const ru = engine.convert(ex.direction, ex.text, { lang: 'ru' })
      for (const n of ru.notes) expect(n.untranslated, `${ex.direction}/${ex.id}: ${n.src} → ${n.text}`).toBeUndefined()
    }
  })

  it('options reach the core', () => {
    const text = 'Header always set X-Frame-Options "DENY"\n'
    const plain = engine.convert('apache2nginx', text)
    const more = engine.convert('apache2nginx', text, { headersMore: true })
    expect(plain.output).toMatch(/add_header/)
    expect(more.output).toMatch(/more_set_headers/)
    expect(engine.convert('apache2nginx', text, { nginxTarget: 'headers-more' }).output).toMatch(/more_set_headers/)
    const merge = engine.convert('apache2nginx', text, { nginxTarget: 'merge' })
    expect(merge.notes.some((n) => /headers-more/.test(n.text))).toBe(false)
    const old = engine.convert('apache2nginx', text, { nginxTarget: 'plain', lang: 'ru' })
    expect(old.output).toMatch(/add_header/)
    expect(old.notes.some((n) => /nginx до 1\.29\.3 без headers-more/.test(n.text))).toBe(true)
  })

  it('phpPass gives PATH_INFO targets their own location', () => {
    const text = 'RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ index.php/$1 [L]\n'
    const none = engine.convert('apache2nginx', text)
    expect(none.output).not.toMatch(/fastcgi_pass/)
    expect(none.notes.some((n) => /PATH_INFO/.test(n.text))).toBe(true)
    const php = engine.convert('apache2nginx', text, { phpPass: 'unix:/run/php/site.sock' })
    expect(php.output).toMatch(/fastcgi_pass unix:\/run\/php\/site\.sock;/)
    expect(php.output).toMatch(/fastcgi_split_path_info/)
    // prefix and exact location: the panel's (FASTPANEL) regex locations do not override them
    expect(php.output).toMatch(/location \^~ \/index\.php\/ \{/)
    expect(php.output).toMatch(/location = \/index\.php \{/)
    expect(php.output).not.toMatch(/location ~ "\^\/index/)
    expect(php.notes.some((n) => /PATH_INFO/.test(n.text))).toBe(false)
    expect(php.output).not.toMatch(/[Ѐ-ӿ]/)
    // not an address — as empty: nothing goes into the config
    expect(engine.convert('apache2nginx', text, { phpPass: 'x; evil' }).output).not.toMatch(/fastcgi_pass|evil/)
  })

  it('PHP_PASS_RE accepts addresses only', () => {
    for (const ok of ['unix:/run/php/site.sock', '127.0.0.1:9000', 'php-fpm', 'php:9000', '[::1]:9000']) expect(PHP_PASS_RE.test(ok), ok).toBe(true)
    for (const bad of ['', 'a b', 'x;', 'unix:run.sock', 'http://x', '$var']) expect(PHP_PASS_RE.test(bad), bad).toBe(false)
  })
})

describe('convertFiles', () => {
  const root = 'RewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n'
  const blog = 'RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . index.php [L]\nAddHandler cgi-script .pl\n'

  it('one shared server block, rules scoped to their directory, notes carry the file', () => {
    const r = engine.convertFiles([
      { dir: '/blog/', text: blog },
      { dir: '/', text: root },
    ])
    expect(r.error).toBeUndefined()
    // where the line comes from is a comment; root rules do not apply in /blog/ (it has its own mod_rewrite rules)
    expect(r.output).toMatch(/# \/\.htaccess:2\n.*\^\/blog\(\?:\/\|\$\).*permanent/)
    expect(r.output).toMatch(/# \/blog\/\.htaccess:3/)
    expect(r.output).toMatch(/\/blog\/index\.php/)
    expect(r.notes.length).toBeGreaterThan(0)
    expect(r.notes.every((n) => n.file === '/' + '.htaccess' || n.file === '/blog/.htaccess' || !n.file)).toBe(true)
    expect(r.notes.some((n) => n.file === '/blog/.htaccess' && n.line === 4)).toBe(true)
  })

  it('parse error names the file', () => {
    const r = engine.convertFiles([
      { dir: '/', text: root },
      { dir: '/admin/', text: '<IfModule mod_rewrite.c>\nRewriteEngine On\n' },
    ])
    expect(r.error?.file).toBe('/admin/.htaccess')
    expect(r.error?.line).toBeGreaterThan(0)
  })

  it('bad and repeated directories are refused by the core too', () => {
    expect(engine.convertFiles([{ dir: '/../etc/', text: root }]).error?.message).toMatch(/^invalid directory/)
    expect(engine.convertFiles([{ dir: '/a/', text: root }, { dir: 'a', text: root }]).error?.message).toMatch(/given twice/)
    const many = Array.from({ length: 201 }, (_, i) => ({ dir: `/d${i}/`, text: root }))
    expect(engine.convertFiles(many).error?.message).toMatch(/htconv convert/)
    expect(engine.convertFiles([{ dir: '/../etc/', text: root }], { lang: 'en' }).error?.message).toMatch(/^invalid directory/)
    expect(engine.convertFiles([{ dir: '/a/', text: root }, { dir: 'a', text: root }], { lang: 'en' }).error?.message).toMatch(/given twice/)
    expect(engine.convertFiles(many, { lang: 'en' }).error?.message).toMatch(/^more than 200 files/)
  })

  it('single convert keeps notes without a file', () => {
    expect(engine.convert('apache2nginx', blog).notes.every((n) => !n.file)).toBe(true)
  })

  it('cleanDir matches the core', () => {
    expect(cleanDir('')).toBe('/')
    expect(cleanDir('blog')).toBe('/blog/')
    expect(cleanDir(' \\shop\\ru\\ ')).toBe('/shop/ru/')
    expect(cleanDir('/a//b')).toBe('/a/b/')
    expect(cleanDir('/блог/')).toBe('/блог/')
    for (const bad of ['/../', '/a/./b/', '/a b/', '/a?b/', '/a%2e/']) expect(cleanDir(bad), bad).toBeNull()
  })
})

describe('RewriteMap tables', () => {
  const rules = 'RewriteEngine On\nRewriteRule ^old/(.*)$ ${redirs:$1|/} [R=301,L]\n'
  it('without a table the reference goes to a note', () => {
    const r = engine.convert('apache2nginx', rules)
    expect(r.notes.some((n) => /RewriteMap «redirs» is not converted: there is no table/.test(n.text))).toBe(true)
    expect(r.output).not.toMatch(/^map /m)
  })
  it('a txt table becomes a map block (first repeated key wins)', () => {
    const r = engine.convert('apache2nginx', rules, { maps: [{ name: 'redirs', kind: 'txt', file: 'redirs.txt', text: '# c\nold1 /new1\nold2 /new2\nold1 /x\n' }] })
    expect(r.error).toBeUndefined()
    expect(r.output).toMatch(/# RewriteMap redirs \(txt, redirs\.txt\)/)
    expect(r.output).toMatch(/"~\^old1\\\\z" "\/new1";/)
    expect(r.output).not.toMatch(/"\/x"/)
    expect(r.notes.some((n) => /there is no table/.test(n.text))).toBe(false)
  })
  it('dbm source: the last repeated key wins; several files too', () => {
    const r = engine.convertFiles([{ dir: '/', text: rules }], { maps: [{ name: 'redirs', kind: 'dbm', file: 'r.txt', text: 'old1 /a\nold1 /b\n' }] })
    expect(r.output).toMatch(/"\/b";/)
    expect(r.output).not.toMatch(/"\/a";/)
  })
  it('a bad name or a binary table is skipped', () => {
    expect(engine.convert('apache2nginx', rules, { maps: [{ name: 'a b', kind: 'txt', file: 'x', text: 'old1 /a' }] }).output).not.toMatch(/^map /m)
    expect(engine.convert('apache2nginx', rules, { maps: [{ name: 'redirs', kind: 'txt', file: 'x', text: 'old1\0 /a' }] }).output).not.toMatch(/^map /m)
  })
  it('a message with a known tail appended by the core is translated whole', () => {
    expect(engine.translate(".htaccess:3: Header Vary as in Apache: PHP responses with any code, the server's own responses only 2xx and 304", 'ru')).toEqual({
      text: '.htaccess:3: Header Vary как у Apache: ответы PHP с любым кодом, свои ответы сервера — только 2xx и 304',
      complete: true,
    })
  })
  it('translates a templated note and one whose last argument is empty', () => {
    const r = engine.translate('RewriteCond %{REQUEST_FILENAME} -l is not converted', 'ru')
    expect(r.complete).toBe(true)
    expect(r.text).toBe('RewriteCond %{REQUEST_FILENAME} -l не переводится')
    expect(engine.translate('AddType text/html .html .htm — types and handlers are set by the destination server: check manually', 'ru').text).toBe(
      'AddType text/html .html .htm — типы и обработчики задаёт сервер назначения: проверьте вручную',
    )
  })
  it('parseMap counts keys and reports a binary file', () => {
    expect(engine.parseMap('txt', 'r.txt', 'a 1\nb 2\n  c 3\n# d 4\ne\n')).toEqual({ entries: 2, error: '' })
    const bin = engine.parseMap('dbm', 'r.dbm', 'a\0b')
    expect(bin.entries).toBe(0)
    expect(bin.error).toBe('table r.dbm: a binary file — give the text source httxt2dbm built it from')
    expect(engine.translate(bin.error, 'ru').complete).toBe(true)
    expect(engine.parseMap('dbm', 'r.dbm', 'a\0b', 'ru').error).toMatch(/^таблица r\.dbm: /)
    expect(engine.parseMap('dbm', 'r.dbm', 'a\0b', 'en').error).toBe('table r.dbm: a binary file — give the text source httxt2dbm built it from')
    expect(engine.parseMap('txt', 'r.txt', 'x'.repeat(2 * 1024 * 1024 + 1), 'en').error).toMatch(/^table r\.txt: larger than 2 MB/)
  })
})
