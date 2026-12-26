import { describe, expect, it } from 'vitest'
import { MAX_FILE_BYTES, MAX_FILES, checkDirs, pickFolder, sortByDir } from './cards'

describe('checkDirs', () => {
  it('takes cards with a directory and rules, cleaning the directory', () => {
    const r = checkDirs([
      { dir: '/', text: 'RewriteEngine On' },
      { dir: 'blog/', text: 'Deny from all' },
    ])
    expect(r.errors).toEqual([null, null])
    expect(r.files).toEqual([
      { dir: '/', text: 'RewriteEngine On' },
      { dir: '/blog/', text: 'Deny from all' },
    ])
  })

  it('skips empty cards; an empty directory is an error only when the card has rules', () => {
    expect(checkDirs([{ dir: '', text: '  ' }, { dir: '/', text: 'x' }])).toEqual({ errors: [null, null], files: [{ dir: '/', text: 'x' }] })
    const r = checkDirs([{ dir: ' ', text: 'x' }])
    expect(r.errors).toEqual([{ key: 'conv.file.dirEmpty' }])
    expect(r.files).toBeNull()
  })

  it('flags an invalid and a repeated directory, the first card wins', () => {
    const r = checkDirs([
      { dir: '/a', text: 'x' },
      { dir: '/../etc', text: 'x' },
      { dir: 'a', text: '' },
    ])
    expect(r.errors[0]).toBeNull()
    expect(r.errors[1]).toEqual({ key: 'conv.file.dirInvalid' })
    expect(r.errors[2]).toEqual({ key: 'conv.file.dirDup', params: { file: '/a/.htaccess' } })
    expect(r.files).toBeNull()
  })
})

describe('pickFolder', () => {
  const f = (path: string, size = 10) => ({ name: path.split('/').pop()!, path, size })

  it('takes every .htaccess, the directory is the path inside the chosen folder', () => {
    const r = pickFolder([f('site/.htaccess'), f('site/index.php'), f('site/blog/.htaccess')])
    expect(r).toEqual({ picks: [{ index: 0, dir: '/' }, { index: 2, dir: '/blog/' }], skipped: 0 })
  })

  it('skips too large files', () => {
    expect(pickFolder([f('site/.htaccess', MAX_FILE_BYTES + 1), f('site/a/.htaccess')])).toEqual({ picks: [{ index: 1, dir: '/a/' }], skipped: 1 })
  })

  it('reports no .htaccess and too many', () => {
    expect(pickFolder([f('site/index.php')])).toEqual({ error: 'none' })
    const many = Array.from({ length: MAX_FILES + 1 }, (_, i) => f(`site/d${i}/.htaccess`))
    expect(pickFolder(many)).toEqual({ error: 'tooMany', count: MAX_FILES + 1 })
  })
})

it('sortByDir orders by directory in byte order', () => {
  const files = [{ dir: '/b', text: '' }, { dir: '/B', text: '' }, { dir: '/', text: '' }, { dir: '/a/b', text: '' }]
  expect(sortByDir(files).map((x) => x.dir)).toEqual(['/', '/B', '/a/b', '/b'])
})
