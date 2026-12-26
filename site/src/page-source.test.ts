import { describe, expect, it } from 'vitest'
import { cmsPageSource, newsPageSource } from '../html-plugin.ts'

const list = (name: string) =>
  `<html><body class="x" data-page="${name}"><main>\n  <h1 data-i18n="${name}.title">List</h1>\n  <p class="lead" data-i18n-html="${name}.lead">Lead <a href="#">link</a></p>\n<!--${name}--><!--/${name}--></main></body></html>`

describe('subpage sources', () => {
  it('news: marks the body with the slug and drops the list heading and lead', () => {
    expect(newsPageSource(list('news'), '2026-12-19-release')).toBe(
      `<html><body class="x" data-page="news" data-news="2026-12-19-release"><main>\n<!--news--><!--/news--></main></body></html>`,
    )
  })
  it('cms: the same for a CMS page', () => {
    expect(cmsPageSource(list('cms'), 'wordpress')).toBe(
      `<html><body class="x" data-page="cms" data-cms="wordpress"><main>\n<!--cms--><!--/cms--></main></body></html>`,
    )
  })
  it('leaves another list page alone', () => {
    expect(cmsPageSource(list('news'), 'wordpress')).toBe(list('news'))
  })
  it('rejects bad ids', () => {
    expect(() => newsPageSource(list('news'), '../x')).toThrow(/bad slug/)
    expect(() => cmsPageSource(list('cms'), 'a"b')).toThrow(/bad id/)
  })
})
