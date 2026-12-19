// SPDX-License-Identifier: Apache-2.0
// Shared by all pages: language, theme (system / light / dark), menu (burger on narrow screens).
// The page address sets the language: English at the root, Russian in /ru/ (that is how search engines see them). The switch leads
// to the same page in another language (<link rel="alternate" hreflang>) and remembers the choice. With no choice, if the browser
// asks for another language, a "This page in <language>" link is shown — without an automatic redirect.

import { applyI18n, detectLang, lang, LANGS, savedLang, setLang, t } from './i18n/i18n'

const THEME_KEY = 'htconv.theme'
const THEMES = ['auto', 'light', 'dark'] as const
type Theme = (typeof THEMES)[number]

function storedTheme(): Theme {
  try {
    const v = localStorage.getItem(THEME_KEY)
    if (v === 'light' || v === 'dark') return v
  } catch {
    /* no storage — follow the system */
  }
  return 'auto'
}

function applyTheme(theme: Theme, btn: HTMLElement | null): void {
  if (theme === 'auto') delete document.documentElement.dataset.theme
  else document.documentElement.dataset.theme = theme
  if (btn) {
    btn.dataset.i18nAttr = `aria-label:theme.${theme};title:theme.${theme}`
    btn.setAttribute('aria-label', t(`theme.${theme}`))
    btn.title = t(`theme.${theme}`)
  }
}

/** Page header and menu; onLang is called after the language changes. */
/** Address of the same page in language code — on the current host (hreflang has the production address, but the page may be opened locally). */
function alternate(code: string): string | null {
  const href = document.querySelector<HTMLLinkElement>(`link[rel="alternate"][hreflang="${code}"]`)?.href
  return href ? location.origin + new URL(href).pathname : null
}

/** Link to the page in the browser's language, if it differs from the page language and the user has not chosen a language. */
function offerLang(): void {
  const hint = document.querySelector<HTMLAnchorElement>('#lang-hint')
  if (!hint || savedLang()) return
  const list = navigator.languages?.length ? navigator.languages : [navigator.language]
  const want = detectLang(list.filter(Boolean))
  const href = want !== lang() ? alternate(want) : null
  if (!href) return
  const dict = LANGS.find((l) => l.code === want)!.dict
  // the full text, and a short one (the language code) that the CSS shows where the header is tight;
  // the name a screen reader reads and the tooltip are the full text either way
  const text = dict['nav.otherLang']
  const full = document.createElement('span')
  full.className = 'lang-hint-full'
  full.textContent = text
  const short = document.createElement('span')
  short.className = 'lang-hint-short'
  short.textContent = want.toUpperCase()
  hint.replaceChildren(full, short)
  hint.title = text
  hint.setAttribute('aria-label', text)
  hint.lang = want
  hint.href = href
  hint.hidden = false
  hint.addEventListener('click', () => setLang(want, true))
}

function initMenu(): void {
  const header = document.querySelector<HTMLElement>('.site-header')
  const btn = document.querySelector<HTMLButtonElement>('#menu-btn')
  if (!header || !btn) return
  const set = (open: boolean) => {
    header.classList.toggle('menu-open', open)
    btn.setAttribute('aria-expanded', String(open))
  }
  btn.addEventListener('click', () => set(!header.classList.contains('menu-open')))
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && header.classList.contains('menu-open')) {
      set(false)
      btn.focus()
    }
  })
  document.addEventListener('click', (e) => {
    if (!header.contains(e.target as Node)) set(false)
  })
}

export function initSite(onLang?: () => void): void {
  setLang(document.documentElement.lang || 'en')

  const select = document.querySelector<HTMLSelectElement>('#lang')
  if (select) {
    // the build writes the list into the page; filled here only where it did not (an older page, a test page)
    if (!select.options.length) for (const l of LANGS) select.add(new Option(l.name, l.code, false, l.code === lang()))
    select.value = lang()
    select.addEventListener('change', () => {
      const href = alternate(select.value)
      setLang(select.value, true)
      if (href) {
        location.href = href + location.hash
        return
      }
      // no addresses for other languages (should not happen) — translate in place
      applyI18n()
      applyTheme(storedTheme(), themeBtn)
      onLang?.()
    })
  }

  const themeBtn = document.querySelector<HTMLElement>('#theme')
  let theme = storedTheme()
  applyTheme(theme, themeBtn)
  themeBtn?.addEventListener('click', () => {
    theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length]
    try {
      if (theme === 'auto') localStorage.removeItem(THEME_KEY)
      else localStorage.setItem(THEME_KEY, theme)
    } catch {
      /* for this page only */
    }
    applyTheme(theme, themeBtn)
  })

  const page = document.body.dataset.page
  document.querySelectorAll<HTMLAnchorElement>('.site-nav a').forEach((a) => {
    if (a.dataset.page === page) a.setAttribute('aria-current', 'page')
  })

  initMenu()
  applyI18n()
  offerLang()
}
