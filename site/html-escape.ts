// HTML escaping for pages rendered at build time (html-plugin, news, CMS and changelog pages).

/** Escapes text for HTML element content: &, < and >. */
export const esc = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

/** Escapes text for a double-quoted HTML attribute value: esc plus ". */
export const attr = (s: string): string => esc(s).replace(/"/g, '&quot;')
