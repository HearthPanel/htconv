// SPDX-License-Identifier: Apache-2.0
// Site images from the HearthPanel S2 mark (HearthPanel palette), drawn in Chromium:
//   public/og.png (1200×630) — the social card;
//   public/favicon.svg, public/favicon.ico (16/32/48) — the tab and search results icon;
//   public/apple-touch-icon.png (180, no rounding — iOS rounds it itself);
//   public/icons/icon-192.png, icon-512.png (rounded tile), maskable-512.png (full bleed, mark in the safe zone).
// Run after changing the design: node tools/og-image.mjs (PW_CHANNEL=chrome — the installed Chrome).
import { chromium } from '@playwright/test'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'

const out = resolve(import.meta.dirname, '../public')
mkdirSync(`${out}/icons`, { recursive: true })

const TILE = '#3A4048'
/** The mark's three plates; side/mid are fills, edge is the outline (the background color under the mark). */
const plates = (side, mid, edge) =>
  `<g transform="translate(0 5) skewY(-18)" stroke="${edge}" stroke-width="1.3">` +
  `<rect x="3" y="6" width="13" height="9" rx="2.5" fill="${side}"/>` +
  `<rect x="9" y="12" width="13" height="9" rx="2.5" fill="${mid}"/>` +
  `<rect x="15" y="18" width="13" height="9" rx="2.5" fill="${side}"/></g>`
/** Icon in a tile (like hearthpanel-icon.svg); rx=0 — full bleed; scale — mark size within the tile. */
const iconSvg = ({ rx = 7, scale = 0.7 } = {}) => {
  const t = 16 - 16 * scale
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="${rx}" fill="${TILE}"/>` +
    `<g transform="translate(${t + 0.2} ${t - 0.5}) scale(${scale})">${plates('#EDE6DF', '#E0895E', TILE)}</g></svg>`
}

const card = `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
  body { margin: 0; width: 1200px; height: 630px; font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    background: #111827; color: #EDE6DF; display: flex; flex-direction: column; justify-content: center; padding: 0 84px; box-sizing: border-box; }
  .logo { display: flex; align-items: center; gap: 22px; font: 700 64px ui-monospace, Menlo, monospace; } .logo span { color: #E0895E; }
  .logo svg { width: 84px; height: 84px; }
  h1 { font-size: 72px; line-height: 1.08; margin: 28px 0 22px; letter-spacing: -1px; }
  h1 code { font-family: ui-monospace, Menlo, monospace; color: #E0895E; }
  p { font-size: 32px; color: #A9B0BB; margin: 0; }
  .bar { position: absolute; left: 0; right: 0; bottom: 0; height: 14px; background: #B76E4A; }
  .tags { margin-top: 36px; display: flex; gap: 14px; }
  .tags b { font-weight: 500; font-size: 26px; border: 2px solid #3A4048; border-radius: 10px; padding: 8px 18px; color: #EDE6DF; }
</style></head><body>
  <div class="logo"><svg viewBox="0 0 32 32">${plates('#EDE6DF', '#E0895E', '#111827')}</svg><div>ht<span>conv</span></div></div>
  <h1><code>.htaccess</code> ⇄ nginx<br>converter</h1>
  <p>Real rewrite &amp; redirect semantics, line-by-line notes.</p>
  <div class="tags"><b>Free</b><b>Both ways</b><b>Runs in your browser</b><b>Open source</b></div>
  <div class="bar"></div>
</body></html>`

const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || undefined })
const page = await browser.newPage({ viewport: { width: 1200, height: 630 } })
await page.setContent(card)
await page.screenshot({ path: `${out}/og.png` })

/** SVG → PNG size×size (transparent background around the rounded tile). */
async function png(svg, size) {
  await page.setViewportSize({ width: size, height: size })
  await page.setContent(`<!DOCTYPE html><html><body style="margin:0;background:transparent">` +
    `<img src="data:image/svg+xml,${encodeURIComponent(svg)}" width="${size}" height="${size}" style="display:block"></body></html>`)
  await page.waitForFunction(() => document.images[0].complete)
  return page.screenshot({ omitBackground: true })
}

writeFileSync(`${out}/favicon.svg`, iconSvg() + '\n')
writeFileSync(`${out}/apple-touch-icon.png`, await png(iconSvg({ rx: 0 }), 180))
writeFileSync(`${out}/icons/icon-192.png`, await png(iconSvg(), 192))
writeFileSync(`${out}/icons/icon-512.png`, await png(iconSvg(), 512))
// maskable: the safe zone is a circle of 80 % of the field; a mark at 0.56 of the tile fits in it
writeFileSync(`${out}/icons/maskable-512.png`, await png(iconSvg({ rx: 0, scale: 0.56 }), 512))

// favicon.ico: PNG inside ICO (supported by all modern browsers), sizes 16, 32, 48
const sizes = [16, 32, 48]
const images = []
for (const s of sizes) images.push(await png(iconSvg(), s))
const head = Buffer.alloc(6 + 16 * sizes.length)
head.writeUInt16LE(0, 0); head.writeUInt16LE(1, 2); head.writeUInt16LE(sizes.length, 4)
let offset = head.length
sizes.forEach((s, i) => {
  const e = 6 + 16 * i
  head.writeUInt8(s, e); head.writeUInt8(s, e + 1); head.writeUInt8(0, e + 2); head.writeUInt8(0, e + 3)
  head.writeUInt16LE(1, e + 4); head.writeUInt16LE(32, e + 6)
  head.writeUInt32LE(images[i].length, e + 8); head.writeUInt32LE(offset, e + 12)
  offset += images[i].length
})
writeFileSync(`${out}/favicon.ico`, Buffer.concat([head, ...images]))

await browser.close()
console.log('public/: og.png, favicon.svg, favicon.ico, apple-touch-icon.png, icons/icon-192.png, icons/icon-512.png, icons/maskable-512.png')
