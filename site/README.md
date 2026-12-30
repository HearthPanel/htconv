# htconv

.htaccess ⇄ nginx converter that runs in the browser: https://htconv.dev. Rewrites, redirects, access rules and
headers are converted with real Apache and nginx semantics; what cannot be expressed exactly is listed with a line
number and a reason. The converter core is Go compiled to WebAssembly; the rules never leave the browser.

## Requirements

- Node.js 26+ and npm (`engines` in `package.json`; the site is built and tested on Node.js 26);
- Go 1.27+ — only to build the core (`npm run wasm`).

## Commands

| Command | What it does |
|---|---|
| `npm ci` | install dependencies |
| `npm run wasm` | build the core into `src/wasm/` (`htconv.wasm`, `wasm_exec.js`) and the message catalog |
| `npm run dev` | dev server, http://localhost:5173/preview/ |
| `npm test` | unit tests (Vitest, need the built core) |
| `npm run build` | site into `dist/` (`HTCONV_BASE=/` — for the server root, default `/preview/`) |
| `npm run dates` | update `<lastmod>` dates in `src/sitemap-dates.json` for pages whose text changed (commit the file; the root build with `HTCONV_INDEX=1` stops if it is out of date) |
| `npm run e2e` | browser tests (Playwright) on the built site |
| `npm run offline` | offline archive `dist-offline/htconv-offline-<version>-<core>.zip` |

## Offline

The archive is the same site without the “report a wrong conversion” form and without any request outside its folder.
Browsers do not run it from `file://` (module scripts and WebAssembly are blocked for local files), so unpack it and
serve the folder with any static server:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

then open http://127.0.0.1:8000/ (Russian: `/ru/`). The archive has its own README with the same steps.

## Configuration

`support.json` — donation links (an empty `url` hides a link), the "Our projects" block (`projects`) and the
repository link (`source`).

## License

Apache License 2.0 — see `LICENSE` and `NOTICE` in the repository root.
