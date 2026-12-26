// SPDX-License-Identifier: Apache-2.0
// Wrapper of the WebAssembly core (cmd/htconv-wasm). The core sets the global function htconvConvert; here are
// loading, types and convert(). Notes, errors and output comments come translated by the core (options.lang; empty means English, the source language;
// dictionaries webrules/i18n/<lang>.json). The rules text stays in the page's memory: the network is needed only to load the .wasm itself.

export type Direction = 'apache2nginx' | 'nginx2apache'

/** Destination nginx (webrules.Options.NginxTarget): merge — nginx.org 1.29.3+ with add_header_inherit merge in server
 *  (default), headers-more — the headers-more module (more_set_headers), plain — older nginx without the module. */
export type NginxTarget = 'merge' | 'headers-more' | 'plain'

export interface ConvertOptions {
  /** Language of notes, errors and output comments: "ru" or not set — the core's own text, unknown — English. */
  lang?: string
  /** Destination nginx; not set — merge. */
  nginxTarget?: NginxTarget
  /** Deprecated: the same as nginxTarget: 'headers-more'. */
  headersMore?: boolean
  /** nginx source with add_header_inherit merge (nginx 1.29.3+). */
  headerInheritMerge?: boolean
  /** The site's PHP fastcgi_pass (webrules.Options.PHPPass): "script.php/path" targets get their own location with PATH_INFO.
   *  The core treats a value that does not look like an address as empty. */
  phpPass?: string
  /** RewriteMap tables for ${name:key} (.htaccess → nginx), as htconv convert --map. */
  maps?: MapTable[]
}

/** Kind of a RewriteMap table: txt — a text file, dbm — the text source httxt2dbm built the DBM file from. */
export type MapKind = 'txt' | 'dbm'

/** A RewriteMap table: name as in ${name:key}, file — its name for notes, text — the table itself. */
export interface MapTable {
  name: string
  kind: MapKind
  file: string
  text: string
}

/** Limits of the core (maxMaps, maxMapBytes in cmd/htconv-wasm). */
export const MAX_MAPS = 20
export const MAX_MAP_BYTES = 2 * 1024 * 1024

/** Allowed table name — as mapNameRe in cmd/htconv-wasm: no spaces, braces, ":", "|", "$", "%", "\\". */
export const MAP_NAME_RE = /^[^\s{}:|$%\\]{1,100}$/

/** Allowed fastcgi_pass value — as phpPassRe in cmd/htconv-wasm and on the report server. */
export const PHP_PASS_RE = /^(unix:\/[A-Za-z0-9/._-]{1,200}|[A-Za-z0-9._-]{1,253}(:[0-9]{1,5})?|\[[0-9A-Fa-f:.]{2,45}\]:[0-9]{1,5})$/

export interface Note {
  /** The note's file when converting several .htaccess files: "/blog/.htaccess"; empty for a single file. */
  file?: string
  line: number
  /** Text in the requested language. */
  text: string
  /** The core's original (English) text: for reports and lookups that do not depend on the language. */
  src?: string
  /** Part of the text had no translation and stays in English. */
  untranslated?: boolean
}

export interface ConvertResult {
  output: string
  notes: Note[]
  /** Parse error: the text is not converted. file — when converting several files; src — the original text. */
  error?: { message: string; line: number; file?: string; src?: string }
}

/** One .htaccess of a site: dir is the directory from the site root ("/", "/blog/"). */
export interface SiteFile {
  dir: string
  text: string
}

/** Directory from the field normalized to "/blog/", like CleanDir in the core; null — not allowed (.. or foreign characters). */
export function cleanDir(s: string): string | null {
  let d = s.trim().replaceAll('\\', '/')
  if (!d.startsWith('/')) d = '/' + d
  if (!d.endsWith('/')) d += '/'
  d = d.replace(/\/{2,}/g, '/')
  if (!/^\/(?:[\p{L}\p{N}._~@+-]+\/)*$/u.test(d)) return null
  if (d.split('/').some((seg) => seg === '.' || seg === '..')) return null
  return d
}

/** File name in the core's notes for a directory: "/blog/" → "/blog/.htaccess". */
export function fileName(dir: string): string {
  return dir + '.htaccess'
}

interface GoInstance {
  importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

declare global {
  // eslint-disable-next-line no-var
  var Go: { new (): GoInstance } | undefined
  // eslint-disable-next-line no-var
  var htconvConvert: ((direction: string, text: string, options?: ConvertOptions) => RawResult) | undefined
  // eslint-disable-next-line no-var
  var htconvConvertFiles: ((files: SiteFile[], options?: ConvertOptions) => RawResult) | undefined
  // eslint-disable-next-line no-var
  var htconvParseMap: ((kind: string, file: string, text: string, lang?: string) => { entries: number; error: string }) | undefined
  // eslint-disable-next-line no-var
  var htconvTranslate: ((text: string, lang: string) => { text: string; complete: boolean }) | undefined
  // eslint-disable-next-line no-var
  var htconvTranslateOutput: ((output: string, lang: string) => string) | undefined
}

interface RawResult {
  output: string
  notes: Note[]
  error: string
  errorSrc?: string
  errorLine: number
  errorFile?: string
}

export interface Engine {
  convert(direction: Direction, text: string, options?: ConvertOptions): ConvertResult
  /** Several .htaccess files of a site → one nginx config (.htaccess → nginx only). */
  convertFiles(files: SiteFile[], options?: ConvertOptions): ConvertResult
  /** Checks a RewriteMap table: how many keys it gives, or the error (a binary DBM file) in lang. */
  parseMap(kind: MapKind, file: string, text: string, lang?: string): { entries: number; error: string }
  /** Translates one core message (note or error); complete is false when part of it stays in English. */
  translate(text: string, lang: string): { text: string; complete: boolean }
  /** Translates the comments of converted output; directives stay as they are. */
  translateOutput(output: string, lang: string): string
}

/** Raw core answer → ConvertResult. */
export function normalize(raw: RawResult): ConvertResult {
  const notes: Note[] = (raw.notes ?? []).map((n) => {
    const x: Note = { line: Number(n.line) || 0, text: String(n.text) }
    if (n.file) x.file = String(n.file)
    if (n.src && n.src !== n.text) x.src = String(n.src)
    if (n.untranslated) x.untranslated = true
    return x
  })
  // by file (in order of appearance), within a file by line; notes without a line go last
  const order = new Map<string, number>()
  for (const n of notes) if (!order.has(n.file ?? '')) order.set(n.file ?? '', order.size)
  notes.sort((a, b) => order.get(a.file ?? '')! - order.get(b.file ?? '')! || (a.line || Infinity) - (b.line || Infinity))
  const res: ConvertResult = { output: raw.output ?? '', notes }
  if (raw.error) {
    res.error = { message: raw.error, line: Number(raw.errorLine) || 0 }
    if (raw.errorFile) res.error.file = String(raw.errorFile)
    if (raw.errorSrc && raw.errorSrc !== raw.error) res.error.src = String(raw.errorSrc)
  }
  return res
}

/**
 * Starts the core. source is the WebAssembly module: a Response (fetch, compiled while loading) or bytes.
 * wasm_exec.js (the Go class) must be loaded beforehand.
 */
export async function startEngine(source: Response | Promise<Response> | BufferSource): Promise<Engine> {
  if (!globalThis.Go) throw new Error('wasm_exec.js is not loaded')
  const go = new globalThis.Go()
  let instance: WebAssembly.Instance
  const src = await source
  if (typeof Response !== 'undefined' && src instanceof Response) {
    if (!src.ok) throw new Error(`HTTP ${src.status}`)
    if (WebAssembly.instantiateStreaming && src.headers.get('content-type')?.startsWith('application/wasm')) {
      instance = (await WebAssembly.instantiateStreaming(src, go.importObject)).instance
    } else {
      instance = (await WebAssembly.instantiate(await src.arrayBuffer(), go.importObject)).instance
    }
  } else {
    instance = (await WebAssembly.instantiate(src as BufferSource, go.importObject)).instance
  }
  void go.run(instance)
  if (typeof globalThis.htconvConvert !== 'function') throw new Error('converter did not start')
  const fn = globalThis.htconvConvert
  const fnFiles = globalThis.htconvConvertFiles
  const fnMap = globalThis.htconvParseMap
  const fnTr = globalThis.htconvTranslate
  const fnTrOut = globalThis.htconvTranslateOutput
  const opts = (o: ConvertOptions) =>
    ({
      lang: o.lang ?? '',      nginxTarget: o.nginxTarget ?? (o.headersMore ? 'headers-more' : 'merge'),
      headerInheritMerge: !!o.headerInheritMerge,
      phpPass: o.phpPass ?? '',
      maps: (o.maps ?? []).map((m) => ({ name: m.name, kind: m.kind, file: m.file, text: m.text })),
    }) as ConvertOptions
  return {
    convert(direction, text, options = {}) {
      return normalize(fn(direction, text, opts(options)))
    },
    convertFiles(files, options = {}) {
      if (typeof fnFiles !== 'function') return { output: '', notes: [], error: { message: 'converter is too old', line: 0 } }
      return normalize(fnFiles(files.map((f) => ({ dir: f.dir, text: f.text })), opts(options)))
    },
    parseMap(kind, file, text, lang = '') {
      if (typeof fnMap !== 'function') return { entries: 0, error: 'converter is too old' }
      const r = fnMap(kind, file, text, lang)
      return { entries: Number(r.entries) || 0, error: String(r.error ?? '') }
    },
    translate(text, lang) {
      if (typeof fnTr !== 'function') return { text, complete: false }
      const r = fnTr(text, lang)
      return { text: String(r.text), complete: !!r.complete }
    },
    translateOutput(output, lang) {
      return typeof fnTrOut === 'function' ? String(fnTrOut(output, lang)) : output
    },
  }
}
