// SPDX-License-Identifier: Apache-2.0
// Elements of the converter page. Each is looked up on first use, so importing a converter module does not touch the DOM
// (the pure parts of those modules are tested in Node).

import { Editor } from '../editor'

const $ = <T extends HTMLElement>(sel: string) => document.querySelector<T>(sel)!

/** An object whose fields are computed on first access and then kept. */
function lazy<T extends object>(make: { [K in keyof T]: () => T[K] }): T {
  const out = {} as T
  for (const key of Object.keys(make) as (keyof T)[]) {
    let value: T[typeof key] | undefined
    let done = false
    Object.defineProperty(out, key, {
      get: () => {
        if (!done) {
          value = make[key]()
          done = true
        }
        return value
      },
    })
  }
  return out
}

export const dom = lazy({
  input: () => new Editor($('#input-editor')),
  output: () => new Editor($('#output-editor')),
  inputEditor: () => $('#input-editor'),
  inputLabel: () => $<HTMLLabelElement>('#input-label'),
  outputLabel: () => $('#output-label'),
  status: () => $('#status'),
  notes: () => $<HTMLOListElement>('#notes'),
  examples: () => $<HTMLSelectElement>('#examples'),
  copy: () => $<HTMLButtonElement>('#copy'),
  download: () => $<HTMLButtonElement>('#download'),
  swap: () => $<HTMLButtonElement>('#swap'),
  clear: () => $<HTMLButtonElement>('#clear'),
  optNginx: () => $<HTMLSelectElement>('#opt-nginx'),
  optInherit: () => $<HTMLInputElement>('#opt-inherit'),
  optPhp: () => $<HTMLInputElement>('#opt-php'),
  phpErr: () => $('#php-err'),
  filesWrap: () => $('#files-wrap'),
  files: () => $<HTMLOListElement>('#files'),
  fileAdd: () => $<HTMLButtonElement>('#file-add'),
  folderOpen: () => $<HTMLButtonElement>('#folder-open'),
  folderInput: () => $<HTMLInputElement>('#folder-input'),
  folderStatus: () => $('#folder-status'),
  mapsList: () => $<HTMLUListElement>('#maps-list'),
  mapsMissing: () => $('#maps-missing'),
  mapsStatus: () => $('#maps-status'),
  mapAdd: () => $<HTMLButtonElement>('#map-add'),
  mapInput: () => $<HTMLInputElement>('#map-input'),
})
