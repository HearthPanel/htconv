// SPDX-License-Identifier: Apache-2.0
// Reading the person's files as text.

import { looksBinary } from './maps'

/**
 * Text of a file in UTF-8; null — it is in another encoding. File.text() would put U+FFFD in place of every foreign byte,
 * and a rule with a name in windows-1251 would silently turn into one that matches nothing: a closed file would open.
 * A binary file comes as is, with its zero bytes: the callers have their own message for it (looksBinary).
 */
export async function readText(file: Blob): Promise<string | null> {
  const bytes = await file.arrayBuffer()
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    const text = new TextDecoder().decode(bytes)
    return looksBinary(text) ? text : null
  }
}
