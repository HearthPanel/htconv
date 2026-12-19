// SPDX-License-Identifier: Apache-2.0
// A field with line numbers and highlighting of flagged lines. The text itself is a plain <textarea> (keyboard, selection,
// paste and screen readers work as usual); numbers and highlighting are layers beside and under it.

export class Editor {
  readonly textarea: HTMLTextAreaElement
  private gutter: HTMLElement
  private backdrop: HTMLElement | null
  private flags = new Map<number, string>()
  private lines = 0
  // whether the field may be scrolled: until it is, nothing reads its scroll position, so building the page does not
  // force the browser to lay it out in the middle of the script (a long task on a slow phone)
  private scrolled = false

  constructor(root: HTMLElement) {
    this.textarea = root.querySelector('textarea')!
    this.gutter = root.querySelector('.gutter')!
    this.backdrop = root.querySelector('.backdrop')
    this.textarea.addEventListener('scroll', () => {
      this.scrolled = true
      this.syncScroll()
    })
    this.textarea.addEventListener('input', () => this.render())
    new ResizeObserver(() => this.syncScroll()).observe(this.textarea)
    this.render()
  }

  get value(): string {
    return this.textarea.value
  }

  set value(v: string) {
    this.textarea.value = v
    if (this.scrolled || document.activeElement === this.textarea) {
      this.textarea.scrollTop = 0
      this.textarea.scrollLeft = 0
      this.scrolled = false
    }
    this.render()
  }

  /** Flagged lines (from 1) and the reason for the tooltip. */
  setFlags(flags: Map<number, string>): void {
    this.flags = flags
    this.lines = -1
    this.render()
  }

  private lineHeight(): number {
    return parseFloat(getComputedStyle(this.textarea).lineHeight) || 21
  }

  private render(): void {
    const n = this.textarea.value.split('\n').length
    if (n === this.lines) return
    this.lines = n
    const g = document.createDocumentFragment()
    for (let i = 1; i <= n; i++) {
      const d = document.createElement('div')
      d.textContent = String(i)
      const reason = this.flags.get(i)
      if (reason !== undefined) {
        d.className = 'flag'
        d.title = reason
      }
      g.append(d)
    }
    this.gutter.replaceChildren(g)
    if (this.backdrop) {
      const b = document.createDocumentFragment()
      // read only when there is a bar to place: reading it makes the browser lay the page out there and then
      let lh = 0
      for (const line of this.flags.keys()) {
        if (line < 1 || line > n) continue
        lh ||= this.lineHeight()
        const bar = document.createElement('div')
        bar.className = 'flag-bar'
        bar.style.top = `${(line - 1) * lh}px`
        bar.style.height = `${lh}px`
        b.append(bar)
      }
      this.backdrop.replaceChildren(b)
    }
    this.syncScroll()
  }

  private syncScroll(): void {
    if (!this.scrolled) {
      this.gutter.style.transform = ''
      if (this.backdrop) this.backdrop.style.transform = ''
      return
    }
    const { scrollTop, scrollLeft } = this.textarea
    this.gutter.style.transform = `translateY(${-scrollTop}px)`
    if (this.backdrop) this.backdrop.style.transform = `translate(${-scrollLeft}px, ${-scrollTop}px)`
  }

  /** Focus a line: select it and scroll to it. */
  gotoLine(line: number): void {
    const text = this.textarea.value
    let start = 0
    for (let i = 1; i < line; i++) {
      const nl = text.indexOf('\n', start)
      if (nl < 0) break
      start = nl + 1
    }
    let end = text.indexOf('\n', start)
    if (end < 0) end = text.length
    this.textarea.focus({ preventScroll: true })
    this.textarea.setSelectionRange(start, end)
    const lh = this.lineHeight()
    this.textarea.scrollTop = Math.max(0, (line - 1) * lh - this.textarea.clientHeight / 3)
    this.textarea.scrollLeft = 0
    this.scrolled = true
    this.syncScroll()
  }
}
