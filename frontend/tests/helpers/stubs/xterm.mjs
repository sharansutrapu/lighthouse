// Recording fake of @xterm/xterm (the real one is a browser bundle that needs a
// canvas). Every Terminal is pushed onto globalThis.__terminals (and its alias
// globalThis.__xterms) so tests can inspect what the component did with it.
export class Terminal {
  constructor(options) {
    this.options = options;
    this.cols = options?.cols ?? 80;
    this.rows = options?.rows ?? 24;
    this.writes = [];
    this.lines = [];
    this.resizes = [];
    this.resets = 0;
    this.cleared = 0;
    this.disposed = false;
    this.focused = false;
    this.host = null;
    this.opened = null;
    (globalThis.__terminals ||= []).push(this);
    (globalThis.__xterms ||= []).push(this);
  }

  loadAddon() {}

  open(element) {
    this.host = element;
    this.opened = element;
  }

  write(data) {
    this.writes.push(String(data));
  }

  writeln(data) {
    this.lines.push(String(data));
  }

  resize(cols, rows) {
    this.cols = cols;
    this.rows = rows;
    this.resizes.push([cols, rows]);
  }

  reset() {
    this.resets += 1;
    this.writes = [];
  }

  clear() {
    this.cleared += 1;
  }

  focus() {
    this.focused = true;
  }

  dispose() {
    this.disposed = true;
  }

  onData(fn) {
    this.dataHandler = fn;
  }

  onResize(fn) {
    this.resizeHandler = fn;
  }
}
