// Parsing and formatting of the small text formats the editor's inputs use:
// command lines, sizes, CPU counts and durations. Pure and dependency-free so
// it can be unit-tested with `node --test`.

const SAFE_ARG = /^[A-Za-z0-9_@%+=:,./-]+$/;

// splitArgs splits a command line into arguments the way a POSIX shell does for
// quotes and backslashes. Nothing is expanded: `$HOME` and `$(x)` stay text.
export function splitArgs(text) {
  const src = String(text ?? '');
  const args = [];
  let cur = '';
  let inToken = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') {
      cur += i + 1 < src.length ? src[++i] : '\\';
      inToken = true;
    } else if (c === "'") {
      const end = src.indexOf("'", i + 1);
      if (end < 0) return { args, error: 'Unterminated single quote' };
      cur += src.slice(i + 1, end);
      i = end;
      inToken = true;
    } else if (c === '"') {
      let j = i + 1;
      let closed = false;
      for (; j < src.length; j++) {
        const d = src[j];
        if (d === '\\' && j + 1 < src.length && '"\\$`'.includes(src[j + 1])) {
          cur += src[++j];
        } else if (d === '"') {
          closed = true;
          break;
        } else {
          cur += d;
        }
      }
      if (!closed) return { args, error: 'Unterminated double quote' };
      i = j;
      inToken = true;
    } else if (/\s/.test(c)) {
      if (inToken) {
        args.push(cur);
        cur = '';
        inToken = false;
      }
    } else {
      cur += c;
      inToken = true;
    }
  }
  if (inToken) args.push(cur);
  return { args, error: '' };
}

// joinArgs is the inverse of splitArgs: it quotes only what needs quoting, so
// splitArgs(joinArgs(args)).args equals args for any list of strings.
export function joinArgs(args) {
  return (args || [])
    .map((a) => {
      const s = String(a);
      if (s === '') return "''";
      return SAFE_ARG.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`;
    })
    .join(' ');
}

const KIB = 1024;
const SIZE_UNITS = {
  '': 1, b: 1,
  k: KIB, kb: KIB, kib: KIB,
  m: KIB ** 2, mb: KIB ** 2, mib: KIB ** 2,
  g: KIB ** 3, gb: KIB ** 3, gib: KIB ** 3,
  t: KIB ** 4, tb: KIB ** 4, tib: KIB ** 4,
};

// parseBytes reads "512", "512m", "1.5g" or "2 GiB" and returns a byte count.
// An empty text means "no limit" (0); anything unreadable returns null.
export function parseBytes(text) {
  const s = String(text ?? '').trim().toLowerCase();
  if (s === '') return 0;
  const m = /^(\d+(?:\.\d+)?)\s*([a-z]*)$/.exec(s);
  if (!m) return null;
  const unit = SIZE_UNITS[m[2]];
  if (unit === undefined) return null;
  const n = Math.round(parseFloat(m[1]) * unit);
  return Number.isSafeInteger(n) ? n : null;
}

// formatBytesInput renders a byte count in the compact form Docker accepts
// ("512m", "2g"); the result always parses back to the same number.
export function formatBytesInput(n) {
  if (!Number.isFinite(n) || n <= 0) return '';
  for (const [suffix, size] of [['g', KIB ** 3], ['m', KIB ** 2], ['k', KIB]]) {
    if (n % size === 0) return `${n / size}${suffix}`;
  }
  return String(n);
}

// parseSwap is parseBytes plus -1 / "unlimited" for unlimited swap.
export function parseSwap(text) {
  const s = String(text ?? '').trim().toLowerCase();
  if (s === '-1' || s === 'unlimited') return -1;
  return parseBytes(s);
}

export function formatSwapInput(n) {
  return n === -1 ? '-1' : formatBytesInput(n);
}

// parseCPUs converts a CPU count such as "1.5" to Docker's nano CPUs.
export function parseCPUs(text) {
  const s = String(text ?? '').trim();
  if (s === '') return 0;
  if (!/^\d+(?:\.\d+)?$/.test(s)) return null;
  const nano = Math.round(parseFloat(s) * 1e9);
  return Number.isSafeInteger(nano) ? nano : null;
}

export function formatCPUs(nano) {
  if (!Number.isFinite(nano) || nano <= 0) return '';
  return (nano / 1e9).toFixed(9).replace(/\.?0+$/, '');
}

const DURATION_MS = { ns: 1e-6, us: 1e-3, 'µs': 1e-3, ms: 1, s: 1000, m: 60000, h: 3600000 };

// parseDuration reads Go-style durations ("30s", "1m30s", "250ms") and bare
// seconds ("30") and returns milliseconds. Empty means "use the default" (0);
// anything unreadable returns null.
export function parseDuration(text) {
  const s = String(text ?? '').trim();
  if (s === '') return 0;
  if (/^\d+$/.test(s)) return Number(s) * 1000;
  const part = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/y;
  let total = 0;
  let pos = 0;
  while (pos < s.length) {
    part.lastIndex = pos;
    const m = part.exec(s);
    if (!m) return null;
    total += parseFloat(m[1]) * DURATION_MS[m[2]];
    pos = part.lastIndex;
  }
  return total;
}

// parseIntField reads a whole number from an input; empty means 0 and anything
// else that is not an integer returns NaN so validation can flag it.
export function parseIntField(text) {
  const s = String(text ?? '').trim();
  if (s === '') return 0;
  return /^-?\d+$/.test(s) ? Number(s) : NaN;
}

export function isIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return !!m && m.slice(1).every((p) => Number(p) <= 255 && String(Number(p)) === p);
}

// isIPv6 relies on the URL parser, which validates the address syntax.
export function isIPv6(s) {
  if (!s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s)) return false;
  try {
    return new URL(`http://[${s}]/`).hostname !== '';
  } catch {
    return false;
  }
}

export const isIP = (s) => isIPv4(s) || isIPv6(s);
