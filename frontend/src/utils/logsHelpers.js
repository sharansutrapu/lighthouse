import AnsiToHtml from 'ansi-to-html';

const ansiConverter = new AnsiToHtml({
  fg: '#e2e8f0',
  bg: 'transparent',
  newline: false,
  escapeXML: false,
  stream: false,
});

const ANSI_STRIP_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const DOCKER_TS_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s(.*)$/;
const KV_LEVEL_RE = /\b(?:level|lvl|severity)=["']?(fatal|panic|crit(?:ical)?|err(?:or)?|warn(?:ing)?|info|notice|debug|trace)["']?/i;
const MARKER_ERROR_RE = /(?:^|[\s[|:(])(FATAL|PANIC|CRITICAL|ERROR|ERR)(?:$|[\s\]|:),])/i;
const MARKER_WARN_RE = /(?:^|[\s[|:(])(WARNING|WARN)(?:$|[\s\]|:),])/i;
const MARKER_INFO_RE = /(?:^|[\s[|:(])(INFO|NOTICE)(?:$|[\s\]|:),])/i;
const MARKER_DEBUG_RE = /(?:^|[\s[|:(])(DEBUG|TRACE)(?:$|[\s\]|:),])/i;

const STACK_CONT_RE = /^(?:\s+at\s+\S+|Caused by:\s+|\s+\.\.\.\s+\d+\s+more|\s+File ".*", line \d+|\s+\S+\.go:\d+|created by \S+|\t+|\s{2,}\S)/;

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function stripAnsi(str) {
  return String(str ?? '').replace(ANSI_STRIP_RE, '');
}

export function splitDockerTimestamp(line) {
  const m = DOCKER_TS_RE.exec(String(line ?? ''));
  if (!m) return { timestamp: '', body: String(line ?? '') };
  return { timestamp: m[1], body: m[2] };
}

export function normalizeLevel(raw) {
  switch (String(raw ?? '').trim().toLowerCase()) {
    case 'fatal':
    case 'panic':
    case 'crit':
    case 'critical':
    case 'err':
    case 'error':
    case 'emerg':
    case 'alert':
      return 'error';
    case 'warn':
    case 'warning':
      return 'warn';
    case 'info':
    case 'notice':
      return 'info';
    case 'debug':
    case 'trace':
      return 'debug';
    default:
      return '';
  }
}

export function tryParseJsonLog(line) {
  const { body } = splitDockerTimestamp(line);
  const clean = stripAnsi(body).trim();
  if (!clean.startsWith('{') || !clean.endsWith('}')) return null;
  try {
    const obj = JSON.parse(clean);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    return {
      raw: obj,
      pretty: JSON.stringify(obj, null, 2),
      level: normalizeLevel(obj.level || obj.severity || obj.lvl || obj['log.level']),
      msg: typeof obj.msg === 'string' ? obj.msg : typeof obj.message === 'string' ? obj.message : '',
      timestamp: typeof obj.time === 'string' ? obj.time : typeof obj.timestamp === 'string' ? obj.timestamp : '',
    };
  } catch {
    return null;
  }
}

export function detectLogLevel(line) {
  const parsed = tryParseJsonLog(line);
  if (parsed?.level) return parsed.level;
  const { body } = splitDockerTimestamp(line);
  const clean = stripAnsi(body);
  const kv = KV_LEVEL_RE.exec(clean);
  if (kv) return normalizeLevel(kv[1]);
  if (MARKER_ERROR_RE.test(clean)) return 'error';
  if (MARKER_WARN_RE.test(clean)) return 'warn';
  if (MARKER_INFO_RE.test(clean)) return 'info';
  if (MARKER_DEBUG_RE.test(clean)) return 'debug';
  return '';
}

export function groupLogEntries(lines) {
  const entries = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = String(lines[i] ?? '');
    const { timestamp, body } = splitDockerTimestamp(raw);
    const clean = stripAnsi(body);
    const isJson = tryParseJsonLog(raw) !== null;
    const isHeader = clean.startsWith('Traceback (most recent call last):') || clean.startsWith('goroutine ');
    if (entries.length > 0 && !isJson && !isHeader && STACK_CONT_RE.test(clean)) {
      const prev = entries[entries.length - 1];
      prev.lineEnd = i + 1;
      prev.text += '\n' + body;
      prev.raw += '\n' + raw;
      continue;
    }
    entries.push({
      lineStart: i + 1,
      lineEnd: i + 1,
      timestamp,
      level: detectLogLevel(raw),
      text: body,
      raw,
      isJson,
    });
  }
  return entries;
}

export function compileLogSearch(query, opts = {}) {
  const q = String(query ?? '');
  if (!q) return { regex: null, error: '' };
  if (q.length > 256) return { regex: null, error: 'Search query exceeds 256 characters' };
  const flags = opts.caseSensitive ? 'g' : 'gi';
  try {
    let source = opts.regex ? q : q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (opts.wholeWord) {
      source = `\\b(?:${source})\\b`;
    }
    return { regex: new RegExp(source, flags), error: '' };
  } catch (err) {
    return { regex: null, error: err?.message || 'Invalid regular expression' };
  }
}

export function renderLogLineHtml(text, opts = {}) {
  const escaped = escapeHtml(text);
  let html = opts.ansi !== false ? ansiConverter.toHtml(escaped) : escaped.replace(ANSI_STRIP_RE, '');
  if (opts.searchRegex) {
    const re = new RegExp(opts.searchRegex.source, opts.searchRegex.flags.includes('g') ? opts.searchRegex.flags : opts.searchRegex.flags + 'g');
    html = html.replace(/(<[^>]+>)|([^<]+)/g, (m, tag, txt) => {
      if (tag) return tag;
      return txt.replace(re, (match) => `<mark class="log-highlight">${match}</mark>`);
    });
  }
  return html;
}

export function stepMatchIndex(current, total, direction = 1) {
  if (!total || total <= 0) return -1;
  if (current < 0 || current >= total) return direction >= 0 ? 0 : total - 1;
  return (current + (direction >= 0 ? 1 : -1) + total) % total;
}

export function serializeLogViewParams(view = {}) {
  const params = new URLSearchParams();
  if (view.id) params.set('view', String(view.id));
  if (view.containers?.length) params.set('c', view.containers.join(','));
  if (view.query) params.set('q', view.query);
  if (view.regex) params.set('regex', '1');
  if (view.caseSensitive) params.set('case', '1');
  if (view.wholeWord) params.set('word', '1');
  if (view.level) params.set('level', view.level);
  return params.toString();
}

export function parseLogViewParams(search) {
  const params = new URLSearchParams(String(search ?? '').replace(/^\?/, ''));
  const rawContainers = params.get('c') || '';
  return {
    viewId: params.get('view') || '',
    containers: rawContainers ? rawContainers.split(',').map((s) => s.trim()).filter(Boolean) : [],
    query: params.get('q') || '',
    regex: params.get('regex') === '1' || params.get('regex') === 'true',
    caseSensitive: params.get('case') === '1' || params.get('case') === 'true',
    wholeWord: params.get('word') === '1' || params.get('word') === 'true',
    level: normalizeLevel(params.get('level') || ''),
  };
}
