import test from 'node:test';
import assert from 'node:assert/strict';
import {
  compileLogSearch,
  detectLogLevel,
  groupLogEntries,
  parseLogViewParams,
  renderLogLineHtml,
  serializeLogViewParams,
  stepMatchIndex,
  tryParseJsonLog,
} from '../src/utils/logsHelpers.js';

test('renderLogLineHtml escapes HTML before converting ANSI codes (no XSS)', () => {
  const raw = '\x1b[31m<script>alert(1)</script>\x1b[0m & "boom"';
  const html = renderLogLineHtml(raw, { ansi: true });
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(html.includes('style="color:#A00"') || html.includes('<span'));
});

test('detectLogLevel and tryParseJsonLog handle JSON, key=value, and text markers', () => {
  assert.equal(detectLogLevel('2026-01-01T00:00:01Z {"level":"warn","msg":"slow"}'), 'warn');
  assert.equal(detectLogLevel('level=error component=db failed'), 'error');
  assert.equal(detectLogLevel('[INFO] listening on :8080'), 'info');
  assert.equal(detectLogLevel('DEBUG cache miss'), 'debug');

  const parsed = tryParseJsonLog('2026-01-01T00:00:01Z {"level":"info","msg":"ready","port":8080}');
  assert.ok(parsed);
  assert.equal(parsed.msg, 'ready');
  assert.ok(parsed.pretty.includes('"port": 8080'));
});

test('groupLogEntries groups Java/Python stack continuations and starts new entry on Traceback', () => {
  const entries = groupLogEntries([
    '2026-01-01T00:00:01Z ERROR NullPointerException',
    '2026-01-01T00:00:01Z \tat com.example.App.run(App.java:42)',
    '2026-01-01T00:00:01Z Caused by: java.io.IOException: boom',
    '2026-01-01T00:00:02Z Traceback (most recent call last):',
    '2026-01-01T00:00:02Z   File "app.py", line 10, in main',
    '2026-01-01T00:00:03Z INFO recovered',
  ]);
  assert.equal(entries.length, 3);
  assert.equal(entries[0].lineStart, 1);
  assert.equal(entries[0].lineEnd, 3);
  assert.equal(entries[1].lineStart, 4);
  assert.equal(entries[1].lineEnd, 5);
  assert.equal(entries[2].lineStart, 6);
});

test('compileLogSearch and stepMatchIndex support regex, case, whole-word, and wrap-around', () => {
  const { regex, error } = compileLogSearch('err', { regex: false, caseSensitive: false, wholeWord: true });
  assert.equal(error, '');
  assert.ok(regex);
  const html = renderLogLineHtml('err occurred in error', { ansi: false, searchRegex: regex });
  assert.equal((html.match(/<mark class="log-highlight">/g) || []).length, 1);

  const bad = compileLogSearch('[unclosed', { regex: true });
  assert.equal(bad.regex, null);
  assert.ok(bad.error.length > 0);

  assert.equal(stepMatchIndex(-1, 3, 1), 0);
  assert.equal(stepMatchIndex(2, 3, 1), 0);
  assert.equal(stepMatchIndex(0, 3, -1), 2);
});

test('serializeLogViewParams and parseLogViewParams round-trip shareable view URLs', () => {
  const qs = serializeLogViewParams({
    id: 7,
    containers: ['web', 'api'],
    query: 'timeout',
    regex: true,
    caseSensitive: true,
    wholeWord: false,
    level: 'error',
  });
  const parsed = parseLogViewParams('?' + qs);
  assert.equal(parsed.viewId, '7');
  assert.deepEqual(parsed.containers, ['web', 'api']);
  assert.equal(parsed.query, 'timeout');
  assert.equal(parsed.regex, true);
  assert.equal(parsed.caseSensitive, true);
  assert.equal(parsed.wholeWord, false);
  assert.equal(parsed.level, 'error');
});
