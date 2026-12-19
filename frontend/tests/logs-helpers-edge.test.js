import test from 'node:test';
import assert from 'node:assert/strict';
import {
  compileLogSearch,
  detectLogLevel,
  escapeHtml,
  groupLogEntries,
  normalizeLevel,
  parseLogViewParams,
  renderLogLineHtml,
  serializeLogViewParams,
  splitDockerTimestamp,
  stepMatchIndex,
  stripAnsi,
  tryParseJsonLog,
} from '../src/utils/logsHelpers.js';

const TS = '2026-06-03T10:00:00.123Z';

test('escapeHtml and stripAnsi tolerate null and undefined', () => {
  assert.equal(escapeHtml(null), '');
  assert.equal(escapeHtml(`<a href="x">'&'</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
  assert.equal(stripAnsi(undefined), '');
  assert.equal(stripAnsi('\x1b[31mred\x1b[0m and \x1b[1;32mgreen\x1b[0m'), 'red and green');
});

test('splitDockerTimestamp separates a leading RFC3339 timestamp', () => {
  assert.deepEqual(splitDockerTimestamp(`${TS} hello world`), { timestamp: TS, body: 'hello world' });
  assert.deepEqual(splitDockerTimestamp('2026-06-03T10:00:00Z x'), { timestamp: '2026-06-03T10:00:00Z', body: 'x' });
  assert.deepEqual(splitDockerTimestamp('no timestamp'), { timestamp: '', body: 'no timestamp' });
  assert.deepEqual(splitDockerTimestamp(null), { timestamp: '', body: '' });
});

test('normalizeLevel maps every spelling to error, warn, info or debug', () => {
  for (const raw of ['fatal', 'PANIC', 'crit', 'critical', 'err', 'error', 'emerg', ' alert ']) assert.equal(normalizeLevel(raw), 'error', raw);
  for (const raw of ['warn', 'WARNING']) assert.equal(normalizeLevel(raw), 'warn', raw);
  for (const raw of ['info', 'notice']) assert.equal(normalizeLevel(raw), 'info', raw);
  for (const raw of ['debug', 'trace']) assert.equal(normalizeLevel(raw), 'debug', raw);
  for (const raw of ['verbose', '', null, undefined, 5]) assert.equal(normalizeLevel(raw), '', String(raw));
});

test('tryParseJsonLog reads level, message and time from the common field names', () => {
  const parsed = tryParseJsonLog(`${TS} {"level":"warn","msg":"slow","time":"t1"}`);
  assert.deepEqual({ level: parsed.level, msg: parsed.msg, timestamp: parsed.timestamp }, { level: 'warn', msg: 'slow', timestamp: 't1' });
  assert.equal(parsed.pretty, JSON.stringify({ level: 'warn', msg: 'slow', time: 't1' }, null, 2));
  assert.equal(tryParseJsonLog('{"severity":"ERROR","message":"boom","timestamp":"t2"}').level, 'error');
  assert.equal(tryParseJsonLog('{"severity":"ERROR","message":"boom","timestamp":"t2"}').msg, 'boom');
  assert.equal(tryParseJsonLog('{"severity":"ERROR","message":"boom","timestamp":"t2"}').timestamp, 't2');
  assert.equal(tryParseJsonLog('{"lvl":"info"}').level, 'info');
  assert.equal(tryParseJsonLog('{"log.level":"debug"}').level, 'debug');
  const bare = tryParseJsonLog('{"x":1}');
  assert.deepEqual([bare.level, bare.msg, bare.timestamp], ['', '', '']);
  assert.equal(tryParseJsonLog('{"msg":5,"time":7}').msg, '', 'non-string messages and times are ignored');
  assert.equal(tryParseJsonLog('\x1b[32m{"level":"info"}\x1b[0m').level, 'info', 'colour codes around the JSON are stripped');
});

test('tryParseJsonLog rejects anything that is not a JSON object line', () => {
  for (const line of ['plain', '{broken}', '{"a":1', '[1,2]', '{}x', 'null', '', null, undefined]) assert.equal(tryParseJsonLog(line), null, String(line));
  assert.notEqual(tryParseJsonLog('{}'), null);
});

test('detectLogLevel: JSON level, key=value, bracketed markers and no level', () => {
  assert.equal(detectLogLevel('{"level":"error","msg":"x"}'), 'error');
  assert.equal(detectLogLevel('{"msg":"no level here"}'), '', 'JSON without a level has no marker scan to fall back on in its text');
  assert.equal(detectLogLevel('ts=1 level=warn msg=x'), 'warn');
  assert.equal(detectLogLevel('severity="CRITICAL" x'), 'error');
  assert.equal(detectLogLevel('lvl=notice'), 'info');
  assert.equal(detectLogLevel('[ERROR] failed'), 'error');
  assert.equal(detectLogLevel(`${TS} FATAL: out of memory`), 'error');
  assert.equal(detectLogLevel('WARNING: careful'), 'warn');
  assert.equal(detectLogLevel('app | INFO | started'), 'info');
  assert.equal(detectLogLevel('(DEBUG) tick'), 'debug');
  assert.equal(detectLogLevel('TRACE: detail'), 'debug');
  assert.equal(detectLogLevel('an ERRORFUL word and information'), '');
  assert.equal(detectLogLevel('just text'), '');
  assert.equal(detectLogLevel(''), '');
});

test('groupLogEntries folds stack traces into the entry before them but keeps JSON and headers separate', () => {
  const entries = groupLogEntries([
    `${TS} Exception in thread main`,
    '    at com.example.Main.run(Main.java:10)',
    'Caused by: java.io.IOException',
    '\tat other',
    `${TS} next message`,
    'Traceback (most recent call last):',
    '  File "x.py", line 3, in <module>',
    '    boom()',
    'goroutine 1 [running]:',
    '\tmain.go:12',
    '{"level":"error","msg":"json"}',
    '   indented but json follows',
    null,
  ]);
  assert.equal(entries.length, 6);
  assert.deepEqual([entries[0].lineStart, entries[0].lineEnd, entries[0].timestamp], [1, 4, TS]);
  assert.equal(entries[0].text, 'Exception in thread main\n    at com.example.Main.run(Main.java:10)\nCaused by: java.io.IOException\n\tat other');
  assert.ok(entries[0].raw.startsWith(`${TS} Exception`));
  assert.deepEqual([entries[1].lineStart, entries[1].text], [5, 'next message']);
  assert.equal(entries[2].text, 'Traceback (most recent call last):\n  File "x.py", line 3, in <module>\n    boom()');
  assert.equal(entries[3].text, 'goroutine 1 [running]:\n\tmain.go:12');
  assert.equal(entries[4].isJson, true);
  assert.equal(entries[4].level, 'error');
  assert.equal(entries[4].text, '{"level":"error","msg":"json"}\n   indented but json follows', 'an indented line after a JSON entry is still a continuation');
  assert.equal(entries[5].text, '', 'a null line becomes an empty entry');
  assert.equal(groupLogEntries(['   first line indented'])[0].text, '   first line indented', 'there is nothing to continue yet');
});

test('compileLogSearch: literal, regex, whole word, case and error cases', () => {
  assert.deepEqual(compileLogSearch(''), { regex: null, error: '' });
  assert.deepEqual(compileLogSearch(null), { regex: null, error: '' });
  assert.equal(compileLogSearch('x'.repeat(257)).error, 'Search query exceeds 256 characters');
  const literal = compileLogSearch('a.b*(c)');
  assert.equal(literal.regex.flags, 'gi');
  assert.equal(literal.regex.test('xA.B*(C)y'), true);
  assert.equal(compileLogSearch('a.b').regex.test('axb'), false, 'dots are literal unless regex mode is on');
  assert.equal(compileLogSearch('a.b', { regex: true }).regex.test('axb'), true);
  assert.equal(compileLogSearch('err', { caseSensitive: true }).regex.flags, 'g');
  const word = compileLogSearch('err', { wholeWord: true }).regex;
  assert.equal(word.test('an err here'), true);
  word.lastIndex = 0;
  assert.equal(word.test('error'), false);
  const bad = compileLogSearch('(', { regex: true });
  assert.equal(bad.regex, null);
  assert.match(bad.error, /Invalid regular expression/);
});

test('renderLogLineHtml escapes, converts ANSI colours and highlights matches outside tags', () => {
  assert.equal(renderLogLineHtml('<b>x</b>', { ansi: false }), '&lt;b&gt;x&lt;/b&gt;');
  assert.equal(renderLogLineHtml('\x1b[31mred\x1b[0m', { ansi: false }), 'red', 'raw escapes are stripped when ANSI is off');
  assert.match(renderLogLineHtml('\x1b[31mred\x1b[0m'), /^<span style="color:#A00">red<\/span>$/);
  assert.equal(renderLogLineHtml('plain'), 'plain');
  const withFlagG = renderLogLineHtml('Error and error', { searchRegex: /error/gi });
  assert.equal(withFlagG, '<mark class="log-highlight">Error</mark> and <mark class="log-highlight">error</mark>');
  const withoutG = renderLogLineHtml('one two one', { searchRegex: /one/ });
  assert.equal(withoutG, '<mark class="log-highlight">one</mark> two <mark class="log-highlight">one</mark>', 'the g flag is added so every match is marked');
  const coloured = renderLogLineHtml('\x1b[31mfail here\x1b[0m', { searchRegex: /fail/gi });
  assert.match(coloured, /<span style="color:#A00"><mark class="log-highlight">fail<\/mark> here<\/span>/, 'tags are never highlighted into');
});

test('stepMatchIndex steps and wraps in both directions and recovers from out-of-range positions', () => {
  assert.equal(stepMatchIndex(0, 0), -1);
  assert.equal(stepMatchIndex(0, -3), -1);
  assert.equal(stepMatchIndex(-1, 5), 0);
  assert.equal(stepMatchIndex(-1, 5, -1), 4);
  assert.equal(stepMatchIndex(9, 5, 1), 0);
  assert.equal(stepMatchIndex(9, 5, -1), 4);
  assert.equal(stepMatchIndex(1, 5, 1), 2);
  assert.equal(stepMatchIndex(4, 5, 1), 0);
  assert.equal(stepMatchIndex(0, 5, -1), 4);
  assert.equal(stepMatchIndex(2, 5), 3, 'the default direction is forward');
});

test('serializeLogViewParams and parseLogViewParams round-trip every field', () => {
  const view = { id: 'v1', containers: ['a', 'b'], query: 'timeout', regex: true, caseSensitive: true, wholeWord: true, level: 'warn' };
  const text = serializeLogViewParams(view);
  assert.equal(text, 'view=v1&c=a%2Cb&q=timeout&regex=1&case=1&word=1&level=warn');
  assert.deepEqual(parseLogViewParams(`?${text}`), { viewId: 'v1', containers: ['a', 'b'], query: 'timeout', regex: true, caseSensitive: true, wholeWord: true, level: 'warn' });
  assert.equal(serializeLogViewParams(), '');
  assert.equal(serializeLogViewParams({ containers: [] }), '');
});

test('parseLogViewParams accepts "true" flags, trims container lists and defaults everything', () => {
  assert.deepEqual(parseLogViewParams('regex=true&case=true&word=true&c= a , ,b&level=ERROR'), {
    viewId: '', containers: ['a', 'b'], query: '', regex: true, caseSensitive: true, wholeWord: true, level: 'error',
  });
  assert.deepEqual(parseLogViewParams(undefined), { viewId: '', containers: [], query: '', regex: false, caseSensitive: false, wholeWord: false, level: '' });
  assert.deepEqual(parseLogViewParams('regex=0&level=loud'), { viewId: '', containers: [], query: '', regex: false, caseSensitive: false, wholeWord: false, level: '' });
});
