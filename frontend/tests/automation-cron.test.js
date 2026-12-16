import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CRON_PRESETS,
  presetFor,
  normalizeCron,
  parseCron,
  validateCronExpr,
  describeCron,
  isValidTimezoneName,
  timezoneOptions,
  formatRunTime,
  timeUntil,
} from '../src/features/automation/cron.js';

test('every preset is a valid expression with a description, and maps back to itself', () => {
  const ids = new Set();
  for (const preset of CRON_PRESETS) {
    assert.equal(validateCronExpr(preset.expr).ok, true, preset.expr);
    assert.ok(describeCron(preset.expr), `${preset.expr} has a description`);
    assert.equal(presetFor(preset.expr), preset.id);
    assert.equal(ids.has(preset.id), false, 'ids are unique');
    ids.add(preset.id);
  }
});

test('presetFor ignores spacing and reports custom expressions', () => {
  assert.equal(presetFor('  0   3 * *   * '), 'daily');
  assert.equal(presetFor('7 3 * * *'), 'custom');
  assert.equal(presetFor(''), 'custom');
  assert.equal(presetFor(undefined), 'custom');
  assert.equal(normalizeCron('  */5   *  * * *  '), '*/5 * * * *');
});

test('valid expressions, as the server accepts them', () => {
  for (const expr of ['* * * * *', '*/5 * * * *', '0 3 * * 1-5', '@hourly', '@daily', '@weekly', '0 0 1 jan *', '30 2 * * mon', '  0 0 * * *  ', '5/15 * * * *', '0 0 1,15 * *', '0 9 * * MON-FRI']) {
    assert.deepEqual(validateCronExpr(expr), { ok: true, error: '' }, expr);
  }
});

test('invalid expressions say what is wrong', () => {
  const cases = {
    '': 'Enter',
    '* * * *': 'Expected 5 fields',
    '* * * * * *': 'Expected 5 fields',
    '61 * * * *': 'above the maximum',
    '0 24 * * *': 'above the maximum',
    '0 0 0 * *': 'below the minimum',
    '0 0 * 13 *': 'above the maximum',
    '0 0 * * 7': 'above the maximum',
    '*/0 * * * *': 'step',
    '*/x * * * *': 'step',
    '5-1 * * * *': 'beyond',
    '1-2-3 * * * *': 'hyphens',
    'a * * * *': 'not a number',
    '@every 5m': '@every',
    '@reboot': 'not a known shortcut',
    'CRON_TZ=Europe/Paris 0 1 * * *': 'time zone',
    'TZ=UTC * * * * *': 'time zone',
    '1,,2 * * * *': 'not valid',
    '1/2/3 * * * *': 'not valid',
    [`${'1,'.repeat(80)}1 * * * *`]: 'longer than',
  };
  for (const [expr, want] of Object.entries(cases)) {
    const result = validateCronExpr(expr);
    assert.equal(result.ok, false, expr);
    assert.ok(result.error.includes(want), `${expr}: "${result.error}" should mention "${want}"`);
  }
  assert.throws(() => parseCron('nope'), /Expected 5 fields/);
});

// The same table as the server's test: what the form shows while typing is
// what the preview endpoint says afterwards.
test('descriptions match the server for every case', () => {
  const cases = {
    '* * * * *': 'Every minute',
    '*/5 * * * *': 'Every 5 minutes',
    '0,30 * * * *': 'Every 30 minutes',
    '0 * * * *': 'Every hour, on the hour',
    '15 * * * *': 'Every hour at minute 15',
    '5,35 * * * *': 'Every hour at minutes 5 and 35',
    '30 2 * * *': 'At 02:30 every day',
    '0 0,12 * * *': 'At 00:00 and 12:00 every day',
    '0 9 * * 1-5': 'At 09:00 on Monday through Friday',
    '0 9 * * 1,3,5': 'At 09:00 on Monday, Wednesday and Friday',
    '0 9 * * 6,0': 'At 09:00 on Saturday and Sunday',
    '0 0 1 * *': 'At 00:00 on day 1 of the month',
    '0 0 1,15 * *': 'At 00:00 on days 1 and 15 of the month',
    '0 0 1 */3 *': 'At 00:00 on day 1 of the month in January, April, July and October',
    '0 0 13 * 5': 'At 00:00 on day 13 of the month and on Friday',
    '*/15 9-17 * * *': 'Every 15 minutes between 09:00 and 17:59',
    '* 9-17 * * *': 'Every minute between 09:00 and 17:59',
    '0 9-17 * * *': 'At minute 0 between 09:00 and 17:59 every day',
    '0 */2 * * *': 'Every 2 hours, on the hour',
    '@weekly': 'At 00:00 on Sunday',
    '@monthly': 'At 00:00 on day 1 of the month',
    '@daily': 'At 00:00 every day',
    '@hourly': 'Every hour, on the hour',
    '0 0 * * 0-6': 'At 00:00 every day',
    bogus: '',
  };
  for (const [expr, want] of Object.entries(cases)) {
    assert.equal(describeCron(expr), want, expr);
  }
});

test('names, steps from a start value and month ranges', () => {
  assert.equal(describeCron('0 0 1 jan-mar *'), 'At 00:00 on day 1 of the month in January through March');
  assert.equal(describeCron('0 0 * * sun'), 'At 00:00 on Sunday');
  assert.equal(describeCron('5/15 * * * *'), 'Every hour at minutes 5, 20, 35 and 50');
  assert.equal(describeCron('0 0 * * *'), 'At 00:00 every day');
});

test('time zone names follow the server rule: an IANA name, never Local, never a path', () => {
  for (const ok of ['UTC', 'Europe/Paris', 'America/Argentina/Buenos_Aires', 'Etc/GMT+5', 'Asia/Kolkata']) {
    assert.equal(isValidTimezoneName(ok), true, ok);
  }
  for (const bad of ['', '  ', 'Local', 'local', '../etc/passwd', '/etc/localtime', 'America\\New_York', 'UTC; rm -rf /', 'a'.repeat(80), undefined]) {
    assert.equal(isValidTimezoneName(bad), false, String(bad));
  }
});

test('the zone picker lists UTC first, then the browser zone, without repeats', () => {
  const zones = timezoneOptions('Europe/Paris');
  assert.equal(zones[0], 'UTC');
  assert.equal(zones[1], 'Europe/Paris');
  assert.equal(new Set(zones).size, zones.length);
  assert.ok(zones.includes('America/New_York'));
  assert.deepEqual(timezoneOptions('UTC').slice(0, 2).filter((z) => z === 'UTC'), ['UTC']);
});

test('run times are shown in the schedule\'s own zone', () => {
  const instant = '2024-06-03T01:00:00Z';
  assert.match(formatRunTime(instant, 'Europe/Paris'), /03:00/);
  assert.match(formatRunTime(instant, 'UTC'), /01:00/);
  assert.match(formatRunTime(instant, 'Asia/Kolkata'), /06:30/);
  assert.match(formatRunTime(instant, 'Not/AZone'), /01:00/, 'an unknown zone falls back to UTC');
  assert.equal(formatRunTime('garbage', 'UTC'), '');
});

test('timeUntil', () => {
  const now = Date.parse('2024-06-03T12:00:00Z');
  assert.equal(timeUntil('2024-06-03T12:00:20Z', now), 'now');
  assert.equal(timeUntil('2024-06-03T12:10:00Z', now), 'in 10m');
  assert.equal(timeUntil('2024-06-03T15:00:00Z', now), 'in 3h');
  assert.equal(timeUntil('2024-06-06T12:00:00Z', now), 'in 3d');
  assert.equal(timeUntil('2024-06-03T11:00:00Z', now), 'overdue');
  assert.equal(timeUntil('nope', now), '');
});
