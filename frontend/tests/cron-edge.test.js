import test from 'node:test';
import assert from 'node:assert/strict';
import {
  browserTimezone,
  describeCron,
  formatRunTime,
  isValidTimezoneName,
  timeUntil,
  timezoneOptions,
  validateCronExpr,
} from '../src/features/automation/cron.js';

test('describeCron: hour lists and runs combined with every minute', () => {
  assert.equal(describeCron('* 5 * * *'), 'Every minute during hour 5');
  assert.equal(describeCron('* 1,5 * * *'), 'Every minute during hours 1 and 5');
  assert.equal(describeCron('*/10 1,5,9 * * *'), 'Every 10 minutes during hours 1, 5 and 9');
});

test('describeCron: hour steps with a single minute', () => {
  assert.equal(describeCron('30 */2 * * *'), 'Every 2 hours at minute 30');
  assert.equal(describeCron('0 */2 * * *'), 'Every 2 hours, on the hour');
});

test('describeCron: several minutes inside an hour range', () => {
  assert.equal(describeCron('1,2,4 1-5 * * *'), 'At minutes 1, 2 and 4 between 01:00 and 05:59 every day');
});

test('describeCron: minute lists are only called a step when they really are one', () => {
  assert.equal(describeCron('5,35 * * * *'), 'Every hour at minutes 5 and 35', 'does not start at 0');
  assert.equal(describeCron('0,1 * * * *'), 'Every hour at minutes 0 and 1', 'a step of 1 is not a step');
  assert.equal(describeCron('0,10,15 * * * *'), 'Every hour at minutes 0, 10 and 15', 'uneven spacing');
  assert.equal(describeCron('0,10,20 * * * *'), 'Every hour at minutes 0, 10 and 20', 'the list stops before the end of the hour');
  assert.equal(describeCron('*/15 * * * *'), 'Every 15 minutes');
  assert.equal(describeCron('15 * * * *'), 'Every hour at minute 15');
});

test('describeCron: day-of-month and weekday combinations, months and invalid input', () => {
  assert.equal(describeCron('0 0 1 * *'), 'At 00:00 on day 1 of the month');
  assert.equal(describeCron('0 0 1,15 * 1-5'), 'At 00:00 on days 1 and 15 of the month and on Monday through Friday');
  assert.equal(describeCron('0 0 * 1-3 *'), 'At 00:00 every day in January through March');
  assert.equal(describeCron('0 12 * * 0-6'), 'At 12:00 every day');
  assert.equal(describeCron('not cron'), '');
});

test('validateCronExpr gives readable reasons for malformed fields', () => {
  assert.deepEqual(validateCronExpr('*-5 * * * *'), { ok: false, error: 'minute: "*-5" is not valid' });
  assert.deepEqual(validateCronExpr('1/2/3 * * * *'), { ok: false, error: 'minute: "1/2/3" is not valid' });
  assert.deepEqual(validateCronExpr('5-3 * * * *'), { ok: false, error: 'minute: 5 is beyond 3' });
  assert.deepEqual(validateCronExpr('*/0 * * * *'), { ok: false, error: 'minute: the step must be a positive number' });
  assert.deepEqual(validateCronExpr('0 0 * * mon-fri'), { ok: true, error: '' });
});

test('isValidTimezoneName accepts IANA-shaped names only', () => {
  for (const ok of ['UTC', 'Europe/Berlin', 'America/Argentina/Buenos_Aires', 'Etc/GMT+5']) assert.equal(isValidTimezoneName(ok), true, ok);
  for (const bad of ['', '  ', 'Local', 'local', '../etc/passwd', 'a/b/c/d', 'x'.repeat(65), null, undefined, 'Europe/Ber lin']) assert.equal(isValidTimezoneName(bad), false, String(bad));
});

// withStub replaces obj[name] for the duration of fn, always restoring the original.
function withStub(obj, name, impl, fn) {
  const original = obj[name];
  obj[name] = impl;
  try {
    return fn();
  } finally {
    obj[name] = original;
  }
}

test('browserTimezone returns the runtime zone and falls back to UTC when it is unknown or unavailable', () => {
  assert.equal(typeof browserTimezone(), 'string');
  assert.equal(withStub(Intl, 'DateTimeFormat', () => ({ resolvedOptions: () => ({ timeZone: '' }) }), browserTimezone), 'UTC');
  assert.equal(withStub(Intl, 'DateTimeFormat', () => ({ resolvedOptions: () => ({ timeZone: 'Asia/Tokyo' }) }), browserTimezone), 'Asia/Tokyo');
  assert.equal(withStub(Intl, 'DateTimeFormat', () => { throw new Error('no Intl'); }, browserTimezone), 'UTC');
});

test('timezoneOptions lists UTC first, then the browser zone, then the rest without duplicates', () => {
  const zones = () => ['Africa/Cairo', 'Asia/Tokyo', 'UTC'];
  withStub(Intl, 'supportedValuesOf', zones, () => {
    assert.deepEqual(timezoneOptions('Asia/Tokyo'), ['UTC', 'Asia/Tokyo', 'Africa/Cairo']);
    assert.deepEqual(timezoneOptions('UTC'), ['UTC', 'Africa/Cairo', 'Asia/Tokyo']);
    assert.deepEqual(timezoneOptions(''), ['UTC', 'Africa/Cairo', 'Asia/Tokyo']);
  });
  withStub(Intl, 'supportedValuesOf', () => { throw new RangeError('unsupported'); }, () => {
    assert.deepEqual(timezoneOptions('Europe/Paris'), ['UTC', 'Europe/Paris'], 'a runtime without the zone list still offers two choices');
  });
  assert.ok(timezoneOptions()[0] === 'UTC' && timezoneOptions().length > 2);
});

test('formatRunTime shows the instant in the requested zone, UTC for unknown zones, empty for bad dates', () => {
  assert.equal(formatRunTime('2026-06-03T01:00:00Z', 'UTC'), 'Wed 3 Jun, 01:00 UTC');
  assert.match(formatRunTime('2026-06-03T01:00:00Z', 'Asia/Tokyo'), /^Wed 3 Jun, 10:00/);
  assert.equal(formatRunTime('2026-06-03T01:00:00Z', 'Nope/Zone'), 'Wed 3 Jun, 01:00 UTC');
  assert.equal(formatRunTime('2026-06-03T01:00:00Z'), 'Wed 3 Jun, 01:00 UTC');
  assert.equal(formatRunTime('garbage'), '');
});

test('timeUntil rounds to minutes, hours and days and reports now / overdue', () => {
  const now = Date.parse('2026-06-03T00:00:00Z');
  const at = (seconds) => new Date(now + seconds * 1000).toISOString();
  assert.equal(timeUntil(at(-46), now), 'overdue');
  assert.equal(timeUntil(at(-45), now), 'now');
  assert.equal(timeUntil(at(45), now), 'now');
  assert.equal(timeUntil(at(46), now), 'in 1m');
  assert.equal(timeUntil(at(59 * 60), now), 'in 59m');
  assert.equal(timeUntil(at(3600), now), 'in 1h');
  assert.equal(timeUntil(at(47 * 3600), now), 'in 47h');
  assert.equal(timeUntil(at(48 * 3600), now), 'in 2d');
  assert.equal(timeUntil('nope', now), '');
  assert.equal(typeof timeUntil(new Date(Date.now() + 5 * 60_000).toISOString()), 'string');
});
