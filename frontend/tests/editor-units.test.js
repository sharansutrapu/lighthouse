import test from 'node:test';
import assert from 'node:assert/strict';
import {
  splitArgs, joinArgs, parseBytes, formatBytesInput, parseSwap, formatSwapInput, parseCPUs, formatCPUs,
  parseDuration, parseIntField, isIPv4, isIPv6, isIP,
} from '../src/features/container-editor/editorUnits.js';

test('splitArgs follows shell quoting without expanding anything', () => {
  const cases = [
    ['nginx -g "daemon off;"', ['nginx', '-g', 'daemon off;']],
    [`sh -c 'echo "hi there" && exit 0'`, ['sh', '-c', 'echo "hi there" && exit 0']],
    ['a\\ b c', ['a b', 'c']],
    ['  spaced   out  ', ['spaced', 'out']],
    ['""', ['']],
    ["''  x", ['', 'x']],
    ['say "it\\"s"', ['say', 'it"s']],
    ['"a\\nb"', ['a\\nb']],
    ['', []],
    ['   ', []],
  ];
  for (const [input, want] of cases) assert.deepEqual(splitArgs(input), { args: want, error: '' }, input);
});

test('shell metacharacters stay literal text', () => {
  const { args } = splitArgs('echo $HOME $(id) `whoami` ; rm -rf / && cat < /etc/passwd | sh');
  assert.deepEqual(args, ['echo', '$HOME', '$(id)', '`whoami`', ';', 'rm', '-rf', '/', '&&', 'cat', '<', '/etc/passwd', '|', 'sh']);
});

test('splitArgs reports an unterminated quote instead of guessing', () => {
  assert.match(splitArgs(`echo 'oops`).error, /single quote/);
  assert.match(splitArgs('echo "oops').error, /double quote/);
  assert.equal(splitArgs('echo "ok" \'ok\'').error, '');
});

test('splitArgs survives a huge input', () => {
  const big = `x ${'a'.repeat(200000)} ${'"b b" '.repeat(5000)}`;
  const { args, error } = splitArgs(big);
  assert.equal(error, '');
  assert.equal(args.length, 5002);
});

test('joinArgs and splitArgs are inverse for any list of strings', () => {
  const lists = [
    ['nginx', '-g', 'daemon off;'],
    [''],
    ['', ' ', '  leading', 'trailing  '],
    ["it's", 'say "hi"', 'back\\slash', '$HOME', '`id`', 'a\nb', 'tab\there'],
    ['--flag=value with spaces', '日本語', 'emoji 🚀'],
    ['/usr/bin/env', 'A=1', 'B=two words'],
  ];
  for (const args of lists) assert.deepEqual(splitArgs(joinArgs(args)).args, args, JSON.stringify(args));
  assert.equal(joinArgs(['a', 'b c']), "a 'b c'");
  assert.equal(joinArgs(null), '');
});

test('sizes parse, format and round-trip', () => {
  assert.equal(parseBytes(''), 0);
  assert.equal(parseBytes('512'), 512);
  assert.equal(parseBytes('512m'), 512 * 1024 ** 2);
  assert.equal(parseBytes('512M'), 512 * 1024 ** 2);
  assert.equal(parseBytes('1.5g'), 1.5 * 1024 ** 3);
  assert.equal(parseBytes('2 GiB'), 2 * 1024 ** 3);
  assert.equal(parseBytes('100kb'), 100 * 1024);
  for (const bad of ['abc', '-5m', '5x', '1..5g', 'm', '5 m b', '1e3']) assert.equal(parseBytes(bad), null, bad);
  assert.equal(parseBytes('99999999999999999999g'), null, 'too large to represent exactly');

  for (const n of [0, 1, 1023, 1024, 6 * 1024 ** 2, 512 * 1024 ** 2, 1024 ** 3, 3 * 1024 ** 3 + 5]) {
    assert.equal(parseBytes(formatBytesInput(n)), n, String(n));
  }
  assert.equal(formatBytesInput(536870912), '512m');
  assert.equal(formatBytesInput(2 * 1024 ** 3), '2g');
  assert.equal(formatBytesInput(0), '');
  assert.equal(formatBytesInput(-1), '');
});

test('swap accepts -1 for unlimited', () => {
  assert.equal(parseSwap('-1'), -1);
  assert.equal(parseSwap('Unlimited'), -1);
  assert.equal(parseSwap('1g'), 1024 ** 3);
  assert.equal(parseSwap(''), 0);
  assert.equal(parseSwap('nope'), null);
  assert.equal(formatSwapInput(-1), '-1');
  assert.equal(formatSwapInput(1024 ** 3), '1g');
});

test('CPU counts convert to nano CPUs and back', () => {
  assert.equal(parseCPUs(''), 0);
  assert.equal(parseCPUs('1.5'), 1500000000);
  assert.equal(parseCPUs('0.25'), 250000000);
  assert.equal(parseCPUs('2'), 2000000000);
  for (const bad of ['-1', 'abc', '1,5', '1.2.3', '1e2']) assert.equal(parseCPUs(bad), null, bad);
  for (const nano of [1, 123456789, 250000000, 1500000000, 4000000000]) assert.equal(parseCPUs(formatCPUs(nano)), nano, String(nano));
  assert.equal(formatCPUs(0), '');
});

test('durations accept Go syntax and bare seconds', () => {
  assert.equal(parseDuration(''), 0);
  assert.equal(parseDuration('30'), 30000);
  assert.equal(parseDuration('30s'), 30000);
  assert.equal(parseDuration('1m30s'), 90000);
  assert.equal(parseDuration('250ms'), 250);
  assert.equal(parseDuration('1.5h'), 5400000);
  assert.equal(parseDuration('2h45m'), 9900000);
  assert.equal(parseDuration('5'), 5000, 'a bare number is seconds');
  for (const bad of ['abc', '-5s', '5x', 's', '1 s', '5s5', '1d']) assert.equal(parseDuration(bad), null, bad);
});

test('integer fields: empty is zero, junk is NaN', () => {
  assert.equal(parseIntField(''), 0);
  assert.equal(parseIntField(' 42 '), 42);
  assert.equal(parseIntField('-1'), -1);
  assert.ok(Number.isNaN(parseIntField('4.5')));
  assert.ok(Number.isNaN(parseIntField('12px')));
  assert.ok(Number.isNaN(parseIntField('1e3')));
});

test('IP address checks', () => {
  for (const ok of ['10.0.0.1', '255.255.255.255', '0.0.0.0']) assert.ok(isIPv4(ok), ok);
  for (const bad of ['256.1.1.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', 'a.b.c.d', '', '1.2.3.4/24']) assert.ok(!isIPv4(bad), bad);
  for (const ok of ['::1', 'fe80::1', '2001:db8::8a2e:370:7334', '::ffff:1.2.3.4']) assert.ok(isIPv6(ok), ok);
  for (const bad of ['', ':::', '12345::1', 'gggg::1', '1.2.3.4', 'fe80::1%eth0', '[::1]']) assert.ok(!isIPv6(bad), bad);
  assert.ok(isIP('::1') && isIP('1.1.1.1') && !isIP('nope'));
});
