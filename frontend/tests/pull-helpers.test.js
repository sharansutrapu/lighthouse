import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizePullStream } from '../src/utils/pullHelpers.js';

const stream = (...objs) => objs.map((o) => (typeof o === 'string' ? o : JSON.stringify(o))).join('\n');

test('layer progress noise is dropped and status lines are kept without repeats', () => {
  const out = summarizePullStream(stream(
    { status: 'Pulling from library/nginx', id: 'latest' },
    { status: 'Pulling fs layer', id: 'aaa' },
    { status: 'Downloading', id: 'aaa', progress: '1MB' },
    { status: 'Pull complete', id: 'aaa' },
    { status: 'Digest: sha256:abc' },
    { status: 'Digest: sha256:abc' },
    { status: 'Status: Downloaded newer image for nginx:latest' },
  ));
  assert.deepEqual(out, {
    text: 'Pulling from library/nginx: latest\nDigest: sha256:abc\nStatus: Downloaded newer image for nginx:latest',
    error: '',
  });
});

test('an error inside the stream is reported as a failed pull (HTTP 200 hides it)', () => {
  assert.deepEqual(summarizePullStream(stream({ status: 'Pulling from x' }, { error: 'pull access denied' })), {
    text: 'Pulling from x',
    error: 'pull access denied',
  });
  assert.equal(summarizePullStream(stream({ errorDetail: { message: 'manifest unknown' } })).error, 'manifest unknown');
});

test('lines that are not JSON are kept as they are; JSON that is not an object is skipped', () => {
  const out = summarizePullStream('plain text line\r\n42\nnull\n"str"\n{"status":""}\n{"noStatus":true}\n   \n');
  assert.deepEqual(out, { text: 'plain text line', error: '' });
});

test('nothing, null and undefined give an empty summary', () => {
  for (const input of ['', null, undefined]) assert.deepEqual(summarizePullStream(input), { text: '', error: '' });
});
