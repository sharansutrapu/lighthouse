import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import TrendSparkline from '../../../src/features/posture/TrendSparkline.vue';
import { harness, q } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('without a trend prop the component shows the explanation', () => {
  h.mount(TrendSparkline);
  assert.equal(q('svg'), null);
  assert.match(q('p').textContent, /appears after a second evaluation/);
});
