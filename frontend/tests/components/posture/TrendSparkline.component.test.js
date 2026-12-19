import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import TrendSparkline from '../../../src/features/posture/TrendSparkline.vue';
import { harness, q } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('explains itself until there are two data points', async () => {
  const w = h.mount(TrendSparkline, { props: { trend: [{ time: 't', score: 50 }] } });
  assert.equal(q('svg'), null);
  assert.match(q('p').textContent, /appears after a second evaluation/);
  await w.setProps({ trend: [] });
  assert.equal(q('svg'), null);
});

test('draws a line and area and describes the range', () => {
  h.mount(TrendSparkline, { props: { trend: [{ time: 'a', score: 40 }, { time: 'b', score: 60 }, { time: 'c', score: 90 }], score: 90, grade: 'good' } });
  assert.equal(q('svg').getAttribute('aria-label'), 'Score trend over 3 evaluations, from 40 to 90');
  assert.match(q('.pst-spark-line').getAttribute('d'), /^M/);
  assert.match(q('.pst-spark-area').getAttribute('d'), /Z$/);
  assert.equal(q('.pst-spark-line').getAttribute('stroke'), 'var(--success)');
});

test('ignores points without a numeric score', () => {
  h.mount(TrendSparkline, { props: { trend: [{ score: 'x' }, { score: 50 }] } });
  assert.equal(q('svg'), null);
});
