import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ScoreRing from '../../../src/features/posture/ScoreRing.vue';
import { harness, q } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('ScoreRing shows the score, its grade in the accessible label and a partial arc', () => {
  h.mount(ScoreRing, { props: { score: 75, grade: 'fair' } });
  const svg = q('svg');
  assert.equal(svg.getAttribute('role'), 'img');
  assert.match(svg.getAttribute('aria-label'), /Posture score 75 out of 100: Fair/);
  assert.equal(q('.pst-ring-number').textContent, '75');
  assert.equal(q('.pst-ring-of').textContent, 'out of 100');
  const arc = q('.pst-ring-value');
  const full = Number(arc.getAttribute('stroke-dasharray'));
  assert.ok(Math.abs(Number(arc.getAttribute('stroke-dashoffset')) - full * 0.25) < 0.01);
  assert.equal(arc.getAttribute('stroke'), '#84cc16');
});

test('ScoreRing without a score says so and draws no arc', () => {
  h.mount(ScoreRing, { props: {} });
  assert.equal(q('.pst-ring-value'), null);
  assert.equal(q('svg').getAttribute('aria-label'), 'No posture score yet');
  assert.equal(q('.pst-ring-of').textContent, 'no score');
});

test('ScoreRing derives the grade from the score when none is given and clamps out-of-range values', async () => {
  const w = h.mount(ScoreRing, { props: { score: 20 } });
  assert.match(q('svg').getAttribute('aria-label'), /At risk/);
  await w.setProps({ score: 150 });
  const arc = q('.pst-ring-value');
  assert.equal(Number(arc.getAttribute('stroke-dashoffset')), 0);
});
