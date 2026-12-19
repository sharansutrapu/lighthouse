import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ErrorExplanation from '../../../src/features/safety/ErrorExplanation.vue';
import { harness, bodyText, q } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('renders nothing without an explanation', () => {
  const w = h.mount(ErrorExplanation);
  assert.equal(q('aside'), null);
  assert.equal(w.html().includes('Why it happens'), false);
});

test('shows title, cause and fix with the severity class', () => {
  h.mount(ErrorExplanation, { props: { explanation: { code: 'x', title: 'Port in use', cause: 'Another service binds 80', fix: 'Pick another port', severity: 'block' } } });
  const aside = q('aside');
  assert.ok(aside.classList.contains('sf-explain-block'));
  assert.equal(aside.getAttribute('aria-label'), 'What this error means');
  assert.match(bodyText(), /Port in use/);
  assert.match(bodyText(), /Why it happens: Another service binds 80/);
  assert.match(bodyText(), /How to fix it: Pick another port/);
});

test('reacts to a new explanation and to it being cleared', async () => {
  const w = h.mount(ErrorExplanation, { props: { explanation: { title: 'A', cause: 'c', fix: 'f', severity: 'warn' } } });
  await w.setProps({ explanation: { title: 'B', cause: 'c2', fix: 'f2', severity: 'info' } });
  assert.match(bodyText(), /B/);
  assert.ok(q('aside').classList.contains('sf-explain-info'));
  await w.setProps({ explanation: null });
  assert.equal(q('aside'), null);
});
