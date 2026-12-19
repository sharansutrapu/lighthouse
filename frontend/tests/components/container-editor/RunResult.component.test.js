import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import RunResult from '../../../src/features/container-editor/RunResult.vue';
import { interpretRun } from '../../../src/features/container-editor/editorChanges.js';

const result = (over = {}) => ({
  state: 'applied', title: 'Change applied', message: '', reason: '', healthOutput: '', newId: '', previousName: '',
  warnings: [], findings: [], ok: true, ...over,
});

const render = (res, subject = 'web') => mount(RunResult, { props: { result: res, subject } });

test('RunResult shows the outcome badge, title and message in a polite live region', () => {
  const wrapper = render(result({ message: 'All done.' }));
  const root = wrapper.find('[role="status"]');
  assert.equal(root.attributes('aria-live'), 'polite');
  assert.equal(wrapper.find('.badge').text(), 'done');
  assert.ok(wrapper.find('.badge').classes().includes('badge-success'));
  assert.equal(wrapper.find('h3').text(), 'Change applied');
  assert.equal(wrapper.find('.ce-muted').text(), 'All done.');
  wrapper.unmount();
});

test('RunResult labels every state with its own badge text', () => {
  const expected = {
    noop: 'no change', dry_run: 'dry run', rolled_back: 'rolled back', rollback_failed: 'needs attention',
    blocked: 'blocked', denied: 'not allowed', failed: 'failed',
  };
  for (const [state, label] of Object.entries(expected)) {
    const wrapper = render(result({ state, title: state }));
    assert.equal(wrapper.find('.badge').text(), label, state);
    wrapper.unmount();
  }
  const unknown = render(result({ state: 'mystery' }));
  assert.equal(unknown.find('.badge').text(), 'mystery');
  assert.ok(unknown.find('.badge').classes().includes('badge-dim'));
  unknown.unmount();
});

test('RunResult explains a rollback with the reason and the health output', () => {
  const wrapper = render(result({
    state: 'rolled_back', ok: false, message: 'ignored message', reason: 'Health check timed out', healthOutput: 'curl: (7) refused',
  }));
  const banner = wrapper.find('.ce-banner-warn');
  assert.match(banner.text(), /Why it was rolled back/);
  assert.match(banner.text(), /Health check timed out/);
  assert.equal(banner.find('pre').text(), 'curl: (7) refused');
  assert.equal(wrapper.find('.ce-muted').exists(), false, 'the plain message is replaced by the rollback explanation');
  wrapper.unmount();
});

test('RunResult falls back to the message when a rollback has no reason, and omits empty health output', () => {
  const wrapper = render(result({ state: 'rolled_back', ok: false, message: 'Container exited', reason: '' }));
  assert.match(wrapper.find('.ce-banner-warn').text(), /Container exited/);
  assert.equal(wrapper.find('pre').exists(), false);
  wrapper.unmount();
});

test('RunResult tells the user to check the container when the rollback failed, naming the subject', () => {
  const wrapper = render(result({ state: 'rollback_failed', ok: false }), 'shop-api');
  const banner = wrapper.find('.ce-banner-error');
  assert.match(banner.text(), /Check this container now/);
  assert.match(banner.find('code').text(), /^shop-api-lh-old-/);
  wrapper.unmount();
});

test('RunResult lists warnings and findings with severity badges', () => {
  const wrapper = render(result({
    warnings: ['History entry not saved'],
    findings: [{ code: 'a', severity: 'warn', message: 'Port in use' }, { code: 'b', severity: 'block', message: 'Image missing' }],
  }));
  const warnings = wrapper.find('ul[aria-label="Warnings"]');
  assert.equal(warnings.find('span:last-child').text(), 'History entry not saved');
  const checks = wrapper.findAll('ul[aria-label="Checks"] li');
  assert.equal(checks.length, 2);
  assert.ok(checks[0].find('.badge').classes().includes('badge-warning'));
  assert.ok(checks[1].find('.badge').classes().includes('badge-error'));
  assert.equal(checks[1].text(), 'blockImage missing');
  wrapper.unmount();
});

test('RunResult shows the new container id (shortened) and the kept old container only when applied', () => {
  const applied = render(result({ newId: 'abcdef0123456789', previousName: 'web-lh-old-1' }));
  assert.equal(applied.find('dl code').text(), 'abcdef012345');
  assert.match(applied.find('dl').text(), /web-lh-old-1.*\(stopped\)/);
  applied.unmount();

  const failed = render(result({ state: 'failed', ok: false, newId: 'abcdef0123456789', previousName: 'x' }));
  assert.equal(failed.find('dl').exists(), false);
  failed.unmount();

  const plain = render(result());
  assert.equal(plain.find('dl').exists(), false);
  plain.unmount();
});

test('RunResult renders an interpreted 403 reply as a not-allowed failure with the server message', () => {
  const wrapper = render(interpretRun({ ok: false, status: 403, data: { status: 'denied', error: 'Administrators only' }, error: 'Administrators only' }));
  assert.equal(wrapper.find('.badge').text(), 'not allowed');
  assert.equal(wrapper.find('h3').text(), 'Not allowed');
  assert.equal(wrapper.find('.ce-muted').text(), 'Administrators only');
  wrapper.unmount();
});
