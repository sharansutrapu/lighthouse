import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mountWithRouter, resetState, $, $$ } from './_helpers.js';
import NeedsAttentionWidget from '../../../src/features/inbox/NeedsAttentionWidget.vue';
import { inboxState, resetInboxState } from '../../../src/features/inbox/inboxStore.js';
import { flush } from './_helpers.js';

let wrapper;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetInboxState();
  resetState();
});

const item = (id, over = {}) => ({ id, title: `Item ${id}`, severity: 'high', subject_kind: 'container', subject: `web${id}`, last_seen: new Date().toISOString(), ...over });

function load(summary) {
  inboxState.summary = summary;
  inboxState.loaded = true;
}

async function mountWidget() {
  const mounted = await mountWithRouter(NeedsAttentionWidget, { path: '/' });
  wrapper = mounted.wrapper;
  return mounted;
}

test('renders nothing until the summary has loaded', async () => {
  await mountWidget();
  assert.equal($(wrapper, 'section'), null);
  inboxState.summary = { open_total: 3, by_severity: { high: 3 }, top: [item(1)] };
  await flush();
  assert.equal($(wrapper, 'section'), null, 'a summary that has not been marked loaded stays hidden');
});

test('stays hidden for a healthy system with no open items', async () => {
  load({ open_total: 0, by_severity: {}, top: [] });
  await mountWidget();
  assert.equal($(wrapper, 'section'), null);
});

test('shows the total, non-zero severity chips and the top items with links into the inbox', async () => {
  load({
    open_total: 3,
    by_severity: { critical: 1, high: 2, medium: 0 },
    top: [item(1, { severity: 'critical', title: 'Disk full' }), item(2), item(3, { subject_kind: '', subject: '' })],
  });
  await mountWidget();
  assert.equal($(wrapper, '.badge-error').textContent.trim(), '3');
  assert.deepEqual($$(wrapper, '.inbox-chip').filter((c) => /critical|high|medium/.test(c.textContent)).map((c) => c.textContent.trim()), ['1 critical', '2 high']);
  const rows = $$(wrapper, '.inbox-widget-row');
  assert.equal(rows.length, 3);
  assert.match(rows[0].textContent, /Critical/);
  assert.match(rows[0].textContent, /Disk full/);
  assert.match(rows[0].textContent, /container web1/);
  assert.match(rows[0].textContent, /just now/);
  assert.doesNotMatch(rows[2].textContent, /container/);
  assert.equal($(wrapper, 'a.inbox-btn--primary').getAttribute('href'), '/inbox');
  assert.equal(rows[1].querySelector('a').getAttribute('href'), '/inbox');
  assert.equal($(wrapper, '.inbox-widget-foot'), null);
});

test('lists at most five items and says how many more there are', async () => {
  load({ open_total: 9, by_severity: { high: 9 }, top: Array.from({ length: 7 }, (_, i) => item(i + 1)) });
  await mountWidget();
  assert.equal($$(wrapper, '.inbox-widget-row').length, 5);
  assert.match($(wrapper, '.inbox-widget-foot').textContent, /and 4 more in the inbox/);
  assert.equal($(wrapper, '.inbox-widget-foot a').getAttribute('href'), '/inbox');
});

test('unknown severities fall back to Info and the widget follows the live summary', async () => {
  load({ open_total: 1, by_severity: { info: 1 }, top: [item(1, { severity: 'weird' })] });
  await mountWidget();
  assert.match($(wrapper, '.inbox-widget-row').textContent, /Info/);

  inboxState.summary = { open_total: 0, by_severity: {}, top: [] };
  await flush();
  assert.equal($(wrapper, 'section'), null, 'disappears once everything is resolved');

  inboxState.summary = { open_total: 2, by_severity: { medium: 2 }, top: [item(5, { severity: 'medium' })] };
  await flush();
  assert.equal($(wrapper, '.badge-error').textContent.trim(), '2');
});

test('signing out (state reset) hides the previous user\'s numbers', async () => {
  load({ open_total: 2, by_severity: { high: 2 }, top: [item(1)] });
  await mountWidget();
  assert.ok($(wrapper, 'section'));
  resetInboxState();
  await flush();
  assert.equal($(wrapper, 'section'), null);
});
