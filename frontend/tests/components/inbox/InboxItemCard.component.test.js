import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import InboxItemCard from '../../../src/features/inbox/InboxItemCard.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, flush, mountWithRouter, resetState, setValue } from './_helpers.js';

let wrapper;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  sharedState.deploymentMode = 'standalone';
  resetState();
});

const NOW = Date.now();
const iso = (offsetMs) => new Date(NOW + offsetMs).toISOString();
const base = (over = {}) => ({
  id: 9,
  title: 'Container web is restarting',
  severity: 'critical',
  status: 'open',
  detail: 'It restarted 5 times in 10 minutes.',
  subject_kind: 'container',
  subject: 'web',
  occurrences: 5,
  first_seen: iso(-3_600_000),
  last_seen: iso(-60_000),
  evidence: { restart_count: 5, container: 'web', crash_loop: true },
  actions: [],
  ...over,
});

async function mountCard(item, props = {}) {
  const mounted = await mountWithRouter(InboxItemCard, { props: { item, ...props } });
  wrapper = mounted.wrapper;
  return mounted;
}

test('renders severity, title, detail, subject, evidence and the sighting history', async () => {
  await mountCard(base());
  assert.equal($(wrapper, '.badge').textContent.trim(), 'Critical');
  assert.ok($(wrapper, '.badge').classList.contains('badge-error'));
  assert.equal($(wrapper, 'h3').textContent.trim(), 'Container web is restarting');
  assert.equal($(wrapper, 'article').getAttribute('aria-labelledby'), $(wrapper, 'h3').id);
  assert.match(wrapper.text(), /It restarted 5 times/);
  assert.match(wrapper.text(), /container web/);
  const evidence = $$(wrapper, '.inbox-evidence div').map((d) => `${d.querySelector('dt').textContent}=${d.querySelector('dd').textContent}`);
  assert.deepEqual(evidence, ['Crash loop=Yes', 'Restart count=5'], 'the container is already a chip, so it is not repeated');
  assert.match(wrapper.text(), /Seen 5 times/);
  assert.match(wrapper.text(), /first 1h ago/);
});

test('an item without detail or evidence shows neither section', async () => {
  await mountCard(base({ detail: '', evidence: null }));
  assert.equal($(wrapper, '.inbox-why'), null);
  assert.equal($(wrapper, '.inbox-evidence'), null);
});

test('unknown severities are shown as Info', async () => {
  await mountCard(base({ severity: 'bogus' }));
  assert.equal($(wrapper, '.badge').textContent.trim(), 'Info');
  assert.equal($(wrapper, 'article').dataset.severity, 'info');
});

test('open items offer Acknowledge, Snooze and Resolve; each reports what was chosen', async () => {
  const item = base();
  await mountCard(item);
  buttonByText(wrapper, 'Acknowledge').click();
  buttonByText(wrapper, 'Resolve').click();
  assert.deepEqual(wrapper.emitted('ack'), [[item]]);
  assert.deepEqual(wrapper.emitted('resolve'), [[item]]);
  assert.equal(buttonByText(wrapper, 'Wake now'), undefined);
  assert.deepEqual($$(wrapper, 'select option').map((o) => o.value), ['', '1h', '4h', '24h', '7d']);
});

test('choosing a snooze duration emits it and resets the select; choosing the placeholder emits nothing', async () => {
  const item = base();
  await mountCard(item);
  const select = $(wrapper, 'select');
  setValue(select, '4h');
  assert.deepEqual(wrapper.emitted('snooze'), [[item, '4h']]);
  assert.equal(select.value, '');
  setValue(select, '');
  assert.equal(wrapper.emitted('snooze').length, 1);
  assert.equal(document.querySelector(`label[for="${select.id}"]`).textContent, 'Snooze Container web is restarting');
});

test('acknowledged items are dimmed, name who acknowledged and cannot be acknowledged again', async () => {
  await mountCard(base({ status: 'acked', acked_by: 'bob' }));
  assert.ok($(wrapper, 'article').classList.contains('is-acked'));
  assert.match(wrapper.text(), /Acknowledged by bob/);
  assert.equal(buttonByText(wrapper, 'Acknowledge'), undefined);
  assert.ok(buttonByText(wrapper, 'Resolve'));
});

test('snoozed items say when they wake and can be woken now or snoozed again', async () => {
  const item = base({ status: 'snoozed', snoozed_until: iso(2 * 3_600_000) });
  await mountCard(item);
  assert.match(wrapper.text(), /Snoozed, wakes in/);
  assert.equal(buttonByText(wrapper, 'Acknowledge'), undefined);
  assert.equal($(wrapper, 'select option').textContent, 'Snooze again…');
  buttonByText(wrapper, 'Wake now').click();
  assert.deepEqual(wrapper.emitted('unsnooze'), [[item]]);
});

test('resolved items show the note and offer no management buttons', async () => {
  await mountCard(base({ status: 'resolved', resolved_at: iso(-120_000), resolve_note: 'Fixed the image' }));
  assert.ok($(wrapper, 'article').classList.contains('is-resolved'));
  assert.match(wrapper.text(), /Resolved 2m ago/);
  assert.match(wrapper.text(), /Note: Fixed the image/);
  assert.equal($(wrapper, 'footer'), null);
});

test('while busy every control is disabled', async () => {
  await mountCard(base({ actions: [{ label: 'Restart', op_id: 'container.restart', params: { name: 'web' } }] }), { busy: true });
  for (const b of $$(wrapper, 'button')) assert.equal(b.disabled, true, b.textContent);
  assert.equal($(wrapper, 'select').disabled, true);
});

test('operation actions emit run-action; actions the user may not run are disabled with an explanation', async () => {
  const run = { label: 'Restart', op_id: 'container.restart', params: { name: 'web' } };
  const forbidden = { label: 'Prune', op_id: 'image.prune', can_run: false };
  const item = base({ actions: [run, forbidden] });
  await mountCard(item);
  const buttons = $$(wrapper, '[aria-label="Next steps"] button');
  assert.equal(buttons[0].title, 'Preview and run container.restart');
  buttons[0].click();
  assert.deepEqual(wrapper.emitted('run-action'), [[item, run]]);
  assert.equal(buttons[1].disabled, true);
  assert.match(buttons[1].title, /may not run/);
  buttons[1].click();
  assert.equal(wrapper.emitted('run-action').length, 1);
});

test('link actions render as in-app links; unsafe or incomplete actions are dropped', async () => {
  await mountCard(base({
    actions: [
      { label: 'Open logs', url: '/containers/web/logs' },
      { label: 'Evil', url: 'javascript:alert(1)' },
      { label: 'Protocol relative', url: '//evil.example' },
      { url: '/no-label' },
    ],
  }));
  const links = $$(wrapper, '[aria-label="Next steps"] a');
  assert.equal(links.length, 1);
  assert.equal(links[0].getAttribute('href'), '/containers/web/logs');
  assert.equal(links[0].textContent.trim(), 'Open logs');
});

test('the node chip only appears in a hub deployment', async () => {
  await mountCard(base({ node_id: 'edge-1' }));
  assert.doesNotMatch(wrapper.text(), /node edge-1/);
  wrapper.unmount();
  sharedState.deploymentMode = 'hub';
  await mountCard(base({ node_id: 'edge-1' }));
  assert.match(wrapper.text(), /node edge-1/);
  await flush();
});
