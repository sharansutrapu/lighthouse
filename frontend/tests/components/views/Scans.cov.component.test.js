import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Scans from '../../../src/views/Scans.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import {
  resetSession, signIn, mountView, findButton, bodyButton, gate, dialogEl, pressKey, ADMIN,
} from './_helpers.js';

const closer = (name, props, events) =>
  defineComponent({
    name,
    props,
    emits: events,
    setup(p, { emit }) {
      return () => (p.open ? h('div', { class: `${name}-stub` }, events.map((e) => h('button', { class: `${name}-${e}`, onClick: () => emit(e) }, e))) : null);
    },
  });
const stubs = {
  HistoryModal: closer('HistoryModal', ['open', 'image'], ['close']),
  SuppressDialog: closer('SuppressDialog', ['open', 'vulnId', 'image', 'isAdmin'], ['close', 'saved']),
  SuppressionsModal: closer('SuppressionsModal', ['open', 'isAdmin'], ['close', 'changed']),
};

const web = { id: 'c1', name: '/web', image: 'nginx:1', state: 'running' };
const db = { id: 'c2', name: '/db', image: 'pg:1', state: 'running' };
const noimg = { id: 'c5', name: '/noimg', image: '', state: 'exited' };
const vuln = (id, severity, extra = {}) => ({ VulnerabilityID: id, PkgName: 'p', InstalledVersion: '1.0', FixedVersion: '1.1', Severity: severity, Title: `${id} title`, PrimaryURL: `https://example.com/${id}`, ...extra });
const stored = (createdAt, vulns, extra = {}) => ({ created_at: createdAt, suppressed_count: 0, result: JSON.stringify({ Results: [{ Target: 'alpine', Vulnerabilities: vulns }] }), ...extra });
const T0 = '2026-01-01T00:00:00Z';
const T1 = '2026-01-02T00:00:00Z';

let api;
let wrapper;
let store;
const tick = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r));
};

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  store = {};
});
afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

async function open({ containers = [web, db], routes = {}, settle = 5 } = {}) {
  api = mockApi({
    'GET /api/containers': { body: containers },
    'GET /api/images/scans': (req) => (store[req.query.image] ? { body: store[req.query.image] } : { status: 404, body: { error: 'no scan' } }),
    ...routes,
  });
  ({ wrapper } = await mountView(Scans, { settle, global: { stubs } }));
}
const cards = () => wrapper.findAll('.scan-card');
const card = (name) => cards().find((c) => c.find('h3').text().replace(/\s+/g, ' ').trim().startsWith(name));
const cardBtn = (name, label) => card(name).findAll('button').find((b) => b.text() === label);
const toast = () => ({ ...sharedState.toast });

test('hub mode shows the node of each container, falling back to the local node id', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-1';
  await open({ containers: [{ ...web, node_id: 'edge-9' }, db] });
  assert.match(card('web').text(), /Node\s*edge-9/);
  assert.match(card('db').text(), /Node\s*hub-1/);
  sharedState.deploymentMode = 'standalone';
  sharedState.localNodeId = '';
});

test('medium and unknown severities get their own badges; a missing scan date shows Unknown', async () => {
  store['nginx:1'] = { result: JSON.stringify({ Results: [{ Target: 't', Vulnerabilities: [vuln('CVE-M', 'MEDIUM'), vuln('CVE-U', 'UNKNOWN')] }] }) };
  store['pg:1'] = stored('not a date', [vuln('CVE-1', 'LOW')]);
  await open();
  const web1 = card('web');
  assert.ok(web1.find('.sev-badge.medium').exists());
  assert.ok(web1.find('.sev-badge.unknown').exists());
  assert.match(web1.text(), /Last Scanned: Unknown/);
  assert.match(card('db').text(), /Last Scanned: Unknown/);
});

test('nameless containers fall back to their id, sort last and can be searched', async () => {
  await open({ containers: [{ id: 'zz9', image: 'mystery:1', state: 'running' }, web, { id: 'yy8', name: '', state: 'running' }] });
  assert.ok(cards().some((c) => c.find('h3').text().includes('zz9')));
  assert.ok(cards().some((c) => c.find('h3').text().includes('yy8')));
  await wrapper.find('input[aria-label="Search containers or images"]').setValue('mystery');
  assert.equal(cards().length, 1);
  await wrapper.find('input[aria-label="Search containers or images"]').setValue('web');
  assert.equal(cards().length, 1, 'a container without name or image never breaks the filter');
});

test('details: singular finding count, EPSS percentile tooltip, suppression reasons and missing titles', async () => {
  store['nginx:1'] = stored(T0, [
    vuln('CVE-A', 'HIGH', { epss: 0.12, epss_percentile: 0.874, Title: '' }),
    vuln('CVE-B', 'LOW', { suppressed: true, suppression: {} }),
  ], { suppressed_count: 1 });
  store['pg:1'] = stored(T0, [vuln('CVE-ONE', 'LOW')]);
  await open();
  await cardBtn('db', 'Details').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /Showing 1 of 1 finding(?!s)/);
  pressKey('Escape');
  await flush();

  await cardBtn('web', 'Details').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /Showing 1 of 2 findings/);
  assert.equal(dialogEl().querySelector('.epss-pill').getAttribute('title'), 'EPSS percentile 87%');
  assert.match(dialogEl().textContent, /No description available/);
  const toggles = [...dialogEl().querySelectorAll('.details-toggle input')];
  toggles[1].click();
  await flush();
  const badge = dialogEl().querySelector('.badge-dim');
  assert.equal(badge.getAttribute('title'), 'Suppressed');
  assert.equal(dialogEl().querySelector('.suppression-note'), null, 'no reason, no note');
  assert.equal(dialogEl().querySelectorAll('.vuln-suppress-btn').length, 1, 'suppressed findings cannot be suppressed again');
});

test('the EPSS tooltip falls back to the generic text without a percentile', async () => {
  store['nginx:1'] = stored(T0, [vuln('CVE-A', 'HIGH', { epss: 0.5 })]);
  await open({ containers: [web] });
  await cardBtn('web', 'Details').trigger('click');
  await flush();
  assert.match(dialogEl().querySelector('.epss-pill').getAttribute('title'), /30-day exploitation probability/);
});

test('the suppress dialog and the suppressions manager close through their own events', async () => {
  store['nginx:1'] = stored(T0, [vuln('CVE-A', 'HIGH')]);
  await open({ containers: [web] });
  await findButton(wrapper, 'Suppressions').trigger('click');
  assert.ok(document.body.querySelector('.SuppressionsModal-stub'));
  document.body.querySelector('.SuppressionsModal-close').click();
  await flush();
  assert.equal(document.body.querySelector('.SuppressionsModal-stub'), null);

  await cardBtn('web', 'Details').trigger('click');
  await flush();
  dialogEl().querySelector('.vuln-suppress-btn').click();
  await flush();
  assert.ok(document.body.querySelector('.SuppressDialog-stub'));
  document.body.querySelector('.SuppressDialog-close').click();
  await flush();
  assert.equal(document.body.querySelector('.SuppressDialog-stub'), null);
});

test('the export dialog closes with a backdrop click or Escape; rows can be unticked and Deselect All clears the selection', async () => {
  store['nginx:1'] = stored(T0, [vuln('CVE-A', 'HIGH')]);
  store['pg:1'] = stored(T0, []);
  await open();
  await findButton(wrapper, 'Export').trigger('click');
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.equal(dialogEl(), null);

  await findButton(wrapper, 'Export').trigger('click');
  pressKey('Escape');
  await flush();
  assert.equal(dialogEl(), null);

  await findButton(wrapper, 'Export').trigger('click');
  const boxes = () => [...dialogEl().querySelectorAll('label input[type="checkbox"]')].slice(2);
  boxes()[0].click();
  await flush();
  assert.ok(bodyButton('Export 1 Selected'));
  boxes()[0].click();
  await flush();
  assert.ok(bodyButton('Export 0 Selected'));
  bodyButton('Select All').click();
  await flush();
  bodyButton('Deselect All').click();
  await flush();
  assert.ok(bodyButton('Export 0 Selected'));
});

test('exporting tolerates scans without results, titles, urls or fix versions', async () => {
  store['nginx:1'] = { created_at: T0, result: 'null' };
  store['pg:1'] = { created_at: T1, result: JSON.stringify({ Results: [{ Target: 't', Vulnerabilities: [{ VulnerabilityID: 'CVE-X', PkgName: 'p', InstalledVersion: '1', Severity: 'LOW' }] }, { Target: 'clean' }] }) };
  await open();
  const blobs = [];
  const originalClick = window.HTMLAnchorElement.prototype.click;
  const originalCreate = URL.createObjectURL;
  window.HTMLAnchorElement.prototype.click = function click() {};
  URL.createObjectURL = (blob) => { blobs.push(blob); return 'blob:test'; };
  try {
    await findButton(wrapper, 'Export').trigger('click');
    bodyButton('Select All').click();
    await flush();
    bodyButton('Export 2 Selected').click();
    await flush();
    const exported = JSON.parse(await blobs[0].text());
    const byName = Object.fromEntries(exported.map((e) => [e.container, e]));
    assert.deepEqual(byName.web.results, []);
    assert.equal(byName.db.results.length, 1, 'targets without vulnerabilities are dropped');
    assert.deepEqual(
      { title: byName.db.results[0].vulnerabilities[0].title, url: byName.db.results[0].vulnerabilities[0].url, fixed: byName.db.results[0].vulnerabilities[0].fixed_version, kev: byName.db.results[0].vulnerabilities[0].kev, priority: byName.db.results[0].vulnerabilities[0].priority },
      { title: '', url: '', fixed: null, kev: false, priority: null },
    );
  } finally {
    window.HTMLAnchorElement.prototype.click = originalClick;
    URL.createObjectURL = originalCreate;
  }
});

test('Scan All with nothing scannable starts nothing; a single target is announced in the singular', async () => {
  await open({ containers: [noimg] });
  await findButton(wrapper, 'Scan All').trigger('click');
  await tick();
  assert.equal(confirmState.open, false);

  wrapper.unmount();
  api.restore();
  await open({ containers: [web] });
  await findButton(wrapper, 'Scan All').trigger('click');
  await tick();
  assert.equal(confirmState.open, true);
  assert.match(confirmState.message, /scans for 1 container\?/);
});

test('Scan All stops reporting when the page is left mid-run', async (context) => {
  const g = gate();
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': () => g.hold({ body: {} }) } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await findButton(wrapper, 'Scan All').trigger('click');
  await tick();
  resolveConfirm(true);
  await tick();
  wrapper.unmount();
  wrapper = null;
  g.release();
  await tick(5);
  context.mock.timers.tick(10000);
  await tick(5);
  assert.notEqual(toast().title, 'Scan All Complete');
});

test('a suppression change while a scan is running does not overwrite the card with a stale result', async (context) => {
  store['nginx:1'] = stored(T0, [vuln('CVE-1', 'HIGH')]);
  const g = gate();
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': () => g.hold({ body: {} }) } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('web', 'Rescan').trigger('click');
  await tick();
  assert.ok(cardBtn('web', 'Scanning...'));
  store['nginx:1'] = stored(T0, []);
  await findButton(wrapper, 'Suppressions').trigger('click');
  document.body.querySelector('.SuppressionsModal-changed').click();
  await tick();
  assert.ok(card('web').find('.sev-badge.high').exists(), 'the in-flight scan keeps its previous result');
  g.release();
  await tick();
});

test('unreadable scan answers leave the card at "No scan run yet"', async () => {
  await open({ containers: [web], routes: { 'GET /api/images/scans': { text: '{broken' } } });
  assert.match(card('web').text(), /No scan run yet/);
});

test('a scan poll that fails or resolves after unmount is dropped', async (context) => {
  store['nginx:1'] = stored(T0, []);
  const g = gate();
  let polls = 0;
  await open({
    containers: [web],
    routes: {
      'POST /api/containers/:id/scan': { body: {} },
      'GET /api/images/scans': () => {
        polls += 1;
        return polls === 1 ? { body: stored(T0, []) } : g.hold({ body: stored(T1, []) });
      },
    },
  });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('web', 'Rescan').trigger('click');
  await tick();
  context.mock.timers.tick(10000);
  await tick(3);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await tick(5);
  context.mock.timers.tick(10000);
  await tick();
  assert.equal(polls, 2, 'no further polling after unmount');
});

test('a scan whose polling is cancelled by leaving the page reports nothing', async (context) => {
  store['nginx:1'] = stored(T0, []);
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': { body: {} } } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('web', 'Rescan').trigger('click');
  await tick();
  assert.equal(toast().title, 'Scan Started');
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(30000);
  await tick();
  assert.equal(toast().title, 'Scan Started');
});
