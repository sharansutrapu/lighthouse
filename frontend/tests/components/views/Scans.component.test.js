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
  resetSession, signIn, mountView, text, findButton, bodyButton, gate, dialogEl, setEl, pressKey, ADMIN, VIEWER,
} from './_helpers.js';

const HistoryStub = defineComponent({
  name: 'HistoryModal',
  props: ['open', 'image'],
  emits: ['close'],
  setup(props, { emit }) {
    return () => (props.open ? h('div', { class: 'history-stub', 'data-image': props.image }, [h('button', { class: 'history-close', onClick: () => emit('close') }, 'x')]) : null);
  },
});
const SuppressStub = defineComponent({
  name: 'SuppressDialog',
  props: ['open', 'vulnId', 'image', 'isAdmin'],
  emits: ['close', 'saved'],
  setup(props, { emit }) {
    return () =>
      props.open
        ? h('div', { class: 'suppress-stub', 'data-vuln': props.vulnId, 'data-image': props.image }, [h('button', { class: 'suppress-saved', onClick: () => emit('saved') }, 's')])
        : null;
  },
});
const SuppressionsStub = defineComponent({
  name: 'SuppressionsModal',
  props: ['open', 'isAdmin'],
  emits: ['close', 'changed'],
  setup(props, { emit }) {
    return () =>
      props.open
        ? h('div', { class: 'suppressions-stub', 'data-admin': String(props.isAdmin) }, [h('button', { class: 'suppressions-changed', onClick: () => emit('changed') }, 'c')])
        : null;
  },
});
const stubs = { HistoryModal: HistoryStub, SuppressDialog: SuppressStub, SuppressionsModal: SuppressionsStub };

const web = { id: 'c1', name: '/web', image: 'nginx:1', state: 'running' };
const db = { id: 'c2', name: '/db', image: 'pg:1', state: 'running' };
const plat = { id: 'c3', name: '/lh', image: 'lh:1', state: 'running', is_platform: true };
const remote = { id: 'c4', name: '/r', image: 'x', state: 'running', node_id: 'edge', capabilities: { scan: false } };
const noimg = { id: 'c5', name: '/noimg', image: '', state: 'exited' };

const vuln = (id, severity, extra = {}) => ({
  VulnerabilityID: id, PkgName: 'openssl', InstalledVersion: '1.0', FixedVersion: '1.1', Severity: severity, Title: `${id} title`, PrimaryURL: `https://example.com/${id}`, ...extra,
});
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
  store = {
    'nginx:1': stored(T0, [vuln('CVE-1', 'CRITICAL', { kev: true, priority: 80, epss: 0.5 }), vuln('CVE-2', 'HIGH'), vuln('CVE-3', 'LOW', { FixedVersion: '' }), vuln('CVE-4', 'MEDIUM', { suppressed: true, suppression: { reason: 'false positive' } })], { suppressed_count: 1 }),
    'pg:1': stored(T0, []),
  };
});
afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

async function open({ containers = [web, db, plat], routes = {}, settle = 5 } = {}) {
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
const scanGets = () => api.callsTo('GET', '/api/images/scans');

test('lists containers (platform first) with image, state and stored scan summaries', async () => {
  await open();
  assert.deepEqual(cards().map((c) => c.find('h3').text().replace(/[^\w/-]/g, '').replace('PLATFORM', '')), ['lh', 'db', 'web']);
  assert.ok(card('lh').classes().includes('is-platform'));
  const web1 = card('web').text();
  assert.match(web1, /nginx:1/);
  assert.match(web1, /running/);
  assert.match(web1, /1 Critical/);
  assert.match(web1, /1 High/);
  assert.match(web1, /1 Low/);
  assert.match(web1, /1 KEV/);
  assert.match(web1, /1 Suppressed/);
  assert.match(web1, /2 fixable/);
  assert.doesNotMatch(web1, /Med\b/, 'suppressed findings are not counted');
  assert.match(card('db').text(), /0 Vulnerabilities/);
  assert.match(card('lh').text(), /No scan run yet/);
  assert.deepEqual(scanGets().map((c) => c.query.image).sort(), ['lh:1', 'nginx:1', 'pg:1']);
  assert.equal(scanGets()[0].query.enrich, '1');
  assert.equal(scanGets()[0].query.include_suppressed, '1');
});

test('a loading message is shown until containers arrive', async () => {
  const g = gate();
  await open({ routes: { 'GET /api/containers': () => g.hold({ body: [web] }) }, settle: 2 });
  assert.match(text(wrapper), /Loading containers/);
  g.release();
  await flush();
  assert.equal(cards().length, 1);
});

test('failed scan records, unreadable results and missing images are shown sensibly', async () => {
  store['nginx:1'] = { created_at: T0, result: JSON.stringify({ Error: 'registry unreachable' }) };
  store['pg:1'] = { created_at: T0, result: '{not json' };
  await open({ containers: [web, db, noimg] });
  assert.match(card('web').text(), /Scan failed/);
  assert.equal(card('web').find('.sev-badge.critical').attributes('title'), 'registry unreachable');
  assert.match(card('db').text(), /Scan failed/);
  assert.equal(card('db').find('.sev-badge.critical').attributes('title'), 'The stored scan result is unreadable.');
  assert.match(card('noimg').text(), /No scan run yet/);
  assert.equal(scanGets().some((c) => c.query.image === ''), false, 'containers without an image are never queried');
  assert.equal(cardBtn('noimg', 'History'), undefined);
});

test('search filters by name or image', async () => {
  await open();
  const input = wrapper.find('input[aria-label="Search containers or images"]');
  await input.setValue('PG:1');
  assert.equal(cards().length, 1);
  assert.match(cards()[0].text(), /db/);
  await input.setValue('zzz');
  assert.equal(cards().length, 0);
});

test('read-only users cannot start scans or suppress findings', async () => {
  signIn(VIEWER);
  await open();
  assert.equal(findButton(wrapper, 'Scan All'), undefined);
  assert.equal(cardBtn('web', 'Rescan'), undefined);
  assert.equal(cardBtn('lh', 'Run Scan'), undefined);
  assert.ok(cardBtn('web', 'History'));
  await cardBtn('web', 'Details').trigger('click');
  assert.ok(dialogEl());
  assert.equal(dialogEl().querySelector('.vuln-suppress-btn'), null);
  pressKey('Escape');
  await flush();
  await findButton(wrapper, 'Suppressions').trigger('click');
  assert.equal(wrapper.find('.suppressions-stub').attributes('data-admin'), 'false');
});

test('users with can_run_scans may scan but are not treated as admins', async () => {
  signIn({ ...VIEWER, can_run_scans: true });
  await open();
  assert.ok(findButton(wrapper, 'Scan All'));
  assert.ok(cardBtn('web', 'Rescan'));
  await findButton(wrapper, 'Suppressions').trigger('click');
  assert.equal(wrapper.find('.suppressions-stub').attributes('data-admin'), 'false');
});

test('remote workloads without scan capability explain why and offer no scan or history', async () => {
  await open({ containers: [web, remote] });
  assert.match(card('r').text(), /Remote scanning is not available yet/);
  assert.equal(cardBtn('r', 'Run Scan'), undefined);
  assert.equal(cardBtn('r', 'History'), undefined);
  assert.equal(scanGets().some((c) => c.query.image === 'x'), false);
});

test('Refresh List reloads containers without re-requesting scans that were already loaded', async () => {
  await open();
  const before = scanGets().length;
  const containerCalls = api.callsTo('GET', '/api/containers').length;
  await findButton(wrapper, 'Refresh List').trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, containerCalls + 1);
  assert.equal(scanGets().length, before);
});

test('details modal lists findings by priority, with filters, KEV/EPSS badges and safe links', async () => {
  store['nginx:1'] = stored(T0, [
    vuln('CVE-LOW', 'LOW', { FixedVersion: '' }),
    vuln('CVE-HIGH', 'HIGH', { priority: 60, epss: 0.123 }),
    vuln('CVE-XSS', 'CRITICAL', { PrimaryURL: 'javascript:alert(1)', kev: true, priority: 90 }),
    vuln('CVE-SUP', 'MEDIUM', { suppressed: true, suppression: { reason: 'accepted risk' } }),
  ], { suppressed_count: 1 });
  await open({ containers: [web] });
  await cardBtn('web', 'Details').trigger('click');
  const dialog = dialogEl();
  assert.match(dialog.textContent, /Scan Results: web/);
  assert.match(dialog.textContent, /Showing 3 of 4 findings/);
  const ids = [...dialog.querySelectorAll('.vuln-id')].map((e) => e.textContent.trim());
  assert.deepEqual(ids, ['CVE-XSS', 'CVE-HIGH', 'CVE-LOW']);
  const xss = dialog.querySelectorAll('.vuln-item')[0];
  assert.equal(xss.querySelector('a'), null, 'javascript: URLs are never linked');
  assert.match(xss.textContent, /KEV/);
  assert.match(xss.textContent, /Urgent \(90\)/);
  const high = dialog.querySelectorAll('.vuln-item')[1];
  assert.equal(high.querySelector('a').getAttribute('href'), 'https://example.com/CVE-HIGH');
  assert.equal(high.querySelector('a').getAttribute('rel'), 'noopener noreferrer');
  assert.match(high.textContent, /EPSS 12%/);
  assert.match(dialog.querySelectorAll('.vuln-item')[2].textContent, /No fix available yet/);

  setEl(dialog.querySelector('input[aria-label="Filter findings"]'), 'cve-high');
  await flush();
  assert.equal(dialog.querySelectorAll('.vuln-item').length, 1);
  setEl(dialog.querySelector('input[aria-label="Filter findings"]'), 'nomatch');
  await flush();
  assert.match(dialog.textContent, /No findings match the current filters\./);
  setEl(dialog.querySelector('input[aria-label="Filter findings"]'), '');
  const [fixable, suppressed] = dialog.querySelectorAll('.details-toggle input');
  setEl(fixable, true);
  await flush();
  assert.equal(dialog.querySelectorAll('.vuln-item').length, 2);
  setEl(suppressed, true);
  setEl(fixable, false);
  await flush();
  assert.equal(dialog.querySelectorAll('.vuln-item').length, 4);
  assert.match(dialog.textContent, /Reason: accepted risk/);
  assert.match(dialog.textContent, /Show suppressed\s*\(1\)/);
});

test('details modal shows the failure for a failed scan and "No vulnerabilities" for a clean one', async () => {
  store['nginx:1'] = { created_at: T0, result: JSON.stringify({ Error: 'db download failed' }) };
  await open({ containers: [web, db] });
  await cardBtn('web', 'Details').trigger('click');
  assert.match(dialogEl().textContent, /Scan failed: db download failed/);
  pressKey('Escape');
  await flush();
  await cardBtn('db', 'Details').trigger('click');
  assert.match(dialogEl().textContent, /No vulnerabilities found!/);
  bodyButton('Close').click();
  await flush();
  assert.equal(dialogEl(), null);
});

test('Suppress in the details modal opens the suppress dialog for that finding and image', async () => {
  await open({ containers: [web] });
  await cardBtn('web', 'Details').trigger('click');
  const buttons = [...dialogEl().querySelectorAll('.vuln-suppress-btn')];
  assert.equal(buttons.length, 3, 'already suppressed findings have no Suppress button');
  buttons[0].click();
  await flush();
  const stub = wrapper.find('.suppress-stub');
  assert.equal(stub.attributes('data-vuln'), 'CVE-1');
  assert.equal(stub.attributes('data-image'), 'nginx:1');
  const before = scanGets().length;
  await stub.find('.suppress-saved').trigger('click');
  await flush();
  assert.equal(scanGets().length, before + 1, 'scans are reloaded after a suppression changes');
});

test('the suppressions manager opens and reloads scans when it reports a change', async () => {
  await open({ containers: [web] });
  await findButton(wrapper, 'Suppressions').trigger('click');
  assert.equal(wrapper.find('.suppressions-stub').attributes('data-admin'), 'true');
  const before = scanGets().length;
  await wrapper.find('.suppressions-changed').trigger('click');
  await flush();
  assert.equal(scanGets().length, before + 1);
});

test('History opens the history modal for the container image', async () => {
  await open({ containers: [web] });
  await cardBtn('web', 'History').trigger('click');
  assert.equal(wrapper.find('.history-stub').attributes('data-image'), 'nginx:1');
  await wrapper.find('.history-close').trigger('click');
  assert.equal(wrapper.find('.history-stub').exists(), false);
});

test('Run Scan posts for the container image, then polls until a newer scan is stored', async (context) => {
  await open({ containers: [db], routes: { 'POST /api/containers/:id/scan': { status: 202, body: {} } } });
  store['pg:1'] = undefined;
  wrapper.unmount();
  api.restore();
  await open({ containers: [db], routes: { 'POST /api/containers/:id/scan': { status: 202, body: {} } } });
  assert.match(card('db').text(), /No scan run yet/);
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('db', 'Run Scan').trigger('click');
  await tick();
  const [post] = api.callsTo('POST', '/api/containers/c2/scan');
  assert.equal(post.query.image, 'pg:1');
  assert.equal(toast().title, 'Scan Started');
  assert.match(cardBtn('db', 'Scanning...').text(), /Scanning/);
  assert.notEqual(cardBtn('db', 'Scanning...').attributes('disabled'), undefined);
  await cardBtn('db', 'Scanning...').trigger('click');
  assert.equal(api.callsTo('POST', '/api/containers/c2/scan').length, 1, 'cannot double start');

  const before = scanGets().length;
  context.mock.timers.tick(10000);
  await tick();
  assert.equal(scanGets().length, before + 1, 'polls after 10 seconds');
  assert.match(card('db').text(), /No scan run yet/);

  store['pg:1'] = stored(T1, [vuln('CVE-9', 'HIGH')]);
  context.mock.timers.tick(10000);
  await tick();
  assert.equal(toast().title, 'Scan Complete');
  assert.match(toast().message, /Found 1 vulnerabilities in db/);
  assert.match(card('db').text(), /1 High/);
  assert.match(cardBtn('db', 'Rescan').text(), /Rescan/);
});

test('a rescan ignores the old stored result until a newer one appears', async (context) => {
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': { body: {} } } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('web', 'Rescan').trigger('click');
  await tick();
  context.mock.timers.tick(10000);
  await tick();
  assert.equal(toast().title, 'Scan Started', 'an unchanged scan date is not mistaken for completion');
  store['nginx:1'] = stored(T1, [], {});
  context.mock.timers.tick(10000);
  await tick();
  assert.equal(toast().title, 'Scan Complete');
  assert.match(card('web').text(), /0 Vulnerabilities/);
});

test('a scan that never finishes times out after 30 polls', async (context) => {
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': { body: {} } } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('web', 'Rescan').trigger('click');
  await tick();
  for (let i = 0; i < 30; i += 1) {
    context.mock.timers.tick(10000);
    await tick(3);
  }
  assert.equal(toast().title, 'Timeout');
  assert.equal(toast().type, 'warning');
  assert.ok(cardBtn('web', 'Rescan'), 'the button becomes available again');
});

test('scan start failures show the server message (403, 429) or a network error', async () => {
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': { status: 403, body: { error: 'Scanning not permitted' } } } });
  await cardBtn('web', 'Rescan').trigger('click');
  await flush();
  assert.equal(toast().title, 'Scan Failed');
  assert.equal(toast().message, 'Scanning not permitted');
  assert.ok(cardBtn('web', 'Rescan'));

  api.restore();
  api = mockApi({ 'POST /api/containers/:id/scan': { networkError: true } });
  await cardBtn('web', 'Rescan').trigger('click');
  await flush();
  assert.equal(toast().title, 'Scan Failed');
  assert.equal(toast().type, 'error');
});

test('Scan All asks for confirmation; cancelling starts nothing', async () => {
  await open({ containers: [web, db, remote, noimg], routes: { 'POST /api/containers/:id/scan': { body: {} } } });
  await findButton(wrapper, 'Scan All').trigger('click');
  await tick();
  assert.equal(confirmState.open, true);
  assert.match(confirmState.message, /Start vulnerability scans for 2 containers\?/);
  resolveConfirm(false);
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
  assert.equal(findButton(wrapper, 'Scan All').attributes('disabled'), undefined);
});

test('Scan All scans every eligible container, three at a time, and reports one summary', async (context) => {
  const g = gate();
  const containers = [web, db, plat, { id: 'c6', name: '/x', image: 'x:1', state: 'running' }];
  await open({ containers, routes: { 'POST /api/containers/:id/scan': () => g.hold({ body: {} }) } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await findButton(wrapper, 'Scan All').trigger('click');
  await tick();
  resolveConfirm(true);
  await tick();
  assert.equal(toast().title, 'Scan All Started');
  assert.equal(api.callsTo('POST', '/api/containers/c1/scan').length + api.callsTo('POST', '/api/containers/c2/scan').length + api.callsTo('POST', '/api/containers/c3/scan').length + api.callsTo('POST', '/api/containers/c6/scan').length, 3, 'only three run concurrently');
  assert.equal(findButton(wrapper, 'Scanning...').attributes('disabled') !== undefined, true);
  g.release();
  await tick();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 3);
  for (const image of ['nginx:1', 'pg:1', 'lh:1', 'x:1']) store[image] = stored(T1, []);
  context.mock.timers.tick(10000);
  await tick(10);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 4, 'the fourth starts when a worker frees up');
  context.mock.timers.tick(10000);
  await tick(10);
  assert.equal(toast().title, 'Scan All Complete');
  assert.match(toast().message, /All 4 scans completed/);
});

test('Scan All reports partial failures as a warning', async (context) => {
  await open({
    containers: [web, db],
    routes: { 'POST /api/containers/:id/scan': (req) => (req.path.includes('/c1/') ? { status: 500, body: { error: 'boom' } } : { body: {} }) },
  });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await findButton(wrapper, 'Scan All').trigger('click');
  await tick();
  resolveConfirm(true);
  await tick();
  store['pg:1'] = stored(T1, []);
  context.mock.timers.tick(10000);
  await tick(10);
  assert.equal(toast().title, 'Scan All Finished With Issues');
  assert.match(toast().message, /1 of 2 scans completed; 1 failed or timed out\./);
  assert.equal(toast().type, 'warning');
});

test('the Export button only appears once there are results; selection controls work', async () => {
  store = {};
  await open({ containers: [web] });
  assert.equal(findButton(wrapper, 'Export'), undefined);
  wrapper.unmount();
  api.restore();

  store = { 'nginx:1': stored(T0, [vuln('CVE-1', 'HIGH')]), 'pg:1': stored(T0, []) };
  await open({ containers: [web, db] });
  await findButton(wrapper, 'Export').trigger('click');
  const dialog = dialogEl();
  assert.match(dialog.textContent, /Export Vulnerability Reports/);
  const exportBtn = () => bodyButton(/^Export \d+ Selected$/);
  assert.equal(exportBtn().textContent.trim(), 'Export 0 Selected');
  assert.equal(exportBtn().disabled, true);
  bodyButton('Select All').click();
  await flush();
  assert.equal(exportBtn().textContent.trim(), 'Export 2 Selected');
  assert.ok(bodyButton('Deselect All'));
  dialog.querySelectorAll('input[type="checkbox"]')[2].click();
  await flush();
  assert.equal(exportBtn().textContent.trim(), 'Export 1 Selected');
  bodyButton('Close').click();
  await flush();
  assert.equal(dialogEl(), null);
});

test('exporting selected scans downloads JSON without suppressed findings', async () => {
  await open({ containers: [web] });
  const downloads = [];
  const blobs = [];
  const originalClick = window.HTMLAnchorElement.prototype.click;
  const originalCreate = URL.createObjectURL;
  window.HTMLAnchorElement.prototype.click = function click() { downloads.push(this.download); };
  URL.createObjectURL = (blob) => { blobs.push(blob); return 'blob:test'; };
  try {
    await findButton(wrapper, 'Export').trigger('click');
    bodyButton('Select All').click();
    await flush();
    bodyButton('Export 1 Selected').click();
    await flush();
    assert.match(downloads[0], /^lighthouse-scans-\d{4}-\d{2}-\d{2}\.json$/);
    const exported = JSON.parse(await blobs[0].text());
    assert.equal(exported.length, 1);
    assert.equal(exported[0].container, 'web');
    assert.equal(exported[0].image, 'nginx:1');
    const ids = exported[0].results[0].vulnerabilities.map((v) => v.id);
    assert.deepEqual(ids.sort(), ['CVE-1', 'CVE-2', 'CVE-3']);
    assert.equal(exported[0].results[0].vulnerabilities.find((v) => v.id === 'CVE-3').fixed_version, null);
    assert.equal(toast().title, 'Export Successful');
    assert.equal(dialogEl(), null, 'the export dialog closes');
  } finally {
    window.HTMLAnchorElement.prototype.click = originalClick;
    URL.createObjectURL = originalCreate;
  }
});

test('fleet report download passes the filters, names the file and guards double clicks', async () => {
  const g = gate();
  await open({ containers: [web], routes: { 'GET /api/scans/report': () => g.hold({ text: 'id,sev\n' }) } });
  const downloads = [];
  const originalClick = window.HTMLAnchorElement.prototype.click;
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  window.HTMLAnchorElement.prototype.click = function click() { downloads.push(this.download); };
  URL.createObjectURL = () => 'blob:test';
  URL.revokeObjectURL = () => {};
  try {
    await findButton(wrapper, 'Export').trigger('click');
    await flush();
    const [fixable, includeSuppressed] = dialogEl().querySelectorAll('.export-toggles input');
    setEl(fixable, true);
    setEl(includeSuppressed, true);
    await flush();
    bodyButton('Download CSV').click();
    bodyButton('Download CSV').click();
    await flush(2);
    assert.match(bodyButton(/Downloading/).textContent, /Downloading…/);
    assert.equal(bodyButton('Download JSON').disabled, true);
    g.release();
    await flush();
    const calls = api.callsTo('GET', '/api/scans/report');
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0].query, { format: 'csv', fixable: '1', include_suppressed: '1' });
    assert.match(downloads[0], /^lighthouse-vulnerabilities-\d{4}-\d{2}-\d{2}\.csv$/);
    assert.equal(toast().title, 'Report Downloaded');
  } finally {
    window.HTMLAnchorElement.prototype.click = originalClick;
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
  }
});

test('report download failures (403 and network) are toasted', async () => {
  await open({ containers: [web], routes: { 'GET /api/scans/report': { status: 403, body: { error: 'Reports are not permitted' } } } });
  await findButton(wrapper, 'Export').trigger('click');
  await flush();
  bodyButton('Download JSON').click();
  await flush();
  assert.equal(toast().title, 'Export Failed');
  assert.equal(toast().message, 'Reports are not permitted');
  assert.equal(api.callsTo('GET', '/api/scans/report')[0].query.format, 'json');
  assert.equal(bodyButton('Download JSON').disabled, false);

  api.restore();
  api = mockApi({ 'GET /api/scans/report': { networkError: true } });
  bodyButton('Download CSV').click();
  await flush();
  assert.equal(toast().title, 'Export Failed');
});

test('unmounting cancels scan polling', async (context) => {
  await open({ containers: [web], routes: { 'POST /api/containers/:id/scan': { body: {} } } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await cardBtn('web', 'Rescan').trigger('click');
  await tick();
  const before = scanGets().length;
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(100000);
  await tick();
  assert.equal(scanGets().length, before);
});

test('details modal segregates OS-level and Application-level findings and card Export downloads container JSON', async () => {
  store['nginx:1'] = {
    created_at: T0,
    result: JSON.stringify({
      Results: [
        {
          Target: 'nginx:1 (debian 12)',
          Class: 'os-pkgs',
          Type: 'debian',
          Vulnerabilities: [vuln('CVE-OS-1', 'HIGH', { PkgName: 'openssl' })],
        },
        {
          Target: 'app/package-lock.json',
          Class: 'lang-pkgs',
          Type: 'npm',
          Vulnerabilities: [vuln('CVE-APP-1', 'CRITICAL', { PkgName: 'lodash' })],
        },
      ],
    }),
  };
  await open({ containers: [web] });

  await cardBtn('web', 'Details').trigger('click');
  const dialog = dialogEl();
  const tabs = [...dialog.querySelectorAll('.layer-tab')];
  assert.deepEqual(
    tabs.map((t) => t.textContent.trim()),
    ['All (2)', 'OS Level (1)', 'Application Level (1)'],
  );
  assert.equal(dialog.querySelectorAll('.vuln-item').length, 2);

  tabs[1].click();
  await flush();
  assert.deepEqual(
    [...dialog.querySelectorAll('.vuln-id')].map((e) => e.textContent.trim()),
    ['CVE-OS-1'],
  );

  tabs[2].click();
  await flush();
  assert.deepEqual(
    [...dialog.querySelectorAll('.vuln-id')].map((e) => e.textContent.trim()),
    ['CVE-APP-1'],
  );

  bodyButton('Close').click();
  await flush();

  const blobs = [];
  const origClick = window.HTMLAnchorElement.prototype.click;
  const origCreate = URL.createObjectURL;
  const origRevoke = URL.revokeObjectURL;
  URL.createObjectURL = (blob) => { blobs.push(blob); return 'blob:single'; };
  URL.revokeObjectURL = () => {};
  window.HTMLAnchorElement.prototype.click = () => {};
  try {
    await cardBtn('web', 'Export').trigger('click');
    await flush();
  } finally {
    window.HTMLAnchorElement.prototype.click = origClick;
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
  }
  assert.equal(blobs.length, 1);
  const exported = JSON.parse(await blobs[0].text());
  assert.equal(exported.container, 'web');
  assert.deepEqual(exported.results.map((r) => r.layer), ['os', 'app']);
  assert.equal(toast().title, 'Export Successful');
});
