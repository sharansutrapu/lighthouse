import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { apiStatus } from '../../../src/utils/apiFetch.js';
import { admin, regular, signIn, resetSession, makeRouter, setValue, key, byText, gate, held } from './_helpers.js';

// the registry's import.meta.glob result is replaced by two small feature modules.
globalThis.__lhFeatureModules = {
  './demo/index.js': {
    default: {
      order: 1,
      nav: [
        { to: '/demo', label: 'Demo Feature', icon: 'dashboard', section: 'main', badge: (s) => (s.deploymentMode === 'hub' ? '7' : null) },
        { to: '/secret', label: 'Secret Admin Feature', section: 'admin', visible: (u) => u?.is_admin },
        { to: '/broken', label: 'Broken Visible', section: 'main', visible: () => { throw new Error('boom'); } },
      ],
    },
  },
};
const { default: MainLayout } = await import('../../../src/components/MainLayout.vue');

class FakeWS {
  static instances = [];
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.closed = false;
    FakeWS.instances.push(this);
  }
  close() {
    this.closed = true;
  }
}
const OriginalWS = globalThis.WebSocket;
globalThis.WebSocket = FakeWS;

const stats = { cpu: 12.5, cores: 4, memory: 1073741824, total_memory: 4294967296 };
let api = null;
let wrapper = null;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  FakeWS.instances.length = 0;
  for (const k of Object.keys(apiStatus)) delete apiStatus[k];
  resetSession();
});

const routes = [
  { path: '/', component: { template: '<div />' } },
  { path: '/dashboard', name: 'Dashboard', component: { template: '<div />' } },
  { path: '/containers', name: 'Containers', component: { template: '<div />' } },
  { path: '/logs', name: 'Logs', component: { template: '<div />' } },
  { path: '/login', name: 'Login', component: { template: '<div />' } },
];

async function mountLayout({ user = admin, me, path = '/dashboard', extra = {}, signedIn = true } = {}) {
  if (signedIn) signIn(user);
  api = mockApi({
    'GET /api/user/me': me || { body: user },
    'GET /api/system/stats': { body: stats },
    'POST /api/user/logout': { status: 204 },
    ...extra,
  });
  const router = makeRouter(routes);
  router.push(path);
  await router.isReady();
  wrapper = mount(MainLayout, {
    attachTo: document.body,
    global: { plugins: [router] },
    slots: { default: '<div id="page-content">page</div>' },
  });
  await flush();
  return router;
}

const links = () => [...wrapper.element.querySelectorAll('a.nav-link')].map((a) => a.textContent.replace(/\s+/g, ' ').trim());
const modal = () => document.body.querySelector('[role="dialog"]');
const field = (label) => document.body.querySelector(`input[aria-label="${label}"]`);
const modalButton = (text) => byText(document.body, '.modal-actions button', text);

test('admin sees core, infrastructure, feature and administration navigation and the profile card', async () => {
  await mountLayout();
  const nav = links();
  for (const label of ['Dashboard', 'Containers', 'Stacks', 'Logs', 'Networks', 'Images', 'Registries', 'Volumes', 'Vulnerabilities', 'Deployments', 'Demo Feature']) {
    assert.ok(nav.some((l) => l.startsWith(label)), `${label} link`);
  }
  assert.ok(!nav.some((l) => l.startsWith('Broken Visible')), 'a throwing visibility predicate hides the item');
  assert.ok(!nav.some((l) => l.startsWith('Nodes')), 'Nodes only exists in hub mode');
  assert.ok(byText(wrapper.element, '.nav-section-toggle', 'Administration'), 'admin section header is shown');
  assert.ok(!nav.some((l) => l.startsWith('Control Center')), 'admin section starts collapsed');
  byText(wrapper.element, '.nav-section-toggle', 'Administration').click();
  await flush(1);
  const adminNav = links();
  assert.ok(adminNav.some((l) => l.startsWith('System Health')));
  assert.ok(adminNav.some((l) => l.startsWith('Control Center')));
  assert.ok(adminNav.some((l) => l.startsWith('Secret Admin Feature')));
  assert.equal(wrapper.get('.p-name').text(), 'root');
  assert.equal(wrapper.get('.p-role').text(), 'ADMINISTRATOR');
  assert.equal(wrapper.get('.p-avatar-circle').text(), 'R');
  assert.equal(wrapper.get('#page-content').text(), 'page');
  assert.equal(wrapper.get('.main-header h2').text(), 'Dashboard');
  assert.ok(wrapper.get('a.nav-link').classes().includes('active'), 'current route is highlighted');
});

test('non-admin never sees administration entries; the hub node link needs hub mode AND admin', async () => {
  sharedState.deploymentMode = 'hub';
  await mountLayout({ user: regular });
  const nav = links();
  assert.ok(!nav.some((l) => /System Health|Control Center|Secret Admin|Nodes/.test(l)));
  assert.equal(wrapper.find('.nav-section-toggle span').exists(), true);
  assert.equal(byText(wrapper.element, '.nav-section-toggle', 'Administration'), undefined);
  assert.equal(wrapper.get('.p-role').text(), 'STAFF MEMBER');
  assert.equal(wrapper.get('.deployment-mode-badge').text(), 'HUB');
  assert.match(wrapper.get('.nav-badge').text(), /7/, 'feature badge function is evaluated');
  wrapper.unmount();
  wrapper = null;
  api.restore();
  resetSession();

  sharedState.deploymentMode = 'hub';
  await mountLayout({ user: admin });
  assert.ok(links().some((l) => l.startsWith('Nodes')));
});

test('sections collapse and expand, remembering the choice in localStorage', async () => {
  await mountLayout();
  const toggle = (name) => byText(wrapper.element, '.nav-section-toggle', name);
  assert.equal(toggle('Core').getAttribute('aria-expanded'), 'true');
  toggle('Core').click();
  await flush(1);
  assert.equal(toggle('Core').getAttribute('aria-expanded'), 'false');
  assert.ok(!links().some((l) => l.startsWith('Dashboard')));
  assert.equal(JSON.parse(localStorage.getItem('lh_sidebar_sections')).core, false);

  assert.ok(!links().some((l) => l.startsWith('Control Center')), 'admin section starts closed');
  toggle('Administration').click();
  await flush(1);
  assert.ok(links().some((l) => l.startsWith('Control Center')));
});

test('saved section state is restored; corrupt storage falls back to defaults', async () => {
  localStorage.setItem('lh_sidebar_sections', JSON.stringify({ core: false }));
  await mountLayout();
  assert.ok(!links().some((l) => l.startsWith('Dashboard')));
  assert.ok(links().some((l) => l.startsWith('Networks')), 'unspecified sections keep defaults');
  wrapper.unmount();
  wrapper = null;
  api.restore();
  resetSession();

  localStorage.setItem('lh_sidebar_sections', '{not json');
  await mountLayout();
  assert.ok(links().some((l) => l.startsWith('Dashboard')));
});

test('the sidebar can be collapsed to icons and expanded again', async () => {
  await mountLayout();
  const btn = wrapper.get('.sidebar-toggle-btn');
  assert.equal(btn.attributes('aria-expanded'), 'true');
  await btn.trigger('click');
  assert.equal(btn.attributes('aria-expanded'), 'false');
  assert.ok(wrapper.get('aside').classes().includes('collapsed'));
  assert.equal(wrapper.find('.nav-section-toggle').exists(), false);
  assert.equal(wrapper.get('a.nav-link').attributes('data-tooltip'), 'Dashboard');
  await btn.trigger('click');
  assert.equal(btn.attributes('aria-expanded'), 'true');
});

test('mobile drawer opens from the header, closes via overlay, Escape and navigation', async () => {
  const router = await mountLayout();
  const aside = () => wrapper.get('aside');
  await wrapper.get('button[aria-label="Open menu"]').trigger('click');
  assert.ok(aside().classes().includes('mobile-open'));
  await wrapper.get('.mobile-overlay').trigger('click');
  assert.equal(wrapper.find('.mobile-overlay').exists(), false);

  await wrapper.get('button[aria-label="Open menu"]').trigger('click');
  window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
  await flush(1);
  assert.ok(aside().classes().includes('mobile-open'), 'other keys leave it open');
  window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
  await flush(1);
  assert.equal(aside().classes().includes('mobile-open'), false);

  await wrapper.get('button[aria-label="Close menu"]').trigger('click');
  await wrapper.get('button[aria-label="Open menu"]').trigger('click');
  await router.push('/containers');
  await flush(1);
  assert.equal(aside().classes().includes('mobile-open'), false, 'navigating closes the drawer');
  assert.equal(wrapper.get('.main-header h2').text(), 'Containers');
});

test('full-bleed pages (Logs) hide the sidebar and the hamburger', async () => {
  await mountLayout({ path: '/logs' });
  assert.equal(wrapper.find('aside').exists(), false);
  assert.equal(wrapper.find('button[aria-label="Open menu"]').exists(), false);
  assert.ok(wrapper.find('.layout-body').classes().includes('no-padding'));
});

test('theme toggle flips the theme, label and persists it', async () => {
  await mountLayout();
  sharedState.theme = 'dark';
  await flush(1);
  const btn = wrapper.get('button[aria-label="Switch to light mode"]');
  await btn.trigger('click');
  assert.equal(sharedState.theme, 'light');
  assert.equal(document.documentElement.getAttribute('data-theme'), 'light');
  assert.equal(secureStorage.getItem('theme'), 'light');
  assert.ok(wrapper.find('button[aria-label="Switch to dark mode"]').exists());
  sharedState.themePreference = 'auto';
});

test('on mount it loads the user and stats, shows live stats and opens an authenticated socket', async () => {
  await mountLayout();
  assert.equal(api.callsTo('GET', '/api/user/me').length, 1);
  assert.equal(api.callsTo('GET', '/api/system/stats').length, 1);
  assert.match(wrapper.get('.system-stats-global').text(), /12\.50%/);
  assert.match(wrapper.get('.system-stats-global').text(), /4 Cores/);
  assert.match(wrapper.get('.system-stats-global').text(), /1GB \/ 4GB/);
  assert.equal(FakeWS.instances.length, 1);
  const ws = FakeWS.instances[0];
  assert.match(ws.url, /^ws:\/\/localhost:8000\/ws\/system-stats$/);
  assert.equal(ws.protocols[0], 'lighthouse-auth');
  assert.equal(ws.protocols[1], secureStorage.getItem('token'));

  ws.onmessage({ data: JSON.stringify({ cpu: 91, cores: 1, memory: 2048, total_memory: 4096 }) });
  await flush(1);
  assert.match(wrapper.get('.system-stats-global').text(), /91\.00%/);
  assert.match(wrapper.get('.system-stats-global').text(), /1 Core(?!s)/);
  ws.onmessage({ data: 'not json{' });
  await flush(1);
  assert.match(wrapper.get('.system-stats-global').text(), /91\.00%/, 'malformed frames are ignored');
});

test('stats socket reconnects 3s after a drop; unmount closes it and stops reconnecting', async (t) => {
  await mountLayout();
  const first = FakeWS.instances[0];
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    first.onclose();
    assert.equal(FakeWS.instances.length, 1);
    t.mock.timers.tick(2999);
    assert.equal(FakeWS.instances.length, 1);
    t.mock.timers.tick(1);
    assert.equal(FakeWS.instances.length, 2);

    const second = FakeWS.instances[1];
    second.onclose();
    wrapper.unmount();
    wrapper = null;
    t.mock.timers.tick(10000);
    assert.equal(FakeWS.instances.length, 2, 'a pending reconnect is cancelled on unmount');
    const third = FakeWS.instances[1];
    assert.equal(third, second);
  } finally {
    t.mock.timers.reset();
  }
});

test('unmounting closes the open socket and removes window listeners', async () => {
  await mountLayout();
  const ws = FakeWS.instances[0];
  wrapper.unmount();
  wrapper = null;
  assert.equal(ws.closed, true);
  assert.equal(ws.onclose, null);
  const before = sharedState.toast.visible;
  window.dispatchEvent(new Event('offline'));
  assert.equal(sharedState.toast.visible, before, 'offline listener removed');
});

test('offline/online events raise toasts', async () => {
  await mountLayout();
  window.dispatchEvent(new Event('offline'));
  assert.equal(sharedState.toast.title, 'Offline');
  assert.equal(sharedState.toast.type, 'error');
  window.dispatchEvent(new Event('online'));
  assert.equal(sharedState.toast.title, 'Back Online');
  assert.equal(sharedState.toast.type, 'success');
});

test('a 403 from /api/user/me signs out and redirects to login without opening sockets', async () => {
  const router = await mountLayout({ me: { status: 403, body: { error: 'inactive' } } });
  assert.equal(router.currentRoute.value.path, '/login');
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(FakeWS.instances.length, 0);
});

test('the 60s session poll redirects to login once the session turns forbidden', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  let calls = 0;
  try {
    const router = await mountLayout({
      me: () => (++calls === 1 ? { body: admin } : { status: 403, body: {} }),
    });
    t.mock.timers.tick(60000);
    await flush();
    assert.equal(calls, 2);
    assert.equal(router.currentRoute.value.path, '/login');
  } finally {
    t.mock.timers.reset();
  }
});

test('a backend outage on stats shows the unreachable toast once', async () => {
  await mountLayout({ extra: { 'GET /api/system/stats': { networkError: true } } });
  assert.equal(sharedState.isBackendDisconnected, true);
  assert.equal(sharedState.toast.title, 'Server Unreachable');
  assert.equal(sharedState.toast.type, 'error');
});

test('inventory warnings from the API are shown on inventory pages only', async () => {
  apiStatus['/api/containers'] = { unavailableNodes: ['node-b', 'node-c'] };
  await mountLayout({ path: '/containers' });
  const notice = wrapper.get('.inventory-notice');
  assert.equal(notice.attributes('role'), 'status');
  assert.match(notice.text(), /Unavailable nodes: node-b, node-c/);
  apiStatus['/api/containers'] = { error: 'Docker unreachable' };
  await flush(1);
  assert.equal(wrapper.get('.inventory-notice').text(), 'Docker unreachable');
});

test('Sign Out calls the logout endpoint once, clears the session and goes to login', async () => {
  const g = gate();
  const router = await mountLayout({ extra: { 'POST /api/user/logout': held(g, { status: 204 }) } });
  secureStorage.setItem('refresh_token', 'r');
  const btn = byText(wrapper.element, 'button', 'Sign Out');
  btn.click();
  btn.click();
  await flush(1);
  assert.equal(btn.disabled, true, 'button is disabled while signing out');
  g.release();
  await flush();
  const logout = api.callsTo('POST', '/api/user/logout');
  assert.equal(logout.length, 1, 'double click sends a single request');
  assert.match(logout[0].headers.authorization, /^Bearer /);
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(router.currentRoute.value.path, '/login');
});

test('Sign Out still signs out locally when the server is unreachable', async () => {
  const router = await mountLayout({ extra: { 'POST /api/user/logout': { networkError: true } } });
  byText(wrapper.element, 'button', 'Sign Out').click();
  await flush();
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(router.currentRoute.value.path, '/login');
});

test('the MCP Config button opens the MCP modal and Escape closes it', async () => {
  await mountLayout();
  byText(wrapper.element, 'button', 'MCP Config').click();
  await flush();
  assert.match(document.body.textContent, /MCP Client Configuration/);
  key(document.body.querySelector('[role="dialog"]'), 'Escape');
  await flush();
  assert.equal(document.body.textContent.includes('MCP Client Configuration'), false);
});

// ---- forced first-login password change ----

const forcedUser = { id: 5, username: 'newbie', is_admin: false, password_changed: false };

test('a first-login user must change the password: modal is shown, page and live data are withheld, Escape does nothing', async () => {
  await mountLayout({ user: forcedUser });
  assert.ok(modal(), 'password modal is open');
  assert.match(modal().textContent, /Welcome to LightHouse/);
  assert.equal(wrapper.find('#page-content').exists(), false, 'page content hidden until the password is changed');
  assert.equal(api.callsTo('GET', '/api/system/stats').length, 0);
  assert.equal(FakeWS.instances.length, 0);
  assert.equal(field('Current password'), null, 'no current password needed for the forced change');
  assert.equal(modalButton('Cancel'), undefined, 'cannot be cancelled');
  key(modal(), 'Escape');
  await flush(1);
  assert.ok(modal(), 'Escape cannot dismiss a forced change');
});

test('password validation reports each problem and sends nothing', async () => {
  await mountLayout({ user: forcedUser });
  const submit = async () => {
    modal().dispatchEvent(new Event('submit', { cancelable: true }));
    await flush(1);
    return document.body.querySelector('.input-error')?.textContent.trim();
  };
  setValue(field('New password'), 'short');
  setValue(field('Confirm new password'), 'short');
  assert.equal(await submit(), 'Password must be at least 8 characters');
  setValue(field('New password'), 'x'.repeat(129));
  setValue(field('Confirm new password'), 'x'.repeat(129));
  assert.equal(await submit(), 'Password must not exceed 128 characters');
  setValue(field('New password'), 'longenough1');
  setValue(field('Confirm new password'), 'different1');
  assert.equal(await submit(), 'Passwords do not match');
  assert.equal(field('Confirm new password').getAttribute('aria-invalid'), 'true');
  setValue(field('Confirm new password'), 'different12');
  await flush(1);
  assert.equal(document.body.querySelector('.input-error'), null, 'typing clears the error');
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 0);
});

test('a valid forced change posts the password, signs out and redirects to login with a toast', async () => {
  const g = gate();
  const router = await mountLayout({
    user: forcedUser,
    extra: { 'POST /api/user/change-password': held(g, { status: 200, body: { ok: true } }) },
  });
  setValue(field('New password'), 'brand-new-pass');
  setValue(field('Confirm new password'), 'brand-new-pass');
  const form = modal();
  form.dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  const submitBtn = modalButton('Updating...');
  assert.ok(submitBtn, 'shows a processing label');
  assert.equal(submitBtn.disabled, true);
  assert.equal(field('New password').disabled, true);
  form.dispatchEvent(new Event('submit', { cancelable: true }));
  g.release();
  await flush();
  const calls = api.callsTo('POST', '/api/user/change-password');
  assert.equal(calls.length, 1, 'double submit sends one request');
  assert.deepEqual(calls[0].body, { password: 'brand-new-pass' });
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(sharedState.forcePasswordChange, false);
  assert.equal(modal(), null);
  assert.equal(sharedState.toast.title, 'Password updated');
  assert.equal(router.currentRoute.value.path, '/login');
});

test('server and network failures while changing the password are shown in the modal', async () => {
  await mountLayout({
    user: forcedUser,
    extra: { 'POST /api/user/change-password': { status: 400, body: { error: 'Password is too common' } } },
  });
  const fill = () => {
    setValue(field('New password'), 'brand-new-pass');
    setValue(field('Confirm new password'), 'brand-new-pass');
    modal().dispatchEvent(new Event('submit', { cancelable: true }));
  };
  fill();
  await flush();
  assert.equal(document.body.querySelector('.input-error').textContent.trim(), 'Password is too common');
  assert.equal(modalButton('Update Password').disabled, false, 'can retry after failure');
  assert.ok(secureStorage.getItem('token'), 'still signed in after a rejected change');

  api.restore();
  api = mockApi({ 'POST /api/user/change-password': { status: 500, text: 'oops' } });
  fill();
  await flush();
  assert.match(document.body.querySelector('.input-error').textContent, /Failed to update password \(HTTP 500\)/);

  api.restore();
  api = mockApi({ 'POST /api/user/change-password': { networkError: true } });
  fill();
  await flush();
  assert.equal(document.body.querySelector('.input-error').textContent.trim(), 'Connection error. Please try again.');
});

// ---- voluntary password change ----

test('a voluntary change needs the current password, can be cancelled, and a wrong password is shown without signing out', async () => {
  await mountLayout({
    extra: { 'POST /api/user/change-password': { status: 401, body: { error: 'Current password is incorrect' } } },
  });
  sharedState.showPasswordModal = true;
  await flush();
  assert.match(modal().textContent, /Update Security/);
  setValue(field('New password'), 'brand-new-pass');
  setValue(field('Confirm new password'), 'brand-new-pass');
  modal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(document.body.querySelector('.input-error').textContent.trim(), 'Current password is required');
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 0);

  setValue(field('Current password'), 'wrong');
  modal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
  const calls = api.callsTo('POST', '/api/user/change-password');
  assert.equal(calls.length, 1, 'a rejected credential is not retried');
  assert.deepEqual(calls[0].body, { password: 'brand-new-pass', current_password: 'wrong' });
  assert.equal(document.body.querySelector('.input-error').textContent.trim(), 'Current password is incorrect');
  assert.ok(secureStorage.getItem('token'), 'wrong current password does not end the session');
  assert.ok(modal());

  modalButton('Cancel').click();
  await flush();
  assert.equal(modal(), null);
  assert.equal(sharedState.showPasswordModal, false);
});

test('Escape closes a voluntary password modal', async () => {
  await mountLayout();
  sharedState.showPasswordModal = true;
  await flush();
  key(modal(), 'Escape');
  await flush();
  assert.equal(modal(), null);
});

test('regular users can still use the layout when the profile fetch has no password_changed flag', async () => {
  await mountLayout({ user: regular });
  assert.equal(sharedState.forcePasswordChange, false);
  assert.equal(modal(), null);
  assert.equal(wrapper.find('#page-content').exists(), true);
});

test.after(() => {
  globalThis.WebSocket = OriginalWS;
  delete globalThis.__lhFeatureModules;
});
