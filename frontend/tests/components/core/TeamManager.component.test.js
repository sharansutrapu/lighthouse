import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import TeamManager from '../../../src/components/TeamManager.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, byText, key, wrap, gate, held } from './_helpers.js';

const teams = [
  { id: 1, name: 'Developers', description: 'Dev team', allowed_containers: 'api-*', can_start: true, role_template_id: 3, has_slack_webhook_url: true },
  { id: 2, name: 'Ops', description: '', allowed_containers: '.*' },
];
const roles = [{ id: 3, name: 'Operator' }, { id: 4, name: 'Viewer' }];
const containers = [{ id: 'a', name: 'api-1', state: 'running' }, { id: 'b', name: 'old', state: 'exited' }, { id: 'c', name: 'web', state: 'running' }];

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetSession();
});

const baseRoutes = () => ({
  'GET /api/admin/teams': { body: teams },
  'GET /api/admin/role_templates': { body: roles },
  'GET /api/containers': { body: containers },
});

async function mountManager(routes = {}) {
  signIn(admin);
  api = mockApi({ ...baseRoutes(), ...routes });
  wrapper = mount(TeamManager, { attachTo: document.body, props: { token: 'ignored' } });
  await flush();
}
const modal = () => document.body.querySelector('[role="dialog"]');
const deleteModal = () => document.body.querySelector('[role="alertdialog"]');
const f = (id) => wrap(document.body.querySelector(`#${id}`));
const footer = (text) => byText(document.body, '.modal-card-footer button', text);
const formError = () => document.body.querySelector('.form-error')?.textContent.trim();
const rows = () => wrapper.findAll('tbody tr');
const sent = (method, path) => api.callsTo(method, path).map((c) => ({ ...c, form: Object.fromEntries(new URLSearchParams(c.body)) }));
const submit = async () => {
  modal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
};

test('lists teams with description fallback and reports the count', async () => {
  await mountManager();
  assert.equal(rows().length, 2);
  assert.match(rows()[0].text(), /Developers/);
  assert.match(rows()[0].text(), /api-\*/);
  assert.match(rows()[1].text(), /N\/A/, 'missing description falls back');
  assert.deepEqual(wrapper.emitted('update-count'), [[2]]);
  assert.equal(api.unmatched.length, 0);
});

test('shows a loading state, then an empty state when there are no teams', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ ...baseRoutes(), 'GET /api/admin/teams': held(g, { body: [] }) });
  wrapper = mount(TeamManager, { attachTo: document.body });
  await flush(1);
  assert.match(wrapper.text(), /Loading teams/);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'true');
  g.release();
  await flush();
  assert.match(wrapper.text(), /No Teams/);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'false');
  assert.deepEqual(wrapper.emitted('update-count'), [[0]]);
});

test('a non-array answer is treated as no teams', async () => {
  await mountManager({ 'GET /api/admin/teams': { body: { oops: true } } });
  assert.match(wrapper.text(), /No Teams/);
});

test('load errors are shown with Retry: server message, 403, fallback, and network failure', async () => {
  await mountManager({ 'GET /api/admin/teams': { status: 403, body: { error: 'Administrator access required' } } });
  assert.equal(wrapper.get('.team-error').attributes('role'), 'alert');
  assert.match(wrapper.get('.team-error').text(), /Administrator access required/);

  api.restore();
  api = mockApi({ ...baseRoutes(), 'GET /api/admin/teams': { status: 500, text: 'x' } });
  await wrapper.get('.team-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.team-error').text(), /Could not load teams \(HTTP 500\)\./);

  api.restore();
  api = mockApi({ ...baseRoutes(), 'GET /api/admin/teams': { networkError: true } });
  await wrapper.get('.team-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.team-error').text(), /Could not reach the server to load teams\./);

  api.restore();
  api = mockApi(baseRoutes());
  await wrapper.get('.team-error button').trigger('click');
  await flush();
  assert.equal(wrapper.find('.team-error').exists(), false, 'recovers on retry');
  assert.equal(rows().length, 2);
});

test('failing role-template and container lookups do not break the manager', async () => {
  await mountManager({ 'GET /api/admin/role_templates': { networkError: true }, 'GET /api/containers': { status: 500, body: {} } });
  assert.equal(rows().length, 2);
  wrapper.vm.openCreateModal();
  await flush();
  assert.equal(document.body.querySelectorAll('#team-role option').length, 1, 'only the "No Role Template" option');
  assert.equal(document.body.querySelector('.container-suggestions'), null);
});

test('create modal starts with defaults and the role/container helpers populated', async () => {
  await mountManager();
  wrapper.vm.openCreateModal();
  await flush();
  assert.match(modal().textContent, /New Team/);
  assert.equal(f('team-name').element.value, '');
  assert.equal(f('team-containers').element.value, '.*');
  assert.deepEqual([...document.body.querySelectorAll('#team-role option')].map((o) => o.textContent.trim()), ['No Role Template', 'Operator', 'Viewer']);
  assert.deepEqual([...document.body.querySelectorAll('.suggestion-pill')].map((p) => p.textContent.trim()), ['+ api-1', '+ web'], 'only running containers');
  assert.equal(document.activeElement, f('team-name').element, 'focus moves into the form');
});

test('suggestion pills replace the match-all, append, and never duplicate', async () => {
  await mountManager();
  wrapper.vm.openCreateModal();
  await flush();
  const pill = (name) => byText(document.body, '.suggestion-pill', name);
  await pill('api-1').trigger('click');
  assert.equal(f('team-containers').element.value, 'api-1');
  await pill('web').trigger('click');
  assert.equal(f('team-containers').element.value, 'api-1, web');
  await pill('api-1').trigger('click');
  assert.equal(f('team-containers').element.value, 'api-1, web', 'already present');
});

test('required name and 100-character limit are validated before anything is sent', async () => {
  await mountManager();
  wrapper.vm.openCreateModal();
  await flush();
  await f('team-name').setValue('   ');
  await submit();
  assert.equal(formError(), 'Team name is required.');
  assert.equal(f('team-name').attributes('aria-invalid'), 'true');
  await f('team-name').setValue('x'.repeat(101));
  await submit();
  assert.equal(formError(), 'Team name must not exceed 100 characters.');
  assert.equal(sent('POST', '/api/admin/teams').length, 0);
  await f('team-name').setValue('x'.repeat(100));
  await submit();
  assert.equal(sent('POST', '/api/admin/teams').length, 1, 'exactly 100 characters is accepted');
});

test('creating a team posts the exact form body, toasts, closes and reloads; a double submit sends once', async () => {
  const g = gate();
  await mountManager({ 'POST /api/admin/teams': held(g, { status: 201, body: {} }) });
  wrapper.vm.openCreateModal();
  await flush();
  await f('team-name').setValue('  QA  ');
  await f('team-description').setValue('Testers');
  await f('team-containers').setValue('  qa-*  ');
  await f('team-role').setValue('4');
  await f('team-email').setValue(' qa@example.com ');
  await f('team-slack_webhook_url').setValue('https://hooks.slack.com/x');
  const checkboxes = [...document.body.querySelectorAll('.right-card input')];
  await wrap(checkboxes[0]).setValue(true);
  modal().dispatchEvent(new Event('submit', { cancelable: true }));
  modal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(footer('Saving...').disabled, true, 'submit is disabled while saving');
  assert.equal(footer('Cancel').disabled, true);
  await wrap(document.body.querySelector('.close-btn')).trigger('click');
  key(modal(), 'Escape');
  assert.ok(modal(), 'cannot be dismissed while saving');
  g.release();
  await flush();

  const posts = sent('POST', '/api/admin/teams');
  assert.equal(posts.length, 1);
  assert.equal(posts[0].headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(posts[0].form.name, 'QA');
  assert.equal(posts[0].form.description, 'Testers');
  assert.equal(posts[0].form.allowed_containers, 'qa-*');
  assert.equal(posts[0].form.role_template_id, '4');
  assert.equal(posts[0].form.alerts_email_address, 'qa@example.com');
  assert.equal(posts[0].form.slack_webhook_url, 'https://hooks.slack.com/x');
  assert.equal(posts[0].form.msteams_webhook_url, '');
  assert.equal(posts[0].form.can_start, 'true');
  assert.equal(posts[0].form.can_delete, 'false');
  assert.equal('clear_slack_webhook_url' in posts[0].form, false);
  assert.equal(modal(), null, 'modal closes on success');
  assert.equal(sharedState.toast.message, 'Team created');
  assert.equal(api.callsTo('GET', '/api/admin/teams').length, 2, 'list is reloaded');
});

test('blank pattern falls back to match-all and no role template is sent as null', async () => {
  await mountManager({ 'POST /api/admin/teams': { status: 201, body: {} } });
  wrapper.vm.openCreateModal();
  await flush();
  await f('team-name').setValue('Plain');
  await f('team-containers').setValue('   ');
  await submit();
  const [post] = sent('POST', '/api/admin/teams');
  assert.equal(post.form.allowed_containers, '.*');
  assert.equal(post.form.role_template_id, 'null');
});

test('save failures keep the modal open with the server message (400/403/500/network)', async () => {
  await mountManager({ 'POST /api/admin/teams': { status: 400, body: { error: 'Team name already exists' } } });
  wrapper.vm.openCreateModal();
  await flush();
  await f('team-name').setValue('Dupe');
  await submit();
  assert.equal(formError(), 'Team name already exists');
  assert.ok(modal());
  assert.equal(footer('Create Team').disabled, false, 'can retry');
  assert.equal(api.callsTo('GET', '/api/admin/teams').length, 1, 'no reload on failure');

  api.restore();
  api = mockApi({ ...baseRoutes(), 'POST /api/admin/teams': { status: 403, body: { error: 'Administrator access required' } } });
  await submit();
  assert.equal(formError(), 'Administrator access required');

  api.restore();
  api = mockApi({ ...baseRoutes(), 'POST /api/admin/teams': { status: 500, text: '<html>' } });
  await submit();
  assert.equal(formError(), 'Failed to save team');

  api.restore();
  api = mockApi({ ...baseRoutes(), 'POST /api/admin/teams': { networkError: true } });
  await submit();
  assert.equal(formError(), 'Network error. Please try again.');
  assert.equal(sharedState.toast.visible, false);
});

test('editing prefills the form and sends a PUT to the team URL, including clear flags', async () => {
  await mountManager({ 'PUT /api/admin/teams/:id': { body: {} } });
  await wrapper.get('button[aria-label="Edit team Developers"]').trigger('click');
  await flush();
  assert.match(modal().textContent, /Edit Team/);
  assert.equal(f('team-name').element.value, 'Developers');
  assert.equal(f('team-role').element.value, '3');
  assert.equal(f('team-slack_webhook_url').attributes('placeholder'), 'Configured — leave blank to keep');
  assert.equal(f('team-msteams_webhook_url').attributes('placeholder'), 'https://outlook.office.com/webhook/...');
  assert.equal(document.body.querySelectorAll('.clear-hook').length, 1, 'only configured hooks offer removal');

  await wrap(document.body.querySelector('.clear-hook input')).setValue(true);
  assert.equal(f('team-slack_webhook_url').element.disabled, true, 'field is disabled while removing');
  await f('team-description').setValue('Developers & friends');
  await submit();
  const [put] = sent('PUT', '/api/admin/teams/1');
  assert.ok(put, 'PUT /api/admin/teams/1');
  assert.equal(put.form.clear_slack_webhook_url, 'true');
  assert.equal(put.form.slack_webhook_url, '');
  assert.equal(put.form.description, 'Developers & friends');
  assert.equal(put.form.can_start, 'true');
  assert.equal(sharedState.toast.message, 'Team updated');
  assert.equal(modal(), null);
});

test('editing a team with a missing role keeps "No Role Template" selected', async () => {
  await mountManager();
  await wrapper.get('button[aria-label="Edit team Ops"]').trigger('click');
  await flush();
  assert.equal(f('team-role').element.value, '');
});

test('Cancel, the close button and Escape discard the modal without sending anything', async () => {
  await mountManager();
  wrapper.vm.openCreateModal();
  await flush();
  await f('team-name').setValue('Draft');
  await footer('Cancel').trigger('click');
  assert.equal(modal(), null);
  wrapper.vm.openCreateModal();
  await flush();
  assert.equal(f('team-name').element.value, '', 'draft is discarded');
  await wrap(document.body.querySelector('.close-btn')).trigger('click');
  assert.equal(modal(), null);
  wrapper.vm.openCreateModal();
  await flush();
  key(modal().parentElement, 'Escape');
  await flush();
  assert.equal(modal(), null);
  assert.equal(api.calls.filter((c) => c.method !== 'GET').length, 0);
});

test('Tab is trapped inside the team modal', async () => {
  await mountManager();
  wrapper.vm.openCreateModal();
  await flush();
  const buttons = [...modal().querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled])')];
  const last = buttons.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, buttons[0]);
});

test('deleting asks for confirmation: cancel sends nothing, confirm sends DELETE once and reloads', async () => {
  const g = gate();
  await mountManager({ 'DELETE /api/admin/teams/:id': held(g, { status: 204 }) });
  await wrapper.get('button[aria-label="Delete team Developers"]').trigger('click');
  await flush();
  assert.match(deleteModal().textContent, /Permanently remove\s*Developers/);
  assert.equal(document.activeElement, byText(deleteModal(), 'button', 'Cancel').element, 'Cancel gets initial focus for a destructive dialog');
  await byText(deleteModal(), 'button', 'Cancel').trigger('click');
  await flush();
  assert.equal(deleteModal(), null);
  assert.equal(api.callsTo('DELETE', '/api/admin/teams/1').length, 0, 'cancel => nothing sent');

  await wrapper.get('button[aria-label="Delete team Ops"]').trigger('click');
  await flush();
  key(deleteModal(), 'Escape');
  await flush();
  assert.equal(deleteModal(), null, 'Escape cancels');
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  await wrapper.get('button[aria-label="Delete team Ops"]').trigger('click');
  await flush();
  const confirm = byText(deleteModal(), 'button', 'Delete Team');
  confirm.element.click();
  confirm.element.click();
  await flush(1);
  assert.equal(byText(deleteModal(), 'button', 'Deleting...').disabled, true);
  g.release();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/admin/teams/2').length, 1, 'double click sends once');
  assert.equal(deleteModal(), null);
  assert.equal(sharedState.toast.message, 'Team deleted');
  assert.equal(api.callsTo('GET', '/api/admin/teams').length, 2);
});

test('delete failures raise an error toast and keep the dialog open', async () => {
  await mountManager({ 'DELETE /api/admin/teams/:id': { status: 409, body: { error: 'Team still has members' } } });
  await wrapper.get('button[aria-label="Delete team Ops"]').trigger('click');
  await flush();
  byText(deleteModal(), 'button', 'Delete Team').element.click();
  await flush();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'Team still has members');
  assert.ok(deleteModal());

  api.restore();
  api = mockApi({ ...baseRoutes(), 'DELETE /api/admin/teams/:id': { status: 500, text: 'x' } });
  byText(deleteModal(), 'button', 'Delete Team').element.click();
  await flush();
  assert.equal(sharedState.toast.message, 'Failed to delete team');

  api.restore();
  api = mockApi({ ...baseRoutes(), 'DELETE /api/admin/teams/:id': { networkError: true } });
  byText(deleteModal(), 'button', 'Delete Team').element.click();
  await flush();
  assert.equal(sharedState.toast.message, 'Network error while deleting the team');
  assert.equal(byText(deleteModal(), 'button', 'Delete Team').disabled, false);
});

test('a backdrop click dismisses the delete dialog', async () => {
  await mountManager();
  await wrapper.get('button[aria-label="Delete team Ops"]').trigger('click');
  await flush();
  deleteModal().parentElement.click();
  await flush();
  assert.equal(deleteModal(), null);
});

test('an older, slower team list never overwrites a newer reload', async () => {
  signIn(admin);
  let calls = 0;
  const g = gate();
  api = mockApi({
    ...baseRoutes(),
    'GET /api/admin/teams': () => (++calls === 1 ? held(g, { body: [{ id: 9, name: 'Stale', allowed_containers: '.*' }] })() : { body: teams }),
    'POST /api/admin/teams': { status: 201, body: {} },
  });
  wrapper = mount(TeamManager, { attachTo: document.body });
  await flush(1);
  wrapper.vm.openCreateModal();
  await flush(1);
  await f('team-name').setValue('Fresh');
  await submit(); // saving triggers a second, faster reload while the first is still in flight
  g.release();
  await flush();
  assert.equal(calls, 2);
  assert.ok(!wrapper.text().includes('Stale'), 'the older response must not overwrite the newer one');
  assert.equal(rows().length, 2);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'false');
});

test('a response arriving after unmount is ignored without errors', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ ...baseRoutes(), 'GET /api/admin/teams': held(g, { body: teams }) });
  wrapper = mount(TeamManager, { attachTo: document.body });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});
