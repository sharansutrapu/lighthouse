import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import CatalogView from '../../../src/features/catalog/CatalogView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, key, setValue, gate, flush,
  confirmEl, confirmText, confirmAccept, confirmCancel,
} from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const tpl = (over = {}) => ({
  slug: 'wordpress',
  name: 'WordPress',
  category: 'CMS',
  description: 'Blog engine',
  builtin: true,
  params_json: JSON.stringify([
    { name: 'DB_PASS', label: 'Database password', type: 'secret', required: true, description: 'Used by MySQL' },
    { name: 'PORT', type: 'port', default: '8080' },
  ]),
  ...over,
});
const TEMPLATES = () => [tpl(), tpl({ slug: 'my-app', name: 'My App', category: 'Custom', builtin: false, description: 'Mine', params_json: '' }), tpl({ slug: 'grafana', name: 'Grafana', category: 'Monitoring', description: 'Dashboards', params_json: '[]' })];
const routes = (over = {}) => ({ 'GET /api/catalog': { body: { templates: TEMPLATES() } }, ...over });

async function mountCatalog() {
  h.mount(ConfirmDialog);
  const res = await h.mountWithRouter(CatalogView, {});
  await flush();
  return res;
}
const deployDialog = () => q('#catalog-deploy-title')?.closest('[role="dialog"]') ?? null;
const importDialog = () => q('#catalog-import-title')?.closest('[role="dialog"]') ?? null;
const cardOf = (name) => qa('.lh-grid-3 .lh-card').find((c) => c.textContent.includes(name));
const submitDeployForm = async () => {
  deployDialog().querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};

test('lists templates with name, category and description; categories populate the filter', async () => {
  signIn(VIEWER);
  const api = h.mockApi(routes());
  await mountCatalog();
  assert.equal(api.calls[0].path, '/api/catalog');
  assert.equal(qa('.lh-grid-3 .lh-card').length, 3);
  assert.match(cardOf('WordPress').textContent, /CMS/);
  assert.match(cardOf('WordPress').textContent, /Blog engine/);
  assert.deepEqual(qa('option', q('select[aria-label="Filter by category"]')).map((o) => o.value), ['', 'CMS', 'Custom', 'Monitoring']);
});

test('search and category filters narrow the list; no match message', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountCatalog();
  await setValue(q('input[aria-label="Search templates"]'), 'dash');
  assert.equal(qa('.lh-grid-3 .lh-card').length, 1);
  assert.match(bodyText(), /Grafana/);
  await setValue(q('input[aria-label="Search templates"]'), 'zzz');
  assert.match(bodyText(), /No templates match your search\./);
  await setValue(q('input[aria-label="Search templates"]'), '');
  await setValue(q('select[aria-label="Filter by category"]'), 'Monitoring');
  assert.equal(qa('.lh-grid-3 .lh-card').length, 1);
});

test('loading, empty catalog and load errors with Retry', async () => {
  signIn(VIEWER);
  const g = gate();
  let mode = 'empty';
  h.mockApi(routes({
    'GET /api/catalog': async () => {
      await g.wait();
      return mode === 'empty' ? { body: { templates: [] } } : mode === 'err' ? { status: 500, body: { error: 'catalog unavailable' } } : mode === 'net' ? { networkError: true } : { body: { templates: TEMPLATES() } };
    },
  }));
  h.mount(CatalogView, { global: { stubs: { 'router-link': true } } });
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading templates/);
  await g.open();
  assert.match(bodyText(), /The catalog has no templates yet\./);
  await h.done();

  signIn(VIEWER);
  mode = 'err';
  const g2 = gate();
  h.mockApi(routes({ 'GET /api/catalog': async () => { await g2.wait(); return mode === 'err' ? { status: 500, body: { error: 'catalog unavailable' } } : mode === 'net' ? { networkError: true } : { body: { templates: TEMPLATES() } }; } }));
  h.mount(CatalogView, { global: { stubs: { 'router-link': true } } });
  await g2.open();
  assert.match(q('[role="alert"]').textContent, /catalog unavailable/);
  mode = 'net';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Retry'));
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.lh-grid-3 .lh-card').length, 3);
});

test('admin-only controls: Import templates and Delete (custom templates only)', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountCatalog();
  assert.equal(buttonByText('Import templates'), undefined);
  assert.equal(buttonByText('Delete'), undefined);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes());
  await mountCatalog();
  assert.ok(buttonByText('Import templates'));
  assert.equal(qa('button').filter((b) => b.textContent.trim() === 'Delete').length, 1, 'built-in templates cannot be deleted');
  assert.ok(within(cardOf('My App'), 'Delete'));
});
const within = (root, label) => buttonByText(label, root);

test('Configure & Deploy opens the form with the slug as the default name and one field per parameter', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountCatalog();
  await click(within(cardOf('WordPress'), 'Configure & Deploy'));
  assert.equal(deployDialog().getAttribute('aria-modal'), 'true');
  assert.match(deployDialog().textContent, /Deploy WordPress/);
  assert.equal(q('#catalog-stack-name').value, 'wordpress');
  const secret = q('#catalog-param-DB_PASS');
  assert.equal(secret.type, 'password');
  assert.equal(secret.getAttribute('autocomplete'), 'new-password');
  assert.match(deployDialog().textContent, /Database password \*/);
  assert.match(deployDialog().textContent, /Used by MySQL/);
  const port = q('#catalog-param-PORT');
  assert.equal(port.getAttribute('placeholder'), '8080');
  assert.equal(port.getAttribute('inputmode'), 'numeric');
  assert.equal(document.activeElement, deployDialog(), 'focus moves into the dialog');
});

test('validation (negative): bad names and missing required parameters send nothing', async () => {
  signIn(VIEWER);
  const api = h.mockApi(routes());
  await mountCatalog();
  await click(within(cardOf('WordPress'), 'Configure & Deploy'));
  await setValue(q('#catalog-stack-name'), 'Bad Name!');
  assert.match(deployDialog().textContent, /Use lowercase letters, digits, "-" and "_"/);
  assert.equal(q('#catalog-stack-name').getAttribute('aria-invalid'), 'true');
  await click(buttonByText('Create Stack'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /Use lowercase letters/);
  await setValue(q('#catalog-stack-name'), '');
  await click(buttonByText('Preview Plan'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /Enter a stack name\./);
  await setValue(q('#catalog-stack-name'), 'x'.repeat(65));
  await click(buttonByText('Create Stack'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /at most 64 characters/);
  await setValue(q('#catalog-stack-name'), 'blog');
  await click(buttonByText('Create Stack'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /Fill in: Database password\./);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

test('Preview Plan posts name and only the filled parameters and shows the rendered compose', async () => {
  signIn(VIEWER);
  const api = h.mockApi(routes({ 'POST /api/catalog/:slug/plan': { body: { compose_content: 'services:\n  wp: {}', name_conflict: false } } }));
  await mountCatalog();
  await click(within(cardOf('WordPress'), 'Configure & Deploy'));
  await setValue(q('#catalog-stack-name'), '  blog  ');
  await setValue(q('#catalog-param-DB_PASS'), 's3cret');
  await click(buttonByText('Preview Plan'));
  const [call] = api.callsTo('POST', '/api/catalog/wordpress/plan');
  assert.deepEqual(call.json, { stack_name: 'blog', params: { DB_PASS: 's3cret' } });
  assert.match(q('pre').textContent, /services:/);
  assert.match(deployDialog().textContent, /Generated secrets in this preview are not kept/);
});

test('a plan that reports a name conflict warns; editing any field clears the preview', async () => {
  signIn(VIEWER);
  h.mockApi(routes({ 'POST /api/catalog/:slug/plan': { body: { compose_content: 'x: 1', name_conflict: true } } }));
  await mountCatalog();
  await click(within(cardOf('Grafana'), 'Configure & Deploy'));
  await click(buttonByText('Preview Plan'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /A stack named "grafana" already exists/);
  assert.ok(q('pre'));
  await setValue(q('#catalog-stack-name'), 'grafana2');
  assert.equal(q('pre'), null);
  assert.equal(q('[role="alert"]', deployDialog()), null);
});

test('a plan answer that arrives after the form was edited is ignored', async () => {
  signIn(VIEWER);
  const g = gate();
  h.mockApi(routes({ 'POST /api/catalog/:slug/plan': async () => { await g.wait(); return { body: { compose_content: 'STALE compose' } }; } }));
  await mountCatalog();
  await click(within(cardOf('Grafana'), 'Configure & Deploy'));
  await click(buttonByText('Preview Plan'));
  assert.equal(buttonByText('Rendering…').disabled, true);
  await setValue(q('#catalog-stack-name'), 'edited');
  await g.open();
  assert.equal(q('pre'), null);
});

test('Create Stack posts the payload once, shows success with a link and locks the form', async () => {
  signIn(VIEWER);
  const g = gate();
  const api = h.mockApi(routes({ 'POST /api/catalog/:slug/deploy': async () => { await g.wait(); return { status: 201, body: { name: 'blog' } }; } }));
  await mountCatalog();
  await click(within(cardOf('WordPress'), 'Configure & Deploy'));
  await setValue(q('#catalog-stack-name'), 'blog');
  await setValue(q('#catalog-param-DB_PASS'), 'pw');
  await setValue(q('#catalog-param-PORT'), '9090');
  await click(buttonByText('Create Stack'));
  assert.equal(buttonByText('Creating…').disabled, true);
  assert.equal(buttonByText('Preview Plan').disabled, true);
  assert.equal(within(deployDialog(), 'Close').disabled, true);
  await click(buttonByText('Creating…'));
  await key(deployDialog(), 'Escape');
  assert.ok(deployDialog(), 'cannot be dismissed while creating');
  await g.open();
  assert.equal(api.callsTo('POST', '/api/catalog/wordpress/deploy').length, 1);
  assert.deepEqual(api.callsTo('POST', '/api/catalog/wordpress/deploy')[0].json, { stack_name: 'blog', params: { DB_PASS: 'pw', PORT: '9090' } });
  assert.match(q('[role="status"]', deployDialog()).textContent, /Created stack "blog"/);
  assert.equal(q('a[href="/stacks"]', deployDialog()).textContent, 'Stacks');
  assert.equal(sharedState.toast.title, 'Stack created');
  assert.equal(q('#catalog-stack-name').disabled, true);
  assert.equal(buttonByText('Create Stack').disabled, true, 'a created stack cannot be created twice');
  await click(buttonByText('Create Stack'));
  assert.equal(api.callsTo('POST', '/api/catalog/wordpress/deploy').length, 1);
});

test('deploy failures (409 name taken, 403, offline) are shown and the form stays usable', async () => {
  signIn(VIEWER);
  let mode = 409;
  const api = h.mockApi(routes({
    'POST /api/catalog/:slug/deploy': () => (mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 409 ? 'stack already exists' : 'Not allowed to create stacks' } }),
  }));
  await mountCatalog();
  await click(within(cardOf('Grafana'), 'Configure & Deploy'));
  await click(buttonByText('Create Stack'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /stack already exists/);
  mode = 403;
  await click(buttonByText('Create Stack'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /Not allowed to create stacks/);
  mode = 'net';
  await click(buttonByText('Create Stack'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /unreachable/);
  assert.equal(buttonByText('Create Stack').disabled, false);
  assert.equal(api.callsTo('POST', '/api/catalog/grafana/deploy').length, 3);
  assert.equal(sharedState.toast.visible, false);
});

test('a plan error is shown; Close, Escape and backdrop dismiss the deploy dialog', async () => {
  signIn(VIEWER);
  h.mockApi(routes({ 'POST /api/catalog/:slug/plan': { status: 400, body: { error: 'template is invalid' } } }));
  await mountCatalog();
  await click(within(cardOf('Grafana'), 'Configure & Deploy'));
  await click(buttonByText('Preview Plan'));
  assert.match(q('[role="alert"]', deployDialog()).textContent, /template is invalid/);
  await click(within(deployDialog(), 'Close'));
  assert.equal(deployDialog(), null);
  await click(within(cardOf('Grafana'), 'Configure & Deploy'));
  await key(deployDialog(), 'Escape');
  assert.equal(deployDialog(), null);
  await click(within(cardOf('Grafana'), 'Configure & Deploy'));
  q('.lh-modal-backdrop').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush();
  assert.equal(deployDialog(), null);
});

test('delete: confirmation first; cancel sends nothing; confirm issues DELETE and removes the card', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'DELETE /api/admin/catalog/:slug': { body: {} } }));
  await mountCatalog();
  await click(within(cardOf('My App'), 'Delete'));
  assert.match(confirmText(), /Delete template\?/);
  assert.match(confirmText(), /Delete the custom template "My App"/);
  await confirmCancel();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(confirmEl(), null);
  await click(within(cardOf('My App'), 'Delete'));
  await confirmAccept();
  assert.equal(api.callsTo('DELETE', '/api/admin/catalog/my-app').length, 1);
  assert.equal(cardOf('My App'), undefined);
  assert.equal(sharedState.toast.title, 'Template deleted');
});

test('a failed delete keeps the card and toasts the error', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'DELETE /api/admin/catalog/:slug': { status: 403, body: { error: 'Template is in use' } } }));
  await mountCatalog();
  await click(within(cardOf('My App'), 'Delete'));
  await confirmAccept();
  assert.ok(cardOf('My App'));
  assert.equal(sharedState.toast.title, 'Delete failed');
  assert.equal(sharedState.toast.message, 'Template is in use');
  assert.equal(sharedState.toast.type, 'error');
});

test('import: needs input, posts a URL or pasted JSON (URL wins and disables the textarea), reloads on success', async () => {
  signIn(ADMIN);
  let imported = 2;
  const api = h.mockApi(routes({ 'POST /api/admin/catalog/import': () => ({ body: { imported } }) }));
  await mountCatalog();
  await click(buttonByText('Import templates'));
  assert.match(importDialog().textContent, /Import Portainer v2 template JSON/);
  assert.equal(within(importDialog(), 'Import').disabled, true);
  await setValue(q('#catalog-import-payload'), '{"templates":[]}');
  assert.equal(within(importDialog(), 'Import').disabled, false);
  await click(within(importDialog(), 'Import'));
  assert.deepEqual(api.callsTo('POST', '/api/admin/catalog/import')[0].json, { payload: '{"templates":[]}' });
  assert.equal(importDialog(), null);
  assert.equal(sharedState.toast.message, 'Imported 2 templates.');
  assert.equal(api.callsTo('GET', '/api/catalog').length, 2);

  await click(buttonByText('Import templates'));
  assert.equal(q('#catalog-import-url').value, '', 'the form is reset on reopen');
  await setValue(q('#catalog-import-url'), ' https://example.com/t.json ');
  assert.equal(q('#catalog-import-payload').disabled, true);
  imported = 0;
  await click(within(importDialog(), 'Import'));
  assert.deepEqual(api.callsTo('POST', '/api/admin/catalog/import')[1].json, { url: 'https://example.com/t.json' });
  assert.match(sharedState.toast.message, /No new templates were imported/);
  assert.equal(sharedState.toast.type, 'warning');
});

test('import failures stay in the dialog; the busy state blocks double submits and dismissal', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'bad';
  const api = h.mockApi(routes({
    'POST /api/admin/catalog/import': async () => {
      if (mode === 'bad') return { status: 400, body: { error: 'not Portainer JSON' } };
      if (mode === 'net') return { networkError: true };
      await g.wait();
      return { body: { imported: 1 } };
    },
  }));
  await mountCatalog();
  await click(buttonByText('Import templates'));
  await setValue(q('#catalog-import-payload'), 'garbage');
  await click(within(importDialog(), 'Import'));
  assert.match(q('[role="alert"]', importDialog()).textContent, /not Portainer JSON/);
  mode = 'net';
  await click(within(importDialog(), 'Import'));
  assert.match(q('[role="alert"]', importDialog()).textContent, /unreachable/);
  mode = 'slow';
  await click(within(importDialog(), 'Import'));
  assert.equal(within(importDialog(), 'Importing…').disabled, true);
  assert.equal(within(importDialog(), 'Close').disabled, true);
  await click(within(importDialog(), 'Importing…'));
  await key(importDialog(), 'Escape');
  assert.ok(importDialog());
  await g.open();
  assert.equal(api.callsTo('POST', '/api/admin/catalog/import').length, 3);
  assert.equal(importDialog(), null);
});

test('import dialog closes on Close and Escape', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountCatalog();
  await click(buttonByText('Import templates'));
  await click(within(importDialog(), 'Close'));
  assert.equal(importDialog(), null);
  await click(buttonByText('Import templates'));
  await key(importDialog(), 'Escape');
  assert.equal(importDialog(), null);
});

test('unmounting while loading is harmless', async () => {
  signIn(VIEWER);
  const g = gate();
  h.mockApi(routes({ 'GET /api/catalog': async () => { await g.wait(); return { body: { templates: [] } }; } }));
  const { wrapper } = await h.mountWithRouter(CatalogView, {});
  wrapper.unmount();
  await g.open();
});
