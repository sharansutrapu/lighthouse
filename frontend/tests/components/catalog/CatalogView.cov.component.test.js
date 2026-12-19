import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import CatalogView from '../../../src/features/catalog/CatalogView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, buttonByText, click, setValue, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const tpl = (over = {}) => ({ slug: 'plain', name: 'Plain', category: 'Misc', description: 'No params', builtin: false, params_json: '[]', ...over });
const routes = (over = {}) => ({ 'GET /api/catalog': { body: { templates: [tpl()] } }, ...over });

async function mountCatalog() {
  h.mount(ConfirmDialog);
  const res = await h.mountWithRouter(CatalogView, {});
  await flush();
  return res;
}
const deployDialog = () => q('#catalog-deploy-title')?.closest('[role="dialog"]') ?? null;
const importDialog = () => q('#catalog-import-title')?.closest('[role="dialog"]') ?? null;

test('a null catalog answer says there are no templates, not an error', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/catalog': { text: 'null' } });
  await mountCatalog();
  assert.match(bodyText(), /The catalog has no templates yet/);
  assert.equal(q('[role="alert"]'), null);
});

test('a plan reply without a body shows no preview and no conflict', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'POST /api/catalog/plain/plan': { text: 'null' } }));
  await mountCatalog();
  await click(buttonByText('Configure & Deploy'));
  await setValue(q('#catalog-stack-name'), 'my-stack');
  await click(buttonByText('Preview Plan'));
  assert.equal(deployDialog().querySelector('pre'), null);
  assert.equal(deployDialog().querySelector('[role="alert"]'), null);
});

test('a deploy reply without a name confirms with the name that was typed', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/catalog/plain/deploy': { status: 201, text: 'null' } }));
  await mountCatalog();
  await click(buttonByText('Configure & Deploy'));
  await setValue(q('#catalog-stack-name'), ' typed-name ');
  await click(buttonByText('Create Stack'));
  assert.deepEqual(api.callsTo('POST', '/api/catalog/plain/deploy')[0].json, { stack_name: 'typed-name', params: {} });
  assert.match(sharedState.toast.message, /"typed-name" was created/);
  assert.ok(deployDialog().querySelector('[role="status"]'));
});

test('an import reply without a count warns that nothing new arrived and closes the dialog', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/admin/catalog/import': { text: 'null' } }));
  await mountCatalog();
  await click(buttonByText('Import templates'));
  await setValue(q('#catalog-import-payload'), '{"templates": []}');
  await click(buttonByText('Import'));
  assert.deepEqual(api.callsTo('POST', '/api/admin/catalog/import')[0].json, { payload: '{"templates": []}' });
  assert.equal(sharedState.toast.type, 'warning');
  assert.match(sharedState.toast.message, /No new templates were imported/);
  assert.equal(importDialog(), null);
  assert.equal(api.callsTo('GET', '/api/catalog').length, 2, 'the list is reloaded');
});

test('importing from a URL sends the URL and a single imported template is not pluralised', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/admin/catalog/import': { body: { imported: 1 } } }));
  await mountCatalog();
  await click(buttonByText('Import templates'));
  await setValue(q('#catalog-import-url'), ' https://example.com/t.json ');
  assert.equal(q('#catalog-import-payload').disabled, true, 'a URL takes over from the pasted payload');
  await click(buttonByText('Import'));
  assert.deepEqual(api.callsTo('POST', '/api/admin/catalog/import')[0].json, { url: 'https://example.com/t.json' });
  assert.equal(sharedState.toast.message, 'Imported 1 template.');
});
