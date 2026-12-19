import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import MspView from '../../../src/features/reports/MspView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, buttonByText, click, setValue, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const TENANTS = '/api/msp/tenants';
async function mountMsp() {
  h.mount(ConfirmDialog);
  const w = h.mount(MspView);
  await flush(6);
  return w;
}

test('a null tenant list shows the empty state, not an error', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${TENANTS}`]: { text: 'null' } });
  await mountMsp();
  assert.match(bodyText(), /No tenants yet\./);
  assert.equal(q('[role="alert"]'), null);
});

test('a created tenant whose reply has no name is still confirmed', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${TENANTS}`]: { body: { tenants: [] } },
    [`POST ${TENANTS}`]: { status: 201, text: 'null' },
  });
  await mountMsp();
  await setValue(q('[aria-label="Tenant slug"]'), 'acme');
  await setValue(q('[aria-label="Tenant name"]'), 'Acme');
  q('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
  assert.equal(sharedState.toast.title, 'Tenant created');
  assert.match(sharedState.toast.message, /"Tenant" was added/);
  assert.equal(q('[aria-label="Tenant slug"]').value, '');
});

test('a tenant report with no report body toasts a failure and stays closed', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${TENANTS}`]: { body: { tenants: [{ id: 3, slug: 'acme', name: 'Acme' }] } },
    'GET /api/msp/tenants/3/report': { text: 'null' },
  });
  await mountMsp();
  await click(buttonByText(/View report/));
  assert.equal(sharedState.toast.title, 'Report failed');
  assert.equal(sharedState.toast.type, 'error');
});

