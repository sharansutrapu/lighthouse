import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SetupWizardView from '../../../src/features/onboarding/SetupWizardView.vue';
import { harness, signIn, ADMIN, bodyText, q, buttonByText, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('a null status answer is treated as no steps and a wizard that is not dismissed', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/setup/status': { text: 'null' } });
  await h.mountWithRouter(SetupWizardView, {});
  await flush();
  assert.equal(q('[role="alert"]'), null);
  assert.ok(buttonByText('Dismiss Wizard'));
  assert.doesNotMatch(bodyText(), /NaN/);
});
