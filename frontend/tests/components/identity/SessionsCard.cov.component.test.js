import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import SessionsCard from '../../../src/features/identity/SessionsCard.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, $, $$, buttonByText, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const NOW = new Date().toISOString();
const session = (over = {}) => ({ id: 's1', current: false, user_agent: 'curl/8.0', ip: '1.2.3.4', created_at: NOW, last_used_at: NOW, auth_method: 'pwd', ...over });

async function mountCard() {
  signIn();
  const mounted = await mountWithRouter(SessionsCard, { path: '/account' });
  wrapper = mounted.wrapper;
}

test('unparseable timestamps leave the tooltips empty', async () => {
  api = mockApi({ 'GET /api/user/sessions': { body: [session({ created_at: 'garbage', last_used_at: undefined })] } });
  await mountCard();
  const cells = $$(wrapper, 'tbody tr td');
  assert.equal(cells[2].getAttribute('title'), '');
  assert.equal(cells[3].getAttribute('title'), '');
});

test('a null session list shows the empty state', async () => {
  api = mockApi({ 'GET /api/user/sessions': { text: 'null' } });
  await mountCard();
  assert.match(wrapper.text(), /No active sessions/);
  assert.equal(buttonByText(wrapper, 'Sign out everywhere else').disabled, true);
});

test('signing out the other sessions without a count in the reply reports zero', async () => {
  api = mockApi({
    'GET /api/user/sessions': { body: [session({ id: 'a', current: true }), session({ id: 'b' })] },
    'DELETE /api/user/sessions': { status: 204 },
  });
  await mountCard();
  buttonByText(wrapper, 'Sign out everywhere else').click();
  await flush();
  buttonByText(wrapper, 'Confirm').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Signed out');
  assert.match(sharedState.toast.message, /^0 other session/);
  assert.equal($(wrapper, 'button.danger').textContent.trim(), 'Sign out everywhere else');
});

test('a refresh answered after a newer load is ignored', async () => {
  const slow = deferred();
  const revoke = deferred();
  let gets = 0;
  api = mockApi({
    'GET /api/user/sessions': async () => {
      gets += 1;
      if (gets === 2) {
        await slow.promise;
        return { body: [session({ id: 'stale', user_agent: 'Firefox/100 Windows' })] };
      }
      return { body: gets === 1 ? [session({ id: 'a' }), session({ id: 'b' })] : [session({ id: 'b' })] };
    },
    'DELETE /api/user/sessions/:id': async () => { await revoke.promise; return { status: 204 }; },
  });
  await mountCard();
  $$(wrapper, 'tbody tr')[0].querySelector('button').click();
  await flush(1);
  buttonByText(wrapper, 'Refresh').click();
  await flush(1);
  revoke.release();
  await flush();
  assert.equal($$(wrapper, 'tbody tr').length, 1);
  slow.release();
  await flush();
  assert.equal($$(wrapper, 'tbody tr').length, 1);
  assert.doesNotMatch(wrapper.text(), /Firefox/);
});

test('a network failure while revoking one session keeps it listed and toasts the error', async () => {
  api = mockApi({
    'GET /api/user/sessions': { body: [session({ id: 'a' })] },
    'DELETE /api/user/sessions/:id': { networkError: true },
  });
  await mountCard();
  $$(wrapper, 'tbody tr')[0].querySelector('button').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Could not revoke the session');
  assert.equal($$(wrapper, 'tbody tr').length, 1);
  assert.equal($$(wrapper, 'tbody tr')[0].querySelector('button').disabled, false);
});
