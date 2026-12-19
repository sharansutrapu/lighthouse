import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Login from '../../../src/views/Login.vue';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetSession, mountView, text, makeJwt, gate } from './_helpers.js';

let api;
let wrapper;
let router;

beforeEach(() => {
  resetDom();
  resetSession();
});

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

const providers = (body = { local_login: true }) => ({ 'GET /api/auth/providers': { body } });
const profile = { id: 7, username: 'alice', is_admin: false };
const tokens = () => ({ access_token: makeJwt({ sid: 's1' }), refresh_token: 'refresh-1' });

async function open(path = '/login', routes = {}) {
  api = mockApi({ ...providers(), ...routes });
  ({ wrapper, router } = await mountView(Login, { path }));
}

async function fillAndSubmit(user = 'alice', pass = 'secret') {
  await wrapper.find('#login-username').setValue(user);
  await wrapper.find('#login-password').setValue(pass);
  await wrapper.find('form').trigger('submit');
  await flush();
}

test('Login renders the sign-in form with required username and password fields', async () => {
  await open();
  assert.match(text(wrapper), /LightHouse/);
  assert.match(text(wrapper), /Standalone node/);
  assert.equal(wrapper.find('#login-username').attributes('required') !== undefined, true);
  assert.equal(wrapper.find('#login-password').attributes('type'), 'password');
  assert.equal(wrapper.find('#login-password').attributes('required') !== undefined, true);
  assert.match(wrapper.find('button[type="submit"]').text(), /Access Dashboard/);
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('Login shows the deployment mode and node id from shared state', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-eu-1';
  await open();
  assert.match(text(wrapper), /Hub control plane/);
  assert.match(text(wrapper), /hub-eu-1/);
});

test('successful sign-in posts the credentials, stores the session and enters the dashboard', async () => {
  const pair = tokens();
  await open('/login', {
    'POST /api/token': { body: pair },
    'GET /api/user/me': { body: profile },
  });
  await fillAndSubmit('alice', 's3cret!');

  const [post] = api.callsTo('POST', '/api/token');
  assert.deepEqual(post.body, { username: 'alice', password: 's3cret!' });
  assert.equal(post.headers.authorization, undefined, 'sign-in is sent without a session token');
  assert.equal(secureStorage.getItem('token'), pair.access_token);
  assert.equal(secureStorage.getItem('refresh_token'), 'refresh-1');
  assert.equal(api.callsTo('GET', '/api/user/me')[0].headers.authorization, `Bearer ${pair.access_token}`);
  assert.equal(sharedState.currentUser.username, 'alice');
  assert.deepEqual(secureStorage.getItem('user'), profile);
  assert.equal(router.currentRoute.value.path, '/dashboard');
});

test('sign-in honours a safe redirect query and ignores an open redirect', async () => {
  await open('/login?redirect=%2Fimages%3Ftab%3D2', {
    'POST /api/token': { body: tokens() },
    'GET /api/user/me': { body: profile },
  });
  await fillAndSubmit();
  assert.equal(router.currentRoute.value.fullPath, '/images?tab=2');

  wrapper.unmount();
  api.restore();
  await open('/login?redirect=%2F%2Fevil.example.com', {
    'POST /api/token': { body: tokens() },
    'GET /api/user/me': { body: profile },
  });
  await fillAndSubmit();
  assert.equal(router.currentRoute.value.path, '/dashboard');
});

test('an account that must enrol in MFA is sent to the account page', async () => {
  await open('/login', {
    'POST /api/token': { body: { ...tokens(), mfa_enrolment_required: true } },
    'GET /api/user/me': { body: profile },
  });
  await fillAndSubmit();
  assert.equal(router.currentRoute.value.path, '/account');
  assert.equal(router.currentRoute.value.query.enrol, 'mfa');
});

test('an invite token in the URL is forwarded with the credentials', async () => {
  await open('/login?invite_token=inv%201', {
    'POST /api/token': { status: 401, body: { error: 'nope' } },
  });
  await fillAndSubmit();
  assert.equal(api.callsTo('POST', '/api/token')[0].body.invite_token, 'inv 1');
});

test('wrong credentials (401) show the server message and store nothing', async () => {
  await open('/login', { 'POST /api/token': { status: 401, body: { error: 'Invalid username or password' } } });
  await fillAndSubmit('alice', 'bad');
  assert.match(wrapper.find('[role="alert"]').text(), /Invalid username or password/);
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(router.currentRoute.value.path, '/login');
  assert.equal(api.callsTo('GET', '/api/user/me').length, 0);
});

test('a rate-limited or non-JSON error falls back to a generic message', async () => {
  await open('/login', { 'POST /api/token': { status: 502, text: '<html>bad gateway</html>' } });
  await fillAndSubmit();
  assert.match(wrapper.find('[role="alert"]').text(), /Login failed\./);
});

test('a network failure is reported and the form becomes usable again', async (context) => {
  context.mock.method(console, 'error', () => {});
  await open('/login', { 'POST /api/token': { networkError: true } });
  await fillAndSubmit();
  assert.match(wrapper.find('[role="alert"]').text(), /A network error occurred\./);
  assert.equal(wrapper.find('button[type="submit"]').attributes('disabled'), undefined);
});

test('the submit button is disabled while signing in, preventing a double submit', async () => {
  const g = gate();
  await open('/login', { 'POST /api/token': () => g.hold({ status: 401, body: { error: 'no' } }) });
  await wrapper.find('#login-username').setValue('a');
  await wrapper.find('#login-password').setValue('b');
  await wrapper.find('form').trigger('submit');
  await flush(1);
  const button = wrapper.find('button[type="submit"]');
  assert.notEqual(button.attributes('disabled'), undefined);
  assert.match(button.text(), /Authenticating/);
  g.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/token').length, 1);
  assert.equal(wrapper.find('button[type="submit"]').attributes('disabled'), undefined);
});

test('when the profile cannot be loaded the freshly stored session is discarded', async () => {
  await open('/login', {
    'POST /api/token': { body: tokens() },
    'GET /api/user/me': { status: 403, body: { error: 'Account disabled' } },
  });
  await fillAndSubmit();
  assert.match(wrapper.find('[role="alert"]').text(), /Account disabled/);
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(router.currentRoute.value.path, '/login');
});

test('profile failure without a body shows the generic profile message', async () => {
  await open('/login', {
    'POST /api/token': { body: tokens() },
    'GET /api/user/me': { status: 500, text: 'x' },
  });
  await fillAndSubmit();
  assert.match(wrapper.find('[role="alert"]').text(), /Could not load account profile\./);
});

test('an MFA challenge switches to the code form; a valid code completes sign-in', async () => {
  await open('/login', {
    'POST /api/token': { body: { mfa_required: true, mfa_token: 'chal-1' } },
    'POST /api/token/mfa': { body: tokens() },
    'GET /api/user/me': { body: profile },
  });
  await fillAndSubmit('alice', 'pw');
  assert.equal(wrapper.find('#login-password').exists(), false, 'password form is replaced');
  assert.match(text(wrapper), /Authentication code/);

  await wrapper.find('#login-mfa-code').setValue(' 123456 ');
  await wrapper.find('form').trigger('submit');
  await flush();
  const [mfa] = api.callsTo('POST', '/api/token/mfa');
  assert.deepEqual(mfa.body, { mfa_token: 'chal-1', code: '123456' });
  assert.equal(router.currentRoute.value.path, '/dashboard');
});

test('an empty MFA code is rejected locally for both code types', async () => {
  await open('/login', { 'POST /api/token': { body: { mfa_required: true, mfa_token: 'c' } } });
  await fillAndSubmit();
  await wrapper.find('#login-mfa-code').setValue('   ');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Enter an authentication code\./);

  const toggle = wrapper.findAll('button').find((b) => /recovery code/.test(b.text()));
  await toggle.trigger('click');
  assert.match(text(wrapper), /Recovery code/);
  assert.equal(wrapper.find('[role="alert"]').exists(), false, 'toggling clears the previous error');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Enter a recovery code\./);
  assert.equal(api.callsTo('POST', '/api/token/mfa').length, 0);
});

test('recovery codes are posted as recovery_code', async () => {
  await open('/login', {
    'POST /api/token': { body: { mfa_required: true, mfa_token: 'c' } },
    'POST /api/token/mfa': { status: 401, body: { error: 'Invalid recovery code' } },
  });
  await fillAndSubmit();
  await wrapper.findAll('button').find((b) => /recovery code/.test(b.text())).trigger('click');
  await wrapper.find('#login-mfa-code').setValue('abcd-efgh');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/token/mfa')[0].body, { mfa_token: 'c', recovery_code: 'abcd-efgh' });
  assert.match(wrapper.find('[role="alert"]').text(), /Invalid recovery code/);
  assert.ok(wrapper.find('#login-mfa-code').exists(), 'a wrong code lets the user retry');
});

test('an expired MFA challenge returns to the password form with the server message', async () => {
  await open('/login', {
    'POST /api/token': { body: { mfa_required: true, mfa_token: 'c' } },
    'POST /api/token/mfa': { status: 401, body: { error: 'Challenge expired', code: 'MFA_CHALLENGE_INVALID' } },
  });
  await fillAndSubmit();
  await wrapper.find('#login-mfa-code').setValue('111111');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.ok(wrapper.find('#login-username').exists());
  assert.match(wrapper.find('[role="alert"]').text(), /Challenge expired/);
});

test('MFA network failure is reported and Back to sign in resets the step', async (context) => {
  context.mock.method(console, 'error', () => {});
  await open('/login', {
    'POST /api/token': { body: { mfa_required: true, mfa_token: 'c' } },
    'POST /api/token/mfa': { networkError: true },
  });
  await fillAndSubmit();
  await wrapper.find('#login-mfa-code').setValue('111111');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /A network error occurred\./);
  await wrapper.findAll('button').find((b) => b.text() === 'Back to sign in').trigger('click');
  assert.ok(wrapper.find('#login-username').exists());
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('an error query parameter is displayed and removed from the URL', async () => {
  await open('/login?error=Single%20sign-on%20failed&keep=1');
  assert.match(wrapper.find('[role="alert"]').text(), /Single sign-on failed/);
  assert.equal(router.currentRoute.value.query.error, undefined);
  assert.equal(router.currentRoute.value.query.keep, '1');
});

test('SSO is offered when an OIDC provider is configured, carrying the invite token', async () => {
  await open('/login?invite_token=a%2Fb', {
    ...providers({ local_login: true, oidc: { enabled: true, name: 'Okta', login_url: '/auth/oidc/login' } }),
  });
  const link = wrapper.find('a.login-btn');
  assert.match(link.text(), /Sign in with Okta/);
  assert.equal(link.attributes('href'), '/auth/oidc/login?invite_token=a%2Fb');
  assert.ok(wrapper.find('#login-username').exists());
});

test('with local login disabled and no SSO the form is replaced by an explanation', async () => {
  await open('/login', providers({ local_login: false }));
  assert.equal(wrapper.find('#login-username').exists(), false);
  assert.match(text(wrapper), /Password sign-in is disabled by your administrator\./);
});

test('with local login disabled but SSO enabled only the SSO button is shown', async () => {
  await open('/login', providers({ local_login: false, oidc: { enabled: true, name: '', login_url: '/sso' } }));
  assert.equal(wrapper.find('#login-username').exists(), false);
  assert.match(wrapper.find('a.login-btn').text(), /single sign-on/);
  assert.doesNotMatch(text(wrapper), /Password sign-in is disabled/);
});

test('a failing provider lookup leaves the password form usable', async () => {
  await open('/login', { 'GET /api/auth/providers': { networkError: true } });
  assert.ok(wrapper.find('#login-username').exists());
  assert.equal(wrapper.find('a.login-btn').exists(), false);
});

test('Google sign-in reports an unconfigured provider instead of navigating away', async () => {
  const realFetch = globalThis.fetch;
  await open('/login', {});
  const wrapped = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    if (String(input).startsWith('/auth/google')) {
      assert.equal(init.redirect, 'manual');
      return new Response('Google OAuth not configured', { status: 500 });
    }
    return wrapped(input, init);
  };
  const google = wrapper.findAll('button').find((b) => /Sign in with Google/.test(b.text()));
  await google.trigger('click');
  await flush();
  globalThis.fetch = realFetch;
  assert.match(wrapper.find('[role="alert"]').text(), /Google sign-in is not available/);
  assert.equal(wrapper.findAll('button').find((b) => /Google/.test(b.text())).attributes('disabled'), undefined);
});

test('Google sign-in network failure is reported', async () => {
  await open('/login', {});
  const wrapped = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    if (String(input).startsWith('/auth/google')) throw new TypeError('Failed to fetch');
    return wrapped(input, init);
  };
  await wrapper.findAll('button').find((b) => /Google/.test(b.text())).trigger('click');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /A network error occurred\./);
});

test('Google sign-in probes the start URL with the invite token and then navigates', async (context) => {
  const errors = [];
  context.mock.method(console, 'error', (...args) => errors.push(String(args[0])));
  await open('/login?invite_token=tok%20en', {});
  const wrapped = globalThis.fetch;
  const probed = [];
  globalThis.fetch = async (input, init) => {
    if (String(input).startsWith('/auth/google')) {
      probed.push(String(input));
      return new Response(null, { status: 200 });
    }
    return wrapped(input, init);
  };
  await wrapper.findAll('button').find((b) => /Google/.test(b.text())).trigger('click');
  await flush();
  assert.deepEqual(probed, ['/auth/google?invite_token=tok%20en']);
  assert.ok(errors.some((e) => /navigation/i.test(e)), 'the browser navigation to the provider was attempted');
});
