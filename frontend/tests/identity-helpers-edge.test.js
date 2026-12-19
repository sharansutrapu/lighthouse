import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_ALLOWED_NETWORKS,
  authMethodLabel,
  buildMcpConfig,
  describeUserAgent,
  expiryState,
  formToSettings,
  groupSecret,
  mergeUserStatus,
  parseDomains,
  parseNetworks,
  recoveryCodesText,
  scopesFromSelection,
  settingsToForm,
  splitEntries,
} from '../src/features/identity/helpers.js';

const DAY = 86_400_000;
const NOW = Date.parse('2026-06-03T12:00:00Z');

test('scopesFromSelection always includes read and only true selections', () => {
  assert.deepEqual(scopesFromSelection({}), ['read']);
  assert.deepEqual(scopesFromSelection({ write: true, exec: 'yes', read: false }), ['read', 'write'], 'only a literal true counts, and read cannot be switched off');
  assert.deepEqual(scopesFromSelection({ write: true, exec: true }), ['read', 'write', 'exec']);
});

test('splitEntries splits on whitespace, commas and semicolons, keeping first occurrences', () => {
  assert.deepEqual(splitEntries('a, b;c\n a  d,,'), ['a', 'b', 'c', 'd']);
  assert.deepEqual(splitEntries(null), []);
  assert.deepEqual(splitEntries(undefined), []);
});

test('parseNetworks flags bad entries, catch-all ranges and too many entries', () => {
  assert.deepEqual(parseNetworks('10.0.0.0/8, ::1 2001:db8::/32'), { entries: ['10.0.0.0/8', '::1', '2001:db8::/32'], errors: [] });
  assert.deepEqual(parseNetworks('').entries, []);
  assert.deepEqual(parseNetworks(undefined).errors, []);
  assert.deepEqual(parseNetworks('not-an-ip 10.0.0.1').errors, ['"not-an-ip" is not an IP address or CIDR range.']);
  assert.deepEqual(parseNetworks('0.0.0.0/0').errors, ['"0.0.0.0/0" would allow every address; leave the list empty instead.']);
  assert.deepEqual(parseNetworks('::/00').errors.length, 1);
  assert.equal(parseNetworks('10.0.0.0/8/9').errors.length, 1);
  const many = Array.from({ length: MAX_ALLOWED_NETWORKS + 1 }, (_, i) => `10.0.0.${i}`).join(' ');
  assert.deepEqual(parseNetworks(many).errors, [`At most ${MAX_ALLOWED_NETWORKS} networks are allowed.`]);
  assert.deepEqual(parseNetworks(many.split(' ').slice(0, MAX_ALLOWED_NETWORKS).join(' ')).errors, []);
});

test('parseDomains lower-cases and de-duplicates', () => {
  assert.deepEqual(parseDomains('Example.com, EXAMPLE.com\nCorp.IO'), ['example.com', 'corp.io']);
  assert.deepEqual(parseDomains(null), []);
});

test('expiryState: never, expired, within a day, soon and later', () => {
  const at = (ms) => ({ expires_at: new Date(NOW + ms).toISOString() });
  assert.deepEqual(expiryState({}, NOW), { label: 'Never expires', level: 'warning' });
  assert.deepEqual(expiryState({ expires_at: 'garbage' }, NOW), { label: '', level: 'dim' });
  assert.deepEqual(expiryState(at(-1), NOW), { label: 'Expired', level: 'error' });
  assert.deepEqual(expiryState(at(0), NOW), { label: 'Expired', level: 'error' });
  assert.deepEqual(expiryState(at(DAY / 2), NOW), { label: 'Expires within a day', level: 'warning' });
  assert.deepEqual(expiryState(at(DAY), NOW), { label: 'Expires within a day', level: 'warning' });
  assert.deepEqual(expiryState(at(2 * DAY - 1), NOW), { label: 'Expires in 2 days', level: 'warning' });
  assert.deepEqual(expiryState(at(7 * DAY), NOW), { label: 'Expires in 7 days', level: 'warning' });
  assert.deepEqual(expiryState(at(8 * DAY), NOW), { label: 'Expires in 8 days', level: 'success' });
  assert.equal(typeof expiryState({ expires_at: new Date(Date.now() + 30 * DAY).toISOString() }).label, 'string');
});

test('describeUserAgent reduces a User-Agent to browser and system', () => {
  const cases = {
    'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0': 'Edge on Windows',
    'Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36 OPR/105.0': 'Opera on Windows',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Gecko/20100101 Firefox/121.0': 'Firefox on macOS',
    'Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36': 'Chrome on Linux',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1': 'Safari on iOS',
    'Mozilla/5.0 (Linux; Android 14) Chrome/120.0 Mobile Safari/537.36': 'Chrome on Android',
    'curl/8.4.0': 'curl',
    'Windows-agent': 'Windows',
  };
  for (const [ua, expected] of Object.entries(cases)) assert.equal(describeUserAgent(ua), expected, ua);
  assert.equal(describeUserAgent(''), 'Unknown device');
  assert.equal(describeUserAgent(null), 'Unknown device');
  assert.equal(describeUserAgent('x'.repeat(60)), 'x'.repeat(40), 'unknown agents are shortened');
  assert.equal(describeUserAgent('Opera/9.80'), 'Opera');
});

test('authMethodLabel names every method and defaults to Unknown', () => {
  assert.deepEqual(['pwd', 'mfa', 'oidc', 'google', 'legacy', 'pat', 'x', undefined].map(authMethodLabel), [
    'Password', 'Password + 2FA', 'Single sign-on', 'Google', 'Earlier session', 'Access token', 'Unknown', 'Unknown',
  ]);
});

test('groupSecret, recoveryCodesText and buildMcpConfig format their output', () => {
  assert.equal(groupSecret('ABCD EFGH\nIJKLM'), 'ABCD EFGH IJKL M');
  assert.equal(groupSecret(null), '');
  const text = recoveryCodesText(['aaa-111', 'bbb-222'], 'root', new Date('2026-06-03T23:00:00Z'));
  assert.deepEqual(text.split('\n').slice(0, 2), ['LightHouse recovery codes for root', 'Created 2026-06-03']);
  assert.ok(text.includes('\naaa-111\nbbb-222\n'));
  assert.ok(text.endsWith('\n'));
  assert.match(recoveryCodesText([], 'x'), /^LightHouse recovery codes for x\nCreated \d{4}-\d{2}-\d{2}\n/);
  const config = JSON.parse(buildMcpConfig('https://hub.test'));
  assert.equal(config.mcpServers['lighthouse-mcp'].env.AUTH_HEADER, 'Bearer <YOUR_TOKEN>');
  assert.ok(config.mcpServers['lighthouse-mcp'].args.includes('https://hub.test/api/mcp/sse'));
  assert.equal(JSON.parse(buildMcpConfig('https://hub.test', 'lh_abc')).mcpServers['lighthouse-mcp'].env.AUTH_HEADER, 'Bearer lh_abc');
});

test('settingsToForm fills defaults for an empty or missing response', () => {
  const empty = settingsToForm(undefined);
  assert.deepEqual(empty, {
    requireMfaForAdmins: false, localLoginDisabled: false, publicUrl: '',
    oidc: {
      enabled: false, name: '', issuer: '', clientId: '', clientSecret: '', clearClientSecret: false, hasClientSecret: false,
      scopes: 'openid email profile', groupsClaim: 'groups', allowedEmailDomains: '', autoProvision: false, defaultRoleTemplate: '', groupTeamMap: [],
    },
  });
  assert.deepEqual(settingsToForm({}), empty);
});

test('settingsToForm and formToSettings round-trip, keeping the stored secret unless changed', () => {
  const view = {
    require_mfa_for_admins: true, local_login_disabled: true, public_url: ' https://hub.test ',
    oidc: {
      enabled: true, name: 'Corp', issuer: 'https://idp.test', client_id: 'cid', has_client_secret: true, scopes: 'openid', groups_claim: 'roles',
      allowed_email_domains: ['corp.io', 'x.io'], auto_provision: true, default_role_template: 7, group_team_map: [{ group: 'ops', team_id: 3 }, { group: ' ', team_id: 4 }, { group: 'dev', team_id: 0 }],
    },
  };
  const form = settingsToForm(view);
  assert.deepEqual([form.oidc.allowedEmailDomains, form.oidc.defaultRoleTemplate, form.oidc.hasClientSecret, form.oidc.clientSecret], ['corp.io\nx.io', '7', true, '']);
  assert.deepEqual(form.oidc.groupTeamMap, [{ group: 'ops', teamId: '3' }, { group: ' ', teamId: '4' }, { group: 'dev', teamId: '0' }]);

  const body = formToSettings(form);
  assert.equal(body.public_url, 'https://hub.test');
  assert.equal(body.local_login_disabled, true);
  assert.equal(body.require_mfa_for_admins, true);
  assert.deepEqual(body.oidc.allowed_email_domains, ['corp.io', 'x.io']);
  assert.equal(body.oidc.default_role_template, 7);
  assert.deepEqual(body.oidc.group_team_map, [{ group: 'ops', team_id: 3 }, { group: 'dev', team_id: 0 }], 'incomplete rows are dropped');
  assert.equal('client_secret' in body.oidc, false);
  assert.equal('clear_client_secret' in body.oidc, false);

  form.oidc.clientSecret = 's3cret';
  assert.equal(formToSettings(form).oidc.client_secret, 's3cret');
  form.oidc.clearClientSecret = true;
  const cleared = formToSettings(form).oidc;
  assert.equal(cleared.clear_client_secret, true);
  assert.equal('client_secret' in cleared, false, 'clearing wins over a typed secret');
});

test('formToSettings does not disable local login when single sign-on is off, and defaults the role template to 0', () => {
  const form = settingsToForm({ local_login_disabled: true, oidc: { enabled: false } });
  assert.equal(formToSettings(form).local_login_disabled, false);
  assert.equal(formToSettings(form).oidc.default_role_template, 0);
});

test('mergeUserStatus joins identity rows by id and fills defaults for users without one', () => {
  const merged = mergeUserStatus([{ id: 1, name: 'a' }, { id: 2, name: 'b' }], [{ id: 1, mfa_enabled: true, active_sessions: 2, has_password: false, sso_linked: true, locked_until: 'x' }]);
  assert.deepEqual(merged[0].identity, { id: 1, mfa_enabled: true, active_sessions: 2, has_password: false, sso_linked: true, locked_until: 'x' });
  assert.deepEqual(merged[1].identity, { mfa_enabled: false, active_sessions: 0, has_password: true, sso_linked: false, locked_until: null });
  assert.equal(merged[1].name, 'b');
  assert.deepEqual(mergeUserStatus(undefined, undefined), []);
  assert.equal(mergeUserStatus([{ id: 9 }])[0].identity.has_password, true);
});
