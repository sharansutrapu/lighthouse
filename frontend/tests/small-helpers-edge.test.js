import './helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from 'vue';
import { formatDriftBadge, formatBackoffNotice, scrubCredentialText, parseComposePathsInput, canApproveGitOpsProject } from '../src/utils/gitops2Helpers.js';
import { splitLogChunk, reconnectDelay, createAuthenticatedWebSocket } from '../src/utils/wsAuth.js';
import { decisionBadgeTone, groupToolsByScope } from '../src/features/agentops/agentopsHelpers.js';
import { extractCatalogCategories, filterCatalogTemplates, missingRequiredParams, parseParamsJSON, validateStackName } from '../src/features/catalog/catalogHelpers.js';
import { EDITOR_KEY, useEditor } from '../src/features/container-editor/editorContext.js';
import { secureStorage } from '../src/utils/storage.js';

test('formatDriftBadge: in sync unless drift is reported', () => {
  assert.deepEqual(formatDriftBadge(null), { label: 'In Sync', cls: 'badge-success' });
  assert.deepEqual(formatDriftBadge({ in_sync: true, drifted_count: 4 }), { label: 'In Sync', cls: 'badge-success' });
  assert.deepEqual(formatDriftBadge({ in_sync: false, drifted_count: 3 }), { label: '3 drifted', cls: 'badge-warn' });
  assert.deepEqual(formatDriftBadge({}), { label: '0 drifted', cls: 'badge-warn' }, 'a report is in sync only when it says so');
});

test('formatBackoffNotice: pluralises and caps the retry backoff at an hour', () => {
  assert.equal(formatBackoffNotice(null), '');
  assert.equal(formatBackoffNotice({ consecutive_failures: 0 }), '');
  assert.equal(formatBackoffNotice({ consecutive_failures: -2 }), '');
  assert.match(formatBackoffNotice({ consecutive_failures: 1 }), /^1 consecutive failure . next retry backoff ~1m$/);
  assert.match(formatBackoffNotice({ consecutive_failures: 4 }), /^4 consecutive failures . next retry backoff ~8m$/);
  assert.match(formatBackoffNotice({ consecutive_failures: 30 }), /~60m$/);
});

test('scrubCredentialText hides user:password in URLs, including several in one text', () => {
  assert.equal(scrubCredentialText('clone https://bob:s3cret@git.example.com/x.git failed'), 'clone https://***:***@git.example.com/x.git failed');
  assert.equal(scrubCredentialText('a ssh://u:p@h and git+https://x:y@z'), 'a ssh://***:***@h and git+https://***:***@z');
  assert.equal(scrubCredentialText('https://git.example.com/x.git'), 'https://git.example.com/x.git');
  assert.equal(scrubCredentialText(null), '');
  assert.equal(scrubCredentialText(undefined), '');
});

test('parseComposePathsInput splits on newlines and commas and drops blanks', () => {
  assert.deepEqual(parseComposePathsInput('a.yml, b.yml\n\n c.yml ,'), ['a.yml', 'b.yml', 'c.yml']);
  assert.deepEqual(parseComposePathsInput(null), []);
  assert.deepEqual(parseComposePathsInput(undefined), []);
});

test('canApproveGitOpsProject: awaiting approval, editor rights and a different editor', () => {
  const project = { status: 'awaiting_approval', last_editor_user_id: 2 };
  assert.equal(canApproveGitOpsProject(project, { id: 1, is_admin: true }), true);
  assert.equal(canApproveGitOpsProject(project, { id: 1, can_edit_deployments: true }), true);
  assert.equal(canApproveGitOpsProject(project, { id: 1 }), false, 'needs edit rights');
  assert.equal(canApproveGitOpsProject(project, { id: 2, is_admin: true }), false, 'no self-approval');
  assert.equal(canApproveGitOpsProject({ ...project, status: 'active' }, { id: 1, is_admin: true }), false);
  assert.equal(canApproveGitOpsProject({ status: 'awaiting_approval' }, { is_admin: true }), false, 'an unknown editor equals an unknown user');
  assert.equal(canApproveGitOpsProject({ status: 'awaiting_approval' }, { id: 5, is_admin: true }), true);
  assert.equal(canApproveGitOpsProject(null, { id: 1, is_admin: true }), false);
  assert.equal(canApproveGitOpsProject(project, null), false);
});

test('splitLogChunk keeps an unfinished last line as the remainder', () => {
  assert.deepEqual(splitLogChunk('a\nb\nc'), { lines: ['a', 'b'], remainder: 'c' });
  assert.deepEqual(splitLogChunk('tial\r\nnext', 'par'), { lines: ['partial'], remainder: 'next' });
  assert.deepEqual(splitLogChunk('done\n'), { lines: ['done'], remainder: '' });
  assert.deepEqual(splitLogChunk(''), { lines: [], remainder: '' });
});

test('reconnectDelay doubles from 3s up to a 30s cap and treats negatives as the first attempt', () => {
  assert.deepEqual([-5, 0, 1, 2, 3, 4, 5, 50].map(reconnectDelay), [3000, 3000, 6000, 12000, 24000, 30000, 30000, 30000]);
});

test('createAuthenticatedWebSocket carries the token as a subprotocol and picks ws/wss from the page protocol', () => {
  const realWebSocket = globalThis.WebSocket;
  const realLocation = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const opened = [];
  globalThis.WebSocket = class { constructor(url, protocols) { opened.push({ url, protocols }); } };
  secureStorage.setItem('token', 'jwt-123');
  try {
    Object.defineProperty(globalThis, 'location', { configurable: true, value: { protocol: 'https:', host: 'hub.test' } });
    createAuthenticatedWebSocket('/api/ws');
    Object.defineProperty(globalThis, 'location', { configurable: true, value: { protocol: 'http:', host: 'localhost:8000' } });
    createAuthenticatedWebSocket('/api/logs');
    assert.deepEqual(opened, [
      { url: 'wss://hub.test/api/ws', protocols: ['lighthouse-auth', 'jwt-123'] },
      { url: 'ws://localhost:8000/api/logs', protocols: ['lighthouse-auth', 'jwt-123'] },
    ]);
  } finally {
    globalThis.WebSocket = realWebSocket;
    if (realLocation) Object.defineProperty(globalThis, 'location', realLocation);
    secureStorage.removeItem('token');
  }
});

test('decisionBadgeTone maps decisions to tones and defaults to danger', () => {
  assert.equal(decisionBadgeTone('allowed'), 'ok');
  assert.equal(decisionBadgeTone('rate_limited'), 'warn');
  assert.equal(decisionBadgeTone('denied'), 'danger');
  assert.equal(decisionBadgeTone(undefined), 'danger');
});

test('groupToolsByScope always has the three MCP scopes, adds unknown ones and sorts by name', () => {
  assert.deepEqual(groupToolsByScope(), { 'mcp:read': [], 'mcp:write': [], 'mcp:admin': [] });
  const grouped = groupToolsByScope([
    { name: 'zeta', scope: 'mcp:read' },
    { name: 'alpha', scope: 'mcp:read' },
    { scope: 'mcp:read' },
    { name: 'custom', scope: 'mcp:other' },
    { name: 'also', scope: 'mcp:other' },
  ]);
  assert.deepEqual(grouped['mcp:read'].map((t) => t.name), [undefined, 'alpha', 'zeta']);
  assert.deepEqual(grouped['mcp:other'].map((t) => t.name), ['also', 'custom']);
  assert.deepEqual(grouped['mcp:write'], []);
  const mixed = groupToolsByScope([{ name: 'b', scope: 'mcp:write' }, { scope: 'mcp:write' }, { name: 'a', scope: 'mcp:write' }, { scope: 'mcp:write', name: '' }]);
  assert.deepEqual(mixed['mcp:write'].map((t) => t.name), [undefined, '', 'a', 'b'], 'tools without a name sort first');
  const reversed = groupToolsByScope([{ scope: 'mcp:admin' }, { name: 'z', scope: 'mcp:admin' }, { name: 'y', scope: 'mcp:admin' }]);
  assert.deepEqual(reversed['mcp:admin'].map((t) => t.name), [undefined, 'y', 'z']);
});

test('filterCatalogTemplates matches category exactly and the query over name, description and slug', () => {
  const templates = [
    { name: 'Nginx', description: 'Web server', slug: 'nginx', category: 'Web' },
    { name: 'Redis', description: 'Cache', slug: 'redis-cache', category: 'Data' },
    { slug: 'bare' },
  ];
  const names = (list) => list.map((t) => t.name || t.slug);
  assert.deepEqual(names(filterCatalogTemplates()), []);
  assert.deepEqual(names(filterCatalogTemplates(templates)), ['Nginx', 'Redis', 'bare']);
  assert.deepEqual(names(filterCatalogTemplates(templates, { category: ' web ' })), ['Nginx']);
  assert.deepEqual(names(filterCatalogTemplates(templates, { query: 'CACHE' })), ['Redis']);
  assert.deepEqual(names(filterCatalogTemplates(templates, { query: 'bare' })), ['bare']);
  assert.deepEqual(names(filterCatalogTemplates(templates, { category: 'data', query: 'nginx' })), []);
  assert.deepEqual(names(filterCatalogTemplates(templates, { category: 'none' })), []);
});

test('extractCatalogCategories is a sorted unique list without blanks', () => {
  assert.deepEqual(extractCatalogCategories(), []);
  assert.deepEqual(extractCatalogCategories([{ category: 'b' }, { category: 'a' }, {}, { category: 'b' }, { category: '' }]), ['a', 'b']);
});

test('parseParamsJSON returns only named parameters and swallows bad input', () => {
  assert.deepEqual(parseParamsJSON(''), []);
  assert.deepEqual(parseParamsJSON(null), []);
  assert.deepEqual(parseParamsJSON('{bad'), []);
  assert.deepEqual(parseParamsJSON('{"name":"x"}'), []);
  assert.deepEqual(parseParamsJSON('[{"name":"a"},null,{"name":""},{"name":5},{"label":"x"},{"name":"b","required":true}]'), [{ name: 'a' }, { name: 'b', required: true }]);
});

test('validateStackName mirrors the backend rule', () => {
  assert.equal(validateStackName(undefined), 'Enter a stack name.');
  assert.equal(validateStackName('   '), 'Enter a stack name.');
  assert.equal(validateStackName('a'.repeat(65)), 'Use at most 64 characters.');
  assert.equal(validateStackName('a'.repeat(64)), '');
  assert.match(validateStackName('My Stack'), /^Use lowercase letters/);
  assert.match(validateStackName('-start'), /^Use lowercase letters/);
  assert.equal(validateStackName(' web_app-2 '), '');
});

test('missingRequiredParams lists required parameters without a value or default', () => {
  const params = [
    { name: 'a', required: true, label: 'Alpha' },
    { name: 'b', required: true },
    { name: 'c', required: true, default: 'x' },
    { name: 'd', required: false },
    { name: 'e', required: true, label: 'Epsilon' },
  ];
  assert.deepEqual(missingRequiredParams(params, { a: '  ', e: 0 }), ['Alpha', 'b']);
  assert.deepEqual(missingRequiredParams(params), ['Alpha', 'b', 'Epsilon']);
  assert.deepEqual(missingRequiredParams(), []);
});

test('useEditor returns the provided context and refuses to run outside the editor page', () => {
  const ctx = { form: {}, errors: {}, readOnly: false };
  const app = createApp({});
  app.provide(EDITOR_KEY, ctx);
  assert.equal(app.runWithContext(() => useEditor()), ctx);
  assert.throws(() => createApp({}).runWithContext(() => useEditor()), /must be used inside the container editor page/);
});
