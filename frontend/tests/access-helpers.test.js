import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeEnvironment,
  environmentLabel,
  environmentClass,
  compareEnvironments,
  environmentCounts,
  groupByEnvironment,
  tierClass,
  stateClass,
  countsSummary,
  safeHttpUrl,
  filterProjects,
  environmentFilters,
  emptyProjectForm,
  projectToForm,
  validateProjectForm,
  projectFormToBody,
  validateEnvironment,
  assignmentBody,
  assignedFields,
  sourceLabel,
  ownershipIsEmpty,
  nodesForName,
  assignmentNodeId,
} from '../src/features/access/helpers.js';

test('environments are normalised like the backend does', () => {
  assert.equal(normalizeEnvironment('Production'), 'prod');
  assert.equal(normalizeEnvironment(' PROD '), 'prod');
  assert.equal(normalizeEnvironment('stg'), 'staging');
  assert.equal(normalizeEnvironment('stage'), 'staging');
  assert.equal(normalizeEnvironment('Development'), 'dev');
  assert.equal(normalizeEnvironment('qa'), 'qa');
  assert.equal(normalizeEnvironment(null), '');
  assert.equal(normalizeEnvironment(undefined), '');
});

test('environment labels and chip classes', () => {
  assert.equal(environmentLabel('production'), 'Production');
  assert.equal(environmentLabel('dev'), 'Development');
  assert.equal(environmentLabel('qa'), 'qa');
  assert.equal(environmentLabel(''), 'No environment');
  assert.equal(environmentClass('prod'), 'env-prod');
  assert.equal(environmentClass('stg'), 'env-staging');
  assert.equal(environmentClass('qa'), 'env-other');
  assert.equal(environmentClass(''), 'env-none');
});

test('environments sort prod, staging, dev, custom, none', () => {
  const sorted = ['', 'qa', 'dev', 'prod', 'canary', 'staging'].sort(compareEnvironments);
  assert.deepEqual(sorted, ['prod', 'staging', 'dev', 'canary', 'qa', '']);
  assert.equal(compareEnvironments('production', 'prod'), 0);
});

test('environmentCounts drops empty buckets and orders the rest', () => {
  const rows = environmentCounts({ dev: 1, '': 2, prod: 3, staging: 0 });
  assert.deepEqual(rows.map((r) => [r.environment, r.count, r.label]), [['prod', 3, 'Production'], ['dev', 1, 'Development'], ['', 2, 'No environment']]);
  assert.deepEqual(environmentCounts(null), []);
});

test('containers are grouped by environment in display order', () => {
  const groups = groupByEnvironment([
    { name: 'a', environment: 'dev' },
    { name: 'b', environment: '' },
    { name: 'c', environment: 'prod' },
    { name: 'd', environment: 'production' },
  ]);
  assert.deepEqual(groups.map((g) => [g.environment, g.containers.map((c) => c.name)]), [['prod', ['c', 'd']], ['dev', ['a']], ['', ['b']]]);
  assert.deepEqual(groupByEnvironment(undefined), []);
});

test('badge classes follow tier and container state', () => {
  assert.equal(tierClass('critical'), 'badge-error');
  assert.equal(tierClass('high'), 'badge-warning');
  assert.equal(tierClass('low'), 'badge-dim');
  assert.equal(stateClass('running'), 'badge-success');
  assert.equal(stateClass('restarting'), 'badge-warning');
  assert.equal(stateClass('dead'), 'badge-error');
  assert.equal(stateClass('exited'), 'badge-dim');
});

test('countsSummary words the counts', () => {
  assert.equal(countsSummary({ total: 4, running: 3, stopped: 1 }), '3 running, 1 stopped');
  assert.equal(countsSummary({ total: 2, running: 2, stopped: 0 }), '2 running');
  assert.equal(countsSummary({ total: 0, running: 0, stopped: 0 }), 'No containers visible');
  assert.equal(countsSummary(undefined), 'No containers visible');
});

test('safeHttpUrl only lets http(s) links through', () => {
  assert.equal(safeHttpUrl('https://wiki.example.com/runbook'), 'https://wiki.example.com/runbook');
  assert.equal(safeHttpUrl('  http://host:8080/a?b=1 '), 'http://host:8080/a?b=1');
  assert.equal(safeHttpUrl('javascript:alert(1)'), '');
  assert.equal(safeHttpUrl('JAVASCRIPT:alert(1)'), '');
  assert.equal(safeHttpUrl('data:text/html,<script>alert(1)</script>'), '');
  assert.equal(safeHttpUrl('ftp://host/file'), '');
  assert.equal(safeHttpUrl('//evil.example.com'), '');
  assert.equal(safeHttpUrl('/relative/path'), '');
  assert.equal(safeHttpUrl('https://user:secret@host/'), '');
  assert.equal(safeHttpUrl('https://' + 'a'.repeat(2100) + '.com'), '');
  assert.equal(safeHttpUrl(''), '');
  assert.equal(safeHttpUrl(null), '');
  assert.equal(safeHttpUrl(42), '');
});

const projects = [
  { id: 1, name: 'shop', description: 'Web shop', owner_team: 'Platform', tier: 'critical', environments: { prod: 3, staging: 1 } },
  { id: 2, name: 'blog', description: '', owner_team: '', tier: '', environments: { dev: 1 } },
  { id: 3, name: 'legacy', description: 'Old stuff', owner_team: 'Ops', tier: 'low', environments: { '': 2 } },
  { id: 4, name: 'empty', description: '', owner_team: '', tier: '', environments: {} },
];

test('filterProjects searches name, description, team and tier', () => {
  assert.deepEqual(filterProjects(projects).map((p) => p.id), [1, 2, 3, 4]);
  assert.deepEqual(filterProjects(projects, { query: 'SHOP' }).map((p) => p.id), [1]);
  assert.deepEqual(filterProjects(projects, { query: 'old' }).map((p) => p.id), [3]);
  assert.deepEqual(filterProjects(projects, { query: 'platform' }).map((p) => p.id), [1]);
  assert.deepEqual(filterProjects(projects, { query: 'critical' }).map((p) => p.id), [1]);
  assert.deepEqual(filterProjects(projects, { query: 'nothing like this' }), []);
  assert.deepEqual(filterProjects(null), []);
});

test('filterProjects narrows by environment, including "none"', () => {
  assert.deepEqual(filterProjects(projects, { environment: 'prod' }).map((p) => p.id), [1]);
  assert.deepEqual(filterProjects(projects, { environment: 'production' }).map((p) => p.id), [1]);
  assert.deepEqual(filterProjects(projects, { environment: 'dev' }).map((p) => p.id), [2]);
  assert.deepEqual(filterProjects(projects, { environment: 'none' }).map((p) => p.id), [3]);
  assert.deepEqual(filterProjects(projects, { environment: 'prod', query: 'blog' }), []);
});

test('environmentFilters lists only the environments that occur', () => {
  assert.deepEqual(environmentFilters(projects), [
    { value: 'prod', label: 'Production' },
    { value: 'staging', label: 'Staging' },
    { value: 'dev', label: 'Development' },
    { value: 'none', label: 'No environment' },
  ]);
  assert.deepEqual(environmentFilters([]), []);
});

test('project forms round-trip and validate like the server', () => {
  const form = emptyProjectForm();
  assert.deepEqual(validateProjectForm(form), { name: 'Name is required' });

  form.name = 'shop-api';
  assert.deepEqual(validateProjectForm(form), {});

  assert.ok(validateProjectForm({ ...form, name: '-bad' }).name);
  assert.ok(validateProjectForm({ ...form, name: 'bad/name' }).name);
  assert.ok(validateProjectForm({ ...form, name: 'a'.repeat(65) }).name);
  assert.ok(validateProjectForm({ ...form, description: 'x'.repeat(501) }).description);
  assert.ok(validateProjectForm({ ...form, tier: 'urgent' }).tier);
  assert.ok(validateProjectForm({ ...form, runbook_markdown: 'é'.repeat(10001) }).runbook_markdown, 'the limit counts bytes, not characters');
  assert.equal(validateProjectForm({ ...form, runbook_markdown: 'x'.repeat(20000) }).runbook_markdown, undefined);

  for (const key of ['runbook_url', 'repo_url', 'dashboard_url']) {
    assert.ok(validateProjectForm({ ...form, [key]: 'javascript:alert(1)' })[key], `${key} rejects javascript:`);
    assert.ok(validateProjectForm({ ...form, [key]: 'https://a b.example' })[key], `${key} rejects spaces`);
    assert.ok(validateProjectForm({ ...form, [key]: 'https://u:p@example.com' })[key], `${key} rejects credentials`);
    assert.equal(validateProjectForm({ ...form, [key]: 'https://example.com/x' })[key], undefined);
  }
});

test('projectFormToBody trims text and sends a numeric owner or null', () => {
  const body = projectFormToBody({ ...emptyProjectForm(), name: ' shop ', description: ' d ', owner_team_id: '7', tier: 'high', runbook_url: ' https://x.example/r ' });
  assert.equal(body.name, 'shop');
  assert.equal(body.description, 'd');
  assert.equal(body.owner_team_id, 7);
  assert.equal(body.runbook_url, 'https://x.example/r');
  assert.equal(projectFormToBody(emptyProjectForm()).owner_team_id, null);
  assert.equal(projectFormToBody({ ...emptyProjectForm(), owner_team_id: 'abc' }).owner_team_id, null);
  assert.equal(projectFormToBody({ ...emptyProjectForm(), owner_team_id: -3 }).owner_team_id, null);
});

test('projectToForm copes with nulls from the API', () => {
  const form = projectToForm({ id: 9, name: 'shop', owner_team_id: null, tier: 'low', runbook_markdown: undefined });
  assert.equal(form.name, 'shop');
  assert.equal(form.owner_team_id, '');
  assert.equal(form.runbook_markdown, '');
  assert.equal(form.tier, 'low');
  assert.equal(Object.hasOwn(form, 'id'), false);
});

test('validateEnvironment accepts normal names and rejects odd ones', () => {
  assert.equal(validateEnvironment(''), '');
  assert.equal(validateEnvironment('Production'), '');
  assert.equal(validateEnvironment('qa-2'), '');
  assert.ok(validateEnvironment('has space'));
  assert.ok(validateEnvironment('-lead'));
  assert.ok(validateEnvironment('<script>'));
  assert.ok(validateEnvironment('x'.repeat(33)));
});

test('assignmentBody normalises the environment and nulls empty ids', () => {
  assert.deepEqual(assignmentBody({ name: 'web', nodeId: 'n1', projectId: '3', environment: 'Production', ownerTeamId: '' }), {
    kind: 'container',
    name: 'web',
    node_id: 'n1',
    project_id: 3,
    environment: 'prod',
    owner_team_id: null,
  });
  assert.deepEqual(assignmentBody({ name: 'web' }), { kind: 'container', name: 'web', node_id: '', project_id: null, environment: '', owner_team_id: null });
  assert.equal(assignmentBody({ name: 'web', projectId: 'x' }).project_id, null);
  assert.equal(assignmentBody({ name: 'web', projectId: 0 }).project_id, null);
});

test('assignedFields only returns what an administrator set by hand', () => {
  const resolved = {
    project: 'shop',
    project_id: 5,
    environment: 'prod',
    owner_team: 'Ops',
    owner_team_id: 2,
    sources: { project: 'compose', environment: 'assignment', owner: 'label' },
  };
  assert.deepEqual(assignedFields(resolved), { projectId: '', environment: 'prod', ownerTeamId: '' });
  assert.deepEqual(assignedFields({ ...resolved, sources: { project: 'assignment', owner: 'assignment' } }), { projectId: 5, environment: '', ownerTeamId: 2 });
  assert.deepEqual(assignedFields(null), { projectId: '', environment: '', ownerTeamId: '' });
});

test('sourceLabel and ownershipIsEmpty', () => {
  assert.equal(sourceLabel('assignment'), 'Set by an administrator');
  assert.equal(sourceLabel('compose'), 'From the Compose project');
  assert.equal(sourceLabel('whatever'), 'Not assigned');
  assert.equal(ownershipIsEmpty(null), true);
  assert.equal(ownershipIsEmpty({ project: '', environment: '', owner_team: '' }), true);
  assert.equal(ownershipIsEmpty({ project: 'shop', environment: '', owner_team: '' }), false);
  assert.equal(ownershipIsEmpty({ project: '', environment: 'prod', owner_team: '' }), false);
});

test('nodesForName finds every node that runs a container of that name', () => {
  const containers = [{ name: 'web', node_id: 'a' }, { name: 'web', node_id: 'b' }, { name: 'db', node_id: 'a' }, { name: 'web', node_id: 'a' }];
  assert.deepEqual(nodesForName(containers, 'web'), ['a', 'b']);
  assert.deepEqual(nodesForName(containers, 'db'), ['a']);
  assert.deepEqual(nodesForName(containers, 'ghost'), []);
  assert.deepEqual(nodesForName(undefined, 'web'), []);
});

test('overrides are tied to a node only on a hub', () => {
  assert.equal(assignmentNodeId('edge-1', true), 'edge-1');
  assert.equal(assignmentNodeId(undefined, true), '');
  assert.equal(assignmentNodeId('local-node', false), '');
});
