import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PACKAGE_QUERY_RE, VERSION_QUERY_RE, validateSbomQuery, sbomQueryString, imageSbomUrl,
  matchLabel, matchHint, coverageSummary, formatPackages, resultKey,
} from '../src/features/supply/sbomLogic.js';
import feature from '../src/features/supply/index.js';
import { normalizeFeatures, buildRoutes, buildNav, visibleNav } from '../src/features/nav.js';

test('package and version queries are validated like the server does', () => {
  assert.deepEqual(validateSbomQuery({ pkg: 'openssl' }), { ok: true, errors: {} });
  assert.deepEqual(validateSbomQuery({ pkg: ' log4j-core ', version: ' 2.14.* ' }), { ok: true, errors: {} });
  assert.equal(validateSbomQuery({ pkg: '@babel/core', version: '7.23.0' }).ok, true);
  assert.equal(validateSbomQuery({ pkg: 'org.apache.logging.log4j:log4j-core' }).ok, true);

  for (const pkg of ['', '   ', "x'; DROP TABLE sbom_packages;--", '%', 'a b', '-openssl', '../../etc/passwd', 'a'.repeat(129)]) {
    const r = validateSbomQuery({ pkg });
    assert.equal(r.ok, false, `package ${JSON.stringify(pkg)}`);
    assert.ok(r.errors.package);
  }
  for (const version of ["3.0' OR '1'='1", '%', '1 2', 'x'.repeat(65), '*abc']) {
    const r = validateSbomQuery({ pkg: 'openssl', version });
    assert.equal(r.ok, false, `version ${JSON.stringify(version)}`);
    assert.ok(r.errors.version);
  }
  assert.ok(PACKAGE_QUERY_RE.test('a'.repeat(128)));
  assert.ok(VERSION_QUERY_RE.test('1'.repeat(64)));
  assert.equal(validateSbomQuery().ok, false);
});

test('the search query string only carries what was asked for', () => {
  assert.equal(sbomQueryString({ pkg: 'openssl' }), 'package=openssl');
  assert.equal(sbomQueryString({ pkg: ' openssl ', version: '3.0.*', exact: true }), 'package=openssl&version=3.0.*&exact=1');
  assert.equal(sbomQueryString({ pkg: '@babel/core' }), 'package=%40babel%2Fcore');
  assert.equal(sbomQueryString({ pkg: 'a', version: '   ' }), 'package=a');
});

test('image SBOM URLs are encoded', () => {
  assert.equal(imageSbomUrl('nginx:1.27'), '/api/sbom/image?image=nginx%3A1.27');
  assert.equal(imageSbomUrl('registry.local:5000/team/app:1', 'cyclonedx'), '/api/sbom/image?image=registry.local%3A5000%2Fteam%2Fapp%3A1&format=cyclonedx');
  assert.equal(imageSbomUrl('a&b=c'), '/api/sbom/image?image=a%26b%3Dc');
});

test('matches say how sure the answer is', () => {
  assert.equal(matchLabel('digest'), 'Exact image');
  assert.equal(matchLabel('reference'), 'Same image tag');
  assert.match(matchHint('digest'), /exactly/);
  assert.match(matchHint('reference'), /different build/);
});

test('coverage never lets an empty result read as "nothing is affected"', () => {
  const full = coverageSummary({ containers: 4, with_sbom: 4, without_sbom: 0, by_reference: 0, complete: true });
  assert.equal(full.tone, 'ok');
  assert.equal(full.text, 'Searched 4 of 4 running containers.');
  assert.deepEqual(full.warnings, []);

  const partial = coverageSummary({ containers: 5, with_sbom: 3, without_sbom: 2, by_reference: 1, complete: false });
  assert.equal(partial.tone, 'warn');
  assert.equal(partial.text, 'Searched 3 of 5 running containers.');
  assert.equal(partial.warnings.length, 3);
  assert.match(partial.warnings[0], /2 running containers have no SBOM yet/);
  assert.match(partial.warnings[1], /1 container on other nodes was matched by image tag only/);
  assert.match(partial.warnings[2], /could not be listed completely/);

  assert.match(coverageSummary({ containers: 3, with_sbom: 2, without_sbom: 1, complete: true }).warnings[0], /1 running container has no SBOM/);
  assert.equal(coverageSummary({ containers: 0, with_sbom: 0, without_sbom: 0, complete: true }).text, 'No running containers are visible to your account.');
  assert.equal(coverageSummary(undefined).tone, 'ok');
});

test('packages and result keys', () => {
  assert.deepEqual(formatPackages([{ name: 'openssl', version: '3.0.11' }, { name: 'bare', version: '' }]), ['openssl 3.0.11', 'bare']);
  assert.deepEqual(formatPackages(undefined), []);
  assert.equal(resultKey({ container: 'web', node_id: '' }), 'local:web');
  assert.equal(resultKey({ container: 'web', node_id: 'node-b' }), 'node-b:web');
});

test('the supply feature registers the SBOM page for every signed-in user', () => {
  const features = normalizeFeatures([['supply', { default: feature }]]);
  const routes = buildRoutes(features);
  assert.equal(routes.length, 1);
  assert.equal(routes[0].path, '/sbom');
  assert.equal(routes[0].name, 'Sbom');
  assert.equal(typeof routes[0].component, 'function', 'the page is lazy-loaded');
  assert.equal(routes[0].meta.requiresAuth, true);
  assert.equal(routes[0].meta.requiresAdmin, undefined, 'visibility is decided per container, not by role');

  const nav = buildNav(features);
  assert.deepEqual(nav.map((n) => [n.to, n.label, n.section]), [['/sbom', 'SBOM', 'main']]);
  assert.ok(Array.isArray(nav[0].elements) && nav[0].elements.length > 0, 'the sidebar icon is defined');
  assert.equal(visibleNav(nav, 'main', { id: 1, is_admin: false }, {}).length, 1);
  assert.equal(visibleNav(nav, 'main', null, {}).length, 0, 'not shown when signed out');
});
