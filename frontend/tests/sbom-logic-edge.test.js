import test from 'node:test';
import assert from 'node:assert/strict';
import {
  coverageSummary,
  filterImagePackages,
  formatPackages,
  imageSbomUrl,
  matchHint,
  matchLabel,
  packageTypesOf,
  resultKey,
  sbomFilename,
  sbomQueryString,
  validateImageSbomQuery,
  validateSbomQuery,
} from '../src/features/supply/sbomLogic.js';

test('validateSbomQuery explains an empty or malformed package and version', () => {
  assert.deepEqual(validateSbomQuery({ pkg: 'openssl' }), { ok: true, errors: {} });
  assert.deepEqual(validateSbomQuery({ pkg: '@scope/pkg', version: '1.2.*' }), { ok: true, errors: {} });
  assert.deepEqual(validateSbomQuery(), { ok: false, errors: { package: 'Enter a package name, for example openssl.' } });
  assert.match(validateSbomQuery({ pkg: 'bad name' }).errors.package, /^Use letters, digits/);
  assert.match(validateSbomQuery({ pkg: 'x'.repeat(129) }).errors.package, /^Use letters, digits/);
  assert.match(validateSbomQuery({ pkg: 'a', version: '-1' }).errors.version, /^Use letters, digits/);
  assert.match(validateSbomQuery({ pkg: 'a', version: 'v'.repeat(65) }).errors.version, /end with \*/);
  assert.deepEqual(validateSbomQuery({ pkg: 'a', version: '  ' }), { ok: true, errors: {} }, 'a blank version means any version');
});

test('sbomQueryString trims, omits a blank version and flags exact matches', () => {
  assert.equal(sbomQueryString({ pkg: ' openssl ' }), 'package=openssl');
  assert.equal(sbomQueryString({ pkg: 'openssl', version: ' 3.0 ', exact: true }), 'package=openssl&version=3.0&exact=1');
  assert.equal(sbomQueryString({ pkg: 'a', version: '  ' }), 'package=a');
  assert.equal(sbomQueryString(), 'package=');
});

test('image SBOM helpers: url, validation and file name', () => {
  assert.equal(imageSbomUrl('nginx:1.27'), '/api/sbom/image?image=nginx%3A1.27');
  assert.equal(imageSbomUrl('nginx', 'cyclonedx'), '/api/sbom/image?image=nginx&format=cyclonedx');
  assert.equal(imageSbomUrl('nginx', 'other'), '/api/sbom/image?image=nginx');
  assert.deepEqual(validateImageSbomQuery(' nginx:1 '), { ok: true, error: '', image: 'nginx:1' });
  assert.equal(validateImageSbomQuery().ok, false);
  assert.deepEqual(validateImageSbomQuery(null), { ok: false, error: 'Enter an image reference, for example nginx:1.27.', image: '' });
  assert.equal(validateImageSbomQuery('x'.repeat(513)).error, 'Keep the image reference under 512 characters.');
  assert.equal(validateImageSbomQuery('a b').error, 'An image reference cannot contain spaces.');
  assert.equal(sbomFilename('ghcr.io/org/app:1.0'), 'lighthouse-sbom-ghcr.io-org-app-1.0.cdx.json');
  assert.equal(sbomFilename('///'), 'lighthouse-sbom.cdx.json');
  assert.equal(sbomFilename(), 'lighthouse-sbom.cdx.json');
  assert.equal(sbomFilename(null), 'lighthouse-sbom.cdx.json');
  assert.equal(sbomFilename('a'.repeat(100)), `lighthouse-sbom-${'a'.repeat(64)}.cdx.json`);
});

test('packageTypesOf lists unique types alphabetically and tolerates junk', () => {
  assert.deepEqual(packageTypesOf([{ type: 'npm' }, { type: 'apk' }, null, {}, { type: 'npm' }]), ['apk', 'npm']);
  assert.deepEqual(packageTypesOf(undefined), []);
});

test('filterImagePackages filters by type and by text over name, version, type and purl', () => {
  const pkgs = [
    { name: 'openssl', version: '3.0', type: 'apk', purl: 'pkg:apk/openssl@3.0' },
    { name: 'left-pad', version: '1.3', type: 'npm' },
    null,
    {},
  ];
  const names = (opts) => filterImagePackages(pkgs, opts).map((p) => p?.name);
  assert.equal(filterImagePackages(undefined).length, 0);
  assert.deepEqual(names({ type: 'all' }), ['openssl', 'left-pad', undefined, undefined]);
  assert.deepEqual(names({ type: 'npm' }), ['left-pad']);
  assert.deepEqual(names({ query: ' PAD ' }), ['left-pad']);
  assert.deepEqual(names({ query: '3.0' }), ['openssl']);
  assert.deepEqual(names({ query: 'pkg:apk' }), ['openssl']);
  assert.deepEqual(names({ query: 'apk', type: 'apk' }), ['openssl']);
  assert.deepEqual(names({ query: 'zzz' }), []);
  assert.deepEqual(names({ query: null, type: null }), ['openssl', 'left-pad', undefined, undefined], 'null query and type mean "no filter"');
});

test('matchLabel and matchHint distinguish digest matches from tag matches', () => {
  assert.equal(matchLabel('digest'), 'Exact image');
  assert.equal(matchLabel('reference'), 'Same image tag');
  assert.equal(matchLabel(undefined), 'Same image tag');
  assert.match(matchHint('digest'), /exactly the image/);
  assert.match(matchHint('reference'), /may be a different build/);
});

test('coverageSummary says how much was searched and warns about gaps', () => {
  assert.deepEqual(coverageSummary(undefined), { text: 'No running containers are visible to your account.', tone: 'ok', warnings: [] });
  assert.deepEqual(coverageSummary({ containers: 4, with_sbom: 4 }), { text: 'Searched 4 of 4 running containers.', tone: 'ok', warnings: [] });
  assert.equal(coverageSummary({ containers: 1, with_sbom: 1 }).text, 'Searched 1 of 1 running container.');
  const one = coverageSummary({ containers: 3, with_sbom: 2, without_sbom: 1, by_reference: 1 });
  assert.equal(one.tone, 'warn');
  assert.match(one.warnings[0], /^1 running container has no SBOM yet/);
  assert.match(one.warnings[1], /^1 container on other nodes was matched by image tag only/);
  const many = coverageSummary({ containers: 9, with_sbom: 5, without_sbom: 4, by_reference: 3, complete: false });
  assert.match(many.warnings[0], /^4 running containers have no SBOM yet/);
  assert.match(many.warnings[1], /^3 containers on other nodes were matched/);
  assert.match(many.warnings[2], /could not be listed completely/);
  assert.equal(coverageSummary({ containers: 1, with_sbom: 1, complete: true }).warnings.length, 0);
});

test('formatPackages and resultKey', () => {
  assert.deepEqual(formatPackages([{ name: 'a', version: '1' }, { name: 'b' }]), ['a 1', 'b']);
  assert.deepEqual(formatPackages(undefined), []);
  assert.equal(resultKey({ node_id: 'n1', container: 'web' }), 'n1:web');
  assert.equal(resultKey({ container: 'web' }), 'local:web');
});
