// Pure helpers for the SBOM search page; no Vue, DOM or network access.
import { plural } from '../_shared/format.js';

// These mirror the server's validation so the form can explain a problem
// before sending; the server stays the authority.
export const PACKAGE_QUERY_RE = /^[A-Za-z0-9@][A-Za-z0-9._+:@/~-]{0,127}$/;
export const VERSION_QUERY_RE = /^[A-Za-z0-9][A-Za-z0-9._+:~*-]{0,63}$/;

export function validateSbomQuery({ pkg = '', version = '' } = {}) {
  const errors = {};
  const p = String(pkg).trim();
  const v = String(version).trim();
  if (!PACKAGE_QUERY_RE.test(p)) {
    errors.package = p
      ? 'Use letters, digits and . _ + : @ / ~ - (up to 128 characters).'
      : 'Enter a package name, for example openssl.';
  }
  if (v && !VERSION_QUERY_RE.test(v)) {
    errors.version = 'Use letters, digits and . _ + : ~ - (up to 64 characters); end with * to match any suffix.';
  }
  return { ok: Object.keys(errors).length === 0, errors };
}

// sbomQueryString builds the query for GET /api/sbom/search.
export function sbomQueryString({ pkg = '', version = '', exact = false } = {}) {
  const q = new URLSearchParams({ package: String(pkg).trim() });
  if (String(version).trim()) q.set('version', String(version).trim());
  if (exact) q.set('exact', '1');
  return q.toString();
}

export function imageSbomUrl(image, format = 'json') {
  const q = new URLSearchParams({ image });
  if (format === 'cyclonedx') q.set('format', 'cyclonedx');
  return `/api/sbom/image?${q.toString()}`;
}

export function validateImageSbomQuery(image = '') {
  const img = String(image ?? '').trim();
  if (!img) return { ok: false, error: 'Enter an image reference, for example nginx:1.27.', image: '' };
  if (img.length > 512) return { ok: false, error: 'Keep the image reference under 512 characters.', image: img };
  if (/\s/.test(img)) return { ok: false, error: 'An image reference cannot contain spaces.', image: img };
  return { ok: true, error: '', image: img };
}

export function sbomFilename(image = '') {
  const clean = String(image ?? '')
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  return clean ? `lighthouse-sbom-${clean}.cdx.json` : 'lighthouse-sbom.cdx.json';
}

export function packageTypesOf(packages) {
  const types = new Set();
  for (const p of packages ?? []) {
    if (p?.type) types.add(String(p.type));
  }
  return [...types].sort((a, b) => a.localeCompare(b));
}

export function filterImagePackages(packages, { query = '', type = 'all' } = {}) {
  const q = String(query ?? '').trim().toLowerCase();
  const t = String(type ?? 'all');
  return (packages ?? []).filter((p) => {
    if (t !== 'all' && String(p?.type ?? '') !== t) return false;
    if (q) {
      const hay = `${p?.name ?? ''} ${p?.version ?? ''} ${p?.type ?? ''} ${p?.purl ?? ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

// matchLabel explains how a container was matched to an SBOM.
export function matchLabel(match) {
  return match === 'digest' ? 'Exact image' : 'Same image tag';
}

export function matchHint(match) {
  return match === 'digest'
    ? 'The container runs exactly the image whose SBOM was searched.'
    : 'Matched by image tag only: this node runs an image with the same tag, which may be a different build.';
}

// coverageSummary says how much of the fleet a search covered, so an empty
// result is never read as "nothing is affected".
export function coverageSummary(coverage) {
  const c = coverage ?? {};
  const total = c.containers ?? 0;
  const withSbom = c.with_sbom ?? 0;
  const without = c.without_sbom ?? 0;
  const warnings = [];
  if (without > 0) {
    warnings.push(`${plural(without, 'running container')} ${without === 1 ? 'has' : 'have'} no SBOM yet and could not be searched. SBOMs are created when an image is scanned.`);
  }
  if ((c.by_reference ?? 0) > 0) {
    warnings.push(`${plural(c.by_reference, 'container')} on other nodes ${c.by_reference === 1 ? 'was' : 'were'} matched by image tag only; the build on that node may differ.`);
  }
  if (c.complete === false) {
    warnings.push('The Docker daemon could not be listed completely, so some containers may be missing from this answer.');
  }
  const text = total === 0
    ? 'No running containers are visible to your account.'
    : `Searched ${withSbom} of ${plural(total, 'running container')}.`;
  return { text, tone: warnings.length ? 'warn' : 'ok', warnings };
}

// formatPackages renders a result's matched packages as "name version" lines.
export function formatPackages(packages) {
  return (packages ?? []).map((p) => (p.version ? `${p.name} ${p.version}` : p.name));
}

// resultKey is a stable key for one result row (a container may exist on
// several nodes under the same name).
export function resultKey(r) {
  return `${r.node_id || 'local'}:${r.container}`;
}
