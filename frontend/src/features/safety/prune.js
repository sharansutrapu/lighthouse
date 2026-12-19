// Pure helpers for the clean-up preview (Disk Reclaim). No Vue or browser
// imports, so they can be unit-tested with `node --test`.
import { plural } from '../_shared/format.js';

const CATEGORIES = ['containers', 'images', 'volumes', 'build_cache'];

export const PRUNE_TITLES = {
  containers: 'Stopped containers',
  images: 'Unused images',
  volumes: 'Unused volumes',
  build_cache: 'Build cache',
};

export function formatBytes(bytes) {
  if (!bytes || bytes < 0) return '0 B';
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.max(0, Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(1024))));
  return `${parseFloat((bytes / Math.pow(1024, i)).toFixed(1))} ${sizes[i]}`;
}

// previewQuery is the query string of GET /api/system/prune/preview for the
// categories the person ticked.
export function previewQuery(targets, allImages) {
  const q = [];
  if (targets.containers) q.push('containers=1');
  if (targets.images) q.push('images=1');
  if (targets.images && allImages) q.push('all=1');
  if (targets.volumes) q.push('volumes=1');
  if (targets.build_cache) q.push('build_cache=1');
  return q.join('&');
}

// runParams are the parameters of the system.prune operation. The token of the
// preview goes with them: the server deletes only what that preview listed.
export function runParams(targets, allImages, token) {
  const flag = (v) => (v ? 'true' : 'false');
  const params = {
    containers: flag(targets.containers),
    images: flag(targets.images),
    all_images: flag(targets.images && allImages),
    volumes: flag(targets.volumes),
    build_cache: flag(targets.build_cache),
  };
  if (token) params.token = token;
  return params;
}

// previewCategories lists the categories a preview covers, in display order.
export function previewCategories(preview) {
  if (!preview) return [];
  return CATEGORIES.filter((key) => preview[key]).map((key) => ({ key, title: PRUNE_TITLES[key], data: preview[key] }));
}

export const candidatesOf = (category) => ((category && category.data && category.data.items) || []).filter((it) => !it.protected);
export const protectedOf = (category) => ((category && category.data && category.data.items) || []).filter((it) => it.protected);

const REASONS = {
  in_use: 'in use',
  keep_label: 'labelled lighthouse.keep=true',
  younger_than_24h: 'less than 24 hours old',
  age_unknown: 'age unknown',
  stack_volume: 'belongs to a stack LightHouse manages',
  parent_image: 'a layer other images build on',
  platform: 'LightHouse itself',
};

export const reasonLabel = (code) => REASONS[code] || code;
export const reasonsText = (item) => ((item && item.protected_reasons) || []).map(reasonLabel).join(', ');

export function ageLabel(seconds) {
  if (!Number.isFinite(seconds) || seconds <= 0) return '';
  const hours = Math.floor(seconds / 3600);
  if (hours < 1) return `${Math.max(1, Math.floor(seconds / 60))} min`;
  if (hours < 48) return `${hours} h`;
  const days = Math.floor(hours / 24);
  if (days < 60) return `${days} days`;
  return `${Math.floor(days / 30)} months`;
}

// Volumes can hold data nobody can recover, so listing any asks for an
// explicit acknowledgement before the delete button works.
export const needsAcknowledgement = (preview) => !!(preview && preview.volumes && preview.volumes.count > 0);

export function confirmLabel(preview) {
  const n = preview ? preview.total_count : 0;
  return n ? `Delete ${plural(n, 'item')} (${formatBytes(preview.total_bytes)})` : 'Nothing to delete';
}

// runOutcome reads the answer of POST /api/operations/system.prune/run (as
// returned by the shared api helper). `stale` means the preview no longer
// holds and a new one has to be made.
export function runOutcome(res) {
  if (res.ok) {
    const report = res.data || {};
    const message = (report.result && report.result.message) || (report.run && report.run.message) || 'Done';
    return { ok: true, message, stale: false };
  }
  const report = res.data || {};
  const findings = report.findings || [];
  const block = findings.find((f) => f.severity === 'block');
  const message = (block && block.message) || (report.run && report.run.message) || res.error;
  const stale = findings.some((f) => ['prune_candidates_changed', 'prune_token_expired', 'prune_token_invalid', 'prune_token_scope'].includes(f.code));
  return { ok: false, message, stale };
}
