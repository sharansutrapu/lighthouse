import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatBytes,
  previewQuery,
  runParams,
  previewCategories,
  candidatesOf,
  protectedOf,
  reasonLabel,
  reasonsText,
  ageLabel,
  needsAcknowledgement,
  confirmLabel,
  runOutcome,
} from '../src/features/safety/prune.js';

const all = { containers: true, images: true, volumes: true, build_cache: true };

test('the preview asks for exactly the ticked categories', () => {
  assert.equal(previewQuery(all, false), 'containers=1&images=1&volumes=1&build_cache=1');
  assert.equal(previewQuery(all, true), 'containers=1&images=1&all=1&volumes=1&build_cache=1');
  assert.equal(previewQuery({ containers: false, images: false, volumes: true, build_cache: false }, true), 'volumes=1', '"all" only means something for images');
  assert.equal(previewQuery({}, true), '');
});

test('the run parameters carry the token and are strings the server accepts', () => {
  assert.deepEqual(runParams(all, true, 'tok'), {
    containers: 'true', images: 'true', all_images: 'true', volumes: 'true', build_cache: 'true', token: 'tok',
  });
  assert.deepEqual(runParams({ containers: true }, true, ''), {
    containers: 'true', images: 'false', all_images: 'false', volumes: 'false', build_cache: 'false',
  });
});

test('a preview is shown category by category, candidates apart from what is kept', () => {
  const preview = {
    volumes: { count: 1, items: [{ id: 'v1', protected: false }, { id: 'v2', protected: true, protected_reasons: ['in_use', 'younger_than_24h'] }] },
    containers: { count: 0, items: [] },
    total_count: 1,
  };
  const cats = previewCategories(preview);
  assert.deepEqual(cats.map((c) => c.key), ['containers', 'volumes'], 'display order, absent categories left out');
  assert.equal(cats[1].title, 'Unused volumes');
  assert.deepEqual(candidatesOf(cats[1]).map((i) => i.id), ['v1']);
  assert.deepEqual(protectedOf(cats[1]).map((i) => i.id), ['v2']);
  assert.equal(reasonsText(protectedOf(cats[1])[0]), 'in use, less than 24 hours old');
  assert.deepEqual(previewCategories(null), []);
  assert.deepEqual(candidatesOf({ data: {} }), []);
});

test('reasons read as words, and unknown ones are not hidden', () => {
  assert.equal(reasonLabel('keep_label'), 'labelled lighthouse.keep=true');
  assert.equal(reasonLabel('stack_volume'), 'belongs to a stack LightHouse manages');
  assert.equal(reasonLabel('something_new'), 'something_new');
  assert.equal(reasonsText({}), '');
});

test('ages and sizes', () => {
  assert.equal(ageLabel(0), '');
  assert.equal(ageLabel(NaN), '');
  assert.equal(ageLabel(30), '1 min');
  assert.equal(ageLabel(5 * 60), '5 min');
  assert.equal(ageLabel(5 * 3600), '5 h');
  assert.equal(ageLabel(72 * 3600), '3 days');
  assert.equal(ageLabel(90 * 86400), '3 months');
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(-5), '0 B');
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatBytes(5 * 1024 ** 3), '5 GB');
  assert.equal(formatBytes(1024 ** 6), '1048576 TB', 'beyond terabytes stays readable');
});

test('volumes need an explicit acknowledgement, nothing else does', () => {
  assert.equal(needsAcknowledgement(null), false);
  assert.equal(needsAcknowledgement({ containers: { count: 5 } }), false);
  assert.equal(needsAcknowledgement({ volumes: { count: 0 } }), false);
  assert.equal(needsAcknowledgement({ volumes: { count: 2 } }), true);
});

test('the confirm button says what it will delete', () => {
  assert.equal(confirmLabel(null), 'Nothing to delete');
  assert.equal(confirmLabel({ total_count: 0, total_bytes: 0 }), 'Nothing to delete');
  assert.equal(confirmLabel({ total_count: 1, total_bytes: 2048 }), 'Delete 1 item (2 KB)');
  assert.equal(confirmLabel({ total_count: 8, total_bytes: 5 * 1024 ** 2 }), 'Delete 8 items (5 MB)');
});

test('the outcome of a run is explained, and a stale preview is recognised', () => {
  assert.deepEqual(runOutcome({ ok: true, data: { result: { message: 'Deleted 2 volumes; reclaimed 20 MiB' } } }), {
    ok: true, message: 'Deleted 2 volumes; reclaimed 20 MiB', stale: false,
  });
  assert.equal(runOutcome({ ok: true, data: { run: { message: 'fallback text' } } }).message, 'fallback text');
  assert.equal(runOutcome({ ok: true, data: null }).message, 'Done');

  const changed = runOutcome({
    ok: false, status: 409, error: 'Request failed (HTTP 409)',
    data: { run: { message: 'x' }, findings: [{ severity: 'info', code: 'a', message: 'note' }, { severity: 'block', code: 'prune_candidates_changed', message: 'Preview again.' }] },
  });
  assert.deepEqual(changed, { ok: false, message: 'Preview again.', stale: true });
  for (const code of ['prune_token_expired', 'prune_token_invalid', 'prune_token_scope']) {
    assert.equal(runOutcome({ ok: false, data: { findings: [{ severity: 'block', code, message: 'm' }] } }).stale, true, code);
  }
  assert.deepEqual(runOutcome({ ok: false, status: 403, error: 'Permission denied', data: { run: { message: 'not permitted' } } }), {
    ok: false, message: 'not permitted', stale: false,
  });
  assert.deepEqual(runOutcome({ ok: false, status: 0, error: 'The server is unreachable.', data: null }), {
    ok: false, message: 'The server is unreachable.', stale: false,
  });
});
