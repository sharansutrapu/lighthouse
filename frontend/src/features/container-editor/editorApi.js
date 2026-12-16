// The editor's calls to the backend. createEditorApi takes the request function
// as a parameter so the exact paths, methods and bodies can be tested without a
// network; editorApi is the real one.
import { api } from '../_shared/api.js';

const enc = encodeURIComponent;
const base = (id) => `/api/containers/${enc(id)}`;

// applyBody maps the editor's option names onto the request fields and sends
// only what was set, so the server's defaults apply to everything else.
export function applyBody(o = {}) {
  const body = {};
  if (o.note) body.note = o.note;
  if (o.keepOld) body.keep_old = true;
  if (o.mode === 'recreate') body.mode = 'recreate';
  if (o.acceptAnonymousLoss) body.accept_anonymous_volume_loss = true;
  if (Number.isInteger(o.healthTimeout) && o.healthTimeout > 0) body.health_timeout = o.healthTimeout;
  if (Number.isInteger(o.stopTimeout) && o.stopTimeout >= 0) body.stop_timeout = o.stopTimeout;
  if (o.force) body.force = true;
  return body;
}

export function createEditorApi(call = api) {
  return {
    getSpec: (id, signal) => call(`${base(id)}/spec`, { signal }),
    planSpec: (id, spec, options = {}, signal) =>
      call(`${base(id)}/spec/plan`, { method: 'POST', body: { spec, ...applyBody(options) }, signal }),
    applySpec: (id, spec, options = {}) =>
      call(`${base(id)}/spec/apply`, { method: 'POST', body: { spec, ...applyBody(options) } }),
    history: (id) => call(`${base(id)}/spec/history`),
    previewRevert: (id, revisionId, options = {}) =>
      call(`${base(id)}/spec/revert`, { method: 'POST', body: { revision_id: Number(revisionId), dry_run: true, ...applyBody(options) } }),
    revert: (id, revisionId, options = {}) =>
      call(`${base(id)}/spec/revert`, { method: 'POST', body: { revision_id: Number(revisionId), ...applyBody(options) } }),
    duplicate: (id, name, { spec, start } = {}) =>
      call(`${base(id)}/duplicate`, { method: 'POST', body: { name, ...(spec ? { spec } : {}), ...(start ? { start: true } : {}) } }),
    rename: (id, name) => call(`${base(id)}/rename`, { method: 'POST', body: { name } }),
    compose: (id) => call(`${base(id)}/compose`),
    parseRun: (command) => call('/api/containers/parse-run', { method: 'POST', body: { command } }),
  };
}

export const editorApi = createEditorApi();
