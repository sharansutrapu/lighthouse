import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ImportRunModal from '../../../src/features/container-editor/ImportRunModal.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, setValue, text, signIn, signOut, byLabel } from './_helpers.js';

const CMD = 'docker run -d --name web -p 8080:80 -e LOG_LEVEL=info nginx:1.27';
const parsedBody = (over = {}) => ({
  spec: { image: 'nginx:1.27', name: 'web', env: [{ key: 'LOG_LEVEL', value: 'info' }], ports: [{ container_port: 80, host_port: 8080 }], mounts: [] },
  warnings: ['--restart is ignored'],
  ...over,
});

let api;
let wrapper;

function setup(route = { body: parsedBody() }, props = { currentName: 'api' }) {
  signIn();
  api = mockApi({ 'POST /api/containers/parse-run': route });
  wrapper = mount(ImportRunModal, { attachTo: document.body, props });
}

const textarea = () => byLabel('docker run command');
const read = () => button('Read the command') || button('Reading…');
const use = () => button('Use these settings');

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('ImportRunModal starts empty with both action buttons disabled', async () => {
  setup();
  await flush();
  assert.equal($('h2').textContent, 'Import from docker run');
  assert.equal(textarea().value, '');
  assert.equal(read().disabled, true);
  assert.equal(use().disabled, true);
  assert.match(text(), /only\s+read, never executed/);
  assert.equal($('.ce-banner-ok'), null);
  assert.equal(document.activeElement, textarea(), 'the textarea has focus');
});

test('ImportRunModal keeps "Read the command" disabled for whitespace only', async () => {
  setup();
  await flush();
  setValue(textarea(), '   \n ');
  await flush();
  assert.equal(read().disabled, true);
  setValue(textarea(), CMD);
  await flush();
  assert.equal(read().disabled, false);
});

test('ImportRunModal posts the command and summarises what was understood', async () => {
  setup();
  await flush();
  setValue(textarea(), CMD);
  await flush();
  read().click();
  await flush();

  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].method, 'POST');
  assert.equal(api.calls[0].path, '/api/containers/parse-run');
  assert.deepEqual(api.calls[0].json, { command: CMD });

  const ok = $('.ce-banner-ok');
  assert.match(ok.textContent, /Image nginx:1\.27, 1 variable, 1 published port, 0 mounts\./);
  assert.match(ok.textContent, /The name web is ignored; use Rename or Duplicate/);
  assert.match($('ul[aria-label="Notes about the command"]').textContent, /--restart is ignored/);
  assert.equal(use().disabled, false);
});

test('ImportRunModal does not mention the name when it matches the container, and tolerates no warnings', async () => {
  setup({ body: parsedBody({ warnings: undefined }) }, { currentName: 'web' });
  await flush();
  setValue(textarea(), CMD);
  await flush();
  read().click();
  await flush();
  assert.doesNotMatch($('.ce-banner-ok').textContent, /is ignored/);
  assert.equal($('ul[aria-label="Notes about the command"]'), null);
});

test('ImportRunModal emits import with the parsed spec when the user accepts', async () => {
  setup();
  await flush();
  setValue(textarea(), CMD);
  await flush();
  read().click();
  await flush();
  use().click();
  assert.equal(wrapper.emitted('import').length, 1);
  assert.equal(wrapper.emitted('import')[0][0].image, 'nginx:1.27');
});

test('ImportRunModal editing the command discards what was understood', async () => {
  setup();
  await flush();
  setValue(textarea(), CMD);
  await flush();
  read().click();
  await flush();
  assert.ok($('.ce-banner-ok'));
  setValue(textarea(), `${CMD} -e X=1`);
  await flush();
  assert.equal($('.ce-banner-ok'), null);
  assert.equal(use().disabled, true);
  use().click();
  assert.equal(wrapper.emitted('import'), undefined);
});

test('ImportRunModal shows parse errors from the server and clears them when typing', async () => {
  const cases = [
    [{ status: 400, body: { error: 'unsupported flag --bogus' } }, 'unsupported flag --bogus'],
    [{ status: 403, body: { error: 'Not allowed to parse commands' } }, 'Not allowed to parse commands'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
    [{ status: 200, body: {} }, 'The command could not be read.'],
  ];
  for (const [route, message] of cases) {
    setup(route);
    await flush();
    setValue(textarea(), CMD);
    await flush();
    read().click();
    await flush();
    const error = $('.ce-error');
    assert.equal(error.textContent, message);
    assert.equal(error.getAttribute('role'), 'alert');
    assert.equal(textarea().getAttribute('aria-invalid'), 'true');
    assert.equal(use().disabled, true);
    assert.equal(read().disabled, false, 'the user can retry');
    setValue(textarea(), `${CMD} `);
    await flush();
    assert.equal($('.ce-error'), null);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('ImportRunModal blocks a second read and dismissal while parsing', async () => {
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  setup(async () => {
    await gate;
    return { body: parsedBody() };
  });
  await flush();
  setValue(textarea(), CMD);
  await flush();
  read().click();
  await flush(2);
  assert.equal(read().textContent.trim(), 'Reading…');
  assert.equal(read().disabled, true);
  read().click();
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  $('.ce-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  release();
  await flush(15);
  assert.equal(api.calls.length, 1);
  assert.equal(read().textContent.trim(), 'Read the command');
});

test('ImportRunModal Cancel and Escape close without sending anything', async () => {
  setup();
  await flush();
  button('Cancel').click();
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);
  assert.equal(api.calls.length, 0);
  assert.equal($$('[role="dialog"]').length, 1);
});
