import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import MountsSection from '../../../src/features/container-editor/sections/MountsSection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, mountSection, setValue } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function setup(options) {
  const mounted = mountSection(MountsSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const row = (n) => $(`[role="group"][aria-label="Mount ${n}"]`);
const field = (n, label) => byLabel(label, row(n));
const rowErrors = (n) => [...row(n).querySelectorAll('.ce-error')].map((e) => e.textContent);
const labels = (n) => $$('label', row(n)).map((l) => l.textContent.replace(/\s+/g, ' ').trim());

test('MountsSection renders each mount type with the fields that apply to it', () => {
  setup();
  assert.equal($$('[role="group"]').length, 4);

  assert.equal(field(1, 'Type').value, 'volume');
  assert.equal(field(1, 'Volume name').value, 'web-data');
  assert.equal(field(1, 'Container path').value, '/data');
  assert.ok(labels(1).includes('Do not copy image data into a new volume'));
  assert.equal(byLabel('Propagation', row(1)), null);

  assert.equal(field(2, 'Type').value, 'bind');
  assert.equal(field(2, 'Host path').value, '/srv/app');
  assert.equal(field(2, 'Propagation').value, 'rslave');
  assert.equal($$('.ce-check input', row(2))[0].checked, true, 'read-only');
  assert.equal(labels(2).includes('Do not copy image data into a new volume'), false);

  assert.equal(field(3, 'Type').value, 'tmpfs');
  assert.equal(byLabel('Volume name', row(3)), null);
  assert.equal(byLabel('Host path', row(3)), null);
  assert.equal(field(3, 'Options').value, 'size=67108864');
  assert.equal(byLabel('SELinux label', row(3)), null);
});

test('MountsSection explains anonymous volumes', () => {
  setup();
  assert.match(row(4).textContent, /Empty means an anonymous volume: its data is not carried over/);
  assert.doesNotMatch(row(1).textContent, /anonymous volume/);
});

test('MountsSection switching the type swaps the visible fields', async () => {
  const { form } = setup();
  setValue(field(1, 'Type'), 'bind');
  await flush();
  assert.equal(form.mounts[0].type, 'bind');
  assert.ok(byLabel('Host path', row(1)));
  assert.ok(byLabel('Propagation', row(1)));
  setValue(field(1, 'Type'), 'tmpfs');
  await flush();
  assert.equal(byLabel('Host path', row(1)), null);
  assert.ok(byLabel('Options', row(1)));
});

test('MountsSection adds and removes mounts', async () => {
  const { form } = setup({ spec: { mounts: [] } });
  assert.match($('.ce-empty').textContent, /No mounts\./);
  button('+ Add mount').click();
  await flush();
  assert.equal(form.mounts.length, 1);
  assert.equal(field(1, 'Type').value, 'volume');
  setValue(field(1, 'Container path'), '/data');
  await flush();
  assert.deepEqual(rowErrors(1), []);
  button('Remove mount 1').click();
  await flush();
  assert.equal(form.mounts.length, 0);
});

test('MountsSection validates container paths, host paths, volume names and tmpfs options', async () => {
  setup();
  setValue(field(1, 'Container path'), 'data');
  await flush();
  assert.deepEqual(rowErrors(1), ['Use an absolute path inside the container, without ":".']);
  setValue(field(1, 'Container path'), '/');
  await flush();
  assert.deepEqual(rowErrors(1), ['Use an absolute path inside the container, without ":".']);
  setValue(field(1, 'Container path'), '/etc/app');
  await flush();
  assert.deepEqual(rowErrors(2), ['/etc/app is mounted twice.'], 'the later mount of the same path is flagged');
  setValue(field(1, 'Container path'), '/data');
  await flush();

  setValue(field(1, 'Volume name'), '-bad');
  await flush();
  assert.deepEqual(rowErrors(1), ['Use a volume name, or leave it empty for an anonymous volume.']);
  setValue(field(1, 'Volume name'), '');
  await flush();
  assert.deepEqual(rowErrors(1), []);

  setValue(field(2, 'Host path'), 'relative');
  await flush();
  assert.deepEqual(rowErrors(2), ['Use an absolute path on the Docker host, without ":".']);
  setValue(field(2, 'Host path'), '/srv/app');
  await flush();

  setValue(field(3, 'Options'), 'size=1m;rm -rf');
  await flush();
  assert.match(rowErrors(3)[0], /Options may contain letters, digits/);
  setValue(field(3, 'Options'), 'size=64m,mode=1777');
  await flush();
  assert.deepEqual(rowErrors(3), []);
});

test('MountsSection writes read-only, propagation and SELinux choices to the form', async () => {
  const { form } = setup();
  setValue(field(2, 'Propagation'), 'rprivate');
  setValue(field(2, 'SELinux label'), 'Z');
  setValue($$('.ce-check input', row(2))[0], false);
  await flush();
  assert.equal(form.mounts[1].propagation, 'rprivate');
  assert.equal(form.mounts[1].selinux, 'Z');
  assert.equal(form.mounts[1].read_only, false);
});

test('MountsSection stops a non-administrator adding a mount of the Docker socket or the host root', async () => {
  setup({ canDanger: false });
  setValue(field(2, 'Host path'), '/var/run/docker.sock');
  await flush();
  assert.deepEqual(rowErrors(2), ['Only an administrator may mount this path: it exposes the Docker socket, which gives full control of the host.']);
  assert.equal(field(2, 'Host path').getAttribute('aria-invalid'), 'true');

  setValue(field(2, 'Host path'), '/srv/../');
  await flush();
  assert.match(rowErrors(2)[0], /it exposes the whole host filesystem/);

  setValue(field(2, 'Host path'), '/srv/app');
  await flush();
  assert.deepEqual(rowErrors(2), []);
});

test('MountsSection lets an administrator add such a mount, and keeps one the container already had', async () => {
  setup({ canDanger: true });
  setValue(field(2, 'Host path'), '/var/run/docker.sock');
  await flush();
  assert.deepEqual(rowErrors(2), []);
  wrapper.unmount();

  const spec = { mounts: [{ type: 'bind', source: '/var/run/docker.sock', target: '/var/run/docker.sock' }] };
  setup({ canDanger: false, spec });
  assert.deepEqual(rowErrors(1), [], 'an existing socket mount is left alone');
  setValue(field(1, 'Container path'), '/sock');
  await flush();
  assert.match(rowErrors(1)[0], /Only an administrator may mount this path/, 'a changed target counts as a new mount');
});
