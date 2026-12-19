import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import AppIcon from '../../../src/components/AppIcon.vue';
import ContainerMetricsCards from '../../../src/components/ContainerMetricsCards.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { signIn, resetSession } from './_helpers.js';

test('AppIcon renders a registered icon with size and stroke width', () => {
  const wrapper = mount(AppIcon, { props: { name: 'dashboard', size: 20, strokeWidth: 1.5 } });
  const svg = wrapper.get('svg');
  assert.equal(svg.attributes('width'), '20');
  assert.equal(svg.attributes('height'), '20');
  assert.equal(svg.attributes('stroke-width'), '1.5');
  assert.equal(svg.attributes('aria-hidden'), 'true');
  assert.ok(svg.element.children.length > 0);
  wrapper.unmount();
});

test('AppIcon renders nothing for an unknown icon and prefers inline elements', () => {
  const unknown = mount(AppIcon, { props: { name: 'definitely-not-an-icon' } });
  assert.equal(unknown.find('svg').exists(), false);
  unknown.unmount();
  const empty = mount(AppIcon);
  assert.equal(empty.find('svg').exists(), false);
  empty.unmount();
  const inline = mount(AppIcon, { props: { name: 'dashboard', elements: [{ tag: 'circle', attrs: { r: '3' } }] } });
  assert.equal(inline.findAll('circle').length, 1);
  assert.equal(inline.get('svg').element.children.length, 1, 'inline elements replace the registered glyph');
  inline.unmount();
});

test('ContainerMetricsCards shows the container timeline and requests it with an encoded subject', async () => {
  resetSession();
  signIn();
  const api = mockApi({
    'GET /api/timeline': { body: [{ id: 1, title: 'Started', time: '2024-01-01T00:00:00Z' }, { id: 2, title: 'Stopped' }] },
  });
  const wrapper = mount(ContainerMetricsCards, { props: { container: { name: '/my app' } } });
  await flush();
  assert.deepEqual(api.callsTo('GET', '/api/timeline')[0].query, { subject: 'my app', limit: '10' });
  const items = wrapper.findAll('li');
  assert.equal(items.length, 2);
  assert.match(items[0].text(), /Started/);
  assert.equal(items[1].get('small').text(), '', 'missing time renders blank');
  assert.equal(api.callsTo('GET', '/api/timeline')[0].headers.authorization.startsWith('Bearer '), true);
  wrapper.unmount();
  api.restore();
  resetSession();
});

test('ContainerMetricsCards accepts {events} payloads and shows the empty state for no data, errors and no name', async () => {
  resetSession();
  signIn();
  let api = mockApi({ 'GET /api/timeline': { body: { events: [{ id: 'a', title: 'Wrapped' }] } } });
  let wrapper = mount(ContainerMetricsCards, { props: { container: { name: 'web' } } });
  await flush();
  assert.match(wrapper.text(), /Wrapped/);
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'GET /api/timeline': { status: 500, body: { error: 'x' } } });
  wrapper = mount(ContainerMetricsCards, { props: { container: { name: 'web' } } });
  await flush();
  assert.match(wrapper.text(), /No recent events recorded for web/);
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'GET /api/timeline': { networkError: true } });
  wrapper = mount(ContainerMetricsCards, { props: { container: { name: 'web' } } });
  await flush();
  assert.match(wrapper.text(), /No recent events/, 'network failure is swallowed');
  wrapper.unmount();
  api.restore();

  api = mockApi({});
  wrapper = mount(ContainerMetricsCards, { props: { container: null } });
  await flush();
  assert.equal(api.calls.length, 0, 'no request without a container name');
  wrapper.unmount();
  api.restore();
  resetSession();
});
