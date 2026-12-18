import test from 'node:test';
import assert from 'node:assert/strict';
import { t, setLocale } from '../src/i18n/index.js';
import { containerKey, extractHealthStatus } from '../src/features/ux/containerTableHelpers.js';

test('i18n t() resolves keys safely', () => {
  setLocale('en');
  assert.equal(typeof t('common.cancel'), 'string');
  assert.ok(t('common.cancel').length > 0);
});

test('containerTableHelpers extracts health status and stable container keys', () => {
  assert.equal(containerKey({ id: 'abc', node_id: 'spoke-1' }), 'spoke-1:abc');
  assert.deepEqual(extractHealthStatus({ status: 'Up 2 hours (healthy)' }), { label: 'Healthy', tone: 'success' });
  assert.deepEqual(extractHealthStatus({ health: 'unhealthy' }), { label: 'Unhealthy', tone: 'error' });
  assert.deepEqual(extractHealthStatus({ status: 'Up 5s (health: starting)' }), { label: 'Starting', tone: 'warning' });
});
