import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { getLocale, registerLocale, setLocale, t } from '../src/i18n/index.js';

afterEach(() => setLocale('en'));

test('t() returns the English text and fills {placeholders}', () => {
  assert.equal(t('common.cancel'), 'Cancel');
  assert.equal(t('containers.selectedCount', { count: 3 }), '3 selected');
  assert.equal(t('confirm.typeToConfirm', { value: 'web' }), 'Type "web" to confirm');
});

test('an unknown placeholder is left in place and extra params are ignored', () => {
  assert.equal(t('containers.selectedCount', { other: 1 }), '{count} selected');
  assert.equal(t('common.cancel', { count: 1 }), 'Cancel');
  assert.equal(t('containers.selectedCount', { count: 0 }), '0 selected', 'falsy values still substitute');
});

test('null or non-object params return the raw text', () => {
  assert.equal(t('containers.selectedCount', null), '{count} selected');
  assert.equal(t('containers.selectedCount', 'x'), '{count} selected');
});

test('missing keys fall back to the key itself, also for paths through strings or empty keys', () => {
  assert.equal(t('no.such.key'), 'no.such.key');
  assert.equal(t('common.cancel.deeper'), 'common.cancel.deeper', 'a string is not a namespace');
  assert.equal(t('common'), 'common', 'a namespace is not a message');
  assert.equal(t(''), '');
  assert.equal(t(undefined), 'undefined');
});

test('registerLocale ignores invalid input and setLocale only accepts known locales', () => {
  registerLocale('', { a: 'x' });
  registerLocale('fr', null);
  registerLocale('fr', 'not an object');
  setLocale('fr');
  assert.equal(getLocale(), 'en', 'nothing was registered');
  setLocale('');
  setLocale(undefined);
  assert.equal(getLocale(), 'en');
});

test('a registered locale is used and missing keys fall back to English', () => {
  registerLocale('xx', { common: { cancel: 'Annuler' }, extra: { hello: 'Salut {name}' } });
  setLocale('xx');
  assert.equal(getLocale(), 'xx');
  assert.equal(t('common.cancel'), 'Annuler');
  assert.equal(t('extra.hello', { name: 'Ada' }), 'Salut Ada');
  assert.equal(t('common.save'), 'Save', 'falls back to the English catalogue');
  assert.equal(t('nothing.here'), 'nothing.here');
});
