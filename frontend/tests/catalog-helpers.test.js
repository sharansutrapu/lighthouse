import test from 'node:test'
import assert from 'node:assert/strict'
import { filterCatalogTemplates, extractCatalogCategories, parseParamsJSON, validateStackName, missingRequiredParams } from '../src/features/catalog/catalogHelpers.js'

test('filterCatalogTemplates filters by category and search query', () => {
  const list = [
    { slug: 'nginx', name: 'Nginx', category: 'Web', description: 'Proxy' },
    { slug: 'redis', name: 'Redis', category: 'Database', description: 'Cache' },
  ]
  assert.equal(filterCatalogTemplates(list, { category: 'Web' }).length, 1)
  assert.equal(filterCatalogTemplates(list, { query: 'cache' })[0].slug, 'redis')
})

test('extractCatalogCategories deduplicates and sorts', () => {
  assert.deepEqual(extractCatalogCategories([{ category: 'Web' }, { category: 'Database' }, { category: 'Web' }]), ['Database', 'Web'])
})

test('parseParamsJSON handles invalid or empty input safely', () => {
  assert.deepEqual(parseParamsJSON(''), [])
  assert.deepEqual(parseParamsJSON('{bad'), [])
  assert.equal(parseParamsJSON('[{"name":"port"}]').length, 1)
  assert.deepEqual(parseParamsJSON('[null,{"label":"x"},{"name":"ok"}]'), [{ name: 'ok' }])
})

test('validateStackName mirrors the backend naming rule', () => {
  assert.equal(validateStackName('my_stack-1'), '')
  assert.notEqual(validateStackName(''), '')
  assert.notEqual(validateStackName('My Stack'), '')
  assert.notEqual(validateStackName('-lead'), '')
  assert.notEqual(validateStackName('a'.repeat(65)), '')
})

test('missingRequiredParams ignores params with a value or default', () => {
  const params = [
    { name: 'a', label: 'A', required: true },
    { name: 'b', required: true, default: '1' },
    { name: 'c', required: true },
    { name: 'd' },
  ]
  assert.deepEqual(missingRequiredParams(params, { a: ' ', c: 'x' }), ['A'])
})
