import test from 'node:test'
import assert from 'node:assert/strict'
import { formatReportWindowLabel, splitMembersCSV, normalizeMembers, validateTenant, validateReportSubscription } from '../src/features/reports/reportsHelpers.js'

test('formatReportWindowLabel formats supported windows', () => {
  assert.equal(formatReportWindowLabel('24h'), 'Last 24 Hours')
  assert.equal(formatReportWindowLabel('7d'), 'Last 7 Days')
  assert.equal(formatReportWindowLabel('30d'), 'Last 30 Days')
})

test('splitMembersCSV trims and filters blanks', () => {
  assert.deepEqual(splitMembersCSV('alice, bob , , carol'), ['alice', 'bob', 'carol'])
  assert.deepEqual(splitMembersCSV(null), [])
})

test('normalizeMembers drops blanks and case-insensitive duplicates', () => {
  assert.equal(normalizeMembers(' alice,Bob, ,ALICE ,carol'), 'alice, Bob, carol')
  assert.equal(normalizeMembers(' , '), '')
})

test('validateTenant mirrors the backend slug rule', () => {
  assert.equal(validateTenant({ slug: 'acme-co', name: 'Acme' }), '')
  assert.notEqual(validateTenant({ slug: 'Acme', name: 'Acme' }), '')
  assert.notEqual(validateTenant({ slug: 'ab', name: 'Acme' }), '')
  assert.notEqual(validateTenant({ slug: '-acme-', name: 'Acme' }), '')
  assert.notEqual(validateTenant({ slug: 'acme', name: '  ' }), '')
})

test('validateReportSubscription checks the recipient per channel', () => {
  assert.equal(validateReportSubscription({ name: 'Weekly', channel: 'email', recipient: 'ops@example.com' }), '')
  assert.notEqual(validateReportSubscription({ name: 'Weekly', channel: 'email', recipient: 'ops' }), '')
  assert.equal(validateReportSubscription({ name: 'Weekly', channel: 'slack', recipient: 'https://hooks.example.com/x' }), '')
  assert.notEqual(validateReportSubscription({ name: 'Weekly', channel: 'slack', recipient: 'http://hooks.example.com/x' }), '')
  assert.notEqual(validateReportSubscription({ name: ' ', channel: 'email', recipient: 'ops@example.com' }), '')
})
