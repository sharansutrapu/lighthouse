import test from 'node:test'
import assert from 'node:assert/strict'
import { formatReportWindowLabel, splitMembersCSV } from '../src/features/reports/reportsHelpers.js'

test('formatReportWindowLabel formats supported windows', () => {
  assert.equal(formatReportWindowLabel('24h'), 'Last 24 Hours')
  assert.equal(formatReportWindowLabel('7d'), 'Last 7 Days')
  assert.equal(formatReportWindowLabel('30d'), 'Last 30 Days')
})

test('splitMembersCSV trims and filters blanks', () => {
  assert.deepEqual(splitMembersCSV('alice, bob , , carol'), ['alice', 'bob', 'carol'])
})
