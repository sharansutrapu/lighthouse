import test from 'node:test'
import assert from 'node:assert/strict'
import { decisionBadgeTone, groupToolsByScope } from '../src/features/agentops/agentopsHelpers.js'

test('decisionBadgeTone maps invocation decisions', () => {
  assert.equal(decisionBadgeTone('allowed'), 'ok')
  assert.equal(decisionBadgeTone('rate_limited'), 'warn')
  assert.equal(decisionBadgeTone('denied'), 'danger')
})

test('groupToolsByScope groups tools by scope', () => {
  const g = groupToolsByScope([
    { name: 'list_containers', scope: 'mcp:read' },
    { name: 'remove_container', scope: 'mcp:admin' },
  ])
  assert.equal(g['mcp:read'].length, 1)
  assert.equal(g['mcp:admin'].length, 1)
  assert.equal(g['mcp:write'].length, 0)
})

test('groupToolsByScope orders tools by name', () => {
  const g = groupToolsByScope([{ name: 'b', scope: 'mcp:read' }, { name: 'a', scope: 'mcp:read' }])
  assert.deepEqual(g['mcp:read'].map((t) => t.name), ['a', 'b'])
})
