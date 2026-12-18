import test from 'node:test'
import assert from 'node:assert/strict'
import { groupNodesByKind, edgesForNode, blastSeverityColor } from '../src/features/topology/topologyHelpers.js'

test('groupNodesByKind groups container, network, volume, proxy', () => {
  const g = groupNodesByKind([
    { id: 'ctr:1', kind: 'container' },
    { id: 'net:1', kind: 'network' },
  ])
  assert.equal(g.container.length, 1)
  assert.equal(g.network.length, 1)
  assert.equal(g.volume.length, 0)
})

test('edgesForNode finds matching edges', () => {
  const edges = [{ source: 'ctr:1', target: 'net:1' }, { source: 'ctr:2', target: 'net:2' }]
  assert.equal(edgesForNode(edges, 'ctr:1').length, 1)
})

test('blastSeverityColor maps severity levels', () => {
  assert.equal(blastSeverityColor('high'), 'danger')
  assert.equal(blastSeverityColor('medium'), 'warn')
  assert.equal(blastSeverityColor('low'), 'ok')
})
