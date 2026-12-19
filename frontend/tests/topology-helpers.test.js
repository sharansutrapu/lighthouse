import test from 'node:test'
import assert from 'node:assert/strict'
import { groupNodesByKind, edgesForNode, blastSeverityColor, nodeLabels, kindTitle, validateProbe, validateVolumeName } from '../src/features/topology/topologyHelpers.js'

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

test('nodeLabels and kindTitle give readable names', () => {
  assert.deepEqual(nodeLabels([{ id: 'ctr:1', label: 'web' }, { id: 'net:1' }]), { 'ctr:1': 'web', 'net:1': 'net:1' })
  assert.equal(kindTitle('proxy'), 'Proxies')
  assert.equal(kindTitle('widget'), 'widgets')
})

test('validateProbe and validateVolumeName mirror the backend rules', () => {
  assert.equal(validateProbe({ host: '1.1.1.1', mode: 'dns' }), '')
  assert.notEqual(validateProbe({ host: 'bad host', mode: 'dns' }), '')
  assert.notEqual(validateProbe({ host: 'a.com', mode: 'tcp', port: 0 }), '')
  assert.notEqual(validateProbe({ host: 'a.com', mode: 'tcp', port: undefined }), '')
  assert.equal(validateProbe({ host: 'a.com', mode: 'tcp', port: 443 }), '')
  assert.equal(validateVolumeName('data_1'), '')
  assert.notEqual(validateVolumeName('../etc'), '')
})
