import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { normalizeFeatures, buildRoutes, buildNav, buildSlots } from '../src/features/nav.js'

const __dirname = dirname(fileURLToPath(import.meta.url))

test('all Wave 3 feature index.js files use array slots compatible with buildSlots', () => {
  const dirs = ['onboarding', 'catalog', 'topology', 'reports', 'agentops']
  for (const d of dirs) {
    const src = readFileSync(resolve(__dirname, `../src/features/${d}/index.js`), 'utf8')
    assert.match(src, /slots:\s*\[/, `${d}/index.js must declare slots as an array`)
  }
  const features = normalizeFeatures([
    ['onboarding', { routes: [{ path: '/doctor' }], nav: [{ to: '/doctor', label: 'Doctor' }], slots: [{ slot: 'dashboard-top', component: {} }] }],
  ])
  assert.equal(buildRoutes(features).length, 1)
  assert.equal(buildNav(features).length, 1)
  assert.equal(buildSlots(features).length, 1)
})
