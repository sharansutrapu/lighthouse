import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, existsSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { normalizeFeatures, buildRoutes, buildNav, buildSlots } from '../src/features/nav.js'

const __dirname = dirname(fileURLToPath(import.meta.url))

test('every feature index.js uses array slots (never object literals) and buildSlots tolerates non-arrays', () => {
  const featuresRoot = resolve(__dirname, '../src/features')
  for (const entry of readdirSync(featuresRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    const idxPath = resolve(featuresRoot, entry.name, 'index.js')
    if (!existsSync(idxPath)) continue
    const src = readFileSync(idxPath, 'utf8')
    assert.doesNotMatch(src, /slots:\s*\{/, `${entry.name}/index.js must not declare slots as an object`)
  }
  const features = normalizeFeatures([
    ['onboarding', { routes: [{ path: '/doctor' }], nav: [{ to: '/doctor', label: 'Doctor' }], slots: [{ slot: 'dashboard-top', component: {} }] }],
    ['legacy', { routes: [], nav: [], slots: {} }],
  ])
  assert.equal(buildRoutes(features).length, 1)
  assert.equal(buildNav(features).length, 1)
  assert.equal(buildSlots(features).length, 1)
})
