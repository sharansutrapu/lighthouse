import test from 'node:test'
import assert from 'node:assert/strict'
import { summarizeDoctorChecks, doctorStatusTone, computeWizardProgress, setupStepRoute, sortDoctorChecks } from '../src/features/onboarding/onboardingHelpers.js'

test('summarizeDoctorChecks counts statuses accurately', () => {
  const sum = summarizeDoctorChecks([
    { status: 'pass' },
    { status: 'warn' },
    { status: 'fail' },
    { status: 'info' },
  ])
  assert.deepEqual(sum, { pass: 1, warn: 1, fail: 1, info: 1, total: 4 })
})

test('doctorStatusTone maps status to UI tone', () => {
  assert.equal(doctorStatusTone('pass'), 'ok')
  assert.equal(doctorStatusTone('warn'), 'warn')
  assert.equal(doctorStatusTone('fail'), 'danger')
  assert.equal(doctorStatusTone('info'), 'info')
})

test('computeWizardProgress calculates percentage', () => {
  assert.deepEqual(computeWizardProgress([{ done: true }, { done: false }, { done: true }]), {
    completed: 2,
    total: 3,
    percent: 67,
  })
  assert.deepEqual(computeWizardProgress([]), { completed: 0, total: 0, percent: 0 })
})

test('setupStepRoute maps the backend /settings route to real pages', () => {
  assert.equal(setupStepRoute({ id: 'admin_account', route: '/settings' }), '/account')
  assert.equal(setupStepRoute({ id: 'backup_configured', route: '/settings' }), '/admin')
  assert.equal(setupStepRoute({ id: 'first_workload', route: '/catalog' }), '/catalog')
  assert.equal(setupStepRoute({ id: 'x' }), '')
})

test('sortDoctorChecks puts failures first and keeps order within a severity', () => {
  const sorted = sortDoctorChecks([
    { id: 'a', status: 'pass' }, { id: 'b', status: 'fail' }, { id: 'c', status: 'warn' }, { id: 'd', status: 'fail' },
  ])
  assert.deepEqual(sorted.map((c) => c.id), ['b', 'd', 'c', 'a'])
})
