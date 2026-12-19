export function summarizeDoctorChecks(checks = []) {
  const counts = { pass: 0, warn: 0, fail: 0, info: 0, total: 0 }
  for (const c of checks) {
    counts.total++
    if (c.status in counts) counts[c.status]++
  }
  return counts
}

export function doctorStatusTone(status) {
  switch (status) {
    case 'pass': return 'ok'
    case 'warn': return 'warn'
    case 'fail': return 'danger'
    default: return 'info'
  }
}

export function computeWizardProgress(steps = []) {
  if (!steps.length) return { completed: 0, total: 0, percent: 0 }
  const completed = steps.filter(s => s.done).length
  return {
    completed,
    total: steps.length,
    percent: Math.round((completed / steps.length) * 100),
  }
}

// setupStepRoute maps the route a setup step reports to a page that exists in
// the app: the backend points password and settings steps at "/settings",
// which is served by the account page and the admin control center.
export function setupStepRoute(step) {
  if (!step?.route) return ''
  if (step.route !== '/settings') return step.route
  return step.id === 'admin_account' ? '/account' : '/admin'
}

// sortDoctorChecks lists failures first, then warnings, info and passes, so the
// problems are at the top; checks of equal severity keep their order.
export function sortDoctorChecks(checks = []) {
  const rank = { fail: 0, warn: 1, info: 2, pass: 3 }
  return checks
    .map((c, i) => [c, i])
    .sort((a, b) => (rank[a[0].status] ?? 2) - (rank[b[0].status] ?? 2) || a[1] - b[1])
    .map(([c]) => c)
}
