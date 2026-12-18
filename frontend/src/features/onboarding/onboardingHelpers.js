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
