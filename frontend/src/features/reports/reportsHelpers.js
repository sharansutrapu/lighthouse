export function formatReportWindowLabel(win) {
  switch (win) {
    case '24h': return 'Last 24 Hours'
    case '30d': return 'Last 30 Days'
    default: return 'Last 7 Days'
  }
}

export function splitMembersCSV(csv = '') {
  return csv.split(',').map(s => s.trim()).filter(Boolean)
}
