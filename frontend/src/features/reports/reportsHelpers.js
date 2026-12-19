export function formatReportWindowLabel(win) {
  switch (win) {
    case '24h': return 'Last 24 Hours'
    case '30d': return 'Last 30 Days'
    default: return 'Last 7 Days'
  }
}

export function splitMembersCSV(csv = '') {
  return (csv || '').split(',').map(s => s.trim()).filter(Boolean)
}

// normalizeMembers cleans a comma-separated member list: trims, drops blanks and
// case-insensitive duplicates, and returns it re-joined for the API.
export function normalizeMembers(csv = '') {
  const seen = new Set()
  const out = []
  for (const m of splitMembersCSV(csv)) {
    const key = m.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      out.push(m)
    }
  }
  return out.join(', ')
}

// validateTenant mirrors the backend rule for tenants: a slug of lowercase
// letters, digits and "-" (3-64 characters, no leading or trailing "-").
export function validateTenant({ slug = '', name = '' } = {}) {
  const s = slug.trim()
  if (!/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/.test(s)) {
    return 'Slug must be 3-64 characters: lowercase letters, digits and "-", not starting or ending with "-".'
  }
  const n = name.trim()
  if (!n) return 'Enter a tenant name.'
  if (n.length > 128) return 'Tenant name must be at most 128 characters.'
  return ''
}

export const REPORT_CHANNELS = [
  { value: 'email', label: 'Email', placeholder: 'ops@example.com' },
  { value: 'slack', label: 'Slack webhook', placeholder: 'https://hooks.slack.com/services/…' },
  { value: 'discord', label: 'Discord webhook', placeholder: 'https://discord.com/api/webhooks/…' },
  { value: 'webhook', label: 'Generic webhook', placeholder: 'https://example.com/hook' },
]

export function validateReportSubscription({ name = '', channel = 'email', recipient = '' } = {}) {
  if (!name.trim()) return 'Enter a subscription name.'
  if (name.trim().length > 128) return 'Name must be at most 128 characters.'
  const to = recipient.trim()
  if (!to) return 'Enter a recipient.'
  if (channel === 'email') return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to) ? '' : 'Enter a valid email address.'
  return /^https:\/\//i.test(to) ? '' : 'The webhook must be an https:// URL.'
}
