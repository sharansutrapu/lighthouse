export function decisionBadgeTone(decision) {
  switch (decision) {
    case 'allowed': return 'ok'
    case 'rate_limited': return 'warn'
    default: return 'danger'
  }
}

export function groupToolsByScope(tools = []) {
  const grouped = { 'mcp:read': [], 'mcp:write': [], 'mcp:admin': [] }
  for (const t of tools) {
    if (!grouped[t.scope]) grouped[t.scope] = []
    grouped[t.scope].push(t)
  }
  for (const list of Object.values(grouped)) list.sort((a, b) => (a.name || '').localeCompare(b.name || ''))
  return grouped
}