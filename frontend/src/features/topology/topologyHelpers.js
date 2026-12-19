export function groupNodesByKind(nodes = []) {
  const groups = { container: [], network: [], volume: [], proxy: [] }
  for (const n of nodes) {
    if (!groups[n.kind]) groups[n.kind] = []
    groups[n.kind].push(n)
  }
  return groups
}

// nodeLabels maps a node id to its display label, so connections can be shown by
// name instead of by "ctr:<container id>".
export function nodeLabels(nodes = []) {
  const labels = {}
  for (const n of nodes) labels[n.id] = n.label || n.id
  return labels
}

const KIND_TITLES = { container: 'Containers', network: 'Networks', volume: 'Volumes', proxy: 'Proxies' }

export function kindTitle(kind) {
  return KIND_TITLES[kind] || `${kind}s`
}

export function edgesForNode(edges = [], nodeId) {
  return edges.filter(e => e.source === nodeId || e.target === nodeId)
}

export function blastSeverityColor(severity) {
  switch (severity) {
    case 'high': return 'danger'
    case 'medium': return 'warn'
    default: return 'ok'
  }
}

// validateProbe mirrors the backend rules for the network probe: a hostname or
// IP, and for TCP a port from 1 to 65535.
export function validateProbe({ host = '', mode = 'dns', port } = {}) {
  const h = String(host).trim()
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$/.test(h)) return 'Enter a valid host name or IP address.'
  if (mode === 'tcp' && !(Number.isInteger(port) && port >= 1 && port <= 65535)) return 'Enter a port from 1 to 65535.'
  return ''
}

// validateVolumeName mirrors the backend rule for the volume explorer.
export function validateVolumeName(name = '') {
  return /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(String(name).trim()) ? '' : 'Enter a valid volume name.'
}
