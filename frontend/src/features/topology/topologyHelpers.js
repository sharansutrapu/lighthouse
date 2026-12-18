export function groupNodesByKind(nodes = []) {
  const groups = { container: [], network: [], volume: [], proxy: [] }
  for (const n of nodes) {
    if (!groups[n.kind]) groups[n.kind] = []
    groups[n.kind].push(n)
  }
  return groups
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
