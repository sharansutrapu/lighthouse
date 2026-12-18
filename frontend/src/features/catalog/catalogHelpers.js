export function filterCatalogTemplates(templates = [], { category = '', query = '' } = {}) {
  const cat = category.trim().toLowerCase()
  const q = query.trim().toLowerCase()
  return templates.filter(t => {
    if (cat && (t.category || '').toLowerCase() !== cat) return false
    if (q && !`${t.name || ''} ${t.description || ''} ${t.slug || ''}`.toLowerCase().includes(q)) return false
    return true
  })
}

export function extractCatalogCategories(templates = []) {
  return Array.from(new Set(templates.map(t => t.category).filter(Boolean))).sort()
}

export function parseParamsJSON(raw) {
  if (!raw) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}
