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
    if (!Array.isArray(parsed)) return []
    return parsed.filter(p => p && typeof p.name === 'string' && p.name)
  } catch {
    return []
  }
}

// validateStackName mirrors the backend rule: lowercase letters, digits, "-" and
// "_", starting with a letter or digit, at most 64 characters.
export function validateStackName(name) {
  const n = (name || '').trim()
  if (!n) return 'Enter a stack name.'
  if (n.length > 64) return 'Use at most 64 characters.'
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(n)) return 'Use lowercase letters, digits, "-" and "_", starting with a letter or digit.'
  return ''
}

// missingRequiredParams lists the labels of required parameters that have no
// value and no default to fall back on.
export function missingRequiredParams(params = [], values = {}) {
  return params
    .filter(p => p.required && !String(values[p.name] ?? '').trim() && !p.default)
    .map(p => p.label || p.name)
}
