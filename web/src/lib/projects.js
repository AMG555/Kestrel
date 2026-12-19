export function parseScope(raw) {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed)) return { targets: parsed, exclude: [], notes: '' }
    if (parsed && typeof parsed === 'object') {
      return {
        targets: Array.isArray(parsed.targets) ? parsed.targets : [],
        exclude: Array.isArray(parsed.exclude) ? parsed.exclude : [],
        notes: parsed.notes || '',
      }
    }
  } catch {
    return { targets: [String(raw)], exclude: [], notes: '' }
  }
  return null
}

export function splitList(value) {
  return String(value || '').split(',').map(item => item.trim()).filter(Boolean)
}
