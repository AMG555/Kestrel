// Pure helpers for the RBAC Roles page. The backend /api/rbac/metadata
// endpoint is the source of truth for permission keys and role scopes so the
// console never offers stale keys that role creation would reject.

export function permissionOptions(metadata) {
  const catalog = metadata?.permissions
  const entries = Array.isArray(catalog)
    ? catalog.map(item => [item?.key, item?.description || ''])
    : Object.entries(catalog || {})
  return entries
    .filter(([key]) => typeof key === 'string' && key.trim() !== '')
    .map(([key, description]) => ({ key: key.trim(), description: String(description || '') }))
    .sort((a, b) => a.key.localeCompare(b.key))
}

export function scopeOptions(metadata) {
  const scopes = Array.isArray(metadata?.scopes)
    ? metadata.scopes.map(s => String(s || '').trim()).filter(Boolean)
    : []
  return scopes.length > 0 ? scopes : ['all', 'assigned', 'own']
}

export function buildRolePayload(form) {
  const permissions = Array.from(new Set(
    (Array.isArray(form?.permissions) ? form.permissions : [])
      .map(p => String(p || '').trim())
      .filter(Boolean),
  )).sort()
  return {
    name: String(form?.name || '').trim(),
    description: String(form?.description || '').trim(),
    scope: String(form?.scope || 'assigned').trim() || 'assigned',
    permissions,
  }
}
