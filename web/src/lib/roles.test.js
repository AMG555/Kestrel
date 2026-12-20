import assert from 'node:assert/strict'
import test from 'node:test'
import { buildRolePayload, permissionOptions, scopeOptions } from './roles.js'

test('permissionOptions reads the metadata catalog object and sorts keys', () => {
  const opts = permissionOptions({
    permissions: {
      'project:read': 'View projects',
      'asset:read': 'View assets',
    },
  })
  assert.deepEqual(opts, [
    { key: 'asset:read', description: 'View assets' },
    { key: 'project:read', description: 'View projects' },
  ])
})

test('permissionOptions ignores malformed entries', () => {
  assert.deepEqual(permissionOptions(null), [])
  assert.deepEqual(permissionOptions({ permissions: { '': 'blank', 'chat:read': 'View conversations' } }), [
    { key: 'chat:read', description: 'View conversations' },
  ])
  assert.deepEqual(permissionOptions({ permissions: [{ key: 'asset:read', description: 'View' }, {}] }), [
    { key: 'asset:read', description: 'View' },
  ])
})

test('scopeOptions uses metadata scopes or falls back to the documented scopes', () => {
  assert.deepEqual(scopeOptions({ scopes: ['all', 'own'] }), ['all', 'own'])
  assert.deepEqual(scopeOptions(null), ['all', 'assigned', 'own'])
  assert.deepEqual(scopeOptions({ scopes: [] }), ['all', 'assigned', 'own'])
})

test('buildRolePayload trims, deduplicates and sorts permissions', () => {
  assert.deepEqual(buildRolePayload({
    name: '  Auditor ',
    description: ' read only ',
    scope: 'own',
    permissions: ['project:read', 'asset:read', 'project:read', ' '],
  }), {
    name: 'Auditor',
    description: 'read only',
    scope: 'own',
    permissions: ['asset:read', 'project:read'],
  })
  assert.deepEqual(buildRolePayload({ name: 'Empty' }), {
    name: 'Empty',
    description: '',
    scope: 'assigned',
    permissions: [],
  })
})
