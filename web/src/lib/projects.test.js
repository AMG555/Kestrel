import assert from 'node:assert/strict'
import test from 'node:test'
import { parseScope, splitList } from './projects.js'

test('parseScope accepts array, object and invalid legacy text', () => {
  assert.equal(parseScope(''), null)
  assert.deepEqual(parseScope('["a.example","b.example"]'), {
    targets: ['a.example', 'b.example'], exclude: [], notes: '',
  })
  assert.deepEqual(parseScope('{"targets":["a.example"],"exclude":["x.example"],"notes":"SOW-1"}'), {
    targets: ['a.example'], exclude: ['x.example'], notes: 'SOW-1',
  })
  assert.deepEqual(parseScope('raw-host.example'), {
    targets: ['raw-host.example'], exclude: [], notes: '',
  })
  assert.equal(parseScope('null'), null)
})

test('splitList trims and drops empties', () => {
  assert.deepEqual(splitList(' a.example, ,https://b.example '), ['a.example', 'https://b.example'])
  assert.deepEqual(splitList(undefined), [])
})
