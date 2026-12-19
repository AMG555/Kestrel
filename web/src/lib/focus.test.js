import assert from 'node:assert/strict'
import test from 'node:test'
import { pickTabTarget, isFocusable } from './focus.js'

test('pickTabTarget wraps forward and backward', () => {
  const a = { id: 'a' }, b = { id: 'b' }, c = { id: 'c' }
  const elements = [a, b, c]
  assert.equal(pickTabTarget(elements, a, false), b)
  assert.equal(pickTabTarget(elements, c, false), a)
  assert.equal(pickTabTarget(elements, a, true), c)
  assert.equal(pickTabTarget(elements, b, true), a)
})

test('pickTabTarget sends an outside active element to an edge', () => {
  const a = { id: 'a' }, b = { id: 'b' }
  const outside = { id: 'outside' }
  assert.equal(pickTabTarget([a, b], outside, false), a)
  assert.equal(pickTabTarget([a, b], outside, true), b)
  assert.equal(pickTabTarget([], outside, false), null)
})

test('isFocusable rejects disabled, hidden, aria-hidden and tabindex -1', () => {
  assert.equal(isFocusable (null), false)
  assert.equal(isFocusable({ disabled: false, getAttribute: () => null }), true)
  assert.equal(isFocusable({ disabled: true, getAttribute: () => null }), false)
  assert.equal(isFocusable({ hidden: true, getAttribute: () => null }), false)
  assert.equal(isFocusable({ getAttribute: name => (name === 'aria-hidden' ? 'true' : null) }), false)
  assert.equal(isFocusable({ getAttribute: name => (name === 'tabindex' ? '-1' : null) }), false)
})
