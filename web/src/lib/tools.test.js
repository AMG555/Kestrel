import assert from 'node:assert/strict'
import test from 'node:test'
import { categoryLabel, filterTools, toolCommandLine } from './tools.js'

test('categoryLabel humanizes category ids', () => {
  assert.equal(categoryLabel('vulnerability_audit'), 'vulnerability audit')
  assert.equal(categoryLabel(''), 'general')
  assert.equal(categoryLabel(null), 'general')
})

test('toolCommandLine joins command and args, trimming blanks', () => {
  assert.equal(toolCommandLine({ command: 'nmap', args: ['-sV', '{target}'] }), 'nmap -sV {target}')
  assert.equal(toolCommandLine({ command: 'nmap' }), 'nmap')
  assert.equal(toolCommandLine(null), '')
})

test('filterTools searches name, command and descriptions case-insensitively', () => {
  const tools = [
    { name: 'nmap', command: 'nmap', short_description: 'Port scanner' },
    { name: 'nuclei', command: 'nuclei -u {target}', description: 'Template vulnerability scanner' },
    { name: 'ffuf', command: 'ffuf', short_description: 'Content discovery' },
  ]
  assert.equal(filterTools(tools, '').length, 3)
  assert.deepEqual(filterTools(tools, '  NMAP ').map(t => t.name), ['nmap'])
  assert.deepEqual(filterTools(tools, 'template').map(t => t.name), ['nuclei'])
  assert.deepEqual(filterTools(tools, 'content').map(t => t.name), ['ffuf'])
  assert.deepEqual(filterTools(tools, 'missing'), [])
  assert.deepEqual(filterTools(null, 'x'), [])
})
