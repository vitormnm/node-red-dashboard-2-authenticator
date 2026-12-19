'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { createStore } = require('../store')

test('page permissions resolve names and round-trip through export', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-page-'))
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
    const targets = [{ scope: 'page', id: 'abc123', name: 'Production Line' }]
    const store = createStore(path.join(dir, 'store.json'), [], () => {})
    store.command({ action: 'set-rule', scope: 'page', page: 'Production Line', mode: 'deny' }, targets)
    const exported = store.command({ action: 'export-config' }, targets)
    assert.equal(exported.rules[0].name, 'Production Line')
    assert.equal(exported.rules[0].id, undefined)
    assert.equal(store.can('page', 'abc123', { roles: [], groups: [] }), false)
    assert.throws(() => store.command({ action: 'set-rule', scope: 'page', page: 'Missing', mode: 'public' }, targets), /does not exist/)
    assert.throws(() => store.command({ action: 'set-rule', scope: 'page', page: 'Production Line', mode: 'public' }, [...targets, { scope: 'page', id: 'other', name: 'Production Line' }]), /ambiguous/)
    const restored = createStore(path.join(dir, 'restored.json'), [], () => {})
    restored.command({ action: 'import-config', ...exported }, targets)
    assert.equal(restored.can('page', 'abc123', { roles: [], groups: [] }), false)
    restored.command({ action: 'set-rule', scope: 'page', id: 'abc123', mode: 'public' }, targets)
    assert.equal(restored.command({ action: 'list' }, targets).rules[0].name, 'Production Line')
    restored.command({ action: 'delete-rule', scope: 'page', page: 'Production Line' }, targets)
    assert.deepEqual(restored.command({ action: 'list' }, targets).rules, [])
})

test('Dashboard group rules round-trip visibility and preserve membership checks', () => {
    let saved
    const store = createStore(null, [], () => {}, { read: () => saved, write: data => { saved = data } })
    const id = 'group123'
    const targets = [{ scope: 'group', id, name: 'Controls', parent: 'page123' }]
    const rule = { scope: 'group', id, mode: 'restricted', groups: ['operators'] }
    store.command({ action: 'import-config', rules: [rule] }, targets)
    assert.equal(store.command({ action: 'export-config' }, targets).rules[0].visibility, 'hidden')
    assert.equal(store.showGroupTitle(id), false)
    store.command({ action: 'set-rule', ...rule, visibility: 'title-only' }, targets)
    const exported = store.command({ action: 'export-config' }, targets)
    assert.equal(exported.rules[0].visibility, 'title-only')
    assert.equal(exported.rules[0].name, 'Controls')
    assert.equal(exported.rules[0].id, undefined)
    store.command({ action: 'delete-rule', scope: 'group', id }, targets)
    store.command({ action: 'import-config', ...exported }, targets)
    assert.equal(store.showGroupTitle(id), true)
    assert.equal(store.can('group', id, { roles: [], groups: [] }), false)
    assert.equal(store.can('group', id, { roles: [], groups: ['operators'] }), true)
    assert.throws(() => store.command({ action: 'set-rule', scope: 'group', name: 'Controls', mode: 'public' },
        [...targets, { scope: 'group', id: 'another', name: 'Controls' }]), /ambiguous/)
    assert.throws(() => store.command({ action: 'import-config', rules: [{ ...rule, visibility: 'invalid' }] }, targets), /Invalid visibility/)
    assert.equal(store.showGroupTitle(id), true)
})
