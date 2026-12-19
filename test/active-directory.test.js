'use strict'

const { test } = require('node:test')
const assert = require('node:assert/strict')
const { authenticateAD } = require('../active-directory')
const { createStore } = require('../store')

test('AD authentication binds over LDAPS and reads direct group membership', async () => {
    const calls = []
    class FakeClient {
        constructor(options) { calls.push(['new', options]) }
        async bind(name, password) { calls.push(['bind', name, password]) }
        async search(base, options) {
            calls.push(['search', base, options])
            return { searchEntries: [{ displayName: 'Operator', mail: 'operator@example.com', memberOf: ['CN=Operators,DC=example,DC=com'] }] }
        }
        async unbind() { calls.push(['unbind']) }
    }
    const config = { ldapUrl: 'ldaps://ad.example.com', ldapDomain: 'example.com', ldapBaseDN: 'DC=example,DC=com' }
    const result = await authenticateAD(config, 'operator', 'directory-password', FakeClient)
    assert.deepEqual(result.groups, ['CN=Operators,DC=example,DC=com'])
    assert.deepEqual(calls[1], ['bind', 'operator@example.com', 'directory-password'])
    assert.equal(calls[0][1].tlsOptions.minVersion, 'TLSv1.2')
    assert.match(calls[2][2].filter, /sAMAccountName=operator/)
    assert.equal(calls.at(-1)[0], 'unbind')
    assert.equal(await authenticateAD(config, 'operator', '', FakeClient), null)
    const plain = await authenticateAD({ ...config, ldapUrl: 'ldap://ad.example.com:389', ldapCA: 'unused-ca.pem' }, 'operator', 'password', FakeClient)
    assert.deepEqual(plain.groups, result.groups)
    assert.equal(calls.at(-4)[1].url, 'ldap://ad.example.com:389')
    assert.equal(calls.at(-4)[1].tlsOptions, undefined)
    await assert.rejects(authenticateAD({ ...config, ldapUrl: 'http://ad.example.com' }, 'operator', 'password', FakeClient))
    class RejectClient extends FakeClient {
        async bind() { throw new Error('Invalid credentials') }
    }
    await assert.rejects(authenticateAD(config, 'operator', 'wrong-password', RejectClient), /Invalid credentials/)
    assert.equal(calls.at(-1)[0], 'unbind')
})

test('AD accounts round trip without stored passwords and cannot use local authentication', async () => {
    let data = null
    const store = createStore(null, [], () => {}, { read: () => data, write: value => { data = value } })
    store.command({ action: 'upsert-user', username: 'operator', isAD: true, roles: [], groups: ['local'] }, [])
    assert.equal(data.users[0].isAD, true)
    assert.equal(data.users[0].hash, undefined)
    assert.equal(await store.authenticate('operator', 'some-password'), null)
    const exported = store.command({ action: 'export-config' }, [])
    store.command({ action: 'import-config', ...exported }, [])
    assert.equal(store.command({ action: 'list' }, []).users[0].isAD, true)
    assert.throws(() => store.command({ action: 'upsert-user', username: 'operator', isAD: false }, []), /initial password/)
})
