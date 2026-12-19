'use strict'

const { test } = require('node:test')
const assert = require('node:assert/strict')
const keycloak = require('../keycloak')
const { startMockKeycloak } = require('./mock-keycloak.cjs')

test('Keycloak confidential clients validate OIDC and keep private values out of user claims', async t => {
    const mock = await startMockKeycloak()
    t.after(() => new Promise(resolve => mock.server.close(resolve)))
    const config = await keycloak.discover({ keycloakIssuer: mock.issuer, keycloakClientId: 'confidential', keycloakSecret: 'test-secret' })
    const transaction = await keycloak.start(config, 'http://127.0.0.1:1880/dashboard/_login/callback')
    const response = await fetch(transaction.url, { redirect: 'manual' })
    const result = await keycloak.finish(config, new URL(response.headers.get('location')), transaction)
    assert.equal(result.user.username, 'kc-user')
    assert.equal(result.user.keycloak.name, 'Keycloak User')
    assert.equal(result.user.keycloak.access_token, undefined)
    assert.equal(result.user.keycloak.nonce, undefined)
    assert.deepEqual(result.user.roles, ['operator', 'realm-role', 'client-role'])
    assert.deepEqual(result.user.groups, ['operators'])
})
