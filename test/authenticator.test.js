'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { EventEmitter } = require('node:events')
const express = require('express')
const { createLogin } = require('../index')
const { createSharedStore } = require('../shared-store')
const { authenticateAD } = require('../active-directory')

test('shared storage migrates old data and isolates configurations', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-store-'))
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
    fs.writeFileSync(path.join(dir, 'dashboard-login-old.json'), JSON.stringify({ users: [{ username: 'legacy' }], rules: [] }))
    const first = createSharedStore(dir, 'old', 'default', [])
    const second = createSharedStore(dir, 'other', 'default', [])
    assert.equal(first.read().users[0].username, 'legacy')
    second.write({ users: [{ username: 'other' }], rules: [] })
    assert.equal(first.read().users[0].username, 'legacy')
    assert.equal(second.read().users[0].username, 'other')
})

test('Active Directory closes its connection and rejects an empty password', async () => {
    let closed = false
    class Client {
        async bind(name, password) { assert.equal(name, 'operator@example.com'); assert.equal(password, 'password') }
        async search() { return { searchEntries: [{ memberOf: ['CN=Operators'], displayName: 'Operator' }] } }
        async unbind() { closed = true }
    }
    const config = { ldapUrl: 'ldap://localhost', ldapDomain: 'example.com', ldapBaseDN: 'dc=example,dc=com' }
    assert.equal(await authenticateAD(config, 'operator', '', Client), null)
    assert.deepEqual(await authenticateAD(config, 'operator', 'password', Client), { groups: ['CN=Operators'], displayName: 'Operator', email: null })
    assert.equal(closed, true)
})

test('Dashboard routes enforce permissions and keep sessions independent', async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-http-'))
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
    const app = express()
    const events = new EventEmitter()
    const configs = ['one', 'two'].map(id => ({ id, type: 'ui-base', path: '/' + id }))
    const lives = Object.fromEntries(configs.map(({ id }) => [id, { ui: {
        pages: new Map([[id + '-page', { id: id + '-page', type: 'ui-page', name: 'Main', path: '/main', order: 1 }]]),
        groups: new Map([[id + '-group', { id: id + '-group', name: 'Controls', page: id + '-page' }]]),
        widgets: new Map([[id + '-button', { id: id + '-button', type: 'ui-button', props: { group: id + '-group' } }]])
    }, uiShared: { ioServer: { engine: { clients: {} }, path: () => '/socket.io' } } }]))
    const RED = { httpNode: app, settings: { userDir: dir }, events,
        nodes: { eachNode: fn => configs.forEach(fn), getNode: id => lives[id] } }
    const login = createLogin(RED, { userDir: dir })
    login.configure({ id: 'config-one', dashboard: 'one' })
    login.configure({ id: 'config-two', dashboard: 'two' })
    login.command({ action: 'upsert-user', username: 'operator', password: 'password123', roles: [], groups: [] }, 'config-one')
    login.mount(app)
    const server = app.listen(0, '127.0.0.1')
    t.after(() => new Promise(resolve => server.close(resolve)))
    await new Promise(resolve => server.once('listening', resolve))
    const origin = 'http://127.0.0.1:' + server.address().port
    const transport = new EventEmitter()
    login.installTransport(transport)
    const request = { url: '/one/socket.io/?transport=polling', headers: { host: new URL(origin).host } }
    transport.emit('request', request, {})
    const socket = new EventEmitter()
    socket.id = 'socket-one'; socket.connected = true; socket.request = request
    socket.conn = new EventEmitter(); socket.conn.close = () => socket.conn.emit('close')
    socket.use = () => {}
    login.ioMiddleware(socket, error => { if (error) throw error })
    const response = await fetch(origin + '/one/_login', { method: 'POST', headers: {
        origin, 'content-type': 'application/x-www-form-urlencoded', 'x-dashboard-socket': socket.id
    }, body: new URLSearchParams({ username: 'operator', password: 'password123' }) })
    assert.equal(response.status, 200)
    const cookie = response.headers.get('set-cookie').split(';')[0]
    assert.equal((await fetch(origin + '/one/main', { headers: { cookie }, redirect: 'manual' })).status, 200)
    assert.equal((await fetch(origin + '/two/main', { headers: { cookie }, redirect: 'manual' })).status, 302)
    const authenticatedRequest = { url: '/one/socket.io/?transport=polling', headers: { host: new URL(origin).host, cookie } }
    transport.emit('request', authenticatedRequest, {})
    const authenticatedSocket = new EventEmitter()
    authenticatedSocket.id = 'authenticated-one'; authenticatedSocket.connected = true; authenticatedSocket.request = authenticatedRequest
    authenticatedSocket.conn = new EventEmitter(); authenticatedSocket.conn.close = () => authenticatedSocket.conn.emit('close')
    authenticatedSocket.use = () => {}
    login.ioMiddleware(authenticatedSocket, error => { if (error) throw error })
    const event = login.stamp(authenticatedSocket, 'one-button', { payload: true }, 'one-page')
    assert.equal(login.validate(event, { loginConfig: 'config-one' })._client.user.username, 'operator')
    assert.throws(() => login.validate(event, { loginConfig: 'config-two' }))
    login.command({ action: 'set-rule', scope: 'page', name: 'Main', mode: 'deny', roles: [], groups: [] }, 'config-one')
    assert.equal((await fetch(origin + '/one/main', { headers: { cookie }, redirect: 'manual' })).status, 403)
    assert.throws(() => login.validate({ _dashboardProof: 'forged' }, { loginConfig: 'config-one' }))
})
