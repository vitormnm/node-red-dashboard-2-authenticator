'use strict'

const { test } = require('node:test')
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const { createLogin } = require('../index')

test('Socket.IO requests do not crash before Node-RED loads flows', () => {
    let ready = false
    const RED = {
        httpNode: {}, events: new EventEmitter(),
        nodes: {
            eachNode(callback) {
                if (!ready) throw new TypeError("Cannot read properties of null (reading 'allNodes')")
                callback({ id: 'dashboard', type: 'ui-base', path: '/dashboard' })
            },
            getNode: () => ({ ui: {}, uiShared: {} })
        }
    }
    const login = createLogin(RED, { userDir: '.' })
    const server = new EventEmitter()
    let received = 0
    server.on('request', () => { received++ })
    login.installTransport(server)
    assert.doesNotThrow(() => server.emit('request', { url: '/dashboard/socket.io/?EIO=4' }, {}))
    assert.doesNotThrow(() => login.attachDashboardMiddleware())
    ready = true
    assert.doesNotThrow(() => server.emit('request', { url: '/dashboard/socket.io/?EIO=4' }, {}))
    assert.equal(received, 2)
    RED.nodes.eachNode = () => { throw new TypeError('Unrelated failure') }
    assert.throws(() => server.emit('request', { url: '/dashboard/socket.io/' }, {}), /Unrelated failure/)
})
