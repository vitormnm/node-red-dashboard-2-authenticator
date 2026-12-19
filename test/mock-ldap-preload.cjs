'use strict'

const Module = require('node:module')
const originalLoad = Module._load
Module._load = function (request, ...args) {
    const loaded = originalLoad.call(this, request, ...args)
    if (request !== 'ldapts') return loaded
    return { ...loaded, Client: class {
        async bind(name, password) {
            if (name !== 'ad.operator@example.com' || password !== 'valid-ad-password') throw new Error('Invalid credentials')
        }
        async search() {
            return { searchEntries: [{ memberOf: ['CN=Production,DC=example,DC=com'], displayName: 'AD Operator', mail: 'ad@example.com' }] }
        }
        async unbind() {}
    } }
}
