'use strict'

const fs = require('node:fs')
const path = require('node:path')

class SharedStore {
    constructor(userDir, profileId, legacyProfileId, initialRules) {
        this.profileId = profileId
        this.directory = path.join(userDir, 'dashboard_authenticator')
        this.file = path.join(this.directory, 'dashboard-authenticator.json')
        const oldFile = path.join(userDir, 'dashboard-login-' + profileId + '.json')
        const oldDefault = path.join(userDir, 'dashboard-login.json')
        if (!Object.hasOwn(this.readAll().configurations, profileId)) {
            const source = fs.existsSync(oldFile) ? oldFile :
                (profileId === legacyProfileId && fs.existsSync(oldDefault) ? oldDefault : null)
            this.write(source ? JSON.parse(fs.readFileSync(source, 'utf8')) : { users: [], rules: initialRules })
        }
    }

    readAll() {
        if (!fs.existsSync(this.file)) return { configurations: {} }
        const root = JSON.parse(fs.readFileSync(this.file, 'utf8'))
        if (!root || typeof root.configurations !== 'object' || !root.configurations || Array.isArray(root.configurations)) {
            throw new Error('Invalid authenticator storage format.')
        }
        return root
    }

    read() {
        return this.readAll().configurations[this.profileId]
    }

    write(data) {
        const root = this.readAll()
        Object.defineProperty(root.configurations, this.profileId, { value: data, enumerable: true, configurable: true, writable: true })
        fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 })
        fs.writeFileSync(this.file + '.tmp', JSON.stringify(root, null, 2) + '\n', { mode: 0o600 })
        fs.renameSync(this.file + '.tmp', this.file)
    }
}

const createSharedStore = (...args) => new SharedStore(...args)
module.exports = { SharedStore, createSharedStore }
