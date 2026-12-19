'use strict'

const fs = require('node:fs')
const { Client, escapeFilter } = require('ldapts')

class ActiveDirectory {
    constructor(ClientClass = Client) {
        this.ClientClass = ClientClass
    }

    async authenticate(config, username, password) {
    if (!password || typeof password !== 'string' || password.length > 256) return null
    if (!/^ldaps?:\/\//i.test(config.ldapUrl || '') || !config.ldapBaseDN ||
        !/^[a-z0-9.-]+$/i.test(config.ldapDomain || '')) throw new Error('Configure an LDAP or LDAPS URL, base DN and AD domain.')
    const secure = /^ldaps:\/\//i.test(config.ldapUrl)
    const tlsOptions = secure ? { minVersion: 'TLSv1.2', ...(config.ldapCA ? { ca: fs.readFileSync(config.ldapCA) } : {}) } : undefined
    const client = new this.ClientClass({ url: config.ldapUrl, timeout: 10000, connectTimeout: 10000, ...(tlsOptions ? { tlsOptions } : {}) })
    try {
        await client.bind(username + '@' + config.ldapDomain, password)
        const { searchEntries } = await client.search(config.ldapBaseDN, {
            scope: 'sub', sizeLimit: 2,
            filter: escapeFilter`(&(objectCategory=person)(objectClass=user)(sAMAccountName=${username}))`,
            attributes: ['sAMAccountName', 'displayName', 'mail', 'memberOf']
        })
        if (searchEntries.length !== 1) return null
        const entry = searchEntries[0]
        const groups = entry.memberOf === undefined ? [] : (Array.isArray(entry.memberOf) ? entry.memberOf : [entry.memberOf])
        return { groups: groups.filter(value => typeof value === 'string'),
            displayName: typeof entry.displayName === 'string' ? entry.displayName : null,
            email: typeof entry.mail === 'string' ? entry.mail : null }
    } finally {
        await client.unbind().catch(() => {})
    }
    }
}

const authenticateAD = (config, username, password, ClientClass) =>
    new ActiveDirectory(ClientClass).authenticate(config, username, password)
module.exports = { ActiveDirectory, authenticateAD }
