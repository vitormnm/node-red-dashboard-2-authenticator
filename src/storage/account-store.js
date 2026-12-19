'use strict'

const fs = require('node:fs')
const { randomBytes, scrypt, scryptSync, timingSafeEqual } = require('node:crypto')
const { promisify } = require('node:util')
const derive = promisify(scrypt)
const dummySalt = randomBytes(16).toString('hex')
const dummyHash = Buffer.alloc(32)

const identifier = /^[\w.-]{1,64}$/
const normalizeList = (value = []) => {
    if (!Array.isArray(value) || value.some(item => typeof item !== 'string' || !identifier.test(item))) {
        throw new Error('Roles and user groups must be lists of simple names.')
    }
    return [...new Set(value)]
}

function allowed(rule, user, fallback) {
    const mode = rule?.mode || fallback
    if (mode === 'public' || mode === 'inherit') return true
    if (mode === 'restricted' && user) {
        return (!rule.roles.length || rule.roles.some(role => user.roles.includes(role))) &&
            (!rule.groups.length || rule.groups.some(group => user.groups.includes(group)))
    }
    return mode === 'authenticated' && Boolean(user)
}

function collectNames(state) {
    const assignments = [...state.users, ...state.rules]
    return Object.fromEntries(['roles', 'groups'].map(kind => [kind, normalizeList([
        ...(state.catalog?.[kind] || []), ...assignments.flatMap(entry => entry[kind])
    ]).sort((a, b) => a.localeCompare(b))]))
}

class AccountStore {
  constructor(file, initialRules, onChange, storage) {
    let data = storage ? storage.read() : (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null)
    data = data || { users: [], rules: initialRules }
    // Drop the retired access-level fields when reading stores created by older releases.
    data.users = (data.users || []).map(({ level: ignored, ...user }) => user)
    data.rules = (data.rules || []).map(({ minLevel: ignored, ...rule }) => rule)
    data.catalog = collectNames(data)

    function save(next) {
        if (storage) storage.write(next)
        else {
            fs.writeFileSync(file + '.tmp', JSON.stringify(next, null, 2) + '\n', { mode: 0o600 })
            fs.renameSync(file + '.tmp', file)
        }
        data = next
    }

    function passwordCredentials(password) {
        const salt = randomBytes(16).toString('hex')
        return { salt, hash: scryptSync(password, salt, 32).toString('hex') }
    }

    function namedTarget(scope, name, targets) {
        if (typeof name !== 'string' || !name.trim()) throw new Error('Enter a ' + scope + ' name.')
        const matches = targets.filter(target => target.scope === scope && target.name === name)
        if (matches.length !== 1) throw new Error(matches.length ? 'The ' + scope + ' name is ambiguous in this Dashboard.' : 'The ' + scope + ' does not exist in this Dashboard.')
        return matches[0]
    }

    function publicRules(state, targets) {
        return state.rules.map(rule => {
            const target = targets.find(item => item.scope === rule.scope && item.id === rule.id)
            if (!target || !target.name) {
                throw new Error('A ' + rule.scope + ' permission references a missing or unnamed target.')
            }
            namedTarget(rule.scope, target.name, targets)
            const { id, ...rest } = rule
            return { ...rest, ...(rule.scope === 'group' ? { visibility: rule.visibility ?? 'hidden' } : {}), name: target.name }
        })
    }

    function list(state = data, targets = []) {
        return {
            users: state.users.map(({ username, roles, groups, isAD }) => ({ username, roles, groups, isAD: isAD === true })),
            rules: publicRules(state, targets),
            catalog: state.catalog
        }
    }

    function groupVisibility(value = 'hidden') {
        if (!['hidden', 'title-only'].includes(value)) throw new Error('Invalid visibility for users without access.')
        return value
    }

    function command({ action, username, password, roles, groups, isAD, createOnly, scope, id, page, mode, visibility, kind, name, users, rules, catalog }, targets) {
        if (action === 'list') return list(data, targets)
        if (action === 'export-config') {
            return {
                users: structuredClone(data.users),
                rules: publicRules(data, targets),
                catalog: structuredClone(data.catalog)
            }
        }
        const next = structuredClone(data)

        if (action === 'add-catalog-entry' || action === 'delete-catalog-entry') {
            if (!['roles', 'groups'].includes(kind) || typeof name !== 'string' || !identifier.test(name)) {
                throw new Error('Enter a name containing only letters, digits, dots, hyphens or underscores.')
            }
            if (action === 'add-catalog-entry') {
                if (next.catalog[kind].includes(name)) throw new Error('This name already exists.')
                next.catalog[kind].push(name)
            } else {
                next.catalog[kind] = next.catalog[kind].filter(entry => entry !== name)
                next.users = next.users.map(user => ({ ...user, [kind]: user[kind].filter(value => value !== name) }))
                next.rules = next.rules.map(rule => ({ ...rule, [kind]: rule[kind].filter(value => value !== name) }))
            }
        } else if (action === 'upsert-user' || action === 'delete-user') {
            if (typeof username !== 'string' || !identifier.test(username)) throw new Error('Invalid username.')
            const previous = next.users.find(user => user.username === username)
            if (action === 'upsert-user' && createOnly === true && previous) throw new Error('This username already exists.')
            next.users = next.users.filter(user => user.username !== username)
            if (action === 'upsert-user') {
                if (isAD !== undefined && typeof isAD !== 'boolean') throw new Error('The AD setting must be a boolean.')
                const adAccount = isAD ?? (previous?.isAD === true)
                if (!adAccount && password === undefined && (!previous || previous.isAD)) throw new Error('Enter an initial password.')
                if (adAccount && password !== undefined) throw new Error('AD passwords are managed by Active Directory.')
                let credentials = adAccount ? {} : { salt: previous?.salt, hash: previous?.hash }
                if (!adAccount && password !== undefined) {
                    if (typeof password !== 'string' || password.length < 10 || password.length > 256) {
                        throw new Error('The password must contain 10 to 256 characters.')
                    }
                    credentials = passwordCredentials(password)
                }
                next.users.push({
                    username, ...credentials, ...(adAccount ? { isAD: true } : {}),
                    roles: normalizeList(roles ?? previous?.roles),
                    groups: normalizeList(groups ?? previous?.groups)
                })
            }
        } else if (action === 'set-rule' || action === 'delete-rule') {
            if (name !== undefined || (scope === 'page' && page !== undefined)) {
                id = namedTarget(scope, name ?? page, targets).id
            }
            if (!['page', 'group'].includes(scope) || typeof id !== 'string' || !identifier.test(id)) {
                throw new Error('Enter the page or group type and ID.')
            }
            next.rules = next.rules.filter(rule => rule.scope !== scope || rule.id !== id)
            if (action === 'set-rule') {
                if (!targets.some(target => target.scope === scope && target.id === id)) {
                    throw new Error('The page or group does not belong to the deployed Dashboard.')
                }
                if (!['public', 'authenticated', 'restricted', 'deny', ...(scope === 'group' ? ['inherit'] : [])].includes(mode)) {
                    throw new Error('Invalid access mode.')
                }
                next.rules.push({ scope, id, mode, roles: normalizeList(roles), groups: normalizeList(groups),
                    ...(scope === 'group' ? { visibility: groupVisibility(visibility) } : {}) })
            }
        } else if (action === 'import-config') {
            if (users !== undefined && !Array.isArray(users)) {
                throw new Error('Users must be a list.')
            }
            if (catalog !== undefined && (typeof catalog !== 'object' || catalog === null || Array.isArray(catalog))) {
                throw new Error('Catalog must be an object with roles and groups.')
            }
            if (rules !== undefined && !Array.isArray(rules)) {
                throw new Error('Rules must be a list.')
            }
            let nextUsers = next.users
            if (users !== undefined) {
                const seen = new Set()
                nextUsers = []
                for (const entry of users) {
                    if (!entry || typeof entry !== 'object') throw new Error('Each user must be an object.')
                    if (typeof entry.username !== 'string' || !identifier.test(entry.username)) {
                        throw new Error('Invalid username in imported users.')
                    }
                    if (seen.has(entry.username)) throw new Error('Duplicate username "' + entry.username + '" in imported users.')
                    seen.add(entry.username)
                    if (entry.isAD !== undefined && typeof entry.isAD !== 'boolean') throw new Error('Invalid AD setting in imported users.')
                    if (!entry.isAD && (typeof entry.salt !== 'string' || !/^[0-9a-f]{16,128}$/i.test(entry.salt) ||
                        typeof entry.hash !== 'string' || !/^[0-9a-f]{32,256}$/i.test(entry.hash))) {
                        throw new Error('Each imported user must include valid salt and hash values.')
                    }
                    nextUsers.push({
                        username: entry.username,
                        ...(entry.isAD ? { isAD: true } : { salt: entry.salt, hash: entry.hash }),
                        roles: normalizeList(entry.roles),
                        groups: normalizeList(entry.groups)
                    })
                }
            }
            const nextCatalog = {
                roles: normalizeList(catalog?.roles ?? []),
                groups: normalizeList(catalog?.groups ?? [])
            }
            const nextRules = []
            for (const rule of rules || []) {
                if (!rule || typeof rule !== 'object') throw new Error('Each rule must be an object.')
                const targetName = rule.name ?? (rule.scope === 'page' ? rule.page : undefined)
                const ruleId = targetName !== undefined ? namedTarget(rule.scope, targetName, targets).id : rule.id
                if (!['page', 'group'].includes(rule.scope) || typeof ruleId !== 'string' || !identifier.test(ruleId)) {
                    throw new Error('Enter the page or group type and ID.')
                }
                if (!targets.some(target => target.scope === rule.scope && target.id === ruleId)) {
                    throw new Error('The page or group "' + ruleId + '" does not belong to the deployed Dashboard.')
                }
                if (!['public', 'authenticated', 'restricted', 'deny', ...(rule.scope === 'group' ? ['inherit'] : [])].includes(rule.mode)) {
                    throw new Error('Invalid access mode.')
                }
                nextRules.push({
                    scope: rule.scope,
                    id: ruleId,
                    mode: rule.mode,
                    roles: normalizeList(rule.roles),
                    groups: normalizeList(rule.groups),
                    ...(rule.scope === 'group' ? { visibility: groupVisibility(rule.visibility) } : {})
                })
            }
            next.users = nextUsers
            next.catalog = nextCatalog
            next.rules = nextRules
        } else {
            throw new Error('Unknown dashboard login action.')
        }

        next.catalog = collectNames(next)
        save(next)
        if (!action.endsWith('-catalog-entry')) onChange({ username: action.endsWith('-user') ? username : undefined })
        return list(data, targets)
    }

    Object.assign(this, {
        command,
        changePassword(account, password) {
            const credentials = passwordCredentials(password)
            save({ ...data, users: data.users.map(user => user === account ? { ...user, ...credentials } : user) })
            onChange({ username: account.username })
        },
        user: username => data.users.find(user => user.username === username),
        can: (scope, id, user) => allowed(data.rules.find(rule => rule.scope === scope && rule.id === id), user,
            scope === 'page' ? 'authenticated' : 'inherit'),
        showGroupTitle: id => data.rules.find(rule => rule.scope === 'group' && rule.id === id)?.visibility === 'title-only',
        async authenticate(username, password) {
            if (typeof password !== 'string' || password.length > 256 || typeof username !== 'string' || !identifier.test(username)) return null
            const user = data.users.find(entry => entry.username === username && !entry.isAD)
            const computed = await derive(password, user?.salt || dummySalt, 32)
            const current = data.users.find(entry => entry.username === username)
            const correct = timingSafeEqual(computed, user ? Buffer.from(user.hash, 'hex') : dummyHash)
            return correct && current?.hash === user?.hash ? current : null
        }
    })
  }
}

const createStore = (...args) => new AccountStore(...args)
module.exports = { AccountStore, createStore }
