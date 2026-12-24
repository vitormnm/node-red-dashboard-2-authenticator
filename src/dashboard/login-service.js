'use strict'

const fs = require('node:fs')
const path = require('node:path')
const { createHash, createHmac, randomBytes, timingSafeEqual } = require('node:crypto')
const express = require('express')
const { createStore } = require('../storage/account-store')
const { createSharedStore } = require('../storage/shared-store')
const { authenticateAD, isActiveDirectoryConnectionError } = require('../auth/active-directory')
const keycloak = require('../auth/keycloak')

const services = new WeakMap()
const dashboardRequest = Symbol('dashboard URL')
const lifetime = 8 * 60 * 60 * 1000
const legacyProfileId = '2ccd427de853b8c0'
const actions = new Set(['widget-action', 'widget-change', 'widget-send'])
const widgetsForUsers = new Set(['ui-form', 'ui-button', 'ui-button-group'])
const widgetOutput = /^(?:msg-input|widget-sync|widget-load|ui-control):(.+)$/
const dist = path.join(path.dirname(require.resolve('@flowfuse/node-red-dashboard/package.json')), 'dist')
const indexPage = fs.readFileSync(path.join(dist, 'index.html'), 'utf8')
const accountTemplate = fs.readFileSync(path.join(__dirname, 'assets', 'account-template.vue'), 'utf8')
const staticFile = /^(?:assets\/.+|sw\.js|[^/]+\.(?:ico|png|svg))$/

function dashboardHtml(base) {
    return indexPage.replace(/\b(src|href)="\.\//g, '$1="' + base.url + '/')
}

function normalizeUrl(value) {
    if (typeof value !== 'string') return null
    const scoped = value.trim().replace(/\/+$/, '')
    return /^\/[a-z\d_-]+(?:\/[a-z\d_-]+)*$/i.test(scoped) && !/^\/(?:red|dashboard-login)(?:\/|$)/i.test(scoped)
        ? scoped : null
}

function within(requestPath, basePath) {
    const url = requestPath.toLowerCase()
    const base = basePath.toLowerCase()
    return url === base || url.startsWith(base + '/')
}

function configuredGroups(config) {
    return typeof config.allowedGroups === 'string' ? config.allowedGroups.split(',').filter(Boolean) : []
}

function configuredRoles(config) {
    return typeof config.allowedRoles === 'string' ? config.allowedRoles.split(',').filter(Boolean) : []
}

class LoginService {
  constructor(RED, { userDir, initialRules = [], origin, autoAttach = false } = {}) {
    const profiles = new Map()
    const sockets = new Map()
    const integratedServers = new WeakSet()
    const signingKey = randomBytes(32)

    function configure(config) {
        if (!config.dashboard || !/^[\w.-]+$/.test(config.id)) throw new Error('Select a Dashboard 2.0 configuration node.')
        const profile = { id: config.id, name: config.name, dashboard: config.dashboard, ldap: config,
            keycloak: config.keycloakEnabled === true, oidcSettings: config, oidcConfig: null,
            transactions: new Map(), sessions: new Map(), attempts: new Map() }
        const rules = config.id === legacyProfileId ? initialRules : []
        const storage = createSharedStore(userDir, config.id, legacyProfileId, rules)
        profile.store = createStore(null, rules, ({ username }) => {
            if (username) {
                for (const [token, session] of profile.sessions) {
                    if (session.username === username) profile.sessions.delete(token)
                }
            }
            for (const connection of sockets.values()) {
                if (connection.profile === profile &&
                    (!username || (connection.token && !profile.sessions.has(connection.token)))) connection.socket.conn.close()
            }
        }, storage)
        profiles.set(config.id, profile)
        if (autoAttach) attachDashboardMiddleware()
        return () => {
            profiles.delete(config.id)
            for (const connection of sockets.values()) {
                if (connection.profile === profile) connection.socket.conn.close()
            }
        }
    }

    function bases() {
        const result = []
        try {
            RED.nodes.eachNode(config => {
                if (config.type !== 'ui-base') return
                const url = normalizeUrl(config.path)
                const live = RED.nodes.getNode(config.id)
                if (url && live?.ui) result.push({ id: config.id, url, live })
            })
        } catch (error) {
            // Node-RED may receive HTTP requests before its first flow configuration exists.
            if (!(error instanceof TypeError && /(?:null|undefined).*allNodes/i.test(error.message))) throw error
            return []
        }
        return result.sort((a, b) => b.url.length - a.url.length)
    }

    function attachDashboardMiddleware() {
        for (const base of bases()) {
            const io = base.live.uiShared?.ioServer
            if (io && !integratedServers.has(io)) {
                const settings = base.live.uiShared.settings
                // FlowFuse installs its default origin handler when no custom middleware is set.
                // Replace it with our equivalent origin check, which also accepts same-origin requests.
                if (!settings.ioMiddleware) io.of('/')._fns.shift()
                io.use(ioMiddleware)
                integratedServers.add(io)
            }
        }
    }

    const matching = base => [...profiles.values()].filter(profile => profile.dashboard === base.id)
    const baseFor = profile => bases().find(base => base.id === profile.dashboard)
    const cookieName = profile => 'ff_dashboard_' + Buffer.from(profile.id).toString('hex')
    const tokenFrom = (profile, headers) => headers.cookie?.split(';').map(part => part.trim())
        .find(part => part.startsWith(cookieName(profile) + '='))?.split('=')[1]
    const cookieOptions = base => ({ httpOnly: true, sameSite: 'strict',
        secure: origin?.startsWith('https://') || false, path: base.url })
    const accountUrl = base => base.url + '/_login'
    const transactionCookie = profile => cookieName(profile) + '_oidc'
    const cookieValue = (name, headers) => headers.cookie?.split(';').map(part => part.trim())
        .find(part => part.startsWith(name + '='))?.slice(name.length + 1)

    function oidcOrigin(profile) {
        const url = new URL(profile.oidcSettings.keycloakOrigin)
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
            throw new Error('Configure the public Node-RED origin for Keycloak.')
        }
        return url.origin
    }

    function oidcConfig(profile) {
        if (!profile.oidcConfig) {
            profile.oidcConfig = keycloak.discover(profile.oidcSettings).catch(error => { profile.oidcConfig = null; throw error })
        }
        return profile.oidcConfig
    }

    function getUser(profile, token) {
        const session = profile?.sessions.get(token)
        if (!session || session.expires <= Date.now()) return null
        if (session.keycloakUser) return profile.keycloak ? session.keycloakUser : null
        const user = profile.store.user(session.username)
        if (!user) return null
        return user.isAD ? { ...user, ad: session.ad } : user
    }

    function directoryInfo(user) {
        return { isAD: user.isAD === true, groups: [...(user.ad?.groups || [])],
            displayName: user.ad?.displayName ?? null, email: user.ad?.email ?? null }
    }

    function clientUser(profile, user) {
        const source = user.keycloak ? ['keycloak', user.keycloak.iss, user.keycloak.sub] :
            [user.isAD ? 'ad' : 'local', user.isAD ? profile.ldap.ldapDomain : '', user.username]
        const userId = 'authenticator:' + profile.id + ':' + createHash('sha256').update(JSON.stringify(source)).digest('hex')
        return { userId, username: user.username, name: user.keycloak?.name || user.ad?.displayName || user.username,
            roles: [...user.roles], groups: [...user.groups], ad: directoryInfo(user),
            ...(user.keycloak ? { keycloak: structuredClone(user.keycloak) } : {}) }
    }

    function matchesUser(socket, msg) {
        const target = msg?._client?.user
        if (!target) return true
        const connection = sockets.get(socket.id)
        if (!connection?.profile) return typeof target.userId !== 'string' || !target.userId.startsWith('authenticator:')
        const user = getUser(connection.profile, connection.token)
        return Boolean(connection.socket.connected && user && typeof target.userId === 'string' &&
            target.userId === clientUser(connection.profile, user).userId)
    }

    function endSession(profile, token) {
        if (!token) return
        profile.sessions.delete(token)
        for (const connection of sockets.values()) {
            if (connection.profile === profile && connection.token === token) connection.socket.conn.close()
        }
    }

    function targets(profile) {
        const base = baseFor(profile)
        if (!base) return []
        const ui = base.live.ui
        return [
            ...[...ui.pages.values()].filter(page => page.type === 'ui-page')
                .map(page => ({ id: page.id, scope: 'page', name: page.name, path: page.path, parent: base.id })),
            ...[...ui.groups.values()].map(group => ({ id: group.id, scope: 'group', name: group.name, parent: group.page }))
        ]
    }

    function command(payload, selectedId) {
        const profile = profiles.get(selectedId)
        if (!profile) throw new Error('Select a deployed login configuration.')
        if (matching({ id: profile.dashboard }).length !== 1) throw new Error('The Dashboard has more than one login configuration.')
        if (payload?.action === 'get-sessions') {
            const result = []
            for (const [token, session] of profile.sessions) {
                const user = getUser(profile, token)
                if (!user) continue
                const connections = [...sockets.values()].filter(connection =>
                    connection.profile === profile && connection.token === token && connection.socket.connected)
                const clients = connections.map(({ socket }) => ({ socketId: socket.id,
                    socketIp: socket.handshake?.address ?? null, clientId: socket._clientId ?? null }))
                result.push({ username: user.username, roles: [...user.roles], groups: [...user.groups], ad: directoryInfo(user),
                    loggedInAt: session.created ? new Date(session.created).toISOString() : null,
                    expiresAt: new Date(session.expires).toISOString(), clients })
            }
            return result
        }
        if (payload?.action === 'delete-catalog-entry' && ['groups', 'roles'].includes(payload.kind)) {
            let inUse = false
            RED.nodes.eachNode(node => {
                if ((node.type === 'dashboard-login-validate' || (['dashboard-authenticator', 'ui-authenticator'].includes(node.type) && node.mode === 'validator')) && node.loginConfig === selectedId &&
                    (configuredGroups(node).includes(payload.name) || configuredRoles(node).includes(payload.name))) inUse = true
            })
            if (inUse) throw new Error('Remove this role or group from deployed route validators before deleting it.')
        }
        return profile.store.command(payload, targets(profile))
    }

    function widgetAllowed(base, profile, id, user) {
        if (typeof id !== 'string') return false
        const { widgets, groups, pages } = base.live.ui
        const widget = widgets.get(id)
        if (!widget) return false
        if (!profile) return true
        if (profile.keycloak && !user) return false
        if (!user && widgetsForUsers.has(widget.type)) return false
        const groupId = widget.props.group
        const group = groupId && groups.get(groupId)
        if (groupId && (!group || !profile.store.can('group', groupId, user))) return false
        const pageId = group?.page || widget.props.page
        return !pageId || (pages.has(pageId) && profile.store.can('page', pageId, user))
    }

    function cleanMessage(msg, stripClientUser = true) {
        if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return msg
        const { _dashboardProof, _user, ...publicMessage } = msg
        if (stripClientUser && publicMessage._client && typeof publicMessage._client === 'object') {
            const { user, ...client } = publicMessage._client
            publicMessage._client = client
        }
        return publicMessage
    }

    const sign = value => createHmac('sha256', signingKey).update(value).digest()
    function stamp(socket, widgetId, msg, pageId) {
        const connection = sockets.get(socket.id)
        if (!connection?.profile) return cleanMessage(msg, false)
        const { base, profile, token } = connection
        const user = getUser(profile, token)
        if (!user || !widgetAllowed(base, profile, widgetId, user)) return null
        const event = Buffer.from(JSON.stringify([socket.id, widgetId, Date.now(), pageId])).toString('base64url')
        const incoming = cleanMessage(msg)
        const safeMessage = incoming && typeof incoming === 'object' && !Array.isArray(incoming) ? incoming : { payload: incoming }
        delete safeMessage._client
        safeMessage._dashboardProof = event + '.' + sign(event).toString('hex')
        try {
            validate(safeMessage, { loginConfig: profile.id })
        } catch (error) {
            return null
        }
        return safeMessage
    }

    function stampConnection(socket, msg) {
        const connection = sockets.get(socket.id)
        if (!connection?.profile) return cleanMessage(msg, false)
        const user = getUser(connection.profile, connection.token)
        if (!user) return cleanMessage(msg)
        if (msg?._dashboardProof) {
            try {
                const validated = validate(msg, { loginConfig: connection.profile.id })
                if (validated._client.user.socketId === socket.id) {
                    const safeMessage = cleanMessage(msg)
                    safeMessage._dashboardProof = msg._dashboardProof
                    safeMessage._client = { ...safeMessage._client, user: validated._client.user }
                    return safeMessage
                }
            } catch (error) {
                // Replace untrusted or stale provenance with a connection-only proof.
            }
        }
        const safeMessage = cleanMessage(msg)
        const event = Buffer.from(JSON.stringify([socket.id, null, Date.now()])).toString('base64url')
        safeMessage._dashboardProof = event + '.' + sign(event).toString('hex')
        try {
            const validated = validate(safeMessage, { loginConfig: connection.profile.id })
            safeMessage._client = { ...safeMessage._client, user: validated._client.user }
        } catch (error) {
            return cleanMessage(safeMessage)
        }
        return safeMessage
    }

    function validate(msg, config) {
        const proof = msg._dashboardProof
        if (typeof proof !== 'string' || proof.length > 512) throw new Error('Missing Dashboard event provenance.')
        const [encoded, signature, extra] = proof.split('.')
        if (extra !== undefined || !/^[a-f0-9]{64}$/.test(signature) ||
            !timingSafeEqual(sign(encoded), Buffer.from(signature, 'hex'))) throw new Error('Invalid Dashboard event provenance.')
        const [socketId, widgetId, issued, eventPageId] = JSON.parse(Buffer.from(encoded, 'base64url'))
        const connection = sockets.get(socketId)
        if (!connection?.socket.connected || Date.now() - issued > 30_000 ||
            (msg._client?.socketId && msg._client.socketId !== socketId)) throw new Error('Dashboard connection is no longer valid.')
        const { base, profile, token } = connection
        if (profile?.id !== config.loginConfig || matching(base).length !== 1 || profiles.get(profile.id) !== profile) {
            throw new Error('The event belongs to a different Dashboard.')
        }
        const user = getUser(profile, token)
        if (!user || (widgetId && !widgetAllowed(base, profile, widgetId, user))) throw new Error('The session cannot access this widget.')
        const allowedGroups = configuredGroups(config)
        if (allowedGroups.length && !allowedGroups.some(group => user.groups.includes(group))) {
            throw new Error('The user does not belong to any group allowed by this validator.')
        }
        const allowedRoles = configuredRoles(config)
        if (allowedRoles.length && !allowedRoles.some(role => user.roles.includes(role))) {
            throw new Error('The user does not have any role allowed by this validator.')
        }
        const { pages, groups, widgets } = base.live.ui
        const widget = widgetId && widgets.get(widgetId)
        const group = widget && groups.get(widget.props.group)
        const page = widget && pages.get(group?.page || widget.props.page || eventPageId)
        const route = page && base.url + page.path
        if (widget && (widget.props.group || widget.props.page) && !route) throw new Error('The Dashboard event does not resolve to a valid page.')
        if (page && !profile.store.can('page', page.id, user)) throw new Error('The session cannot access this page.')
        const result = cleanMessage(msg)
        result._client = { ...result._client, user: { ...clientUser(profile, user),
            socketId, sessionFingerprint: createHash('sha256').update(token).digest('hex').slice(0, 16),
            dashboard: { id: base.id, url: base.url }, route: route || null, page: page ? { id: page.id, name: page.name } : null,
            group: group ? { id: group.id, name: group.name } : null, widgetId, validatedAt: new Date().toISOString() } }
        return result
    }

    function dashboardConfig(base, profile, config, user) {
        if (!profile) return config
        const pages = Object.fromEntries(Object.entries(config.pages).filter(([id]) => profile.store.can('page', id, user)))
        const groups = Object.create(null)
        for (const [id, group] of Object.entries(config.groups)) {
            if (!Object.hasOwn(pages, group.page)) continue
            if (profile.store.can('group', id, user)) groups[id] = group
            else if (profile.store.showGroupTitle(id)) groups[id] = { ...group, showTitle: true }
        }
        const widgets = Object.fromEntries(Object.entries(config.widgets)
            .filter(([id]) => widgetAllowed(base, profile, id, user)))
        const page = 'ff-login-page-' + base.id
        const group = 'ff-login-group-' + base.id
        const theme = Object.keys(config.themes)[0]
        pages[page] = { id: page, type: 'ui-page', ui: base.id, name: 'Login', path: '/_login',
            theme, layout: 'grid', order: 9999, visible: false, disabled: false, breakpoints: [
                { name: 'Mobile', px: 0, cols: 3 }, { name: 'Tablet', px: 576, cols: 6 }, { name: 'Desktop', px: 960, cols: 12 }
            ] }
        groups[group] = { id: group, page, name: 'Conta', width: 12, order: 1, showTitle: false, visible: true }
        function template(id, props, width) {
            widgets[id] = { id, type: 'ui-template', props, state: { enabled: true, visible: true },
                layout: { order: 1, width, height: 0 } }
        }
        template('ff-login-widget-' + base.id, { group, templateScope: 'local', format: accountTemplate }, 12)
        template('ff-login-link-' + base.id, { ui: base.id, templateScope: 'widget:ui',
            format: '<template><teleport v-if="ready" to="#app-bar-actions">' +
                '<v-btn icon="mdi-account-circle" variant="text" href="' + accountUrl(base) +
                '" aria-label="Account" title="Account" /></teleport></template>' +
                '<script>export default { data() { return { ready: false } }, ' +
                'mounted() { this.ready = Boolean(document.getElementById(\'app-bar-actions\')) } }</script>' }, 0)
        // FlowFuse includes layout editor metadata only after validating the socket edit key.
        return { ...config, pages, groups, widgets }
    }

    function sameOrigin(headers) {
        return headers.origin === (origin || 'http://' + headers.host)
    }

    function installTransport(server) {
        // FlowFuse 1.39 has one Engine.IO listener. Route the other base paths
        // to that listener and keep the original base on the incoming request.
        const emit = server.emit
        server.emit = function (event, req, ...args) {
            if ((event === 'request' || event === 'upgrade') && req?.url) {
                const [pathname, query] = req.url.split(/\?(.*)/s, 2)
                if (/\/socket\.io\/?$/i.test(pathname)) {
                    const base = bases().find(entry => pathname.replace(/\/$/, '') === entry.url + '/socket.io')
                    const io = base?.live.uiShared?.ioServer
                    if (io) {
                        const parameters = new URLSearchParams(query)
                        const profile = matching(base)[0]
                        const sid = parameters.get('sid')
                        const client = sid && Object.hasOwn(io.engine.clients, sid) ? io.engine.clients[sid] : null
                        const wrongDashboard = client && client.request[dashboardRequest] !== base.id
                        const cookieChanged = profile && client &&
                            tokenFrom(profile, req.headers) !== tokenFrom(profile, client.request.headers)
                        // Protected events use polling so every packet arrives with the current HTTP cookie.
                        if (wrongDashboard || cookieChanged || (profile && parameters.get('transport') !== 'polling')) {
                            if (cookieChanged && !wrongDashboard) client.close(true)
                            if (event === 'upgrade') args[0].destroy()
                            else args[0].writeHead(401).end()
                            return true
                        }
                        req[dashboardRequest] = base.id
                        req.url = io.path().replace(/\/$/, '') + '/' + (query ? '?' + query : '')
                    }
                }
            }
            return emit.call(this, event, req, ...args)
        }
    }

    function ioMiddleware(socket, next) {
        const base = bases().find(entry => entry.id === socket.request[dashboardRequest])
        if (!base) return next(new Error('Invalid Dashboard URL.'))
        const matches = matching(base)
        if (matches.length > 1) return next(new Error('Duplicate login configurations.'))
        const profile = matches[0]
        if (socket.request.headers.origin && !sameOrigin(socket.request.headers)) {
            return next(new Error('Invalid origin.'))
        }
        const token = profile && tokenFrom(profile, socket.request.headers)
        const connection = { socket, base, profile, token }
        sockets.set(socket.id, connection)
        const clear = () => sockets.delete(socket.id)
        socket.once('disconnect', clear)
        socket.conn.once('close', clear)
        const expires = profile?.sessions.get(token)?.expires
        if (expires) {
            const timer = setTimeout(() => endSession(profile, token), Math.max(0, expires - Date.now()))
            timer.unref()
            socket.conn.once('close', () => clearTimeout(timer))
        }

        socket.on('error', () => {})
        socket.use(([event, id], done) => {
            const user = getUser(profile, token)
            if (sockets.get(socket.id) !== connection ||
                matching(base)[0] !== profile || matching(base).length > 1) {
                return done(new Error('Invalid connection.'))
            }
            if (event === 'widget-load' && widgetAllowed(base, profile, id, user)) return done()
            if (actions.has(event) && (!profile || user) && widgetAllowed(base, profile, id, user)) return done()
            if ((event === 'ui-event' || event === 'ui-control') && typeof id === 'string') {
                const expectedType = event
                const widget = base.live.ui.widgets.get(id)
                if (widget?.type === expectedType && widgetAllowed(base, profile, id, user)) return done()
                if (event === 'ui-event' && id === 'all' &&
                    [...base.live.ui.widgets.values()].some(item => item.type === 'ui-event' &&
                        widgetAllowed(base, profile, item.id, user))) return done()
            }
            if (!profile && event !== 'widget-load' && !actions.has(event)) return done()
            return done(new Error('Event denied.'))
        })

        // The stock server runs a connection callback for every ui-base.
        // Each callback emits ui-config before registering its widget listeners.
        let registering = true
        let listenerBase
        const on = socket.on
        socket.on = function (event, listener) {
            if (registering && listenerBase && listenerBase !== base.id) return this
            return on.call(this, event, listener)
        }
        const emit = socket.emit.bind(socket)
        socket.emit = (event, ...args) => {
            const user = getUser(profile, token)
            if (event === 'ui-config') {
                if (registering && !listenerBase) queueMicrotask(() => {
                    registering = false
                    socket.on = on
                    socket._baseId = base.id
                })
                if (registering) listenerBase = args[0]
                return args[0] === base.id && emit(event, args[0], dashboardConfig(base, profile, args[1], user))
            }
            const match = widgetOutput.exec(event)
            if (match) {
                if (profile) args[0] = cleanMessage(args[0])
                return widgetAllowed(base, profile, match[1], user) && emit(event, ...args)
            }
            return !profile && emit(event, ...args)
        }
        next()
    }

    function mount(app) {
        const form = express.urlencoded({ extended: false, limit: '12kb' })
        app.get('/dashboard-login', (req, res) => {
            const base = bases().find(base => base.url === '/dashboard' && matching(base).length === 1)
            return base ? res.redirect(accountUrl(base)) : res.sendStatus(404)
        })
        app.use((req, res, next) => {
            const base = bases().find(entry => within(req.path, entry.url))
            if (!base) return next()
            const relative = req.path.slice(base.url.length).replace(/^\/+|\/+$/g, '')
            const matches = matching(base)
            if (matches.length > 1) return res.status(503).send('This Dashboard has more than one login configuration.')
            const profile = matches[0]
            const ui = base.live.ui
            if (relative === '_setup' && req.method === 'GET') {
                return res.json({ RED: { httpAdminRoot: RED.settings.httpAdminRoot, httpNodeRoot: RED.settings.httpNodeRoot },
                    socketio: { path: base.url + '/socket.io', ...(profile ? { transports: ['polling'], upgrade: false } : {}) } })
            }
            if (relative.endsWith('/_setup') && req.method === 'GET') return res.redirect(base.url + '/_setup')
            if (staticFile.test(relative) && req.method === 'GET') {
                return res.sendFile(relative, { root: dist, dotfiles: 'deny' })
            }
            if (!profile && relative.startsWith('_debug/')) return next()
            const token = profile && tokenFrom(profile, req.headers)
            const user = getUser(profile, token)
            const login = accountUrl(base)
            res.set('Cache-Control', 'no-store')
            if (profile && relative === '_login/session' && req.method === 'GET') {
                return res.json({ username: user?.username ?? null, isAD: user?.isAD === true,
                    external: Boolean(user?.keycloak), dashboard: base.url })
            }
            if (profile?.keycloak && relative === '_login/callback' && req.method === 'GET') {
                const state = typeof req.query.state === 'string' ? req.query.state : ''
                const pending = profile.transactions.get(state)
                profile.transactions.delete(state)
                let publicOrigin
                try { publicOrigin = oidcOrigin(profile) } catch { return res.sendStatus(503) }
                const opts = { ...cookieOptions(base), sameSite: 'lax', secure: publicOrigin.startsWith('https://') }
                res.clearCookie(transactionCookie(profile), opts)
                if (!pending || pending.expires <= Date.now() || cookieValue(transactionCookie(profile), req.headers) !== state) {
                    return res.status(400).send('Invalid or expired Keycloak login request.')
                }
                return (async () => {
                    try {
                        const config = await oidcConfig(profile)
                        const callback = new URL(pending.redirectUri)
                        callback.search = new URL(req.originalUrl, pending.redirectUri).search
                        const result = await keycloak.finish(config, callback, pending)
                        if (profiles.get(profile.id) !== profile || matching(base).length !== 1 || !Number.isFinite(result.expires) || result.expires <= Date.now()) {
                            return res.status(403).send('Keycloak login could not be verified.')
                        }
                        endSession(profile, token)
                        const now = Date.now()
                        const key = randomBytes(32).toString('hex')
                        const expires = Math.min(now + lifetime, result.expires)
                        profile.sessions.set(key, { username: result.user.username, keycloakUser: result.user, created: now, expires })
                        return res.cookie(cookieName(profile), key, { ...opts, maxAge: expires - now }).redirect(base.url)
                    } catch {
                        return res.status(401).send('Keycloak login could not be verified.')
                    }
                })()
            }
            if (profile && req.method === 'POST' && ['_login', '_login/logout', '_login/password'].includes(relative)) {
                if (!sameOrigin(req.headers)) return res.sendStatus(403)
                if (profile.keycloak && relative !== '_login/logout') return res.status(403).json({ error: 'Sign in through Keycloak.' })
                const changingPassword = relative === '_login/password'
                if (changingPassword && !user) return res.status(401).json({ error: 'Sign in to change your password.' })
                if (changingPassword && user.isAD) return res.status(403).json({ error: 'AD passwords are managed by Active Directory.' })
                const connection = sockets.get(req.get('x-dashboard-socket'))
                if (!connection?.socket.connected || connection.profile !== profile ||
                    connection.base.id !== base.id || connection.token !== token) {
                    return res.status(409).json({ error: 'The connection changed. Reload the page and try again.' })
                }
                if (relative === '_login/logout') {
                    endSession(profile, token)
                    res.clearCookie(cookieName(profile), cookieOptions(base))
                    if (profile.keycloak) {
                        return oidcConfig(profile).then(config => res.json({ dashboard: keycloak.logout(config,
                            profile.oidcSettings.keycloakClientId, new URL(login, oidcOrigin(profile)).href) }))
                            .catch(() => res.json({ dashboard: login }))
                    }
                    return res.json({ dashboard: login })
                }
                return form(req, res, async error => {
                    if (error) return next(error)
                    const { currentPassword, newPassword, confirmPassword } = req.body || {}
                    if (changingPassword) {
                        if (typeof newPassword !== 'string' || newPassword.length < 10 || newPassword.length > 256) {
                            return res.status(400).json({ error: 'The password must contain 10 to 256 characters.' })
                        }
                        if (newPassword !== confirmPassword) {
                            return res.status(400).json({ error: 'The new passwords do not match.' })
                        }
                    }
                    const now = Date.now()
                    for (const [ip, attempt] of profile.attempts) {
                        if (attempt.until <= now) profile.attempts.delete(ip)
                    }
                    const ip = req.socket.remoteAddress
                    const attempt = profile.attempts.get(ip) || { count: 0, until: now + 60_000 }
                    if (attempt.count >= 10 || (!profile.attempts.has(ip) && profile.attempts.size >= 1024)) {
                        return res.status(429).json({ error: 'Too many attempts. Try again in a minute.' })
                    }
                    attempt.count++
                    profile.attempts.set(ip, attempt)
                    try {
                        const requested = profile.store.user(changingPassword ? user.username : req.body?.username)
                        let ad
                        let account
                        let adConnectionFailed = false
                        if (!changingPassword && requested?.isAD) {
                            try { ad = await authenticateAD(profile.ldap, requested.username, req.body?.password) } catch (error) {
                                ad = null
                                adConnectionFailed = isActiveDirectoryConnectionError(error)
                            }
                            account = ad && profile.store.user(requested.username) === requested ? requested : null
                        } else {
                            account = changingPassword
                                ? await profile.store.authenticate(user.username, currentPassword)
                                : await profile.store.authenticate(req.body?.username, req.body?.password)
                        }
                        if (!account) return res.status(401).json({
                            error: changingPassword ? 'The current password is incorrect.' :
                                (adConnectionFailed ? 'Could not find the Active Directory server.' : 'Invalid username or password.')
                        })
                        if (profiles.get(profile.id) !== profile || matching(base).length !== 1) {
                            return res.status(409).json({ error: 'The configuration changed. Reload the page.' })
                        }
                        if (changingPassword) {
                            if (getUser(profile, token) !== account || !connection.socket.connected ||
                                sockets.get(connection.socket.id) !== connection) {
                                return res.status(409).json({ error: 'The connection changed. Reload the page and try again.' })
                            }
                            profile.store.changePassword(account, newPassword)
                            return res.clearCookie(cookieName(profile), cookieOptions(base)).json({ dashboard: login })
                        }
                        endSession(profile, token)
                        for (const [value, session] of profile.sessions) {
                            if (session.expires <= now) endSession(profile, value)
                        }
                        const key = randomBytes(32).toString('hex')
                        profile.sessions.set(key, { username: account.username, created: now, expires: now + lifetime, ...(ad ? { ad } : {}) })
                        return res.cookie(cookieName(profile), key, { ...cookieOptions(base), maxAge: lifetime })
                            .json({ dashboard: base.url })
                    } catch (authError) {
                        return next(authError)
                    }
                })
            }
            if (req.method !== 'GET' && req.method !== 'HEAD') return next()
            if (profile && relative === '_login') {
                if (profile.keycloak && !user) {
                    return (async () => {
                        try {
                            const config = await oidcConfig(profile)
                            const publicOrigin = oidcOrigin(profile)
                            const redirectUri = new URL(login + '/callback', publicOrigin).href
                            const request = await keycloak.start(config, redirectUri)
                            if (profiles.get(profile.id) !== profile || matching(base).length !== 1) return res.sendStatus(409)
                            for (const [state, transaction] of profile.transactions) if (transaction.expires <= Date.now()) profile.transactions.delete(state)
                            if (profile.transactions.size >= 1024) return res.sendStatus(429)
                            profile.transactions.set(request.state, { ...request, expires: Date.now() + 300000 })
                            const opts = { ...cookieOptions(base), sameSite: 'lax', secure: publicOrigin.startsWith('https://'), maxAge: 300000 }
                            return res.cookie(transactionCookie(profile), request.state, opts).redirect(request.url)
                        } catch {
                            return res.status(503).send('Keycloak login is unavailable. Check the authenticator configuration.')
                        }
                    })()
                }
                return res.send(dashboardHtml(base))
            }
            if (profile?.id === legacyProfileId && relative === 'login' && ![...ui.pages.values()].some(page => page.path === '/login')) {
                return res.redirect(login)
            }
            const pageAllowed = page => !profile || ((!profile.keycloak || user) && profile.store.can('page', page.id, user))
            const pages = [...ui.pages.values()].filter(page => page.type === 'ui-page')
            if (!relative) {
                const first = pages.sort((a, b) => a.order - b.order).find(page =>
                    pageAllowed(page) && page.visible !== false && page.visible !== 'false')
                if (!first && profile) return res.redirect(login)
                if (first?.path && first.path !== '/') return res.redirect(base.url + first.path)
                return res.send(dashboardHtml(base))
            }
            let decoded
            try {
                decoded = decodeURI(relative)
            } catch {
                return res.sendStatus(400)
            }
            const page = pages.find(item => item.path === '/' + decoded)
            if (!page) return res.sendStatus(404)
            if (!pageAllowed(page)) return user ? res.status(403).send('Access denied.') : res.redirect(login)
            return res.send(dashboardHtml(base))
        })
    }

    function mountAdmin() {
        const permission = RED.auth.needsPermission('flows.write')
        const select = (req, res, next) => {
            const selection = req.params.id
            const profile = profiles.get(selection)
            if (!profile) return res.status(404).json({ error: 'Login configuration not found.' })
            if (matching({ id: profile.dashboard }).length !== 1) return res.status(409).json({ error: 'Duplicate login configuration.' })
            req.loginProfile = profile
            return next()
        }
        RED.httpAdmin.get('/dashboard-login/api/:id', permission, select, (req, res) => {
            const profile = req.loginProfile
            res.set('Cache-Control', 'no-store').json({ ...command({ action: 'list' }, profile.id), targets: targets(profile), url: baseFor(profile)?.url })
        })
        RED.httpAdmin.post('/dashboard-login/api/:id', permission, express.json({ limit: '64kb' }), select, (req, res) => {
            if (!req.is('application/json') || !sameOrigin(req.headers)) return res.sendStatus(403)
            try {
                const profile = req.loginProfile
                return res.json({ ...command(req.body, profile.id), targets: targets(profile) })
            } catch (error) {
                return res.status(400).json({ error: error.message })
            }
        })
    }

    RED.events.on('flows:started', () => {
        for (const { socket } of sockets.values()) socket.conn.close()
    })
    Object.assign(this, { mount, mountAdmin, installTransport, ioMiddleware, attachDashboardMiddleware, command, configure, stamp, stampConnection, validate, matchesUser })
    services.set(RED.httpNode || RED.server, this)
  }
}

const createLogin = (RED, options) => new LoginService(RED, options)

module.exports = { LoginService, createLogin, getLogin: RED => services.get(RED.httpNode || RED.server) }
