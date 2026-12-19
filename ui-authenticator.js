'use strict'

module.exports = function (RED) {
    const { createLogin, getLogin } = require('./index')
    if (!getLogin(RED)) {
        if (!RED.server || !RED.httpNode) throw new Error('Dashboard authentication requires the Node-RED HTTP server.')
        const login = createLogin(RED, { userDir: RED.settings.userDir, origin: process.env.DASHBOARD_ORIGIN, autoAttach: true })
        login.installTransport(RED.server)
        login.mount(RED.httpNode)
        if (RED.httpAdmin && RED.auth) login.mountAdmin()
        RED.events.on('flows:started', login.attachDashboardMiddleware)
    }
    function ConfigNode(config) {
        RED.nodes.createNode(this, config)
        try {
            const login = getLogin(RED)
            if (!login) throw new Error('Configure createLogin in the application hosting Node-RED.')
            const close = login.configure({ ...config, keycloakSecret: this.credentials?.keycloakSecret })
            this.on('close', close)
        } catch (error) {
            this.error(error.message)
        }
    }
    function AdminNode(config) {
        RED.nodes.createNode(this, config)
        const login = getLogin(RED)
        if (!login) {
            this.status({ fill: 'red', shape: 'ring', text: 'integration unavailable' })
        }
        this.on('input', (msg, send, done) => {
            if (config.mode === 'validator') {
                try {
                    if (!login) throw new Error('Dashboard login integration is unavailable.')
                    send([login.validate(msg, config), null])
                } catch (error) {
                    send([null, { _msgid: msg._msgid, _validation: { allowed: false, reason: error.message } }])
                }
                return done()
            }
            try {
                if (!login) throw new Error('Configure createLogin in the application hosting Node-RED.')
                if (msg._client || msg._dashboardProof || msg._user || msg.req) throw new Error('Use a trusted administrative source.')
                const payload = msg.payload && typeof msg.payload === 'object' && !Array.isArray(msg.payload) ? msg.payload : {}
                const result = login.command(config.mode ? { ...payload, action: config.mode } : payload, config.loginConfig)
                send({ _msgid: msg._msgid, payload: result })
                done()
            } catch (error) {
                // Avoid propagating the original message, which can contain a password.
                send({ _msgid: msg._msgid, payload: { error: error.message } })
                done()
            }
        })
    }
    const credentials = { credentials: { keycloakSecret: { type: 'password' } } }
    RED.nodes.registerType('ui-authenticator-config', ConfigNode, credentials)
    RED.nodes.registerType('ui-authenticator', function (config) {
        if (config.dashboard && !Object.hasOwn(config, 'x') && !Object.hasOwn(config, 'y')) return ConfigNode.call(this, config)
        return AdminNode.call(this, config)
    }, credentials)
    RED.nodes.registerType('dashboard-authenticator', AdminNode)
    RED.nodes.registerType('dashboard-login', AdminNode)
    RED.nodes.registerType('dashboard-login-validate', function (config) {
        RED.nodes.createNode(this, config)
        this.on('input', (msg, send, done) => {
            try {
                const login = getLogin(RED)
                if (!login) throw new Error('Dashboard login integration is unavailable.')
                send([login.validate(msg, config), null])
            } catch (error) {
                send([null, { _msgid: msg._msgid, _validation: { allowed: false, reason: error.message } }])
            }
            done()
        })
    })
    // Keep existing node IDs, wires and credential keys while upgrading loaded flows.
    RED.events.on('flows:starting', event => {
        if (!Array.isArray(event?.config?.flows)) return
        for (const node of event.config.flows) {
            if (node.type === 'ui-authenticator' && node.dashboard && !Object.hasOwn(node, 'x') && !Object.hasOwn(node, 'y')) {
                node.type = 'ui-authenticator-config'
            } else if (node.type === 'dashboard-authenticator') {
                node.type = 'ui-authenticator'
            }
        }
    })
}
