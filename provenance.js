'use strict'

const { getLogin } = require('./index')

module.exports = function (RED) {
    const stamp = (socket, widgetId, msg) => {
        const login = getLogin(RED)
        return login ? login.stamp(socket, widgetId, msg) : msg
    }
    RED.plugins.registerPlugin('dashboard-login-provenance', {
        type: 'node-red-dashboard-2',
        hooks: { onAction: stamp, onChange: stamp, onSend: stamp,
            onAddConnectionCredentials(socket, msg) {
                const login = getLogin(RED)
                return login ? login.stampConnection(socket, msg) : msg
            },
            onIsValidConnection(socket, msg) {
                const login = getLogin(RED)
                return login ? login.matchesUser(socket, msg) : !msg?._client?.user
            },
            onCanSaveInStore(msg) {
                return !msg?._client?.user
            } }
    })
}
