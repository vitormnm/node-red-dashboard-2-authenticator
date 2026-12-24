'use strict'

const http = require('node:http')
const path = require('node:path')
const express = require('express')
const RED = require('node-red')
const { createLogin } = require('../../index')

const app = express()
const server = http.createServer(app)
const userDir = process.env.NODE_RED_USER_DIR || path.join(__dirname, 'nodered')
const adminRoot = '/red/admin'
const adminHash = process.env.NODE_RED_ADMIN_PASSWORD_HASH
let login
const settings = {
    httpAdminRoot: adminRoot + '/',
    httpNodeRoot: '/',
    uiHost: '127.0.0.1',
    uiPort: Number(process.env.PORT || 8000),
    userDir,
    flowFile: 'flows.json',
    dashboard: { ioMiddleware: (socket, next) => login.ioMiddleware(socket, next) }
}

if (adminHash) {
    settings.adminAuth = {
        type: 'credentials',
        users: [{ username: process.env.NODE_RED_ADMIN_USER || 'admin', password: adminHash, permissions: '*' }]
    }
}

RED.init(server, settings)
login = createLogin(RED, { userDir, origin: process.env.DASHBOARD_ORIGIN })
login.installTransport(server)
login.mountAdmin()

const localAddress = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])
const localHost = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i
app.use(adminRoot, (req, res, next) => {
    if (adminHash || (localAddress.has(req.socket.remoteAddress) && localHost.test(req.headers.host))) return next()
    return res.sendStatus(403)
}, RED.httpAdmin)

login.mount(app)
app.use(settings.httpNodeRoot, RED.httpNode)

RED.start().then(() => {
    server.listen(Number(process.env.PORT || 8000), process.env.HOST || '0.0.0.0', () => {
        const { address, port, family } = server.address()
        console.log(`Node-RED HTTP http://${family === 'IPv6' ? `[${address}]` : address}:${port}`)
    })
}).catch(error => {
    console.error(error)
    process.exitCode = 1
})

