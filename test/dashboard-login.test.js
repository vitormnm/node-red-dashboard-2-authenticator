'use strict'

const { spawn } = require('node:child_process')
const { EventEmitter, once } = require('node:events')
const { cp, mkdir, mkdtemp, readFile, rm, symlink, writeFile } = require('node:fs/promises')
const net = require('node:net')
const { tmpdir } = require('node:os')
const path = require('node:path')
const { randomBytes } = require('node:crypto')
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { startMockKeycloak } = require('./mock-keycloak.cjs')

const page = { public: 'c28ac92ff6b2c999', user: 'd5dca3a7ebb6c644', admin: '25dbe91d1e077f19' }
const primaryProfile = '2ccd427de853b8c0'
const secondProfile = 'bbbb222200000000'
const restrictedWidget = 'b5474e159db4e906'
const publicWidget = '1f55502a6fb5f983'

for (const standalone of [false, true]) test(`Dashboard settings, isolated sessions, route validation and user audit (${standalone ? 'standard Node-RED' : 'embedded'})`, { timeout: 45_000 }, async t => {
    const mockKeycloak = await startMockKeycloak()
    t.after(() => new Promise(resolve => mockKeycloak.server.close(resolve)))
    const probe = net.createServer()
    await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve))
    const port = String(probe.address().port)
    await new Promise(resolve => probe.close(resolve))
    const dir = await mkdtemp(path.join(tmpdir(), 'dashboard-login-'))
    const sockets = []
    const flowFile = path.join(dir, 'flows.json')
    await cp(path.join(__dirname, 'fixtures/flows.json'), flowFile)
    const flows = JSON.parse(await readFile(flowFile, 'utf8'))
    // Exercise automatic migration of existing node and configuration types.
    for (const node of flows) {
        if (node.type === 'ui-authenticator-config') node.type = 'ui-authenticator'
        else if (node.type === 'ui-authenticator') node.type = 'dashboard-authenticator'
    }
    for (let i = flows.length - 1; i >= 0; i--) {
        if (['ui-event', 'ui-control'].includes(flows[i].type)) flows.splice(i, 1)
    }
    if (!flows.some(node => node.id === publicWidget)) {
        const sample = flows.find(node => node.type === 'ui-number-input')
        const group = flows.find(node => node.type === 'ui-group' && node.page === page.public)
        const validatorId = '8e1bf082bf210099'
        flows.push({ ...sample, id: publicWidget, group: group.id, wires: [[validatorId]] },
            { id: validatorId, type: 'dashboard-authenticator', mode: 'validator', outputs: 2, z: flows[0].id, loginConfig: primaryProfile,
                allowedGroups: '', allowedRoles: '', wires: [[], []] })
    }
    const dashboard = flows.find(node => node.type === 'ui-base')
    Object.assign(flows.find(node => node.id === primaryProfile), {
        ldapUrl: standalone ? 'ldap://ad.example.com:389' : 'ldaps://ad.example.com', ldapBaseDN: 'DC=example,DC=com', ldapDomain: 'example.com'
    })
    // Number values are shared in this test so the login filter controls the broadcast recipients.
    dashboard.acceptsClientConfig = dashboard.acceptsClientConfig.filter(type => type !== 'ui-number-input')
    dashboard.acceptsClientConfig.push('ui-event')
    const secret = randomBytes(18).toString('hex')
    const viaNode = 'aabcdef123456789'
    const sessionInject = 'aabcdef123456780'
    const sessionInjectB = 'aabcdef123456781'
    const adminAudit = 'aabcdef123456782'
    flows.push(
        { id: 'aabcdef123456783', type: 'ui-authenticator', z: flows[0].id, loginConfig: primaryProfile, mode: 'upsert-user', wires: [[]] },
        { id: 'aabcdef123456784', type: 'dashboard-authenticator', z: flows[0].id, loginConfig: primaryProfile, mode: 'get-sessions', wires: [[adminAudit]] },
        { id: 'aabcdef123456785', type: 'dashboard-authenticator', z: flows[0].id, loginConfig: secondProfile, mode: 'get-sessions', wires: [[adminAudit]] },
        { id: sessionInject, type: 'inject', z: flows[0].id, props: [{ p: 'payload' }], payloadType: 'json', payload: '{"action":"delete-user","username":"operador"}', wires: [['aabcdef123456784']] },
        { id: sessionInjectB, type: 'inject', z: flows[0].id, props: [{ p: 'payload' }], payloadType: 'date', wires: [['aabcdef123456785']] },
        { id: adminAudit, type: 'function', z: flows[0].id, outputs: 0, wires: [], func: 'node.warn("TEST_SESSIONS " + JSON.stringify(msg.payload));' }
    )
    flows.push({
        id: viaNode, type: 'inject', z: flows[0].id, name: 'Cadastrar usuário de teste', props: [{ p: 'payload' }],
        payload: JSON.stringify({ username: 'operador', password: secret, roles: ['user'] }),
        payloadType: 'json', x: 170, y: 220, wires: [['aabcdef123456783']]
    })
    const publicButton = '6f95f0f653a71f1c'
    const publicForm = '6f95f0f653a71f1d'
    const dashboardTemplate = '6f95f0f653a71f1e'
    const eventValidator = '8e1bf082bf210014'
    const publicGroup = flows.find(node => node.type === 'ui-group' && node.page === page.public)
    const originalPage = flows.find(node => node.id === page.public)
    const originalWidget = flows.find(node => node.id === publicWidget)
    for (const [prefix, url] of [['bbbb', '/linha-b'], ['cccc', '/sem-login'], ['dddd', '/keycloak']]) {
        const id = suffix => prefix + suffix.padEnd(12, '0')
        flows.push(
            { ...dashboard, id: id('1'), path: url, name: url },
            { ...originalPage, id: id('3'), ui: id('1'), path: '/painel' },
            { ...publicGroup, id: id('4'), page: id('3') },
            { ...originalWidget, id: id('5'), group: id('4'), wires: [[]] }
        )
    }
    flows.push({ id: secondProfile, type: 'ui-authenticator', name: 'Line B', dashboard: 'bbbb100000000000' })
    flows.push({ id: 'dddd200000000000', type: 'ui-authenticator', name: 'Keycloak', dashboard: 'dddd100000000000',
        keycloakEnabled: true, keycloakIssuer: mockKeycloak.issuer, keycloakClientId: 'confidential',
        keycloakOrigin: 'http://127.0.0.1:' + port })
    const publicInput = flows.find(node => node.id === publicWidget)
    const validator = flows.find(node => node.type === 'dashboard-authenticator' && node.mode === 'validator' && publicInput.wires[0].includes(node.id))
    const audit = '8e1bf082bf210000'
    const wrongRoute = '8e1bf082bf210001'
    const unverified = '8e1bf082bf210002'
    const membershipValidator = '8e1bf082bf210003'
    validator.wires = [[audit], []]
    validator.allowedGroups = ''
    validator.allowedRoles = ''
    publicInput.wires[0].push(wrongRoute, membershipValidator)
    flows.push(
        { ...validator, id: wrongRoute, allowedGroups: 'other-group', wires: [[], [audit]] },
        { ...validator, id: membershipValidator, allowedGroups: 'maintenance,manutencao', wires: [[audit], [audit]] },
        { id: audit, z: validator.z, type: 'function', name: 'Test audit', outputs: 0, wires: [],
            func: 'node.warn("TEST_AUDIT " + JSON.stringify({ user: msg._client?.user, client: msg._client, payload: msg.payload, denial: msg._validation, legacy: Object.hasOwn(msg, "_user") }));' },
        { id: unverified, z: validator.z, type: 'inject', props: [{ p: 'payload' }, { p: '_user', v: '{"username":"unverified"}', vt: 'json' }],
            payloadType: 'num', payload: '29', wires: [[wrongRoute]] }
    )
    flows.push(
        { id: publicButton, type: 'ui-button', z: flows[0].id, group: publicGroup.id, order: 100, label: 'Teste',
            topic: '', topicType: 'str', payload: '', payloadType: 'str', wires: [[eventValidator]] },
        { id: publicForm, type: 'ui-form', z: flows[0].id, group: publicGroup.id, order: 101, label: 'Teste',
            options: [], formValue: {}, topic: '', topicType: 'str', wires: [[eventValidator]] },
        { id: dashboardTemplate, type: 'ui-template', z: flows[0].id, ui: dashboard.id, templateScope: 'widget:ui',
            format: '<div></div>', wires: [[eventValidator]] }
    )
    const eventNode = '8e1bf082bf210010'
    const controlNode = '8e1bf082bf210011'
    const controlInject = '8e1bf082bf210012'
    const eventAudit = '8e1bf082bf210013'
    const directAudit = '8e1bf082bf210015'
    const legacyValidator = '8e1bf082bf210016'
    const targetFunction = '8e1bf082bf210017'
    const targetText = '8e1bf082bf210018'
    const otherDashboardText = '8e1bf082bf210019'
    flows.push(
        { id: eventNode, type: 'ui-event', z: flows[0].id, ui: dashboard.id, wires: [[eventValidator, directAudit]] },
        { id: controlNode, type: 'ui-control', z: flows[0].id, ui: dashboard.id, events: 'all', wires: [[eventValidator, directAudit]] },
        { id: eventValidator, type: 'dashboard-authenticator', mode: 'validator', outputs: 2, z: flows[0].id, loginConfig: primaryProfile,
            allowedGroups: '', allowedRoles: '', wires: [[eventAudit], [eventAudit]] },
        { id: controlInject, type: 'inject', z: flows[0].id, props: [{ p: 'payload' }],
            payload: JSON.stringify({ pages: { show: [page.public] } }), payloadType: 'json', wires: [[controlNode]] },
        { id: eventAudit, type: 'function', z: flows[0].id, outputs: 0, wires: [],
            func: 'node.warn("TEST_UI_EVENT " + JSON.stringify({topic: msg.topic, payload: msg.payload, user: msg._client?.user, denial: msg._validation}));' },
        { id: directAudit, type: 'function', z: flows[0].id, outputs: 0, wires: [],
            func: 'node.warn("TEST_DIRECT " + JSON.stringify({topic: msg.topic, payload: msg.payload, user: msg._client?.user, client: msg._client, legacy: Object.hasOwn(msg, "_user")}));' },
        { id: legacyValidator, type: 'dashboard-login-validate', z: flows[0].id, loginConfig: primaryProfile,
            allowedGroups: '', allowedRoles: '', wires: [[directAudit], []] },
        { id: targetFunction, type: 'function', z: flows[0].id, outputs: 1, wires: [[targetText, otherDashboardText]],
            func: 'delete msg._client.socketId; delete msg._client.clientId; msg.payload = "private-user-value"; return msg;' },
        { id: targetText, type: 'ui-text', z: flows[0].id, group: publicGroup.id, label: 'User output', order: 110, wires: [] },
        { id: otherDashboardText, type: 'ui-text', z: flows[0].id, group: 'bbbb400000000000', label: 'Other Dashboard', order: 110, wires: [] }
    )
    publicInput.wires[0].push(directAudit)
    publicInput.wires[0].push(legacyValidator)
    publicInput.wires[0].push(targetFunction)
    flows.find(node => node.id === publicButton).wires[0].push(directAudit)
    flows.find(node => node.id === publicForm).wires[0].push(directAudit)
    flows.find(node => node.id === dashboardTemplate).wires[0].push(directAudit)
    flows.find(node => node.id === 'dddd500000000000').wires = [['dddd600000000000', 'dddd700000000000']]
    flows.push(
        { id: 'dddd600000000000', type: 'dashboard-authenticator', mode: 'validator', outputs: 2, z: flows[0].id,
            loginConfig: 'dddd200000000000', wires: [['dddd800000000000'], []] },
        { id: 'dddd700000000000', type: 'dashboard-authenticator', mode: 'validator', outputs: 2, z: flows[0].id,
            loginConfig: 'dddd200000000000', allowedGroups: 'denied', wires: [[], ['dddd800000000000']] },
        { id: 'dddd800000000000', type: 'function', z: flows[0].id, outputs: 0, wires: [],
            func: 'node.warn("TEST_KEYCLOAK " + JSON.stringify({user: msg._client?.user, client: msg._client, denial: msg._validation}));' }
    )
    await writeFile(flowFile, JSON.stringify(flows))
    await writeFile(path.join(dir, 'flows_cred.json'), JSON.stringify({ dddd200000000000: { keycloakSecret: 'test-secret' } }))
    await writeFile(path.join(dir, 'dashboard-login.json'), JSON.stringify({ users: [], rules: [
        { scope: 'page', id: page.public, mode: 'public', roles: [], groups: [] },
        { scope: 'page', id: page.user, mode: 'authenticated', roles: [], groups: [] },
        { scope: 'page', id: page.admin, mode: 'restricted', roles: [], groups: ['manutencao'] },
        { scope: 'group', id: flows.find(node => node.id === restrictedWidget).group,
            mode: 'restricted', roles: [], groups: ['manutencao'] }
    ] }))
    const modules = path.join(dir, 'node_modules')
    await mkdir(path.join(modules, '@vitormnm'), { recursive: true })
    await mkdir(path.join(modules, '@flowfuse'), { recursive: true })
    await symlink(path.join(__dirname, '..'), path.join(modules, '@vitormnm', 'node-red-dashboard-2-authenticator'), 'junction')
    await symlink(path.dirname(require.resolve('@flowfuse/node-red-dashboard/package.json')), path.join(modules, '@flowfuse', 'node-red-dashboard'), 'junction')
    let args = [path.join(__dirname, 'fixtures/embedded-host.cjs')]
    if (standalone) {
        await writeFile(path.join(dir, 'settings.js'), "module.exports = { httpAdminRoot: '/red/admin', httpNodeRoot: '/', flowFile: 'flows.json', credentialSecret: false }\n")
        args = [path.join(__dirname, '../node_modules/node-red/red.js'), '--userDir', dir, '--settings', path.join(dir, 'settings.js'), '--port', port]
    }
    const app = spawn(process.execPath, args, {
        cwd: path.join(__dirname, '..'),
        env: { ...process.env, NODE_OPTIONS: '--require ' + JSON.stringify(path.join(__dirname, 'mock-ldap-preload.cjs')),
            NODE_RED_USER_DIR: dir, PORT: port, HOST: '', DASHBOARD_ORIGIN: '', NODE_RED_ADMIN_PASSWORD_HASH: '' },
        stdio: ['ignore', 'pipe', 'pipe']
    })
    t.after(async () => {
        for (const socket of sockets) socket.terminate()
        if (app.exitCode === null) {
            app.kill()
            await once(app, 'exit')
        }
        await rm(dir, { recursive: true, force: true })
    })
    let logs = ''
    const url = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(logs || 'O servidor não iniciou.')), 12_000)
        const collect = chunk => {
            logs += String(chunk)
            const address = standalone ? /Server now running at http:\/\/127\.0\.0\.1:(\d+)/.exec(logs) : /Node-RED HTTP http:\/\/0\.0\.0\.0:(\d+)/.exec(logs)
            if (address && logs.includes('Started flows')) {
                clearTimeout(timer)
                resolve('http://127.0.0.1:' + address[1])
            }
        }
        app.stdout.on('data', collect)
        app.stderr.on('data', collect)
        app.once('error', error => { clearTimeout(timer); reject(error) })
        app.once('exit', () => { clearTimeout(timer); reject(new Error(logs)) })
    })

    const request = (route, options) => fetch(url + route, { redirect: 'manual', ...options })
    const apiRoot = '/red/admin/dashboard-login/api'
    const api = apiRoot + '/' + primaryProfile
    const apiB = apiRoot + '/' + secondProfile
    const login = '/dashboard/_login'
    const post = (route, body, cookie, type = 'application/json') => request(route, {
        method: 'POST', body, headers: { origin: url, 'content-type': type, ...(cookie ? { cookie } : {}) }
    })
    const command = body => post(api, JSON.stringify(body))
    const auth = (username, password) => post(login, new URLSearchParams({ username, password }),
        null, 'application/x-www-form-urlencoded')
    const nativePost = (route, socketId, body, cookie) => request(route, {
        method: 'POST', body: new URLSearchParams(body), headers: {
            origin: url, accept: 'application/json', 'x-dashboard-socket': socketId, ...(cookie ? { cookie } : {})
        }
    })

    function connect(cookie, base = '/dashboard', editKey) {
        const socket = new EventEmitter()
        const abort = new AbortController()
        socket.terminate = () => abort.abort()
        sockets.push(socket)
        const events = []
        const waiters = new Map()
        let socketId
        let sid
        let pending = Promise.resolve()
        const endpoint = base + '/socket.io/?EIO=4&transport=polling&clientId=test-client' +
            (editKey ? '&editKey=' + encodeURIComponent(editKey) : '')
        const exchange = (method, body, token = cookie) => request(endpoint + (sid ? '&sid=' + sid : ''), {
            method, body, signal: abort.signal, headers: { origin: url, ...(token ? { cookie: token } : {}) }
        })
        const sendPacket = (packet, token) => {
            pending = pending.then(() => exchange('POST', packet, token))
            return pending
        }
        async function receive() {
            try {
                const first = await exchange('GET')
                sid = JSON.parse((await first.text()).slice(1)).sid
                await sendPacket('40')
                while (!abort.signal.aborted) {
                    const response = await exchange('GET')
                    if (!response.ok) break
                    for (const packet of (await response.text()).split('\x1e')) {
                        if (packet === '1') return
                        if (packet.startsWith('40')) socketId = JSON.parse(packet.slice(2)).sid
                        if (packet === '2') await sendPacket('3')
                        if (packet.startsWith('42')) {
                            const event = JSON.parse(packet.slice(2))
                            events.push(event)
                            waiters.get(event[0])?.(event)
                        }
                    }
                }
            } catch (error) {
                if (!abort.signal.aborted) logs += '\nPolling client: ' + error.message
            } finally {
                socket.emit('close')
            }
        }
        receive()
        const next = event => {
            const previous = events.find(entry => entry[0] === event)
            if (previous) return Promise.resolve(previous)
            return new Promise((resolve, reject) => {
                const timer = setTimeout(() => reject(new Error('Evento não recebido: ' + event + '\n' + logs)), 3000)
                waiters.set(event, value => { clearTimeout(timer); resolve(value) })
            })
        }
        return { socket, events, next, get id() { return socketId },
            send: (...args) => sendPacket('42' + JSON.stringify(args)),
            sendWithCookie: (token, ...args) => sendPacket('42' + JSON.stringify(args), token) }
    }

    assert.equal((await request('/red/admin/')).status, 200)
    const editorNodes = await request('/red/admin/nodes', { headers: { accept: 'text/html' } })
    const editorHtml = await editorNodes.text()
    assert.ok(editorHtml.includes('data-template-name="ui-authenticator-config"'), logs)
    assert.ok(editorHtml.includes('data-template-name="ui-authenticator"'), logs)
    assert.ok(editorHtml.includes('data-template-name="dashboard-authenticator"'), logs)
    assert.ok(editorHtml.includes("paletteLabel: 'authenticator'"), logs)
    const editorPlugins = await (await request('/red/admin/plugins', { headers: { accept: 'text/html' } })).text()
    assert.match(editorPlugins, /description:\s*'Authenticator User'/)
    assert.match(editorPlugins, /auth:\s*true/)
    const deployedFlows = await (await request('/red/admin/flows')).json()
    assert.equal(deployedFlows.find(node => node.id === primaryProfile).type, 'ui-authenticator-config')
    assert.equal(deployedFlows.find(node => node.id === validator.id).type, 'ui-authenticator')
    assert.equal(deployedFlows.find(node => node.id === validator.id).loginConfig, primaryProfile)
    assert.ok(editorHtml.includes('<option value="validator">Validator</option>'), logs)
    assert.ok(editorHtml.includes('<summary>Modes Info</summary>'), logs)
    assert.equal((await request('/dashboard/anonymous_route')).status, 200, logs)
    const editResponse = await request(`/red/admin/dashboard/api/v1/${dashboard.id}/edit/${page.public}`, { method: 'PATCH' })
    assert.equal(editResponse.status, 200)
    const edit = await editResponse.json()
    const editorClient = connect(undefined, '/dashboard', edit.editKey)
    const invalidEditorClient = connect(undefined, '/dashboard', 'invalid-key')
    const [editorConfig, invalidEditorConfig] = await Promise.all([editorClient.next('ui-config'), invalidEditorClient.next('ui-config')])
    assert.equal(editorConfig[2].meta.wysiwyg.editKey, edit.editKey)
    assert.equal(editorConfig[2].meta.wysiwyg.page, page.public)
    assert.equal(invalidEditorConfig[2].meta.wysiwyg, undefined)
    assert.equal(invalidEditorConfig[2].pages[page.admin], undefined)
    const saveResponse = await request(`/red/admin/dashboard/api/v1/${dashboard.id}/flows`, {
        method: 'PATCH', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ key: edit.editKey, page: page.public, changes: { groups: [publicGroup] } })
    })
    assert.equal(saveResponse.status, 201, await saveResponse.text() + '\n' + logs)
    editorClient.socket.terminate()
    invalidEditorClient.socket.terminate()
    assert.equal((await request('/dashboard-login')).headers.get('location'), login)
    assert.equal((await request('/dashboard/login')).headers.get('location'), login)
    assert.equal((await request(login)).status, 200)
    assert.equal((await request('/dashboard/admin_route')).headers.get('location'), login)
    assert.equal((await request('/dashboard/_debug/datastore/' + restrictedWidget)).status, 404)
    assert.equal((await request(api)).status, 200)
    assert.equal((await (await request(api)).json()).url, '/dashboard')
    assert.equal((await (await request(apiB)).json()).url, '/linha-b')
    assert.deepEqual((await (await request(apiB)).json()).users, [])
    assert.equal((await request('/sem-login/painel')).status, 200)
    assert.equal((await request('/linha-b/painel')).headers.get('location'), '/linha-b/_login')
    const restrictedGroup = flows.find(node => node.id === restrictedWidget).group
    assert.equal((await command({ action: 'set-rule', scope: 'group', id: restrictedGroup,
        mode: 'restricted', groups: ['manutencao'], visibility: 'title-only' })).status, 200)
    const change = { action: 'upsert-user', username: 'supervisor', password: secret, roles: ['supervisor-role'], groups: ['manutencao'], level: 2 }
    assert.equal((await request(api, {
        method: 'POST', body: JSON.stringify(change), headers: { 'content-type': 'application/json' }
    })).status, 403)
    assert.equal((await command(change)).status, 200)
    assert.equal((await command({ action: 'add-catalog-entry', kind: 'roles', name: 'engineering' })).status, 200)
    assert.equal((await command({ action: 'add-catalog-entry', kind: 'groups', name: 'maintenance' })).status, 200)
    assert.equal((await command({ action: 'delete-catalog-entry', kind: 'groups', name: 'maintenance' })).status, 400)
    assert.equal((await command({ action: 'delete-catalog-entry', kind: 'roles', name: 'supervisor-role' })).status, 200)
    const catalog = (await (await request(api)).json()).catalog
    assert.deepEqual(catalog.roles, ['engineering'])
    assert.deepEqual(catalog.groups, ['maintenance', 'manutencao'])
    assert.deepEqual((await (await request(apiB)).json()).catalog, { roles: [], groups: [] })
    assert.equal((await command({ action: 'delete-catalog-entry', kind: 'roles', name: 'engineering' })).status, 200)
    const duplicate = await command({ ...change, createOnly: true })
    assert.equal(duplicate.status, 400)
    assert.match((await duplicate.json()).error, /already exists/)

    assert.equal((await request('/red/admin/inject/' + viaNode, { method: 'POST' })).status, 200)
    let users
    for (let attempt = 0; attempt < 20; attempt++) {
        users = (await (await request(api)).json()).users
        if (users.some(user => user.username === 'operador')) break
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.deepEqual(users.map(user => user.username).sort(), ['operador', 'supervisor'])
    assert.doesNotMatch(await readFile(path.join(dir, 'dashboard_authenticator', 'dashboard-authenticator.json'), 'utf8'), new RegExp(secret))
    const guest = connect()
    await guest.next('ui-config')
    const nativeCredentials = { username: 'operador', password: secret }
    assert.equal((await auth('operador', secret)).status, 409)
    assert.equal((await nativePost(login, guest.id, { ...nativeCredentials, password: 'senha-errada' })).status, 401)
    assert.equal((await nativePost(login, 'conexao-inexistente', nativeCredentials)).status, 409)
    const operator = await nativePost(login, guest.id, nativeCredentials)
    assert.equal(operator.status, 200)
    const operatorCookie = operator.headers.get('set-cookie').split(';')[0]
    const supervisor = await nativePost(login, guest.id, { username: 'supervisor', password: secret })
    assert.equal(supervisor.status, 200)
    assert.match(supervisor.headers.get('set-cookie'), /Path=\/dashboard;[^\n]*HttpOnly; SameSite=Strict/)
    const supervisorCookie = supervisor.headers.get('set-cookie').split(';')[0]
    assert.equal((await request('/dashboard/admin_route', { headers: { cookie: operatorCookie } })).status, 403)
    assert.equal((await request('/dashboard/user_route', { headers: { cookie: operatorCookie } })).status, 200)
    assert.equal((await request('/dashboard/admin_route', { headers: { cookie: supervisorCookie } })).status, 200)

    const operatorClient = connect(operatorCookie)
    const supervisorClient = connect(supervisorCookie)
    const [guestConfig, operatorConfig, supervisorConfig] = (await Promise.all(
        [guest, operatorClient, supervisorClient].map(client => client.next('ui-config'))
    )).map(event => event[2])
    assert.equal((await request('/red/admin/inject/' + sessionInject, { method: 'POST' })).status, 200)
    assert.equal((await request('/red/admin/inject/' + sessionInjectB, { method: 'POST' })).status, 200)
    for (let attempt = 0; attempt < 30 && [...logs.matchAll(/TEST_SESSIONS /g)].length < 2; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    const sessionResults = [...logs.matchAll(/TEST_SESSIONS (\[.*\])/g)].map(match => JSON.parse(match[1]))
    assert.equal(sessionResults.length, 2)
    const activeSessions = sessionResults.find(result => result.length)
    assert.deepEqual(sessionResults.find(result => !result.length), [])
    const operatorSession = activeSessions.find(entry => entry.username === 'operador')
    assert.deepEqual(operatorSession.roles, ['user'])
    assert.ok(operatorSession.loggedInAt && operatorSession.expiresAt)
    const operatorConnection = operatorSession.clients.find(client => client.socketId === operatorClient.id)
    assert.equal(operatorConnection.clientId, 'test-client')
    assert.match(operatorConnection.socketIp, /^(::ffff:)?127\.0\.0\.1$/)
    assert.ok(!JSON.stringify(activeSessions).includes(operatorCookie.split('=')[1]))
    assert.equal((await operatorClient.send('ui-event', eventNode, { topic: '$pageview', _user: { username: 'forged' }, payload: { page: { id: page.public } } })).status, 200)
    assert.equal((await operatorClient.send('ui-event', eventNode, { topic: '$spoof', _client: { user: { username: 'forged' } } })).status, 200)
    assert.equal((await operatorClient.send('ui-event', eventNode, { topic: '$bad-client', _client: { socketId: 'wrong-socket' } })).status, 200)
    assert.equal((await operatorClient.send('ui-control', controlNode, 'change', { page: 0, name: 'anonymous_route' })).status, 200)
    assert.equal((await request('/red/admin/inject/' + controlInject, { method: 'POST' })).status, 200)
    await operatorClient.next('ui-control:' + controlNode)
    for (let attempt = 0; attempt < 30 && (!logs.includes('$pageview') || !logs.includes('TEST_UI_EVENT {"payload":"change"')); attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.match(logs, /TEST_UI_EVENT .*\$pageview/)
    assert.match(logs, /TEST_UI_EVENT .*"payload":"change"/)
    assert.match(logs, /TEST_UI_EVENT .*\$pageview.*"username":"operador"/)
    assert.match(logs, /TEST_UI_EVENT .*"payload":"change".*"username":"operador"/)
    const previousDenials = [...logs.matchAll(/TEST_UI_EVENT .*"allowed":false/g)].length
    await guest.send('ui-event', eventNode, { topic: '$guest', payload: { page: { id: page.public } } })
    for (let attempt = 0; attempt < 30 && [...logs.matchAll(/TEST_UI_EVENT .*"allowed":false/g)].length < previousDenials + 1; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.equal([...logs.matchAll(/TEST_UI_EVENT .*"allowed":false/g)].length, previousDenials + 1)
    await operatorClient.send('widget-action', publicButton, { _event: { type: 'click' } })
    await operatorClient.send('widget-action', publicForm, { _event: 'submit', payload: { field: 'value' } })
    await operatorClient.send('widget-action', dashboardTemplate, { payload: 'dashboard-scope' })
    for (let attempt = 0; attempt < 30 && !logs.includes('"widgetId":"' + publicForm + '"'); attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.ok(logs.includes('"widgetId":"' + publicButton + '"'))
    assert.ok(logs.includes('"widgetId":"' + publicForm + '"'))
    for (let attempt = 0; attempt < 30 && [...logs.matchAll(/TEST_DIRECT .*"username":"operador"/g)].length < 4; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.ok([...logs.matchAll(/TEST_DIRECT .*"username":"operador"/g)].length >= 4)
    assert.doesNotMatch(logs, /TEST_DIRECT .*"username":"forged"/)
    assert.doesNotMatch(logs, /TEST_DIRECT .*"legacy":true/)
    assert.doesNotMatch(logs, /TEST_DIRECT .*\$bad-client.*"username"/)
    assert.match(logs, /TEST_DIRECT .*\$pageview.*"username":"operador"/)
    assert.match(logs, /TEST_DIRECT .*\$spoof.*"client":.*"user":.*"username":"operador"/)
    assert.doesNotMatch(logs, /TEST_DIRECT .*\$spoof.*"client":.*"username":"forged"/)
    assert.match(logs, /TEST_DIRECT .*"payload":"change".*"username":"operador"/)
    assert.match(logs, new RegExp('TEST_DIRECT .*"username":"operador".*"widgetId":"' + publicButton + '"'))
    assert.match(logs, new RegExp('TEST_DIRECT .*"username":"operador".*"widgetId":"' + publicForm + '"'))
    for (let attempt = 0; attempt < 30 && !logs.includes('"payload":"dashboard-scope"'); attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.match(logs, /TEST_DIRECT .*"payload":"dashboard-scope".*"username":"operador"/)
    assert.equal((await request('/red/admin/')).status, 200)
    const loginPage = 'ff-login-page-' + dashboard.id
    assert.deepEqual(Object.keys(guestConfig.pages).sort(), [page.public, loginPage].sort())
    assert.deepEqual(Object.keys(operatorConfig.pages).sort(), [page.public, page.user, loginPage].sort())
    assert.equal(Object.keys(supervisorConfig.pages).length, 4)
    assert.ok(!guestConfig.widgets[publicButton] && !guestConfig.widgets[publicForm])
    assert.ok(operatorConfig.widgets[publicButton] && operatorConfig.widgets[publicForm])
    assert.ok(!guestConfig.widgets[restrictedWidget] && !operatorConfig.widgets[restrictedWidget])
    assert.equal(guestConfig.groups[restrictedGroup].showTitle, true)
    assert.equal(operatorConfig.groups[restrictedGroup].showTitle, true)
    assert.ok(supervisorConfig.widgets[restrictedWidget])
    guest.send('widget-load', publicWidget)
    await guest.next('widget-load:' + publicWidget)
    supervisorClient.send('widget-load', restrictedWidget)
    await supervisorClient.next('widget-load:' + restrictedWidget)

    const secondOperator = connect(operatorCookie)
    await secondOperator.next('ui-config')
    guest.send('widget-change', publicWidget, 41)
    operatorClient.send('widget-change', publicWidget, 42)
    const operatorPrivate = (await operatorClient.next('msg-input:' + targetText))[1]
    const secondPrivate = (await secondOperator.next('msg-input:' + targetText))[1]
    assert.equal(operatorPrivate.payload, 'private-user-value')
    assert.equal(secondPrivate.payload, 'private-user-value')
    assert.ok(!operatorPrivate._client?.user && !operatorPrivate._user && !operatorPrivate._dashboardProof)
    assert.ok(!guest.events.some(event => event[0] === 'msg-input:' + targetText))
    assert.ok(!supervisorClient.events.some(event => event[0] === 'msg-input:' + targetText))
    const widgetSync = (await guest.next('widget-sync:' + publicWidget))[1]
    assert.equal(widgetSync.payload, 42)
    assert.ok(!widgetSync._dashboardProof && !widgetSync._user)
    assert.ok(!widgetSync._client?.user)
    assert.equal((await supervisorClient.next('widget-sync:' + publicWidget))[1].payload, 42)
    supervisorClient.send('widget-change', publicWidget, 44)
    assert.equal((await request('/red/admin/inject/' + unverified, { method: 'POST' })).status, 200)
    let audits
    for (let attempt = 0; attempt < 30; attempt++) {
        audits = [...logs.matchAll(/TEST_AUDIT (\{.*\})/g)].map(match => JSON.parse(match[1]))
        if (audits.length >= 7) break
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    const validated = audits.find(event => event.user)
    assert.equal(validated.legacy, false)
    assert.equal(validated?.payload, 42)
    assert.equal(validated.user.username, 'operador')
    assert.equal(validated.client.user.username, 'operador')
    assert.match(validated.client.user.userId, /^authenticator:/)
    assert.deepEqual(validated.user.ad, { isAD: false, groups: [], displayName: null, email: null })
    assert.equal(validated.user.socketId, operatorClient.id)
    assert.match(validated.user.sessionFingerprint, /^[a-f0-9]{16}$/)
    assert.ok(!JSON.stringify(validated.user).includes(operatorCookie.split('=')[1]))
    assert.equal(validated.user.dashboard.url, '/dashboard')
    assert.equal(validated.user.route, '/dashboard/anonymous_route')
    assert.equal(validated.user.group.id, publicGroup.id)
    assert.deepEqual(validated.user.roles, ['user'])
    assert.ok(audits.some(event => /provenance/.test(event.denial?.reason)))
    assert.ok(audits.some(event => /group allowed/.test(event.denial?.reason)))
    assert.equal(audits.filter(event => event.payload === 44 && event.user?.username === 'supervisor').length, 2)
    const secondSupervisor = connect(supervisorCookie)
    await secondSupervisor.next('ui-config')
    supervisorClient.send('widget-change', restrictedWidget, 43)
    assert.equal((await secondSupervisor.next('widget-sync:' + restrictedWidget))[1].payload, 43)
    assert.ok([guest, operatorClient].every(client =>
        !client.events.some(event => event[0] === 'widget-sync:' + restrictedWidget)))
    const changedCookie = supervisorCookie.split('=')[0] + '=' + randomBytes(32).toString('hex')
    const changedConnection = once(secondSupervisor.socket, 'close')
    assert.equal((await secondSupervisor.sendWithCookie(changedCookie, 'widget-change', restrictedWidget, 99)).status, 401)
    await changedConnection
    assert.ok(!supervisorClient.events.some(event => event[0] === 'widget-sync:' + restrictedWidget && event[1]?.payload === 99))

    const closed = once(supervisorClient.socket, 'close')
    assert.equal((await nativePost(login + '/logout', guest.id, {}, supervisorCookie)).status, 409)
    const logout = await nativePost(login + '/logout', supervisorClient.id, {}, supervisorCookie)
    assert.equal(logout.status, 200)
    await closed
    assert.equal((await request('/dashboard/admin_route', { headers: { cookie: supervisorCookie } })).status, 302)

    const rule = { action: 'set-rule', scope: 'page', id: page.user, mode: 'deny' }
    assert.equal((await command(rule)).status, 200)
    assert.equal((await request('/dashboard/user_route', { headers: { cookie: operatorCookie } })).status, 403)

    const lineGuest = connect(operatorCookie, '/linha-b')
    const openClient = connect(undefined, '/sem-login')
    const [lineConfig, openConfig] = await Promise.all([lineGuest.next('ui-config'), openClient.next('ui-config')])
    assert.equal(lineConfig[1], 'bbbb100000000000')
    assert.deepEqual(Object.keys(lineConfig[2].pages), ['ff-login-page-bbbb100000000000'])
    assert.equal(openConfig[1], 'cccc100000000000')
    assert.deepEqual(Object.keys(openConfig[2].pages), ['cccc300000000000'])
    openClient.send('widget-load', 'cccc500000000000')
    await openClient.next('widget-load:cccc500000000000')
    assert.equal((await nativePost('/linha-b/_login', lineGuest.id, nativeCredentials, operatorCookie)).status, 401)
    assert.equal((await nativePost('/linha-b/_login', guest.id, nativeCredentials)).status, 409)
    assert.equal((await post(apiB, JSON.stringify({ ...nativeCredentials, action: 'upsert-user' }))).status, 200)
    const lineAuth = await nativePost('/linha-b/_login', lineGuest.id, nativeCredentials)
    assert.equal(lineAuth.status, 200)
    const lineCookie = lineAuth.headers.get('set-cookie').split(';')[0]
    assert.notEqual(lineCookie.split('=')[0], operatorCookie.split('=')[0])
    assert.equal((await request('/linha-b/painel', { headers: { cookie: lineCookie } })).status, 200)
    assert.equal((await request('/dashboard/user_route', { headers: { cookie: lineCookie } })).status, 302)
    assert.equal((await post(apiB, JSON.stringify(rule))).status, 400)
    const lineClient = connect(lineCookie, '/linha-b')
    assert.ok((await lineClient.next('ui-config'))[2].widgets.bbbb500000000000)
    const sessionCount = [...logs.matchAll(/TEST_SESSIONS /g)].length
    assert.equal((await request('/red/admin/inject/' + sessionInjectB, { method: 'POST' })).status, 200)
    for (let attempt = 0; attempt < 30 && [...logs.matchAll(/TEST_SESSIONS /g)].length === sessionCount; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    const lineSessions = [...logs.matchAll(/TEST_SESSIONS (\[.*\])/g)].map(match => JSON.parse(match[1])).at(-1)
    assert.equal(lineSessions.length, 1)
    assert.equal(lineSessions[0].username, 'operador')
    assert.equal(lineSessions[0].clients[0].socketId, lineClient.id)
    assert.notEqual(lineSessions[0].clients[0].socketId, operatorClient.id)
    lineClient.send('widget-load', 'bbbb500000000000')
    await lineClient.next('widget-load:bbbb500000000000')
    const operatorAgain = connect(operatorCookie)
    await operatorAgain.next('ui-config')
    await operatorAgain.send('widget-change', publicWidget, 46)
    await operatorAgain.next('msg-input:' + targetText)
    assert.ok(!lineClient.events.some(event => event[0] === 'msg-input:' + otherDashboardText))

    await t.test('A signed-in user can change only their own Dashboard password', async () => {
        const route = login + '/password'
        const account = connect(operatorCookie)
        const [, , config] = await account.next('ui-config')
        assert.ok(Object.values(config.widgets).some(widget => widget.props?.format?.includes('Change password')))
        const newPassword = randomBytes(18).toString('hex')
        const fields = { currentPassword: secret, newPassword, confirmPassword: newPassword, username: 'supervisor' }
        assert.equal((await nativePost(route, guest.id, fields)).status, 401)
        assert.equal((await nativePost(route, lineClient.id, fields, operatorCookie)).status, 409)
        assert.equal((await nativePost(route, account.id, { ...fields, confirmPassword: 'different' }, operatorCookie)).status, 400)
        assert.equal((await nativePost(route, account.id, { ...fields, currentPassword: 'incorrect' }, operatorCookie)).status, 401)
        const disconnected = once(account.socket, 'close')
        const updated = await nativePost(route, account.id, fields, operatorCookie)
        assert.equal(updated.status, 200)
        assert.deepEqual(await updated.json(), { dashboard: login })
        await disconnected
        assert.equal((await (await request(login + '/session', { headers: { cookie: operatorCookie } })).json()).username, null)
        assert.equal((await request('/linha-b/painel', { headers: { cookie: lineCookie } })).status, 200)
        const nextGuest = connect()
        await nextGuest.next('ui-config')
        assert.equal((await nativePost(login, nextGuest.id, nativeCredentials)).status, 401)
        assert.equal((await nativePost(login, nextGuest.id, { ...nativeCredentials, password: newPassword })).status, 200)
        assert.equal((await nativePost(login, nextGuest.id, { username: 'supervisor', password: secret })).status, 200)
        const stored = await readFile(path.join(dir, 'dashboard_authenticator', 'dashboard-authenticator.json'), 'utf8')
        assert.ok(!stored.includes(newPassword))
    })
    await t.test('An AD user authenticates and receives directory identity', async () => {
        assert.equal((await command({ action: 'upsert-user', username: 'ad.operator', isAD: true, roles: ['operator'], groups: [] })).status, 200)
        const adGuest = connect()
        await adGuest.next('ui-config')
        assert.equal((await nativePost(login, adGuest.id, { username: 'ad.operator', password: 'wrong' })).status, 401)
        const response = await nativePost(login, adGuest.id, { username: 'ad.operator', password: 'valid-ad-password' })
        assert.equal(response.status, 200)
        const cookie = response.headers.get('set-cookie').split(';')[0]
        const session = await (await request(login + '/session', { headers: { cookie } })).json()
        assert.equal(session.isAD, true)
        const client = connect(cookie)
        await client.next('ui-config')
        await client.send('widget-change', publicWidget, 37)
        for (let attempt = 0; attempt < 30 && !/TEST_AUDIT .*"username":"ad.operator"/.test(logs); attempt++) {
            await new Promise(resolve => setTimeout(resolve, 50))
        }
        const adEvent = [...logs.matchAll(/TEST_AUDIT (\{.*\})/g)].map(match => JSON.parse(match[1]))
            .find(event => event.user?.username === 'ad.operator')
        assert.equal(adEvent.user.ad.isAD, true)
        assert.equal(adEvent.client.user.ad.isAD, true)
        assert.deepEqual(adEvent.user.ad.groups, ['CN=Production,DC=example,DC=com'])
        assert.equal(adEvent.user.ad.displayName, 'AD Operator')
        assert.equal(adEvent.user.ad.email, 'ad@example.com')
        assert.equal(Object.hasOwn(adEvent.user, 'isAD'), false)
        assert.equal(Object.hasOwn(adEvent.user, 'adGroups'), false)
        const previousSessions = [...logs.matchAll(/TEST_SESSIONS /g)].length
        assert.equal((await request('/red/admin/inject/' + sessionInject, { method: 'POST' })).status, 200)
        for (let attempt = 0; attempt < 30 && [...logs.matchAll(/TEST_SESSIONS /g)].length === previousSessions; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 50))
        }
        const sessions = [...logs.matchAll(/TEST_SESSIONS (\[.*\])/g)].map(match => JSON.parse(match[1])).at(-1)
        assert.deepEqual(sessions.find(entry => entry.username === 'ad.operator').ad, adEvent.user.ad)
        assert.equal((await nativePost(login + '/password', client.id, {}, cookie)).status, 403)
        assert.ok(!(await readFile(path.join(dir, 'dashboard_authenticator', 'dashboard-authenticator.json'), 'utf8')).includes('valid-ad-password'))
    })
    await t.test('Keycloak login validates OIDC and authorizes each Dashboard event', async () => {
        assert.equal((await request('/keycloak/painel')).headers.get('location'), '/keycloak/_login')
        assert.equal((await post('/keycloak/_login', new URLSearchParams({ username: 'operator', password: 'password' }), null,
            'application/x-www-form-urlencoded')).status, 403)
        const loginStart = await request('/keycloak/_login')
        assert.equal(loginStart.status, 302)
        const authUrl = new URL(loginStart.headers.get('location'))
        assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256')
        assert.equal(authUrl.searchParams.get('redirect_uri'), url + '/keycloak/_login/callback')
        const transactionCookie = loginStart.headers.get('set-cookie').split(';')[0]
        const auth = await fetch(authUrl, { redirect: 'manual' })
        const callback = new URL(auth.headers.get('location'))
        const invalid = new URL(callback)
        invalid.searchParams.set('state', 'invalid')
        assert.equal((await fetch(invalid, { redirect: 'manual', headers: { cookie: transactionCookie } })).status, 400)
        const result = await fetch(callback, { redirect: 'manual', headers: { cookie: transactionCookie } })
        assert.equal(result.status, 302, await result.text())
        assert.equal((await fetch(callback, { redirect: 'manual', headers: { cookie: transactionCookie } })).status, 400)
        const cookies = result.headers.getSetCookie()
        const sessionCookie = cookies.find(cookie => cookie.includes('ff_dashboard_') && !cookie.includes('_oidc='))?.split(';')[0]
        assert.ok(sessionCookie)
        assert.equal((await request('/keycloak/painel', { headers: { cookie: sessionCookie } })).status, 200)
        assert.equal((await request('/dashboard/user_route', { headers: { cookie: sessionCookie } })).status, 302)
        assert.equal((await (await request('/keycloak/_login/session', { headers: { cookie: sessionCookie } })).json()).username, 'kc-user')
        const client = connect(sessionCookie, '/keycloak')
        await client.next('ui-config')
        await client.send('widget-change', 'dddd500000000000', 77)
        for (let attempt = 0; attempt < 40 && [...logs.matchAll(/TEST_KEYCLOAK /g)].length < 2; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 50))
        }
        const events = [...logs.matchAll(/TEST_KEYCLOAK (\{.*\})/g)].map(match => JSON.parse(match[1]))
        const accepted = events.find(event => event.user)
        assert.equal(accepted.user.username, 'kc-user')
        assert.equal(accepted.client.user.username, 'kc-user')
        assert.equal(accepted.client.user.keycloak.custom, 'available')
        assert.equal(accepted.user.keycloak.custom, 'available')
        assert.deepEqual(accepted.user.groups, ['operators'])
        assert.deepEqual(accepted.user.roles, ['operator', 'realm-role', 'client-role'])
        assert.ok(!JSON.stringify(accepted.user).includes('must-not-leak'))
        assert.ok(events.some(event => /group allowed/.test(event.denial?.reason)))
        const logout = await nativePost('/keycloak/_login/logout', client.id, {}, sessionCookie)
        assert.equal(logout.status, 200)
        assert.match((await logout.json()).dashboard, /\/logout\?/)
        assert.equal((await request('/keycloak/painel', { headers: { cookie: sessionCookie } })).status, 302)
        mockKeycloak.setBadSignature(true)
        const retry = await request('/keycloak/_login')
        const retryCookie = retry.headers.get('set-cookie').split(';')[0]
        const retryAuth = await fetch(retry.headers.get('location'), { redirect: 'manual' })
        const invalidSignature = await fetch(retryAuth.headers.get('location'), { redirect: 'manual', headers: { cookie: retryCookie } })
        assert.equal(invalidSignature.status, 401)
        mockKeycloak.setBadSignature(false)
    })
    await t.test('Deploy persists migrated types and retains Keycloak credentials', async () => {
        const current = await (await request('/red/admin/flows')).json()
        const deploy = await request('/red/admin/flows', { method: 'POST',
            headers: { 'content-type': 'application/json', 'node-red-deployment-type': 'full' }, body: JSON.stringify(current) })
        assert.equal(deploy.status, 204, await deploy.text())
        const saved = JSON.parse(await readFile(flowFile, 'utf8'))
        assert.equal(saved.find(node => node.id === primaryProfile).type, 'ui-authenticator-config')
        assert.equal(saved.find(node => node.id === validator.id).type, 'ui-authenticator')
        const start = await request('/keycloak/_login')
        assert.equal(start.status, 302)
        const cookie = start.headers.get('set-cookie').split(';')[0]
        const auth = await fetch(start.headers.get('location'), { redirect: 'manual' })
        const callback = await fetch(auth.headers.get('location'), { redirect: 'manual', headers: { cookie } })
        assert.equal(callback.status, 302, await callback.text())
    })
    await t.test('Layout editor saves a group change', async () => {
        const start = await request(`/red/admin/dashboard/api/v1/${dashboard.id}/edit/${page.public}`, { method: 'PATCH' })
        assert.equal(start.status, 200)
        const { editKey } = await start.json()
        const newWidth = Number(publicGroup.width) + 1
        const save = await request(`/red/admin/dashboard/api/v1/${dashboard.id}/flows`, {
            method: 'PATCH', headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ key: editKey, page: page.public, changes: { groups: [{ ...publicGroup, width: newWidth }] } })
        })
        assert.equal(save.status, 200, await save.text() + '\n' + logs)
        const savedFlows = await (await request('/red/admin/flows')).json()
        assert.equal(savedFlows.find(node => node.id === publicGroup.id).width, newWidth)
    })
})
