'use strict'

const http = require('node:http')
const { generateKeyPairSync, createHash, sign, randomBytes } = require('node:crypto')

async function startMockKeycloak() {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'test-key', alg: 'RS256', use: 'sig' }
    const codes = new Map()
    let badSignature = false
    const wrongKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    let issuer
    const json = (res, data) => res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(data))
    const server = http.createServer(async (req, res) => {
        const url = new URL(req.url, issuer)
        if (url.pathname.endsWith('/.well-known/openid-configuration')) return json(res, {
            issuer, authorization_endpoint: issuer + '/auth', token_endpoint: issuer + '/token',
            userinfo_endpoint: issuer + '/userinfo', jwks_uri: issuer + '/jwks', end_session_endpoint: issuer + '/logout',
            response_types_supported: ['code'], subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'],
            token_endpoint_auth_methods_supported: ['none', 'client_secret_post']
        })
        if (url.pathname.endsWith('/jwks')) return json(res, { keys: [jwk] })
        if (url.pathname.endsWith('/auth')) {
            const code = randomBytes(16).toString('hex')
            codes.set(code, { nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge'),
                redirect: url.searchParams.get('redirect_uri'), clientId: url.searchParams.get('client_id') })
            const redirect = new URL(url.searchParams.get('redirect_uri'))
            redirect.searchParams.set('code', code)
            redirect.searchParams.set('state', url.searchParams.get('state'))
            return res.writeHead(302, { location: redirect.href }).end()
        }
        if (url.pathname.endsWith('/token')) {
            let body = ''
            for await (const chunk of req) body += chunk
            const params = new URLSearchParams(body)
            const entry = codes.get(params.get('code'))
            codes.delete(params.get('code'))
            if (!entry || entry.redirect !== params.get('redirect_uri') ||
                (entry.clientId === 'confidential' && params.get('client_secret') !== 'test-secret') ||
                createHash('sha256').update(params.get('code_verifier') || '').digest('base64url') !== entry.challenge) {
                return res.writeHead(400, { 'content-type': 'application/json' }).end('{"error":"invalid_grant"}')
            }
            const now = Math.floor(Date.now() / 1000)
            const head = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'test-key' })).toString('base64url')
            const payload = Buffer.from(JSON.stringify({ iss: issuer, sub: 'user-123', aud: entry.clientId,
                exp: now + 300, iat: now, nonce: entry.nonce, preferred_username: 'kc-user' })).toString('base64url')
            const jwt = head + '.' + payload + '.' + sign('RSA-SHA256', Buffer.from(head + '.' + payload), badSignature ? wrongKey : privateKey).toString('base64url')
            return json(res, { access_token: 'test-access-token', id_token: jwt, token_type: 'Bearer', expires_in: 300 })
        }
        if (url.pathname.endsWith('/userinfo') && req.headers.authorization === 'Bearer test-access-token') {
            return json(res, { sub: 'user-123', preferred_username: 'kc-user', name: 'Keycloak User',
                email: 'kc@example.com', groups: ['operators'], roles: ['operator'], custom: 'available', access_token: 'must-not-leak',
                realm_access: { roles: ['realm-role'] }, resource_access: { 'dashboard-client': { roles: ['client-role'] }, confidential: { roles: ['client-role'] } } })
        }
        res.writeHead(404).end()
    })
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    issuer = 'http://127.0.0.1:' + server.address().port + '/realms/test'
    return { server, issuer, setBadSignature: value => { badSignature = value } }
}

module.exports = { startMockKeycloak }
