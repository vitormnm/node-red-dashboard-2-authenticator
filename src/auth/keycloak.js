'use strict'

const oidc = require('openid-client')

async function discover(settings) {
    const issuer = new URL(settings.keycloakIssuer)
    if (!['http:', 'https:'].includes(issuer.protocol) || issuer.username || issuer.password || issuer.search || issuer.hash || !settings.keycloakClientId) {
        throw new Error('Configure the Keycloak realm URL and client ID.')
    }
    const execute = [oidc.enableNonRepudiationChecks]
    if (issuer.protocol === 'http:') execute.push(oidc.allowInsecureRequests)
    return oidc.discovery(issuer, settings.keycloakClientId, settings.keycloakSecret || undefined, undefined, { execute, timeout: 10 })
}

async function start(config, redirectUri) {
    const verifier = oidc.randomPKCECodeVerifier()
    const state = oidc.randomState()
    const nonce = oidc.randomNonce()
    const url = oidc.buildAuthorizationUrl(config, { redirect_uri: redirectUri, response_type: 'code', scope: 'openid profile email',
        state, nonce, code_challenge: await oidc.calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256' })
    return { state, nonce, verifier, redirectUri, url: url.href }
}

function safeClaims(value, depth = 0) {
    if (depth > 8 || value === null || typeof value !== 'object') return value
    if (Array.isArray(value)) return value.map(item => safeClaims(item, depth + 1))
    const result = Object.create(null)
    for (const [key, item] of Object.entries(value)) {
        if (/^(?:__proto__|constructor|prototype|.*(?:token|secret|password|credential).*|nonce|at_hash|c_hash)$/i.test(key)) continue
        result[key] = safeClaims(item, depth + 1)
    }
    return result
}

async function finish(config, callback, transaction) {
    const tokens = await oidc.authorizationCodeGrant(config, callback, {
        expectedState: transaction.state, expectedNonce: transaction.nonce, pkceCodeVerifier: transaction.verifier
    })
    const id = tokens.claims()
    if (!id?.sub || !tokens.access_token) throw new Error('Keycloak did not return an authenticated user.')
    const info = await oidc.fetchUserInfo(config, tokens.access_token, id.sub)
    const claims = safeClaims({ ...id, ...info })
    const strings = value => Array.isArray(value) ? value.filter(item => typeof item === 'string') : []
    const clientId = config.clientMetadata().client_id
    const roles = [...new Set([...strings(claims.roles), ...strings(claims.realm_access?.roles),
        ...strings(claims.resource_access?.[clientId]?.roles)])]
    const groups = [...new Set(strings(claims.groups))]
    const username = typeof claims.preferred_username === 'string' ? claims.preferred_username : id.sub
    return { user: { username, roles, groups, keycloak: claims }, expires: id.exp * 1000 }
}

function logout(config, clientId, redirectUri) {
    if (!config.serverMetadata().end_session_endpoint) return redirectUri
    return oidc.buildEndSessionUrl(config, { client_id: clientId, post_logout_redirect_uri: redirectUri }).href
}

module.exports = { discover, start, finish, logout }
