# Repository instructions

- Use English for source code, comments, identifiers, editor labels, Dashboard labels, test descriptions and project documentation. Preserve legacy input data and user-provided names.
- Always follow the official [Node-RED node edit dialog guide](https://nodered.org/docs/creating-nodes/edit-dialog) Plain HTML Input pattern when creating or editing a node's editor dialog. Use native `form-row` markup, associated labels, explicit input types (`type="text"`, `type="password"`), and `.input-error` validation on submit rather than premature `:invalid` borders. Use `node-input-<property>` and `node-config-input-<property>` for saved node properties and initialize native widgets in `oneditprepare`.
- Keep login settings in a Node-RED configuration node typed as `ui-authenticator-config` (package `@vitormnm/node-red-dashboard-2-authenticator`, node files `ui-authenticator.js` / `ui-authenticator.html`). Link it to a FlowFuse `ui-base` configuration node and derive the Dashboard URL from that node. Do not duplicate the URL as a login setting.
- Manage accounts and page/group permissions inside the `ui-authenticator-config` configuration editor (`Users`, `Roles & groups`, and `Permissions` tabs, with `New user` and JSON export/import including user password hashes, roles, groups, and route rules on the `Users` tab). Avoid a separate Dashboard login sidebar, and inject only the user account icon into the Dashboard top-right app bar (`#app-bar-actions`). Keep account hashes and rules in the configuration's server-side store and scope cookies and active sessions to its Dashboard.
- Keep the flow node typed `ui-authenticator` with palette label `authenticator`, with administrative modes and a Validator mode; keep persistence and FlowFuse hooks separate, and preserve legacy flow migration. Preserve the ability to use multiple Dashboard configurations in the same runtime.
- Wire Dashboard forms, buttons and other inputs that drive flow actions directly to a route validator. Validate the server-issued event provenance, live Socket.IO session, Dashboard, page, group and source widget before proceeding. Resolve audit identity on the server and put it in `msg._client.user` only after validation. Never forward credentials, tokens or private event provenance to the browser.
- Keep the installed FlowFuse package intact. Test the normal runtime path, a denied route, and an independent Dashboard session when changing authorization or identity.

## Automated tests

- Run `npm test` after changes. It runs every `test/*.test.js` file, including the embedded and standard Node-RED integration scenarios.
- `active-directory.test.js` and `authenticator.test.js` cover LDAP/LDAPS authentication behavior, user handling, storage migration, and simulated Dashboard access.
- `dashboard-login.test.js` covers actual Node-RED and FlowFuse runtime paths, allowed and denied routes, independent Dashboard sessions, event provenance, audit identity, password changes, legacy migration, AD and Keycloak flows. AD and Keycloak use test doubles.
- `keycloak.test.js` covers OIDC and claim sanitization with a mock identity provider.
- `page-permission.test.js` covers page and group permission rules, membership, visibility, and import/export.
- `shared-store.test.js` covers legacy migration and isolation between stored configurations.
- `startup.test.js` covers Socket.IO transport requests before flows are loaded.
- These automated tests do not replace a browser interaction check or testing against an actual LDAP/LDAPS or Keycloak server when those integrations are changed.

## ldapts API reference

This project uses `ldapts` 9.3.x. Its public API and current options are documented at https://github.com/ldapts/ldapts#readme. Check the installed version before using APIs added in later releases.

- `new Client({ url, timeout, connectTimeout, tlsOptions, strictDN, ... })` creates a client. `url` uses `ldap://` or `ldaps://`; timeouts are milliseconds; `tlsOptions` are Node.js TLS connection options. See the official README for additional connection-factory and rebind options.
- `client.bind(dnOrSaslMechanism, password?, controls?)` authenticates using a DN or supported SASL mechanism. Never attempt an empty-password bind for user authentication.
- `client.startTLS(options, controls?)` upgrades a plain LDAP connection using StartTLS before credentials are sent.
- `client.search(baseDN, options, controls?)` returns `{ searchEntries, searchReferences }`. Options include `scope`, `filter`, `attributes`, `sizeLimit`, `timeLimit`, `derefAliases`, `paged` and `explicitBufferAttributes`.
- `client.searchPaginated(baseDN, options, controls?)` returns an asynchronous iterator of result pages.
- `escapeFilter` is a tagged template for escaping interpolated filter values; `Filter.escape(value)` escapes a single value. Never concatenate untrusted text directly into an LDAP filter.
- `client.add(dn, entry, controls?)` creates an entry; `client.compare(dn, attribute, value, controls?)` compares an attribute; `client.del(dn, controls?)` deletes an entry.
- `client.modify(dn, changes, controls?)` changes attributes with one or more `Change` objects. `new Change({ operation, modification })` supports `add`, `delete`, and `replace` and uses an `Attribute` as its modification.
- `client.modifyDN(dn, newDN, controls?)` renames or moves an entry. `client.exop(oid, value?, controls?)` executes an extended operation.
- `client.unbind()` closes the LDAP connection; always call it in `finally` and handle cleanup errors without masking the original error.
- Controls can accompany supported operations. `PasswordPolicyControl` exposes server password-policy results; `PasswordPolicyError` identifies policy failures. The README documents controls and operation-specific details.
- Use verified TLS certificates and finite connection/operation timeouts. Configure a CA when needed; do not disable certificate verification. Keep credentials out of logs, flow messages, exports and browser responses.
- This project authenticates registered AD users with the configured `ldap://` or `ldaps://` URL, binding as `username@domain`. Plain LDAP sends the password without encryption; LDAPS uses verified TLS, then searches for the exact `sAMAccountName`. `memberOf` is recorded as direct AD group DNs in the session; it does not automatically include nested or primary groups and does not grant local Dashboard roles or groups.

