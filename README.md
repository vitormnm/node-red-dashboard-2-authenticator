# FlowFuse Dashboard Authenticator

Install this package and `@flowfuse/node-red-dashboard@1.39.0` in the Node-RED user directory, then restart Node-RED. The package initializes itself when Node-RED loads it; a custom hosting application is not required.

In the editor, add an **authenticator** node and create a `ui-authenticator-config` configuration linked to a Dashboard. Deploy, then reopen the configuration to manage users, roles, groups and permissions. Open the Dashboard's `/_login` route to sign in. Wire Dashboard inputs directly to an **authenticator** in **Validator** mode before processing their actions.

The Dashboard 2.0 sidebar lists this plugin as **Authenticator User** under **Client Data**. With **Include Client Data** enabled, authenticated events contain `msg._client.user` with `userId`, `username`, `name`, `roles`, `groups`, `ad`, optional `keycloak` claims, and audit information, alongside the Dashboard's socket and client IDs. With **Accept Client Data** enabled for a widget type, `msg._client.user.userId` targets that user within its Dashboard. To reach all of the user's connections, remove socketId and clientId from the outgoing message. User-targeted messages are not saved in the shared widget store.

The palette node is typed `ui-authenticator`, and its configuration is typed `ui-authenticator-config`. Existing `dashboard-authenticator` nodes and earlier `ui-authenticator` configuration nodes are upgraded in memory on flow startup, keeping IDs, wires and credentials. Deploy to persist the updated types.

To use Active Directory, enter the LDAP or LDAPS URL, base DN, domain and optional trusted CA PEM path in the configuration's **Config** tab. LDAP transmits the user's password without encryption; LDAPS encrypts the connection. Register the user's `sAMAccountName` with **AD user** selected; assign local Dashboard roles and groups independently. Passwords are verified by AD and are not stored. `msg._client.user.ad` contains `isAD`, the direct `memberOf` DNs in `groups`, and available `displayName` and `email`. Nested and primary AD groups are not resolved, and directory group membership does not automatically grant Dashboard permissions. The directory data is refreshed at sign-in.

`ldapts` 9 requires Node.js 22 or later. LDAPS requires a valid TLS certificate. The AD user needs permission to read its directory entry.

For Keycloak, enable **Use Keycloak** in the **Config** tab and enter the realm issuer URL, Client ID, public Node-RED origin and optional client secret. Set the client's valid redirect URI to `<origin><dashboard-path>/_login/callback` and post-logout redirect URI to `<origin><dashboard-path>/_login`. The Dashboard path comes from `ui-base`. When enabled, Keycloak replaces local and AD login for that Dashboard. Configure Keycloak mappers to include roles and groups in the ID token or UserInfo response. The server validates OIDC authorization code, PKCE, nonce, state and ID token signature. User claims are in `msg._client.user.keycloak`; returned roles and groups are also used by existing permission rules. Tokens and the client secret are not forwarded in messages. The local session expires no later than the ID token. Use HTTPS for production.

The current integration expects `httpNodeRoot` to be `/` and FlowFuse Dashboard 1.39.0. When using an HTTPS reverse proxy, set `DASHBOARD_ORIGIN` to the external origin. The Node-RED editor needs its own authentication when exposed remotely.

## Project structure

The Node-RED entry points and editor files remain in the package root. `src/dashboard` contains the Dashboard integration and its account template, `src/storage` contains account and shared configuration storage, and `src/auth` contains the Active Directory and Keycloak integrations. The root JavaScript modules preserve existing imports. Run `npm test` to exercise storage migration, directory authentication, Dashboard routes and session isolation.
